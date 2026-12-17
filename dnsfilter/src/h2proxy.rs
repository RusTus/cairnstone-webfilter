//! HTTP/2 for inspected HTTPS. A device that offers HTTP/2 has the site asked first: when the site chooses
//! HTTP/2 too, both sides speak it (many requests at once on one connection, as browsers expect), each request
//! checked as on HTTP/1.1 (inspect.rs); otherwise the HTTP/1.1 path takes over with the site's connection.
//!
//! Each inspected connection keeps its own thread (as on HTTP/1.1); its requests are served together on it, with
//! the network waited on by a small shared runtime. Blocks, warnings, Continue, download rules, virus scanning,
//! tenant restriction, page and search logging work as on HTTP/1.1. WebSockets stay on HTTP/1.1 (no extended
//! CONNECT is offered, so browsers open those separately).

use crate::inspect::{self, Inspector, SiteSide, Who};
use crate::proxy::{self, Request};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderName, HeaderValue, Method, Response, StatusCode};
use rustls::StreamOwned;
use rustls::pki_types::ServerName;
use std::future::poll_fn;
use std::io::{self, Cursor};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The network waits of all HTTP/2 connections (each still runs on its own thread).
static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("wsa-h2")
        .enable_all()
        .build()
        .expect("HTTP/2 runtime")
});

/// TLS handshakes (with the site, then the device) must finish within this.
const HANDSHAKE: Duration = Duration::from_secs(15);
/// Flow control windows: generous, so one busy download does not hold up the rest.
const STREAM_WINDOW: u32 = 1 << 20;
const CONN_WINDOW: u32 = 8 << 20;
const MAX_STREAMS: u32 = 256;

pub enum Served {
    /// Served over HTTP/2 (or refused): bytes up and down.
    Done(u64, u64),
    /// The site chose HTTP/1.1 (or could not be reached): the HTTP/1.1 path goes on with these.
    Http1 {
        client: TcpStream,
        first: Vec<u8>,
        site: Box<io::Result<SiteSide>>,
    },
}

/// A device that offered HTTP/2: the site first, then the device.
pub fn serve(
    ins: &Inspector,
    who: &Who,
    client: TcpStream,
    first: Vec<u8>,
    up: TcpStream,
    server: Option<SocketAddr>,
) -> Served {
    let _rt = RT.enter();
    let site = match site_tls(ins, who, up) {
        Ok(s) => s,
        Err(e) => {
            return Served::Http1 {
                client,
                first,
                site: Box::new(Err(e)),
            };
        }
    };
    if site.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        let (tcp, conn) = site.into_inner();
        let site = tcp
            .into_std()
            .and_then(|s| s.set_nonblocking(false).map(|_| s))
            .map(|s| {
                let _ = s.set_read_timeout(Some(proxy::IDLE_TIMEOUT));
                let _ = s.set_write_timeout(Some(proxy::WRITE_TIMEOUT));
                StreamOwned::new(conn, s)
            });
        return Served::Http1 {
            client,
            first,
            site: Box::new(site),
        };
    }
    let Ok(cfg) = ins.server_config(who.site, true) else {
        return Served::Done(0, 0);
    };
    if client.set_nonblocking(true).is_err() {
        return Served::Done(0, 0);
    }
    let Ok(dev) = tokio::net::TcpStream::from_std(client) else {
        return Served::Done(0, 0);
    };
    let sent = Arc::new(AtomicBool::new(false));
    let io = Prefixed {
        pre: first,
        pos: 0,
        sock: dev,
        cert_sent: Arc::clone(&sent),
    };
    RT.handle().block_on(async {
        let accept = tokio_rustls::TlsAcceptor::from(cfg).accept(io);
        let dev = match tokio::time::timeout(HANDSHAKE, accept).await {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                // the device rejected our certificate: logged as on HTTP/1.1
                if let Some((how, why)) = inspect::rejection(&e, sent.load(Ordering::Relaxed)) {
                    who.log_untrusted(how, &why);
                }
                return Served::Done(0, 0);
            }
            Err(_) => return Served::Done(0, 0),
        };
        let (a, b) = run(ins, who, server, dev, site).await;
        Served::Done(a, b)
    })
}

/// The site over TLS, offering HTTP/2 and HTTP/1.1, its certificate checked.
fn site_tls(
    ins: &Inspector,
    who: &Who,
    up: TcpStream,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let name = ServerName::try_from(who.site.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    up.set_nonblocking(true)?;
    let up = tokio::net::TcpStream::from_std(up)?;
    let connect = tokio_rustls::TlsConnector::from(Arc::clone(&ins.client_h2)).connect(name, up);
    match RT
        .handle()
        .block_on(async { tokio::time::timeout(HANDSHAKE, connect).await })
    {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the site did not finish the TLS handshake",
        )),
    }
}

/// Both sides speak HTTP/2: requests are served as they come, together.
async fn run(
    ins: &Inspector,
    who: &Who<'_>,
    server: Option<SocketAddr>,
    dev: tokio_rustls::server::TlsStream<Prefixed>,
    site: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> (u64, u64) {
    let mut cb = h2::client::Builder::new();
    cb.enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW);
    let Ok((sender, up_conn)) = cb.handshake::<_, Bytes>(site).await else {
        return (0, 0);
    };
    let mut up_task = tokio::spawn(async move {
        let _ = up_conn.await;
    });
    let mut sb = h2::server::Builder::new();
    sb.initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_concurrent_streams(MAX_STREAMS);
    let Ok(mut conn) = sb.handshake::<_, Bytes>(dev).await else {
        up_task.abort();
        return (0, 0);
    };
    let tenant = ins.tenant_headers(who.site);
    let mut streams = FuturesUnordered::new();
    let (mut up_bytes, mut down_bytes) = (0u64, 0u64);
    let mut site_gone = false;
    loop {
        tokio::select! {
            acc = conn.accept() => match acc {
                Some(Ok((req, respond))) => {
                    streams.push(stream(who, server, &tenant, sender.clone(), req, respond));
                }
                _ => break,
            },
            Some((u, d)) = streams.next(), if !streams.is_empty() => {
                up_bytes += u;
                down_bytes += d;
            }
            _ = &mut up_task, if !site_gone => {
                // the site closed its side: the device is told to open a new connection for what comes next
                site_gone = true;
                conn.graceful_shutdown();
            }
        }
    }
    up_task.abort();
    (up_bytes, down_bytes)
}

/// Connection-level headers that HTTP/2 forbids (and the box's own).
fn hop(name: &str) -> bool {
    proxy::HOP.contains(&name) || matches!(name, "transfer-encoding" | "host")
}

/// One request: checked as on HTTP/1.1, then passed on to the site, its answer passed back.
async fn stream(
    who: &Who<'_>,
    server: Option<SocketAddr>,
    tenant: &[(&'static str, String)],
    mut sender: h2::client::SendRequest<Bytes>,
    req: http::Request<RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) -> (u64, u64) {
    let (parts, body) = req.into_parts();
    if parts.method == Method::CONNECT {
        let _ = send_simple(&mut respond, StatusCode::METHOD_NOT_ALLOWED, "").await;
        return (0, 0);
    }
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|h| h.to_str().ok())
                .map(str::to_string)
        });
    let host = authority
        .as_deref()
        .and_then(|a| proxy::split_authority(a, 443))
        .map(|x| x.0.to_ascii_lowercase());
    let view = request_view(&parts, &path, authority.as_deref());
    // the address and, when it names another site (domain fronting), the authority too
    let mut out = {
        let Ok(p) = who.sh.policy.read() else {
            respond.send_reset(Reason::INTERNAL_ERROR);
            return (0, 0);
        };
        let mut o = proxy::verdict_url(&p, who.ip, who.site, Some(&path));
        if let Some(h) = host.as_deref().filter(|h| *h != who.site)
            && o.0
        {
            let o2 = proxy::verdict_url(&p, who.ip, h, Some(&path));
            if !o2.0 {
                o = o2;
            }
        }
        o
    };
    if !out.0 {
        if !path.starts_with("/__") {
            who.log(&path, out.1, &out.2, server);
        }
        let form = if inspect::is_part(&view) && !path.starts_with("/__") {
            Vec::new()
        } else {
            read_all(body, 64 * 1024).await
        };
        let raw = inspect::block_answer(&view, &path, who, &form);
        return (0, send_raw(&mut respond, &raw).await);
    }
    if inspect::is_page(&view) {
        who.log(&path, out.1, &out.2.take(), server);
    }
    inspect::note_from(&view, who, false);

    // on to the site
    let mut up_req = http::Request::builder()
        .method(parts.method.clone())
        .uri(parts.uri.clone());
    let mut head_len = path.len() as u64;
    for (k, v) in &parts.headers {
        let name = k.as_str();
        let keep_te = name == "te" && v.as_bytes().eq_ignore_ascii_case(b"trailers");
        if (hop(name) && !keep_te) || (!tenant.is_empty() && TENANT_HEADERS.contains(&name)) {
            continue;
        }
        head_len += (name.len() + v.len()) as u64;
        up_req = up_req.header(k, v);
    }
    for (k, v) in tenant {
        if let Ok(v) = HeaderValue::from_str(v) {
            up_req = up_req.header(HeaderName::from_static(k), v);
        }
    }
    let Ok(up_req) = up_req.body(()) else {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return (0, 0);
    };
    let end = body.is_end_stream();
    // (the site's connection may not take another request just now, or be going away: the device may retry)
    if poll_fn(|cx| sender.poll_ready(cx)).await.is_err() {
        respond.send_reset(Reason::REFUSED_STREAM);
        return (0, 0);
    }
    let Ok((answer, send_body)) = sender.send_request(up_req, end) else {
        respond.send_reset(Reason::REFUSED_STREAM);
        return (0, 0);
    };
    let upload = async {
        if end {
            0
        } else {
            pump(body, send_body, None).await
        }
    };
    let download = answer_back(
        who,
        server,
        &parts.method,
        &path,
        &view,
        answer,
        &mut respond,
    );
    let (u, d) = tokio::join!(upload, download);
    (u + head_len, d)
}

const TENANT_HEADERS: &[&str] = &[
    "restrict-access-to-tenants",
    "restrict-access-context",
    "sec-restrict-tenant-access-policy",
];

/// The request as the HTTP/1.1 checks see it (the authority as its Host).
fn request_view(parts: &http::request::Parts, path: &str, authority: Option<&str>) -> Request {
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(a) = authority
        && !parts.headers.contains_key("host")
    {
        headers.push(("host".into(), a.to_string()));
    }
    for (k, v) in &parts.headers {
        headers.push((
            k.as_str().to_string(),
            String::from_utf8_lossy(v.as_bytes()).into_owned(),
        ));
    }
    Request {
        method: parts.method.as_str().to_string(),
        target: path.to_string(),
        version: "HTTP/2".into(),
        headers,
    }
}

/// The site's answer, checked (download rules, virus scanning) and passed back. Bytes sent to the device.
#[allow(clippy::too_many_arguments)]
async fn answer_back(
    who: &Who<'_>,
    server: Option<SocketAddr>,
    method: &Method,
    path: &str,
    view: &Request,
    answer: h2::client::ResponseFuture,
    respond: &mut h2::server::SendResponse<Bytes>,
) -> u64 {
    // (the device giving up first: dropping the answer cancels the request at the site too)
    let got = tokio::select! {
        r = answer => Some(r),
        _ = poll_fn(|cx| respond.poll_reset(cx)) => None,
    };
    let Some(got) = got else {
        return 0;
    };
    let resp = match got {
        Ok(r) => r,
        Err(e) => {
            let refused = e.reason() == Some(Reason::REFUSED_STREAM);
            respond.send_reset(if refused {
                Reason::REFUSED_STREAM
            } else {
                Reason::INTERNAL_ERROR
            });
            return 0;
        }
    };
    let (rp, mut rbody) = resp.into_parts();
    let status = format!("HTTP/2 {}", rp.status.as_u16());
    let headers: Vec<(String, String)> = rp
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if rp.status.is_redirection()
        && let Some(loc) = rp.headers.get("location").and_then(|l| l.to_str().ok())
        && let Ok(p) = who.sh.policy.read()
    {
        p.redirects.note(who.ip, who.site, loc);
    }
    let no_body = rbody.is_end_stream();
    let mut first: Option<Bytes> = None;
    // a download a rule applies to: logged, and unless in audit mode the block page instead
    if !no_body && proxy::wants_download_check(who.sh, who.ip, method.as_str(), &status) {
        match rbody.data().await {
            Some(Ok(c)) => first = Some(c),
            Some(Err(_)) => {
                respond.send_reset(Reason::INTERNAL_ERROR);
                return 0;
            }
            None => {}
        }
        let head = first.as_deref().unwrap_or(&[]);
        let head = &head[..head.len().min(1024)];
        if let Some((o, _, file)) = proxy::download_verdict(
            who.sh,
            who.ip,
            who.site,
            path,
            &headers,
            view.header("sec-fetch-dest"),
            head,
        ) {
            proxy::log_download(
                who.sh, who.ip, server, 443, "https", who.site, &o, &file, None,
            );
            if !o.0 {
                let page = proxy::download_page(
                    who.blockpage,
                    who.ip,
                    who.site,
                    path,
                    "https",
                    o.2.as_deref().unwrap_or(""),
                    &file,
                    None,
                    view.header("accept-language"),
                );
                return send_raw(respond, &page).await;
            }
        }
    }
    // virus scanning: the file read whole and scanned first
    let mut scanned: Option<Bytes> = None;
    if !no_body
        && let Some((scan, n)) =
            proxy::scan_wanted(who.sh, who.site, method.as_str(), &status, &headers)
    {
        match crate::scan::hold(n) {
            None => proxy::scan_busy(),
            Some(held) => {
                let mut buf: Vec<u8> = Vec::with_capacity(n as usize);
                if let Some(c) = first.take() {
                    let _ = rbody.flow_control().release_capacity(c.len());
                    buf.extend_from_slice(&c);
                }
                while (buf.len() as u64) < n {
                    match rbody.data().await {
                        Some(Ok(c)) => {
                            let _ = rbody.flow_control().release_capacity(c.len());
                            buf.extend_from_slice(&c);
                        }
                        _ => break,
                    }
                }
                if buf.len() as u64 != n {
                    respond.send_reset(Reason::INTERNAL_ERROR);
                    return 0;
                }
                let (socket, timeout) = (scan.socket.clone(), scan.timeout);
                let Ok((buf, found)) = tokio::task::spawn_blocking(move || {
                    let found = crate::scan::clamd(&socket, &buf, timeout);
                    (buf, found)
                })
                .await
                else {
                    respond.send_reset(Reason::INTERNAL_ERROR);
                    return 0;
                };
                drop(held);
                if let Some((o, file, virus)) =
                    proxy::scan_result(who.sh, who.ip, path, &headers, found)
                {
                    proxy::log_download(
                        who.sh,
                        who.ip,
                        server,
                        443,
                        "https",
                        who.site,
                        &o,
                        &file,
                        Some(&virus),
                    );
                    if !o.0 {
                        let page = proxy::download_page(
                            who.blockpage,
                            who.ip,
                            who.site,
                            path,
                            "https",
                            "virus",
                            &file,
                            Some(&virus),
                            view.header("accept-language"),
                        );
                        return send_raw(respond, &page).await;
                    }
                }
                scanned = Some(Bytes::from(buf));
            }
        }
    }
    let mut builder = Response::builder().status(rp.status);
    let mut down = 0u64;
    for (k, v) in &rp.headers {
        if hop(k.as_str()) {
            continue;
        }
        down += (k.as_str().len() + v.len()) as u64;
        builder = builder.header(k, v);
    }
    let Ok(resp) = builder.body(()) else {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return 0;
    };
    let Ok(mut send) = respond.send_response(resp, no_body) else {
        return down;
    };
    if no_body {
        return down;
    }
    match scanned {
        Some(b) => {
            let n = b.len() as u64;
            if send_all(&mut send, b).await.is_ok() {
                let _ = send.send_data(Bytes::new(), true);
            }
            down + n
        }
        None => down + pump(rbody, send, first).await,
    }
}

/// Pass a body on as it comes (with `prefix`, already read from it, first), keeping to the receiver's flow
/// control; the trailers after it. Either side giving up ends it (and the other side is told). Bytes passed.
async fn pump(mut from: RecvStream, mut to: SendStream<Bytes>, prefix: Option<Bytes>) -> u64 {
    let mut n = 0u64;
    if let Some(b) = prefix {
        let len = b.len();
        if send_all(&mut to, b).await.is_err() {
            return n;
        }
        let _ = from.flow_control().release_capacity(len);
        n += len as u64;
    }
    enum Next {
        Data(Bytes),
        Failed,
        End,
        Gone,
    }
    loop {
        let next = tokio::select! {
            d = from.data() => match d {
                Some(Ok(c)) => Next::Data(c),
                Some(Err(_)) => Next::Failed,
                None => Next::End,
            },
            _ = poll_fn(|cx| to.poll_reset(cx)) => Next::Gone,
        };
        match next {
            Next::Data(c) => {
                let len = c.len();
                if send_all(&mut to, c).await.is_err() {
                    return n;
                }
                let _ = from.flow_control().release_capacity(len);
                n += len as u64;
            }
            Next::Failed => {
                to.send_reset(Reason::CANCEL);
                return n;
            }
            Next::End => break,
            // (dropping `from` tells its side too)
            Next::Gone => return n,
        }
    }
    match from.trailers().await {
        Ok(Some(t)) => {
            let _ = to.send_trailers(t);
        }
        Ok(None) => {
            let _ = to.send_data(Bytes::new(), true);
        }
        Err(_) => to.send_reset(Reason::CANCEL),
    }
    n
}

/// Send all of `b` as the receiver makes room for it.
async fn send_all(to: &mut SendStream<Bytes>, mut b: Bytes) -> Result<(), ()> {
    while !b.is_empty() {
        to.reserve_capacity(b.len());
        match poll_fn(|cx| to.poll_capacity(cx)).await {
            Some(Ok(0)) => {}
            Some(Ok(cap)) => {
                let part = b.split_to(cap.min(b.len()));
                to.send_data(part, false).map_err(|_| ())?;
            }
            _ => return Err(()),
        }
    }
    Ok(())
}

/// A request body read whole (at most `max` bytes; the block page's forms are small).
async fn read_all(mut body: RecvStream, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(Ok(c)) = body.data().await {
        let _ = body.flow_control().release_capacity(c.len());
        if out.len() + c.len() > max {
            break;
        }
        out.extend_from_slice(&c);
    }
    out
}

/// A short answer of our own.
async fn send_simple(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    text: &str,
) -> u64 {
    let resp = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
        .body(())
        .expect("a fixed answer");
    let Ok(mut send) = respond.send_response(resp, text.is_empty()) else {
        return 0;
    };
    if !text.is_empty()
        && send_all(&mut send, Bytes::from(text.to_string()))
            .await
            .is_ok()
    {
        let _ = send.send_data(Bytes::new(), true);
    }
    text.len() as u64
}

/// An HTTP/1.1 answer (the block page's, a redirect, a refusal) sent as an HTTP/2 one.
async fn send_raw(respond: &mut h2::server::SendResponse<Bytes>, raw: &[u8]) -> u64 {
    let Some((status, headers, body)) = parse_raw(raw) else {
        let text = "The web filter could not show its page for this address.";
        return send_simple(respond, StatusCode::BAD_GATEWAY, text).await;
    };
    let mut b = Response::builder().status(status);
    for (k, v) in &headers {
        let lk = k.to_ascii_lowercase();
        if hop(&lk) || lk == "content-length" {
            continue;
        }
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(lk.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            b = b.header(k, v);
        }
    }
    b = b.header("content-length", body.len());
    let Ok(resp) = b.body(()) else {
        respond.send_reset(Reason::INTERNAL_ERROR);
        return 0;
    };
    let Ok(mut send) = respond.send_response(resp, body.is_empty()) else {
        return 0;
    };
    let n = body.len() as u64;
    if !body.is_empty() && send_all(&mut send, Bytes::from(body)).await.is_ok() {
        let _ = send.send_data(Bytes::new(), true);
    }
    n
}

/// An HTTP/1.1 answer's status, headers and body (chunked bodies put back together).
/// A whole answer: status, headers, body.
type Answer = (StatusCode, Vec<(String, String)>, Vec<u8>);

fn parse_raw(raw: &[u8]) -> Option<Answer> {
    let mut c = Cursor::new(raw);
    let (status, headers) = proxy::read_head(&mut c).ok()??;
    let code = status
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())?;
    let rest = &raw[c.position() as usize..];
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        inspect::dechunk(rest)
    } else {
        match headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        {
            Some(n) => rest[..n.min(rest.len())].to_vec(),
            None => rest.to_vec(),
        }
    };
    Some((code, headers, body))
}

/// The device's socket, with its TLS greeting (already read) given back first; notes when our certificate went
/// out (see inspect::Prefixed).
pub struct Prefixed {
    pre: Vec<u8>,
    pos: usize,
    sock: tokio::net::TcpStream,
    cert_sent: Arc<AtomicBool>,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.pre.len() {
            let n = (self.pre.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.pre[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.sock).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r
            && n > 0
            && inspect::server_hello(buf)
        {
            self.cert_sent.store(true, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_answers_become_http2_ones() {
        let (s, h, b) = parse_raw(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
        )
        .unwrap();
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(
            h.iter()
                .any(|(k, v)| k == "Content-Type" && v == "text/html")
        );
        assert_eq!(b, b"hello");
        let (s, _, b) = parse_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (StatusCode::OK, b"abcde".as_slice()));
        let (s, _, b) =
            parse_raw(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://x/\r\n\r\n").unwrap();
        assert_eq!((s, b.len()), (StatusCode::TEMPORARY_REDIRECT, 0));
        assert!(parse_raw(b"nonsense").is_none());
        assert!(hop("connection") && hop("x-wsa-client") && hop("host") && !hop("cookie"));
    }
}
