//! HTTPS to the box's own address: where blocked and warned names point (DNS answers them with the block page's
//! address). The filter answers port 443 there, so that devices in inspected groups get the block page, or the
//! warning page with a working Continue, inside a certificate for the site's own name from the inspection CA:
//! no certificate error, even on sites browsers only open over HTTPS (HSTS).
//!
//! - Inspected group, a site name, not exempt, blocked or warned: the block page inside the site's TLS
//!   (`inspect::block_page`, the same as the proxy and the bridge), logged with `"how":"blockpage"`.
//! - The same, but the name is allowed now (Continue was pressed; the device still has the box's address from DNS,
//!   for a few seconds, or for as long as it asks a DNS server whose answers are rewritten for its own group): on
//!   to the real site, inspected as usual. Its address comes from the DNS answers this filter rewrote
//!   (`dnsrw::real_addrs`), as the box's own lookups may only give the box's address. None known: a "could not
//!   be reached" page inside the site's TLS, never the self-signed certificate.
//! - Anything else (a group that is not inspected, an exempt site, no site name, the box's own name): passed on
//!   unopened to the block page service's own HTTPS (its self-signed certificate, as before), `BACKEND`.
//!
//! The inspection CA's key stays in this program; the block page service never holds it.

use crate::proxy::{self, Shared};
use std::io::Write;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Where the filter answers (all addresses, port 443), and the block page service's own HTTPS (this box only).
fn listen_addr() -> SocketAddr {
    std::env::var("WSA_BLOCK_HTTPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443))
}

fn backend() -> SocketAddr {
    std::env::var("WSA_BLOCK_HTTPS_TO")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8444))
}

const MAX_CONNECTIONS: usize = 2048;
static CONNS: AtomicUsize = AtomicUsize::new(0);

struct Held;
impl Held {
    fn new() -> Self {
        CONNS.fetch_add(1, Ordering::Relaxed);
        Held
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        CONNS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Start answering. While the port is still taken (an older block page service, during an update) it keeps trying.
pub fn spawn(sh: Arc<Shared>) {
    let addr = listen_addr();
    std::thread::spawn(move || {
        let mut said = false;
        let l = loop {
            // (IPv6 turned off on this box: IPv4 only)
            let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), addr.port());
            let got = TcpListener::bind(addr).or_else(|e| {
                if addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                    TcpListener::bind(v4)
                } else {
                    Err(e)
                }
            });
            match got {
                Ok(l) => break l,
                Err(e) => {
                    if !said {
                        eprintln!(
                            "wsa-dns: HTTPS block pages: cannot listen on {addr} yet ({e}), trying again"
                        );
                        said = true;
                    }
                    std::thread::sleep(Duration::from_secs(3));
                }
            }
        };
        eprintln!(
            "wsa-dns: HTTPS block pages on {addr} (others to {})",
            backend()
        );
        for s in l.incoming() {
            let s = match s {
                Ok(s) => s,
                Err(e) => {
                    crate::fdwatch::note(&e);
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            if CONNS.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                continue;
            }
            let held = Held::new();
            let sh = Arc::clone(&sh);
            let _ = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _held = held;
                    if let Ok(peer) = s.peer_addr() {
                        serve(s, peer.ip().to_canonical(), &sh);
                    }
                });
        }
    });
}

/// What to do with one connection.
#[derive(Debug, PartialEq)]
enum Route {
    /// the block or warning page, with a certificate from the inspection CA
    Page,
    /// allowed now: on to the real site, inspected
    Site,
    /// to the block page service's own HTTPS, unopened
    PassOn,
}

fn route(inspected: bool, exempt: bool, named: bool, allowed: bool) -> Route {
    if !inspected || exempt || !named {
        Route::PassOn
    } else if allowed {
        Route::Site
    } else {
        Route::Page
    }
}

fn is_ip(name: &str) -> bool {
    name.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
}

fn serve(mut client: TcpStream, ip: IpAddr, sh: &Shared) {
    let Some((first, sni, ech)) = crate::divert::read_hello(&mut client) else {
        return;
    };
    let ins = sh.inspect.read().ok().and_then(|g| g.clone());
    let name = sni.clone().filter(|n| !n.is_empty() && !is_ip(n));
    let (ok, action, category, group) = match (&name, sh.policy.read()) {
        (Some(n), Ok(p)) => proxy::verdict_url(&p, ip, n, None),
        (None, Ok(p)) => (true, "allow", None, p.group_for(ip).map(|g| g.name.clone())),
        (_, Err(_)) => return,
    };
    let inspected = ins.as_ref().is_some_and(|i| i.group(group.as_deref()));
    let exempt = match (&ins, &name) {
        (Some(i), Some(n)) => i.exempt(n).is_some(),
        _ => false,
    };
    match route(inspected, exempt, name.is_some(), ok) {
        Route::Page => {
            let (Some(ins), Some(site)) = (ins, name) else {
                return;
            };
            let blockpage = sh
                .conf
                .read()
                .map(|c| c.blockpage)
                .unwrap_or_else(|_| proxy::ProxyConf::default().blockpage);
            sh.write_log(serde_json::json!({
                "t": proxy::now_secs(), "client": ip.to_string(), "server": null, "port": 443, "proto": "https",
                "sni": site, "alpn": [], "ech": ech, "group": group, "action": action, "category": category,
                "how": "blockpage",
            }));
            let who = crate::inspect::Who {
                sh,
                ip,
                site: &site,
                group: &group,
                blockpage,
                log_paths: ins.conf.log_paths,
                log_searches: ins.conf.log_searches,
            };
            crate::inspect::block_page(&ins, &who, client, first);
        }
        Route::Site => {
            let site = name.unwrap_or_default();
            let target = sh
                .policy
                .read()
                .map(|p| proxy::connect_name(&p, ip, &site))
                .unwrap_or_else(|_| site.clone());
            match real_site(&target, sh) {
                Some(dst) => {
                    crate::divert::serve_hello(client, first, sni, ech, ip, dst, sh, false)
                }
                // never the self-signed certificate here: a page inside the site's TLS saying so
                None => {
                    eprintln!(
                        "wsa-dns: HTTPS block pages: no real address for {target} (allowed for {ip}); \
                         DNS answers only this box"
                    );
                    let Some(ins) = ins else { return };
                    let blockpage = sh
                        .conf
                        .read()
                        .map(|c| c.blockpage)
                        .unwrap_or_else(|_| proxy::ProxyConf::default().blockpage);
                    let who = crate::inspect::Who {
                        sh,
                        ip,
                        site: &site,
                        group: &group,
                        blockpage,
                        log_paths: ins.conf.log_paths,
                        log_searches: ins.conf.log_searches,
                    };
                    crate::inspect::unreachable_page(&ins, &who, client, first);
                }
            }
        }
        Route::PassOn => pass_on(client, &first),
    }
}

/// The real site's address, never this box itself: first from DNS answers this filter rewrote (the box's own
/// lookups go through the network's DNS servers, whose answers it may have rewritten to this box), then the
/// box's resolver. IPv4 first.
fn real_site(name: &str, sh: &Shared) -> Option<SocketAddr> {
    let local = sh.local.read().map(|l| l.clone()).unwrap_or_default();
    let block = |ip: IpAddr| {
        sh.policy
            .read()
            .map(|p| p.is_block_page(ip))
            .unwrap_or(false)
    };
    let ok = |ip: IpAddr| (sh.dial_local || !proxy::forbidden(ip, &local)) && !block(ip);
    let mut ips = crate::dnsrw::real_addrs(name);
    if !ips.iter().any(|ip| ok(*ip))
        && let Ok(a) = (name, 443).to_socket_addrs()
    {
        ips.extend(a.map(|a| a.ip()));
    }
    let pick = |v4: bool| ips.iter().copied().find(|ip| ip.is_ipv4() == v4 && ok(*ip));
    pick(true)
        .or_else(|| pick(false))
        .map(|ip| SocketAddr::new(ip, 443))
}

/// The PROXY protocol (v1) line that tells the block page service which device this is.
fn proxy_line(client: Option<SocketAddr>, local: Option<SocketAddr>) -> String {
    match (client, local) {
        (Some(c), Some(l)) => {
            let (c, l) = (
                SocketAddr::new(c.ip().to_canonical(), c.port()),
                SocketAddr::new(l.ip().to_canonical(), l.port()),
            );
            let fam = if c.is_ipv4() && l.is_ipv4() {
                "TCP4"
            } else {
                "TCP6"
            };
            let ip = |a: SocketAddr| match (a.ip(), fam) {
                (IpAddr::V4(v4), "TCP6") => v4.to_ipv6_mapped().to_string(),
                (x, _) => x.to_string(),
            };
            format!(
                "PROXY {fam} {} {} {} {}\r\n",
                ip(c),
                ip(l),
                c.port(),
                l.port()
            )
        }
        _ => "PROXY UNKNOWN\r\n".into(),
    }
}

/// To the block page service's own HTTPS, as it is (that service answers with its self-signed certificate), after
/// a PROXY line naming the device.
fn pass_on(client: TcpStream, first: &[u8]) {
    let Ok(mut up) = TcpStream::connect_timeout(&backend(), Duration::from_secs(5)) else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let line = proxy_line(client.peer_addr().ok(), client.local_addr().ok());
    if up.write_all(line.as_bytes()).is_err() || up.write_all(first).is_err() {
        return;
    }
    let _ = proxy::pipe(client, up);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_gets_what() {
        // an inspected device, a blocked or warned site name: the page with the inspection CA
        assert_eq!(route(true, false, true, false), Route::Page);
        // ... allowed now (Continue just pressed): on to the real site
        assert_eq!(route(true, false, true, true), Route::Site);
        // a group that is not inspected, an exempt site (a bank), or no site name: as before
        assert_eq!(route(false, false, true, false), Route::PassOn);
        assert_eq!(route(true, true, true, false), Route::PassOn);
        assert_eq!(route(true, false, false, false), Route::PassOn);
        assert!(is_ip("192.0.2.1") && is_ip("[2001:db8::1]") && !is_ip("www.example.com"));
    }

    #[test]
    fn the_device_is_named_to_the_block_page() {
        let a = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        assert_eq!(
            proxy_line(a("[::ffff:192.0.2.5]:50000"), a("[::ffff:192.0.2.1]:443")),
            "PROXY TCP4 192.0.2.5 192.0.2.1 50000 443\r\n"
        );
        assert_eq!(
            proxy_line(a("[2001:db8::5]:50000"), a("[2001:db8::1]:443")),
            "PROXY TCP6 2001:db8::5 2001:db8::1 50000 443\r\n"
        );
        assert_eq!(proxy_line(None, None), "PROXY UNKNOWN\r\n");
    }
}
