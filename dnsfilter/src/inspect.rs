//! HTTPS inspection (proxy mode, opt-in): for the groups chosen in Settings, HTTPS through the proxy is opened
//! with a certificate made on the spot for the site, signed by the box's inspection CA (which those devices must
//! trust), and passed on to the real site over a second, fully checked TLS connection.
//!
//! What it adds: whole addresses (path entries like "example.com/games" in a group's allow / block lists), the
//! block page and the warning page for HTTPS sites, and the pages people open in the connection log.
//!
//! Never inspected: sites in the exemption lists (built-in: system updates, sign-in services and apps that refuse
//! a substituted certificate; banks, from the "banking" category list when it is downloaded; the admin's own).
//! The real site's certificate is always checked against the system's trusted CAs: a site with a bad
//! certificate is refused with an explanation, never passed on.
//!
//! Settings: /etc/wsa/inspect.json (web interface), CA: /etc/wsa/inspect-ca.pem (certificate, then any chain up
//! to the root) and /etc/wsa/inspect-ca.key (private key, root only). Re-read when they change.

use crate::lists::DomainLists;
use crate::proxy::{self, Request, Shared};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, DnType,
    ExtendedKeyUsagePurpose, Issuer, KeyIdMethod, KeyPair, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

pub const CONF: &str = "/etc/wsa/inspect.json";

/// Never inspected: they refuse a substituted certificate (pinning), or must not be touched.
pub const BUILT_IN: &[&str] = &[
    // system updates and sign-in
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "login.microsoftonline.com",
    "login.live.com",
    "login.windows.net",
    "msftconnecttest.com",
    // Windows' own services: they trust only Microsoft's roots, so they cannot be opened (Defender's cloud
    // protection and SmartScreen, error reports and telemetry, settings, Delivery Optimization)
    "endpoint.security.microsoft.com",
    "wdcp.microsoft.com",
    "wdcpalt.microsoft.com",
    "smartscreen.microsoft.com",
    "smartscreen-prod.microsoft.com",
    "urs.microsoft.com",
    "data.microsoft.com",
    "dsp.mp.microsoft.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "push.apple.com",
    // calls and messaging (media and pinned apps)
    "teams.microsoft.com",
    "skype.com",
    "zoom.us",
    "webex.com",
    "whatsapp.com",
    "whatsapp.net",
    "signal.org",
    // Microsoft 365 (Microsoft asks for no inspection; its apps check certificates themselves and refuse ours):
    // mail and attachments, Office's settings and add-ins, SharePoint and OneDrive, Teams, Microsoft Graph,
    // the cloud.microsoft and static.microsoft names, sign-in pages' files, and Edge's own services
    "office.com",
    "office365.com",
    "office.net",
    "cloud.microsoft",
    "static.microsoft",
    "sharepoint.com",
    "onedrive.com",
    "officeapps.live.com",
    "teams.live.com",
    "teams.cdn.live.net",
    "graph.microsoft.com",
    "msauth.net",
    "msftauth.net",
    "edge.microsoft.com",
    // Outlook's and Office's setup: Autodiscover, device registration, client settings (Microsoft asks for no
    // inspection)
    "autodiscover-s.outlook.com",
    "enterpriseregistration.windows.net",
    "clientconfig.microsoftonline-p.net",
    "officeclient.microsoft.com",
];

/// Microsoft's sign-in hosts: with a tenant restriction set, these are inspected (even though BUILT_IN exempts some)
/// to add the restriction headers, as Microsoft documents for proxies.
pub const TENANT_HOSTS: &[&str] = &[
    "login.microsoftonline.com",
    "login.microsoft.com",
    "login.windows.net",
];
const TENANT_HEADERS: &[&str] = &[
    "restrict-access-to-tenants",
    "restrict-access-context",
    "sec-restrict-tenant-access-policy",
];

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct InspectConf {
    pub enabled: bool,
    /// Policy groups whose devices are inspected (by name).
    pub groups: Vec<String>,
    /// The admin's own sites never to inspect (each with everything under it).
    pub exempt: Vec<String>,
    pub built_in: bool,
    /// Log the pages people open with their whole address (path and query).
    pub log_paths: bool,
    /// Log what people search for (search engines' result pages).
    pub log_searches: bool,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    /// Banks (a category list); never inspected while it is downloaded.
    pub banking: PathBuf,
    /// Also on the bridge (devices that do not use the proxy): see divert.rs.
    pub bridge: bool,
    /// More CAs to trust when checking sites (PEM, optional): an organisation's own CA for its own sites.
    pub trust: PathBuf,
    /// Microsoft 365 tenant restriction (v1): the tenants people may sign in to (domains or tenant IDs), and the
    /// directory ID of the organisation that sets it. Off while either is empty.
    pub m365_tenants: Vec<String>,
    pub m365_context: String,
    /// Tenant restrictions v2: "<tenant ID>:<policy ID>". Off while empty.
    pub m365_policy: String,
    /// The CA's revocation list (an empty one, signed again each day), served by the block page as
    /// /__inspect.crl and named in each site certificate so that clients that insist on a revocation check
    /// (Windows' curl, some desktop apps) can make one.
    pub crl: PathBuf,
    /// HTTP/2 with devices and sites that speak it (on unless turned off here): see h2proxy.rs.
    pub http2: bool,
}

impl Default for InspectConf {
    fn default() -> Self {
        Self {
            enabled: false,
            groups: vec![],
            exempt: vec![],
            built_in: true,
            log_paths: true,
            log_searches: true,
            ca_cert: "/etc/wsa/inspect-ca.pem".into(),
            ca_key: "/etc/wsa/inspect-ca.key".into(),
            banking: "/var/lib/wsa/lists/banking.txt".into(),
            bridge: false,
            trust: "/etc/wsa/inspect-trust.pem".into(),
            m365_tenants: vec![],
            m365_context: String::new(),
            m365_policy: String::new(),
            crl: "/var/lib/wsa/inspect.crl".into(),
            http2: true,
        }
    }
}

pub struct Inspector {
    pub conf: InspectConf,
    issuer: Issuer<'static, KeyPair>,
    /// The CA's own certificate and any chain above it (sent after each site certificate).
    chain: Vec<CertificateDer<'static>>,
    leaf_key: KeyPair,
    exempt: DomainLists,
    client: Arc<ClientConfig>,
    /// The same, offering HTTP/2 first (for devices that offer it).
    pub(crate) client_h2: Arc<ClientConfig>,
    /// Site certificates' TLS setups, by site and whether they offer HTTP/2.
    cache: Mutex<HashMap<(String, bool), Arc<ServerConfig>>>,
    /// Where clients fetch the revocation list (None: no block page address, or the CA may not sign one).
    crl_url: Option<String>,
    /// When the revocation list was last signed.
    crl_made: Mutex<SystemTime>,
    /// How the list names the CA's key (its certificate's own identifier).
    crl_key_id: KeyIdMethod,
}

/// How long a revocation list holds (signed again each day, so a few missed days do no harm).
const CRL_DAYS: i64 = 7;

/// Sites that hung up on the filter's own TLS greeting (only older or unusual encryption, which the filter does not
/// speak): passed on unopened for a day, so the device talks to them directly. Kept across reloads, not restarts.
static REFUSED: std::sync::LazyLock<Mutex<HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
const REFUSED_FOR: Duration = Duration::from_secs(24 * 3600);
const REFUSED_MAX: usize = 5000;

/// The site cut off or turned down the filter's TLS greeting (not a certificate problem, not a timeout): the
/// connection was made, so the site is there; it will not speak TLS the way the filter does.
fn refuses_filter(e: &io::Error) -> bool {
    match e.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof => true,
        io::ErrorKind::InvalidData => {
            let m = e.to_string();
            !m.to_ascii_lowercase().contains("certificate")
                && [
                    "HandshakeFailure",
                    "ProtocolVersion",
                    "InsufficientSecurity",
                    "IllegalParameter",
                    "incompatible",
                ]
                .iter()
                .any(|k| m.contains(k))
        }
        _ => false,
    }
}

fn note_refused(site: &str) {
    if let Ok(mut m) = REFUSED.lock() {
        let now = std::time::Instant::now();
        m.retain(|_, t| now.duration_since(*t) < REFUSED_FOR);
        if m.len() < REFUSED_MAX {
            m.insert(site.to_ascii_lowercase(), now);
        }
    }
}

fn refused(site: &str) -> bool {
    REFUSED.lock().is_ok_and(|m| {
        m.get(&site.to_ascii_lowercase())
            .is_some_and(|t| t.elapsed() < REFUSED_FOR)
    })
}
/// The block page's path for it.
pub const CRL_PATH: &str = "/__inspect.crl";

/// The address clients fetch the revocation list from: the block page on this box.
pub fn crl_url(block: Option<IpAddr>) -> Option<String> {
    match block? {
        IpAddr::V4(a) if !a.is_unspecified() => Some(format!("http://{a}{CRL_PATH}")),
        IpAddr::V6(a) if !a.is_unspecified() => Some(format!("http://[{a}]{CRL_PATH}")),
        _ => None,
    }
}

/// The CA certificate's Subject Key Identifier (the list's Authority Key Identifier must match it, as the site
/// certificates' does): extension 2.5.29.14, an OCTET STRING holding an OCTET STRING.
fn subject_key_id(ca: &[u8]) -> Option<Vec<u8>> {
    const OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x0e];
    let at = ca.windows(OID.len()).position(|w| w == OID)? + OID.len();
    let mut rest = ca.get(at..)?;
    if rest.starts_with(&[0x01, 0x01]) {
        rest = rest.get(3..)?; // "critical"
    }
    let (&[0x04, outer, 0x04, n], tail) = rest.split_first_chunk::<4>()? else {
        return None;
    };
    (outer as usize == n as usize + 2 && n > 0 && n < 0x80)
        .then(|| tail.get(..n as usize).map(<[u8]>::to_vec))
        .flatten()
}

/// An empty revocation list signed by the CA (DER), numbered by the time so that each is newer than the last.
fn make_crl(issuer: &Issuer<'_, KeyPair>, key_id: &KeyIdMethod) -> Result<Vec<u8>, String> {
    let now = time::OffsetDateTime::now_utc();
    let params = CertificateRevocationListParams {
        this_update: now - time::Duration::hours(1),
        next_update: now + time::Duration::days(CRL_DAYS),
        crl_number: SerialNumber::from(now.unix_timestamp().max(1) as u64),
        issuing_distribution_point: None,
        revoked_certs: vec![],
        key_identifier_method: key_id.clone(),
    };
    let crl = params.signed_by(issuer).map_err(|e| e.to_string())?;
    Ok(crl.der().to_vec())
}

/// Write the file whole (a reader never sees half of it), readable by the block page.
fn write_crl(path: &Path, der: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension("crl.new");
    fs::write(&tmp, der)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, path)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The system's trusted CAs (Debian's ca-certificates), for checking the real sites.
pub fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(found.certs);
    roots
}

/// What the files' modification times are (to notice changes).
pub fn stamp(conf_path: &Path) -> Vec<Option<SystemTime>> {
    let c = load_conf(conf_path);
    [conf_path, &c.ca_cert, &c.ca_key, &c.banking, &c.trust]
        .iter()
        .map(|p| fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

pub fn load_conf(path: &Path) -> InspectConf {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

impl Inspector {
    /// Ok(None): inspection is off.
    /// `block`: the block page's address (where clients fetch the revocation list).
    pub fn load(
        conf_path: &Path,
        mut roots: RootCertStore,
        block: Option<IpAddr>,
    ) -> Result<Option<Self>, String> {
        let conf = load_conf(conf_path);
        if !conf.enabled || conf.groups.is_empty() {
            return Ok(None);
        }
        let read = |p: &Path| fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
        let ca_pem = read(&conf.ca_cert)?;
        let key = KeyPair::from_pem(&read(&conf.ca_key)?).map_err(|e| format!("CA key: {e}"))?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| format!("CA certificate: {e}"))?;
        let first = chain.first().ok_or("CA certificate: none in the file")?;
        let issuer =
            Issuer::from_ca_cert_der(first, key).map_err(|e| format!("CA certificate: {e}"))?;
        if let Ok(pem) = fs::read(&conf.trust) {
            let extra: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
                .filter_map(Result::ok)
                .collect();
            let (added, _) = roots.add_parsable_certificates(extra);
            eprintln!(
                "wsa-dns: HTTPS inspection: {added} more trusted CAs from {}",
                conf.trust.display()
            );
        }
        if roots.is_empty() {
            return Err(
                "no trusted CAs on this system (ca-certificates) to check sites with".into(),
            );
        }
        let mut exempt = DomainLists::default();
        if conf.built_in {
            BUILT_IN
                .iter()
                .for_each(|d| exempt.add_domain("built-in", d));
        }
        conf.exempt
            .iter()
            .for_each(|d| exempt.add_name("exempt", d));
        if let Ok(f) = fs::File::open(&conf.banking) {
            let _ = exempt.add_list("banking", BufReader::new(f));
        }
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // sessions with sites kept for many sites: a site seen again resumes (one round trip less)
        client.resumption = rustls::client::Resumption::in_memory_sessions(4096);
        let mut client_h2 = client.clone();
        client_h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        // the revocation list first: certificates name it only once it is there
        // (no identifier in the CA certificate: rcgen's own, as the site certificates then carry)
        let crl_key_id =
            subject_key_id(first).map_or(KeyIdMethod::Sha256, KeyIdMethod::PreSpecified);
        let crl_url = crl_url(block).filter(|_| {
            match make_crl(&issuer, &crl_key_id).and_then(|d| write_crl(&conf.crl, &d).map_err(|e| e.to_string())) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("wsa-dns: HTTPS inspection: no revocation list ({e}); site certificates name none");
                    false
                }
            }
        });
        Ok(Some(Self {
            conf,
            issuer,
            chain,
            leaf_key: KeyPair::generate().map_err(|e| e.to_string())?,
            exempt,
            client: Arc::new(client),
            client_h2: Arc::new(client_h2),
            cache: Mutex::new(HashMap::new()),
            crl_url,
            crl_made: Mutex::new(SystemTime::now()),
            crl_key_id,
        }))
    }

    /// Sign the revocation list again once a day (called every few seconds).
    pub fn keep_crl(&self) {
        if self.crl_url.is_none() {
            return;
        }
        let Ok(mut made) = self.crl_made.lock() else {
            return;
        };
        if made
            .elapsed()
            .is_ok_and(|e| e < Duration::from_secs(86_400))
        {
            return;
        }
        *made = SystemTime::now();
        if let Err(e) = make_crl(&self.issuer, &self.crl_key_id)
            .and_then(|d| write_crl(&self.conf.crl, &d).map_err(|e| e.to_string()))
        {
            eprintln!("wsa-dns: HTTPS inspection: revocation list: {e}");
        }
    }

    /// Is this group inspected at all?
    pub fn group(&self, group: Option<&str>) -> bool {
        group.is_some_and(|g| self.conf.groups.iter().any(|x| x == g))
    }

    /// Why a site is not inspected (None: it is). Microsoft's sign-in hosts are inspected while a tenant
    /// restriction is set, unless the admin listed them as their own exceptions.
    pub fn exempt(&self, site: &str) -> Option<&str> {
        let Some(why) = self.exempt.lookup(site) else {
            return refused(site).then_some("refused");
        };
        if why == "built-in" && !self.tenant_headers(site).is_empty() {
            let site = site.to_ascii_lowercase();
            let own = self.conf.exempt.iter().any(|e| {
                let e = e.to_ascii_lowercase();
                site == e || site.ends_with(&format!(".{e}"))
            });
            return own.then_some("exempt");
        }
        Some(why)
    }

    /// The tenant restriction headers to add to requests to `site` (none: not a sign-in host, or no restriction).
    pub fn tenant_headers(&self, site: &str) -> Vec<(&'static str, String)> {
        let c = &self.conf;
        // values go into a request head: only the characters tenant names and IDs use (the web checks them too)
        let ok = |v: &str| {
            v.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ".-:,".contains(ch))
        };
        if !TENANT_HOSTS.iter().any(|h| site.eq_ignore_ascii_case(h)) {
            return vec![];
        }
        let mut out = vec![];
        if !c.m365_tenants.is_empty()
            && !c.m365_context.is_empty()
            && c.m365_tenants.iter().all(|t| ok(t))
            && ok(&c.m365_context)
        {
            out.push(("Restrict-Access-To-Tenants", c.m365_tenants.join(",")));
            out.push(("Restrict-Access-Context", c.m365_context.clone()));
        }
        if !c.m365_policy.is_empty() && ok(&c.m365_policy) {
            out.push(("sec-Restrict-Tenant-Access-Policy", c.m365_policy.clone()));
        }
        out
    }

    /// A TLS server setup with a certificate for `site`, signed by the CA (made once per site), speaking
    /// HTTP/1.1, or HTTP/2 (`h2`: for devices that offered it and a site that chose it).
    pub(crate) fn server_config(&self, site: &str, h2: bool) -> Result<Arc<ServerConfig>, String> {
        let id = (site.to_string(), h2);
        if let Some(c) = self.cache.lock().ok().and_then(|m| m.get(&id).cloned()) {
            return Ok(c);
        }
        let mut params =
            CertificateParams::new(vec![site.to_string()]).map_err(|e| e.to_string())?;
        params.distinguished_name.push(DnType::CommonName, site);
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(30);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        if let Some(u) = &self.crl_url {
            params.crl_distribution_points = vec![CrlDistributionPoint {
                uris: vec![u.clone()],
            }];
        }
        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|e| e.to_string())?;
        let mut chain = vec![cert.der().clone()];
        chain.extend(self.chain.iter().cloned());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = if h2 {
            vec![b"h2".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let cfg = Arc::new(cfg);
        if let Ok(mut m) = self.cache.lock() {
            if m.len() > 5000 {
                m.clear();
            }
            m.insert(id, Arc::clone(&cfg));
        }
        Ok(cfg)
    }
}

/// The client's side: what was already read (the ClientHello), then the socket.
pub struct Prefixed {
    pre: Cursor<Vec<u8>>,
    pub sock: TcpStream,
    /// Our ServerHello (with our certificate, in the same flight) has gone to the client: a HelloRetryRequest
    /// alone does not count (it carries no certificate).
    cert_sent: bool,
}

/// TLS 1.3's HelloRetryRequest: a ServerHello with this random (RFC 8446 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Whether bytes we send start a ServerHello that is not a HelloRetryRequest (then our certificate follows in
/// the same flight, before we read anything more from the client).
pub(crate) fn server_hello(buf: &[u8]) -> bool {
    buf.len() >= 43 && buf[0] == 22 && buf[5] == 2 && buf[11..43] != HRR_RANDOM
}

/// A failed handshake with the client, after our certificate went out: whether it rejected the certificate.
/// Some(("certain", evidence)) for a TLS alert about the certificate; Some(("likely", ...)) when it hung up or
/// reset before finishing; None for anything else (a timeout, another alert, or before our certificate).
pub fn rejection(e: &io::Error, cert_sent: bool) -> Option<(&'static str, String)> {
    use rustls::AlertDescription as A;
    if !cert_sent {
        return None;
    }
    if let Some(rustls::Error::AlertReceived(a)) =
        e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>())
    {
        let name = match a {
            A::UnknownCA => "unknown_ca",
            A::BadCertificate => "bad_certificate",
            A::CertificateUnknown => "certificate_unknown",
            A::AccessDenied => "access_denied",
            A::DecryptError => "decrypt_error",
            A::CloseNotify | A::UserCanceled => {
                return Some((
                    "likely",
                    "closed the connection after our certificate".into(),
                ));
            }
            _ => return None,
        };
        return Some(("certain", format!("sent {name} after our certificate")));
    }
    match e.kind() {
        io::ErrorKind::UnexpectedEof => Some(("likely", "hung up after our certificate".into())),
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => Some((
            "likely",
            "reset the connection after our certificate".into(),
        )),
        _ => None,
    }
}

impl Prefixed {
    /// Bytes read ahead (the greeting) not yet passed on.
    fn pending(&self) -> bool {
        (self.pre.position() as usize) < self.pre.get_ref().len()
    }
}

impl Read for Prefixed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.pre.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        self.sock.read(buf)
    }
}

impl Write for Prefixed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.sock.write(buf)?;
        if !self.cert_sent && n > 0 && server_hello(buf) {
            self.cert_sent = true;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

type ClientSide = StreamOwned<ServerConnection, Prefixed>;
pub(crate) type SiteSide = StreamOwned<ClientConnection, TcpStream>;

/// What a request is about, for the log.
pub struct Who<'a> {
    pub sh: &'a Shared,
    pub ip: IpAddr,
    pub site: &'a str,
    pub group: &'a Option<String>,
    pub blockpage: SocketAddr,
    pub log_paths: bool,
    pub log_searches: bool,
}

impl Who<'_> {
    pub(crate) fn log(
        &self,
        path: &str,
        action: &str,
        category: &Option<String>,
        server: Option<SocketAddr>,
    ) {
        self.log_line(path, action, category, server, None);
    }

    /// The device rejected our certificate: "certain" (a TLS alert about it) or "likely" (it hung up or reset
    /// before finishing the handshake), with what it did.
    pub(crate) fn log_untrusted(&self, how: &str, why: &str) {
        let mut line = serde_json::json!({
            "t": proxy::now_secs(), "client": self.ip.to_string(), "server": null,
            "port": 443, "proto": "https", "sni": self.site, "alpn": [], "ech": false,
            "group": self.group, "action": "untrusted", "category": null, "error": why, "certainty": how,
        });
        if self.log_paths {
            line["path"] = serde_json::Value::from("");
        }
        self.sh.write_log(line);
    }

    /// The site's certificate failed the check: the reason goes in "error", never in the category.
    fn log_bad_certificate(&self, why: &str, server: Option<SocketAddr>) {
        self.log_line("", "bad-certificate", &None, server, Some(why));
    }

    fn log_line(
        &self,
        path: &str,
        action: &str,
        category: &Option<String>,
        server: Option<SocketAddr>,
        error: Option<&str>,
    ) {
        let mut line = serde_json::json!({
            "t": proxy::now_secs(), "client": self.ip.to_string(), "server": server.map(|s| s.ip().to_string()),
            "port": 443, "proto": "https", "sni": self.site, "alpn": [], "ech": false,
            "group": self.group, "action": action, "category": category,
        });
        if let Some(e) = error {
            line["error"] = serde_json::Value::from(e.chars().take(300).collect::<String>());
        }
        if self.log_paths {
            line["path"] = serde_json::Value::from(path.chars().take(1024).collect::<String>());
        }
        if self.log_searches
            && let Some((engine, term)) = search_term(self.site, path)
        {
            line["search"] = serde_json::Value::from(term);
            line["engine"] = serde_json::Value::from(engine);
        }
        self.sh.write_log(line);
    }
}

/// Open the client's TLS with a certificate for `site`. None (and logged) when the device does not trust the CA.
fn accept(ins: &Inspector, who: &Who, client: TcpStream, first: Vec<u8>) -> Option<ClientSide> {
    let cfg = ins.server_config(who.site, false).ok()?;
    let conn = ServerConnection::new(cfg).ok()?;
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let mut c = StreamOwned::new(
        conn,
        Prefixed {
            pre: Cursor::new(first),
            sock: client,
            cert_sent: false,
        },
    );
    while c.conn.is_handshaking() {
        if let Err(e) = c.conn.complete_io(&mut c.sock) {
            // the device rejected our certificate (it does not trust the inspection CA, or the program pins its
            // own): logged once per connection with the evidence. Anything else (a timeout, a drop before our
            // certificate went out) is not.
            if let Some((how, why)) = rejection(&e, c.sock.cert_sent) {
                who.log_untrusted(how, &why);
            }
            return None;
        }
    }
    let _ = c.sock.sock.set_read_timeout(Some(proxy::IDLE_TIMEOUT));
    let _ = c.sock.sock.set_write_timeout(Some(proxy::WRITE_TIMEOUT));
    Some(c)
}

/// A blocked (or warned) HTTPS site in an inspected group: the block page, inside the site's own TLS.
pub fn block_page(ins: &Inspector, who: &Who, client: TcpStream, first: Vec<u8>) {
    let Some(c) = accept(ins, who, client, first) else {
        return;
    };
    let mut cr = BufReader::with_capacity(16 * 1024, c);
    if let Ok(Some(req)) = proxy::parse_request(&mut cr) {
        let path = origin_path(&req.target).unwrap_or("/").to_string();
        to_block_page(&mut cr, &req, &path, who);
    }
}

/// Who is speaking on the pages this program writes itself: the name set in Settings, Branding (else "this
/// network's web filter"), so nobody takes the page for the site's own.
fn filter_name() -> String {
    let path = std::env::var("WSA_BRANDING").unwrap_or_else(|_| "/etc/wsa/branding.json".into());
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| {
            v["name"]
                .as_str()
                .map(|n| n.trim().chars().take(80).collect::<String>())
        })
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "this network's web filter".into())
}

/// The page when the real site could not be opened: who says so, what happened and the likely cause.
fn failed_text(site: &str, e: &io::Error, cert: bool) -> String {
    let (what, why) = if cert {
        (
            format!(
                "{site} could not be opened safely. The certificate it sent is not valid ({e})."
            ),
            "a problem with the site itself (an expired or wrong certificate), not with this network.",
        )
    } else {
        let why = match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                "the site did not answer in time: it is down or very slow right now."
            }
            io::ErrorKind::ConnectionRefused => "the site is not accepting connections right now.",
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
                "the site, or something on the way to it, cut the connection off."
            }
            _ => "the site could not be reached from this network just now.",
        };
        (
            format!("{site} could not be reached. The connection to it failed ({e})."),
            why,
        )
    };
    format!(
        "Message from {}: {what}\n\nLikely cause: {why}\n\
         Please try again in a minute. If it keeps happening, tell your IT team.",
        filter_name()
    )
}

/// The page when the site hung up on the filter's TLS: it is passed on unopened from now on, so a reload works.
fn refused_text(site: &str) -> String {
    format!(
        "Message from {}: {site} only accepts an older kind of encryption that this filter cannot check.\n\n\
         It is now let through without being opened (still filtered by its name). Reload the page.\n\
         If it still does not load, tell your IT team.",
        filter_name()
    )
}

#[cfg(test)]
#[test]
fn a_site_that_refuses_the_filter_is_passed_on() {
    let reset = io::Error::new(io::ErrorKind::ConnectionReset, "Connection reset by peer");
    assert!(refuses_filter(&reset));
    let alert = io::Error::new(
        io::ErrorKind::InvalidData,
        "received fatal alert: HandshakeFailure",
    );
    assert!(refuses_filter(&alert));
    let cert = io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid peer certificate: Expired",
    );
    assert!(!refuses_filter(&cert));
    let slow = io::Error::new(io::ErrorKind::TimedOut, "timed out");
    assert!(!refuses_filter(&slow));
    assert!(!refused("old-tls.example"));
    note_refused("Old-TLS.example");
    assert!(refused("old-tls.example"));
    assert!(!refused("www.old-tls.example"));
    assert!(refused_text("old-tls.example").contains("Reload the page"));
}

#[cfg(test)]
#[test]
fn parts_and_where_they_came_from() {
    let req = |h: &[(&str, &str)]| Request {
        method: "GET".into(),
        target: "/a.png".into(),
        version: "HTTP/1.1".into(),
        headers: h
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    assert!(is_part(&req(&[("Sec-Fetch-Dest", "image")])));
    assert!(!is_part(&req(&[("Sec-Fetch-Dest", "document")])));
    assert!(!is_part(&req(&[("Accept", "image/png")]))); // no Sec-Fetch-Dest: a page, as before
    let from = |h: &[(&str, &str)]| from_site(&req(h));
    assert_eq!(
        from(&[("Referer", "https://www.Pinterest.com:443/pin/1?x=y")]).as_deref(),
        Some("www.pinterest.com")
    );
    assert_eq!(
        from(&[
            ("Origin", "https://www.pinterest.com"),
            ("Referer", "https://x.example/")
        ])
        .as_deref(),
        Some("www.pinterest.com")
    );
    assert_eq!(
        from(&[("Origin", "null"), ("Referer", "https://x.example/")]).as_deref(),
        Some("x.example")
    );
    assert_eq!(from(&[("Referer", "https://[2001:db8::1]/")]), None);
    assert_eq!(from(&[]), None);
}

#[cfg(test)]
#[test]
fn failed_pages_say_who_and_why() {
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    let t = failed_text("www.example.com", &reset, false);
    assert!(t.starts_with("Message from ") && t.contains("could not be reached"));
    assert!(t.contains("cut the connection off") && !t.contains("certificate"));
    let bad = io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid peer certificate: Expired",
    );
    assert!(failed_text("www.example.com", &bad, true).contains("not valid"));
}

/// An inspected site that is allowed now but cannot be reached from here (no real address known): a short page
/// inside the site's own TLS, instead of a certificate error.
pub fn unreachable_page(ins: &Inspector, who: &Who, client: TcpStream, first: Vec<u8>) {
    let Some(c) = accept(ins, who, client, first) else {
        return;
    };
    let mut cr = BufReader::with_capacity(16 * 1024, c);
    if let Ok(Some(_)) = proxy::parse_request(&mut cr) {
        let text = format!(
            "Message from {}: {} could not be reached. No address was found for it.\n\n\
             Likely cause: the site's name could not be looked up just now.\n\
             Please try again in a minute. If it keeps happening, tell your IT team.",
            filter_name(),
            who.site
        );
        let _ = write!(
            cr.get_mut(),
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        );
        let _ = cr.get_mut().flush();
    }
    close(cr.get_mut());
}

/// HTTPS in an inspected group: request by request, each address checked; then on to the real site.
pub fn serve(
    ins: &Inspector,
    who: &Who,
    client: TcpStream,
    first: Vec<u8>,
    up: TcpStream,
) -> (u64, u64) {
    let server = up.peer_addr().ok();
    // a device that offers HTTP/2: the site is asked first, and the device gets what the site chose
    let (client, first, site) = if ins.conf.http2 && offers_h2(&first) {
        match crate::h2proxy::serve(ins, who, client, first, up, server) {
            crate::h2proxy::Served::Done(a, b) => return (a, b),
            crate::h2proxy::Served::Http1 {
                client,
                first,
                site,
            } => (client, first, *site),
        }
    } else {
        (client, first, site_tls(ins, who, up))
    };
    let Some(c) = accept(ins, who, client, first) else {
        return (0, 0);
    };
    let mut cr = BufReader::with_capacity(16 * 1024, c);
    let s = match site {
        Ok(s) => s,
        Err(e) => {
            // a certificate the site sent that does not check out (TLS errors come as InvalidData), or the
            // connection to the site failing (cut off, timed out): told apart, only the first is the site's
            // certificate
            let refuses = refuses_filter(&e);
            let cert = e.kind() == io::ErrorKind::InvalidData && !refuses;
            if refuses {
                note_refused(who.site);
                eprintln!(
                    "inspect: {} refused the filter's TLS ({e}); passed on unopened for a day",
                    who.site
                );
            }
            if cert {
                who.log_bad_certificate(&e.to_string(), server);
            }
            if let Ok(Some(_)) = proxy::parse_request(&mut cr) {
                let text = if refuses {
                    refused_text(who.site)
                } else {
                    failed_text(who.site, &e, cert)
                };
                let _ = write!(
                    cr.get_mut(),
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n\
                     Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}",
                    text.len()
                );
                let _ = cr.get_mut().flush();
            }
            close(cr.get_mut());
            return (0, 0);
        }
    };
    let mut sr = BufReader::with_capacity(16 * 1024, s);
    let (mut up_bytes, mut down_bytes) = (0u64, 0u64);
    let tenant = ins.tenant_headers(who.site);
    loop {
        // between requests: a site that closes its side of the kept-open connection ends both now (else the device's
        // socket would wait, half-closed on the box, until the next request or the idle check)
        if !next_request(&mut cr, sr.get_ref(), proxy::IDLE_TIMEOUT) {
            break;
        }
        let req = match proxy::parse_request(&mut cr) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                let _ = cr.get_mut().write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
                break;
            }
        };
        let Some(path) = origin_path(&req.target).map(str::to_string) else {
            break;
        };
        // the address and, when it names another site (domain fronting), the Host header too
        let host_hdr = req
            .header("host")
            .and_then(|h| proxy::split_authority(h, 443))
            .map(|x| x.0);
        let mut out = {
            let Ok(p) = who.sh.policy.read() else { break };
            let mut o = proxy::verdict_url(&p, who.ip, who.site, Some(&path));
            if let Some(h) = host_hdr.as_deref().filter(|h| *h != who.site)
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
            to_block_page(&mut cr, &req, &path, who);
            break;
        }
        if is_page(&req) {
            who.log(&path, out.1, &out.2.take(), server);
        }
        note_from(&req, who, false);
        match forward(&mut cr, &mut sr, &req, &path, who, server, &tenant) {
            Forwarded::Again(u, d) => {
                up_bytes += u;
                down_bytes += d;
            }
            Forwarded::Close(u, d) => {
                up_bytes += u;
                down_bytes += d;
                break;
            }
            Forwarded::Upgraded(u, d) => {
                let (a, b) = relay(cr, sr);
                return (up_bytes + u + a, down_bytes + d + b);
            }
        }
    }
    close(cr.get_mut());
    close_site(sr.get_mut());
    (up_bytes, down_bytes)
}

/// Whether a device's TLS greeting offers HTTP/2.
fn offers_h2(first: &[u8]) -> bool {
    matches!(crate::tls::parse(first), crate::tls::Hello::Complete(h) if h.alpn.iter().any(|a| a == "h2"))
}

/// The real site over TLS (HTTP/1.1), its certificate checked.
fn site_tls(ins: &Inspector, who: &Who, up: TcpStream) -> io::Result<SiteSide> {
    let name = ServerName::try_from(who.site.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = ClientConnection::new(Arc::clone(&ins.client), name).map_err(io::Error::other)?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = up.set_write_timeout(Some(proxy::WRITE_TIMEOUT));
    let mut s = StreamOwned::new(conn, up);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    let _ = s.sock.set_read_timeout(Some(proxy::IDLE_TIMEOUT));
    Ok(s)
}

/// Wait for the device's next request. False: the site closed its side (or failed) first, or nothing came in `idle`.
/// Only waits when nothing is buffered already; the site's side is watched for its close (POLLRDHUP), not for data,
/// so a late message from the site (such as a TLS session ticket) is left for the next response to read.
fn next_request(cr: &mut BufReader<ClientSide>, site: &SiteSide, idle: Duration) -> bool {
    if !cr.buffer().is_empty() || cr.get_ref().sock.pending() {
        return true;
    }
    if cr
        .get_mut()
        .conn
        .process_new_packets()
        .is_ok_and(|st| st.plaintext_bytes_to_read() > 0)
    {
        return true;
    }
    wait_two(
        cr.get_ref().sock.sock.as_raw_fd(),
        site.sock.as_raw_fd(),
        idle,
    )
}

/// Poll the device's socket for data and the site's for a close. True: the device sent something first (or both at
/// once: its request is read and answered, the site's close noticed then).
fn wait_two(device: i32, site: i32, idle: Duration) -> bool {
    let mut fds = [
        libc::pollfd {
            fd: device,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: site,
            events: libc::POLLRDHUP,
            revents: 0,
        },
    ];
    let ms = i32::try_from(idle.as_millis()).unwrap_or(i32::MAX);
    loop {
        // SAFETY: poll on two live pollfd structs.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 {
            return false;
        }
        if fds[0].revents != 0 {
            return true; // data, or the device's own close: the read that follows sees it
        }
        return fds[1].revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) == 0;
    }
}

fn close(c: &mut ClientSide) {
    c.conn.send_close_notify();
    let _ = c.conn.complete_io(&mut c.sock);
    let _ = c.sock.sock.shutdown(Shutdown::Both);
}

fn close_site(s: &mut SiteSide) {
    s.conn.send_close_notify();
    let _ = s.conn.complete_io(&mut s.sock);
    let _ = s.sock.shutdown(Shutdown::Both);
}

/// "/path?q" from a request target ("https://site/path" is accepted too).
fn origin_path(target: &str) -> Option<&str> {
    if target.starts_with('/') {
        return Some(target);
    }
    let rest = target
        .get(..8)?
        .eq_ignore_ascii_case("https://")
        .then(|| &target[8..])?;
    Some(rest.find('/').map_or("/", |i| &rest[i..]))
}

/// Search engines: (name, how its host looks, result page paths, the query's parameter).
const ENGINES: &[(&str, &str, &[&str], &str)] = &[
    ("Google", "google.", &["/search"], "q"),
    (
        "Bing",
        "bing.com",
        &[
            "/search",
            "/images/search",
            "/videos/search",
            "/news/search",
        ],
        "q",
    ),
    ("YouTube", "youtube.com", &["/results"], "search_query"),
    (
        "DuckDuckGo",
        "duckduckgo.com",
        &["/", "/html", "/html/", "/lite", "/lite/"],
        "q",
    ),
    ("Yahoo", "search.yahoo.com", &["/search"], "p"),
    ("Ecosia", "ecosia.org", &["/search"], "q"),
    (
        "Brave",
        "search.brave.com",
        &["/search", "/images", "/videos", "/news"],
        "q",
    ),
    (
        "Startpage",
        "startpage.com",
        &["/do/search", "/sp/search"],
        "query",
    ),
];

/// What someone searched for, from a search engine's result page address: (engine, words).
pub fn search_term(site: &str, path: &str) -> Option<(&'static str, String)> {
    let host = site.trim_end_matches('.').to_ascii_lowercase();
    let (p, query) = path.split_once('?')?;
    let p = p.to_ascii_lowercase();
    for (name, h, paths, param) in ENGINES {
        let host_ok = if h.ends_with('.') {
            // google.com, www.google.co.uk, google.de: the "google" label, then one or two (country) labels
            let labels: Vec<&str> = host.split('.').collect();
            labels
                .iter()
                .position(|l| *l == "google")
                .is_some_and(|i| (1..=2).contains(&(labels.len() - i - 1)))
        } else {
            host == *h || host.ends_with(&format!(".{h}"))
        };
        if !host_ok || !paths.contains(&p.as_str()) {
            continue;
        }
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == *param {
                let words = url_decode(v)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let words: String = words.chars().take(200).collect();
                return (!words.is_empty()).then_some((*name, words));
            }
        }
    }
    None
}

/// %XX and + decoding (bad sequences kept as they are).
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (_, Some(v)) => {
                out.push(v);
                i += 2;
            }
            (b'+', None) => out.push(b' '),
            (c, None) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A page someone opens (not each picture or script on it).
pub(crate) fn is_page(req: &Request) -> bool {
    match req.header("sec-fetch-dest") {
        Some(d) => d.eq_ignore_ascii_case("document") || d.eq_ignore_ascii_case("iframe"),
        None => {
            req.method == "GET"
                && req
                    .header("accept")
                    .is_some_and(|a| a.contains("text/html"))
        }
    }
}

/// A request a page makes for its parts (an image, a script, a font, a fetch): the browser says so in
/// Sec-Fetch-Dest. Without that header it is taken for a page, as before.
pub(crate) fn is_part(req: &Request) -> bool {
    req.header("sec-fetch-dest").is_some_and(|d| {
        !["document", "iframe", "frame"]
            .iter()
            .any(|x| d.eq_ignore_ascii_case(x))
    })
}

/// What it needed: a request from a page of another site (Referer/Origin), blocked or let through.
pub(crate) fn note_from(req: &Request, who: &Who, blocked: bool) {
    if let Some(from) = from_site(req)
        && let Ok(p) = who.sh.policy.read()
    {
        p.redirects.note_part(&from, who.site, blocked);
    }
}

/// The site of the page a request came from (Origin, else Referer), lowercased.
fn from_site(req: &Request) -> Option<String> {
    let v = req
        .header("origin")
        .filter(|o| *o != "null")
        .or_else(|| req.header("referer"))?;
    let rest = v.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(_) => return None, // an address, never a site with a pass
        None => host.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// A part of a page this device was let through to (its warning's Continue), from a site that is only warned
/// about (Pinterest's images on pinimg.com): let through too, until that page's pass ends, and the browser sent
/// back to the same address, which now goes to the real site. Never for blocked sites. Returns the answer that
/// sends it back (an HTTP/1.1 response), or None.
fn continue_part(req: &Request, path: &str, who: &Who) -> Option<Vec<u8>> {
    let from = from_site(req)?;
    let host = req
        .header("host")
        .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase())
        .unwrap_or_else(|| who.site.to_ascii_lowercase());
    if crate::policy::base_domain(&from) == crate::policy::base_domain(&host) {
        return None;
    }
    let category = {
        let p = who.sh.policy.read().ok()?;
        let until = p.passes.until(who.ip, &from)?;
        let (_, action, category, _) = proxy::verdict_url(&p, who.ip, &host, None);
        if action != "warn" {
            return None;
        }
        p.passes.grant_until(who.ip, &host, until);
        category
    };
    who.sh.write_log(serde_json::json!({
        "t": proxy::now_secs(), "client": who.ip.to_string(), "server": null, "port": 443, "proto": "https",
        "sni": host, "alpn": [], "ech": false, "group": who.group, "action": "continue", "category": category,
        "how": "page", "from": from,
    }));
    Some(
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{host}{path}\r\nCache-Control: no-store\r\n\
             Connection: close\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes(),
    )
}

/// Send the request to the block page (plain HTTP on this box, with the client's address) and its answer back.
fn to_block_page(cr: &mut BufReader<ClientSide>, req: &Request, path: &str, who: &Who) {
    let body = if is_part(req) && !path.starts_with("/__") {
        Vec::new()
    } else {
        // the block page's forms are small
        read_body(cr, req, 64 * 1024).unwrap_or_default()
    };
    let answer = block_answer(req, path, who, &body);
    let c = cr.get_mut();
    let _ = c.write_all(&answer);
    let _ = c.flush();
}

/// The answer for a blocked (or warned) address: the block page's (an HTTP/1.1 response; empty when the block
/// page did not answer). A page's parts never get the page itself (nobody sees it, and a picture cannot show it):
/// a part of a continued page is let through (`continue_part`), anything else a short refusal.
pub(crate) fn block_answer(req: &Request, path: &str, who: &Who, body: &[u8]) -> Vec<u8> {
    if !path.starts_with("/__") {
        note_from(req, who, true);
    }
    if is_part(req) && !path.starts_with("/__") {
        if let Some(a) = continue_part(req, path, who) {
            return a;
        }
        let text = format!(
            "Message from {}: {} is blocked here.",
            filter_name(),
            who.site
        );
        return format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes();
    }
    let Ok(mut bp) = TcpStream::connect_timeout(&who.blockpage, Duration::from_secs(5)) else {
        let text = format!("{} is blocked here.", who.site);
        return format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        )
        .into_bytes();
    };
    let _ = bp.set_read_timeout(Some(Duration::from_secs(15)));
    let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method, path, who.site);
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if lk != "host"
            && !lk.starts_with(':')
            && !proxy::HOP.contains(&lk.as_str())
            && lk != "transfer-encoding"
            && lk != "content-length"
        {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str(&format!(
        "X-WSA-Client: {}\r\nX-WSA-Scheme: https\r\nConnection: close\r\n\r\n",
        who.ip
    ));
    if bp.write_all(head.as_bytes()).is_err() || bp.write_all(body).is_err() {
        return Vec::new();
    }
    let mut answer = Vec::new();
    let _ = bp.read_to_end(&mut answer);
    answer
}

/// A request body (Content-Length or chunked) read whole, up to `max` bytes.
fn read_body(r: &mut impl BufRead, req: &Request, max: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(n) = req
        .header("content-length")
        .and_then(|v| v.parse::<u64>().ok())
    {
        r.take(n.min(max)).read_to_end(&mut out)?;
    } else if req.header("transfer-encoding").is_some() {
        let mut raw = Vec::new();
        proxy::copy_chunked(r, &mut raw)?;
        out = dechunk(&raw);
    }
    Ok(out)
}

pub(crate) fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r = Cursor::new(raw);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let Ok(n) = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut chunk = vec![0; n];
        if r.read_exact(&mut chunk).is_err() {
            break;
        }
        out.extend(chunk);
        let mut crlf = [0u8; 2];
        let _ = r.read_exact(&mut crlf);
    }
    out
}

enum Forwarded {
    /// Done; the next request may come on the same connection.
    Again(u64, u64),
    Close(u64, u64),
    /// 101 Switching Protocols (WebSocket): both ways as they come from now on.
    Upgraded(u64, u64),
}

/// The request head passed on to the site: hop-by-hop headers dropped; with a tenant restriction, the box's
/// restriction headers instead of any the device sent.
fn request_head(
    req: &Request,
    path: &str,
    site: &str,
    tenant: &[(&str, String)],
    upgrade: bool,
) -> String {
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, path);
    if req.header("host").is_none() {
        head.push_str(&format!("Host: {site}\r\n"));
    }
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        // Expect: 100-continue is answered here (forward), so the site never waits for it
        if proxy::HOP.contains(&lk.as_str())
            || lk == "expect"
            || (!tenant.is_empty() && TENANT_HEADERS.contains(&lk.as_str()))
        {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in tenant {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if upgrade {
        head.push_str(&format!(
            "Connection: Upgrade\r\nUpgrade: {}\r\n",
            req.header("upgrade").unwrap_or("")
        ));
    }
    head.push_str("\r\n");
    head
}

fn forward(
    cr: &mut BufReader<ClientSide>,
    sr: &mut BufReader<SiteSide>,
    req: &Request,
    path: &str,
    who: &Who,
    server: Option<SocketAddr>,
    tenant: &[(&str, String)],
) -> Forwarded {
    let site = who.site;
    let te = req.header("transfer-encoding");
    let cl = req.header("content-length");
    let length: Option<u64> = match cl.map(str::parse) {
        Some(Ok(n)) => Some(n),
        Some(Err(_)) => return Forwarded::Close(0, 0),
        None => None,
    };
    if te.is_some() && cl.is_some() || te.is_some_and(|t| !t.eq_ignore_ascii_case("chunked")) {
        let _ = cr.get_mut().write_all(
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
        return Forwarded::Close(0, 0);
    }
    let upgrade = req.has_token("connection", "upgrade") && req.header("upgrade").is_some();
    let wants_close = req.has_token("connection", "close") || req.version == "HTTP/1.0";
    let head = request_head(req, path, site, tenant, upgrade);
    let s = sr.get_mut();
    if s.write_all(head.as_bytes()).is_err() {
        return Forwarded::Close(0, 0);
    }
    // a device that waits for "100 Continue" before sending its body (curl, some apps, large uploads): say it here,
    // at once, instead of after the body it is waiting to send (it would wait its own timeout, a second or more)
    let has_body = length.is_some_and(|n| n > 0) || te.is_some();
    if has_body
        && req
            .header("expect")
            .is_some_and(|e| e.trim().eq_ignore_ascii_case("100-continue"))
    {
        let c = cr.get_mut();
        if c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .and_then(|_| c.flush())
            .is_err()
        {
            return Forwarded::Close(0, 0);
        }
    }
    let sent = match (length, te.is_some()) {
        (Some(n), _) => io::copy(&mut cr.take(n), s).ok(),
        (None, true) => proxy::copy_chunked(cr, s).ok(),
        _ => Some(0),
    };
    let Some(sent) = sent else {
        return Forwarded::Close(0, 0);
    };
    let _ = s.flush();
    let up = sent + head.len() as u64;
    // the answer (1xx interim answers first)
    loop {
        let Ok(Some((status, headers))) = proxy::read_head(sr) else {
            let _ = cr.get_mut().write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return Forwarded::Close(up, 0);
        };
        let code: u16 = status
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (300..400).contains(&code)
            && let Some((_, loc)) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            && let Ok(p) = who.sh.policy.read()
        {
            p.redirects.note(who.ip, site, loc);
        }
        let resp_close = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection")
                && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
        }) || status.starts_with("HTTP/1.0");
        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        let rlen: Option<u64> = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse().ok());
        let no_body =
            req.method == "HEAD" || code == 204 || code == 304 || (100..200).contains(&code);
        // a download a rule applies to: logged, and unless in audit mode the block page instead
        if !no_body
            && let Some((o, _, file)) = proxy::download_check(
                who.sh,
                who.ip,
                site,
                &req.method,
                path,
                &status,
                &headers,
                req.header("sec-fetch-dest"),
                sr,
            )
        {
            proxy::log_download(who.sh, who.ip, server, 443, "https", site, &o, &file, None);
            if !o.0 {
                let page = proxy::download_page(
                    who.blockpage,
                    who.ip,
                    site,
                    path,
                    "https",
                    o.2.as_deref().unwrap_or(""),
                    &file,
                    None,
                    req.header("accept-language"),
                );
                let c = cr.get_mut();
                let _ = c.write_all(&page);
                let _ = c.flush();
                return Forwarded::Close(up, page.len() as u64);
            }
        }
        // virus scanning: the file read whole and scanned first
        let mut scanned = None;
        if !no_body {
            match proxy::virus_check(
                who.sh,
                who.ip,
                site,
                &req.method,
                path,
                &status,
                &headers,
                sr,
            ) {
                proxy::Scanned::Skip => {}
                proxy::Scanned::Broken => return Forwarded::Close(up, 0),
                proxy::Scanned::Done(body, hit) => {
                    if let Some((o, file, virus)) = hit {
                        proxy::log_download(
                            who.sh,
                            who.ip,
                            server,
                            443,
                            "https",
                            site,
                            &o,
                            &file,
                            Some(&virus),
                        );
                        if !o.0 {
                            let page = proxy::download_page(
                                who.blockpage,
                                who.ip,
                                site,
                                path,
                                "https",
                                "virus",
                                &file,
                                Some(&virus),
                                req.header("accept-language"),
                            );
                            let c = cr.get_mut();
                            let _ = c.write_all(&page);
                            let _ = c.flush();
                            return Forwarded::Close(up, page.len() as u64);
                        }
                    }
                    scanned = Some(body);
                }
            }
        }
        let until_close = !no_body && !chunked && rlen.is_none();
        let close_after = wants_close || resp_close || until_close;
        let mut out = format!("{status}\r\n");
        for (k, v) in &headers {
            let lk = k.to_ascii_lowercase();
            if matches!(
                lk.as_str(),
                "connection" | "keep-alive" | "proxy-connection"
            ) {
                continue;
            }
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if code == 101 {
            out.push_str("Connection: Upgrade\r\n\r\n");
        } else if close_after {
            out.push_str("Connection: close\r\n\r\n");
        } else {
            out.push_str("\r\n");
        }
        let c = cr.get_mut();
        if c.write_all(out.as_bytes()).is_err() {
            return Forwarded::Close(up, 0);
        }
        let mut down = out.len() as u64;
        if code == 101 {
            let _ = c.flush();
            return Forwarded::Upgraded(up, down);
        }
        if (100..200).contains(&code) {
            let _ = c.flush();
            continue;
        }
        let body = if no_body {
            Some(0)
        } else if let Some(b) = scanned {
            c.write_all(&b).ok().map(|_| b.len() as u64)
        } else if chunked {
            proxy::copy_chunked(sr, c).ok()
        } else if let Some(n) = rlen {
            io::copy(&mut sr.take(n), c).ok()
        } else {
            io::copy(sr, c).ok()
        };
        let _ = c.flush();
        let Some(b) = body else {
            return Forwarded::Close(up, down);
        };
        down += b;
        return if close_after {
            Forwarded::Close(up, down)
        } else {
            Forwarded::Again(up, down)
        };
    }
}

/// After an upgrade: copy both ways as data comes, until either side closes or it is idle too long.
fn relay(cr: BufReader<ClientSide>, sr: BufReader<SiteSide>) -> (u64, u64) {
    let (c_buf, s_buf) = (cr.buffer().to_vec(), sr.buffer().to_vec());
    let (mut c, mut s) = (cr.into_inner(), sr.into_inner());
    let (mut up, mut down) = (0u64, 0u64);
    if (!c_buf.is_empty() && s.write_all(&c_buf).is_err())
        || (!s_buf.is_empty() && c.write_all(&s_buf).is_err())
    {
        return (0, 0);
    }
    up += c_buf.len() as u64;
    down += s_buf.len() as u64;
    let _ = c.sock.sock.set_nonblocking(true);
    let _ = s.sock.set_nonblocking(true);
    let mut buf = vec![0u8; 32 * 1024];
    'outer: loop {
        let mut fds = [
            libc::pollfd {
                fd: c.sock.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: s.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfds for the duration of the call.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, proxy::IDLE_TIMEOUT.as_millis() as i32) };
        if n <= 0 {
            break;
        }
        if fds[0].revents != 0 {
            loop {
                match c.read(&mut buf) {
                    Ok(0) => break 'outer,
                    Ok(k) => {
                        let _ = s.sock.set_nonblocking(false);
                        let ok = s.write_all(&buf[..k]).and_then(|_| s.flush()).is_ok();
                        let _ = s.sock.set_nonblocking(true);
                        if !ok {
                            break 'outer;
                        }
                        up += k as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break 'outer,
                }
            }
        }
        if fds[1].revents != 0 {
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break 'outer,
                    Ok(k) => {
                        let _ = c.sock.sock.set_nonblocking(false);
                        let ok = c.write_all(&buf[..k]).and_then(|_| c.flush()).is_ok();
                        let _ = c.sock.sock.set_nonblocking(true);
                        if !ok {
                            break 'outer;
                        }
                        down += k as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break 'outer,
                }
            }
        }
    }
    let _ = c.sock.sock.set_nonblocking(false);
    let _ = s.sock.set_nonblocking(false);
    close(&mut c);
    close_site(&mut s);
    (up, down)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Config;
    use crate::proxy::Shared;
    use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose};
    use std::net::TcpListener;

    #[test]
    fn certificate_rejections() {
        let alert = |a| io::Error::new(io::ErrorKind::InvalidData, rustls::Error::AlertReceived(a));
        assert_eq!(
            rejection(&alert(rustls::AlertDescription::UnknownCA), true),
            Some(("certain", "sent unknown_ca after our certificate".into()))
        );
        assert_eq!(
            rejection(&alert(rustls::AlertDescription::BadCertificate), true)
                .unwrap()
                .0,
            "certain"
        );
        // before our certificate went out: nothing it does is about our certificate
        assert_eq!(
            rejection(&alert(rustls::AlertDescription::UnknownCA), false),
            None
        );
        assert_eq!(
            rejection(&io::Error::from(io::ErrorKind::UnexpectedEof), false),
            None
        );
        // after it: hanging up or resetting is likely; a timeout or another alert is not counted
        assert_eq!(
            rejection(&io::Error::from(io::ErrorKind::UnexpectedEof), true)
                .unwrap()
                .0,
            "likely"
        );
        assert_eq!(
            rejection(&io::Error::from(io::ErrorKind::ConnectionReset), true)
                .unwrap()
                .0,
            "likely"
        );
        assert_eq!(
            rejection(&io::Error::from(io::ErrorKind::WouldBlock), true),
            None
        );
        assert_eq!(
            rejection(&io::Error::from(io::ErrorKind::TimedOut), true),
            None
        );
        assert_eq!(
            rejection(&alert(rustls::AlertDescription::ProtocolVersion), true),
            None
        );
        // a HelloRetryRequest carries no certificate
        let mut hello = vec![22, 3, 3, 0, 90, 2, 0, 0, 86, 3, 3];
        hello.extend_from_slice(&HRR_RANDOM);
        assert!(!server_hello(&hello));
        hello[11] ^= 1;
        assert!(server_hello(&hello));
        assert!(!server_hello(&[23, 3, 3, 0, 5]));
    }
    use std::sync::RwLock;
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc;
    use std::time::Instant;

    fn ca(name: &str) -> (String, String, KeyPair, CertificateParams) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), key, p)
    }

    /// A TLS site for `name` with a certificate from the CA given (or self-signed). Each connection: answers
    /// requests (keep-alive); "GET /ws" upgrades and echoes. Hands over every request head it got.
    fn site(
        name: &str,
        by: Option<(&KeyPair, &CertificateParams)>,
    ) -> (u16, mpsc::Receiver<String>) {
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = match by {
            Some((k, cp)) => p.signed_by(&key, &Issuer::from_params(cp, k)).unwrap(),
            None => p.self_signed(&key).unwrap(),
        };
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (cfg, tx) = (Arc::clone(&cfg), tx.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let conn = ServerConnection::new(cfg).unwrap();
                    let mut r = BufReader::new(StreamOwned::new(conn, s));
                    while let Ok(Some(req)) = proxy::parse_request(&mut r) {
                        let mut body = Vec::new();
                        if let Some(n) = req
                            .header("content-length")
                            .and_then(|v| v.parse::<u64>().ok())
                        {
                            (&mut r).take(n).read_to_end(&mut body).unwrap();
                        }
                        let _ = tx.send(format!(
                            "{} {} host={} body={}",
                            req.method,
                            req.target,
                            req.header("host").unwrap_or(""),
                            String::from_utf8_lossy(&body)
                        ));
                        if req.target == "/ws" {
                            let _ = r.get_mut().write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                            );
                            let _ = r.get_mut().flush();
                            let mut line = String::new();
                            while r.read_line(&mut line).unwrap_or(0) > 0 {
                                let _ = r.get_mut().write_all(format!("echo {line}").as_bytes());
                                let _ = r.get_mut().flush();
                                line.clear();
                            }
                            return;
                        }
                        if req.target == "/empty" {
                            // an upload site's answer: nothing in it, the connection kept open
                            let _ = r
                                .get_mut()
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                            let _ = r.get_mut().flush();
                            continue;
                        }
                        let text = if req.target.starts_with("/eicar") {
                            String::from_utf8_lossy(crate::scan::tests::EICAR).into_owned()
                        } else {
                            format!("page {}", req.target)
                        };
                        let _ = write!(
                            r.get_mut(),
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nKeep-Alive: timeout=5\r\n\r\n{text}",
                            text.len()
                        );
                        let _ = r.get_mut().flush();
                    }
                });
            }
        });
        (port, rx)
    }

    /// A browser: CONNECT through the proxy, then TLS trusting `trust`.
    fn browse(
        proxy: u16,
        site: &str,
        port: u16,
        trust: &str,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "CONNECT {site}:{port} HTTP/1.1\r\nHost: {site}:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            head.push(b[0]);
        }
        let head = String::from_utf8_lossy(&head).to_string();
        if !head.starts_with("HTTP/1.1 200") {
            return Err(head);
        }
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(
            CertificateDer::pem_slice_iter(trust.as_bytes()).map(Result::unwrap),
        );
        let cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from(site.to_string()).unwrap(),
        )
        .unwrap();
        let mut t = StreamOwned::new(conn, s);
        while t.conn.is_handshaking() {
            t.conn.complete_io(&mut t.sock).map_err(|e| e.to_string())?;
        }
        Ok(t)
    }

    /// One request and its whole answer (by Content-Length, or until closed).
    fn get(t: &mut StreamOwned<ClientConnection, TcpStream>, req: &str) -> String {
        t.write_all(req.as_bytes()).unwrap();
        t.flush().unwrap();
        let mut r = BufReader::new(t);
        let Ok(Some((status, headers))) = proxy::read_head(&mut r) else {
            return String::new();
        };
        let n = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<u64>().ok());
        let mut body = Vec::new();
        match n {
            Some(n) => {
                let _ = (&mut r).take(n).read_to_end(&mut body);
            }
            None => {
                let _ = r.read_to_end(&mut body);
            }
        }
        format!("{status}\n{}", String::from_utf8_lossy(&body))
    }

    #[test]
    fn revocation_list() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, key, _, _) = ca("Test inspection CA");
        let (cert, keyf) = (dir.path().join("ca.pem"), dir.path().join("ca.key"));
        fs::write(&cert, pem).unwrap();
        fs::write(&keyf, key).unwrap();
        let conf = dir.path().join("inspect.json");
        let crl = dir.path().join("inspect.crl");
        fs::write(
            &conf,
            serde_json::json!({"enabled": true, "groups": ["Staff"], "ca_cert": cert, "ca_key": keyf,
                "banking": dir.path().join("banking.txt"), "crl": crl})
            .to_string(),
        )
        .unwrap();
        let load = |block: Option<IpAddr>| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(
                CertificateDer::pem_slice_iter(fs::read(&cert).unwrap().as_slice())
                    .map(Result::unwrap),
            );
            Inspector::load(&conf, roots, block).unwrap().unwrap()
        };
        // no block page address: nowhere to fetch a list from, so certificates name none
        let none = load(None);
        assert_eq!(none.crl_url, None);
        assert!(!crl.exists());
        let on = load(Some("192.0.2.10".parse().unwrap()));
        assert_eq!(
            on.crl_url.as_deref(),
            Some("http://192.0.2.10/__inspect.crl")
        );
        let der = fs::read(&crl).unwrap();
        assert_eq!(der[0], 0x30, "a DER revocation list");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&crl).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // signed again once a day, not more often
        on.keep_crl();
        assert_eq!(fs::read(&crl).unwrap(), der);
        *on.crl_made.lock().unwrap() = SystemTime::now() - Duration::from_secs(86_401);
        std::thread::sleep(Duration::from_millis(1100));
        on.keep_crl();
        assert_ne!(fs::read(&crl).unwrap(), der);
        assert!(on.server_config("fine.example", false).is_ok());
        // the list names the CA's key as its certificate does
        let ca_der = CertificateDer::pem_slice_iter(fs::read(&cert).unwrap().as_slice())
            .next()
            .unwrap()
            .unwrap();
        let ski = subject_key_id(&ca_der).expect("the test CA has an identifier");
        let der = fs::read(&crl).unwrap();
        assert!(der.windows(ski.len()).any(|w| w == ski.as_slice()));
        // the identifier read with and without "critical", and nothing from something else
        let ext = |crit: bool| {
            let mut v = vec![0x06, 0x03, 0x55, 0x1d, 0x0e];
            if crit {
                v.extend([0x01, 0x01, 0xff]);
            }
            v.extend([0x04, 0x05, 0x04, 0x03, 1, 2, 3]);
            v
        };
        assert_eq!(subject_key_id(&ext(false)), Some(vec![1, 2, 3]));
        assert_eq!(subject_key_id(&ext(true)), Some(vec![1, 2, 3]));
        assert_eq!(subject_key_id(&[0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04]), None);
        assert_eq!(subject_key_id(b"nothing here"), None);
        assert_eq!(
            crl_url(Some("2001:db8::1".parse().unwrap())).as_deref(),
            Some("http://[2001:db8::1]/__inspect.crl")
        );
        assert_eq!(crl_url(Some("0.0.0.0".parse().unwrap())), None);
    }

    #[test]
    fn tenant_restriction() {
        let dir = tempfile::tempdir().unwrap();
        let (pem, key, _, _) = ca("Test inspection CA");
        let (cert, keyf) = (dir.path().join("ca.pem"), dir.path().join("ca.key"));
        fs::write(&cert, pem).unwrap();
        fs::write(&keyf, key).unwrap();
        let conf = dir.path().join("inspect.json");
        let load = |extra: serde_json::Value| {
            let mut j = serde_json::json!({"enabled": true, "groups": ["Staff"], "ca_cert": cert, "ca_key": keyf,
                "banking": dir.path().join("banking.txt")});
            j.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            fs::write(&conf, j.to_string()).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(
                CertificateDer::pem_slice_iter(fs::read(&cert).unwrap().as_slice())
                    .map(Result::unwrap),
            );
            Inspector::load(&conf, roots, None).unwrap().unwrap()
        };
        const CTX: &str = "00000000-0000-0000-0000-000000000001";
        // off by default: sign-in stays exempt, nothing added
        let off = load(serde_json::json!({}));
        assert_eq!(off.exempt("login.microsoftonline.com"), Some("built-in"));
        assert!(off.tenant_headers("login.microsoftonline.com").is_empty());
        // only the tenant list, without the context: still off
        let half = load(serde_json::json!({"m365_tenants": ["contoso.example"]}));
        assert!(half.tenant_headers("login.microsoftonline.com").is_empty());
        let on = load(
            serde_json::json!({"m365_tenants": ["contoso.example", "fabrikam.example"],
            "m365_context": CTX, "m365_policy": format!("{CTX}:00000000-0000-0000-0000-000000000002")}),
        );
        for h in TENANT_HOSTS {
            assert_eq!(on.exempt(h), None, "{h} inspected");
        }
        assert_eq!(on.exempt("LOGIN.Microsoft.com"), None);
        assert_eq!(on.exempt("login.live.com"), Some("built-in")); // consumer sign-in: untouched
        assert_eq!(on.exempt("windowsupdate.com"), Some("built-in"));
        // Windows' own services, which trust only Microsoft's roots
        for h in [
            "watson.events.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "mdav.us.endpoint.security.microsoft.com",
            "array601.prod.do.dsp.mp.microsoft.com",
        ] {
            assert_eq!(on.exempt(h), Some("built-in"), "{h}");
        }
        assert_eq!(on.exempt("www.microsoft.com"), None);
        // Microsoft 365's own services, which its apps refuse to have opened
        for h in [
            "outlook.office.com",
            "outlook.office365.com",
            "ecs.office.com",
            "clients.config.office.net",
            "attachments.office.net",
            "m365.cloud.microsoft",
            "outlook.cloud.microsoft",
            "teams.cloud.microsoft",
            "res.public.onecdn.static.microsoft",
            "contoso.sharepoint.com",
            "contoso-my.sharepoint.com",
            "graph.microsoft.com",
            "teams.live.com",
            "statics.teams.cdn.live.net",
            "edge.microsoft.com",
            "autodiscover-s.outlook.com",
            "enterpriseregistration.windows.net",
            "clientconfig.microsoftonline-p.net",
            "officeclient.microsoft.com",
        ] {
            assert_eq!(on.exempt(h), Some("built-in"), "{h}");
        }
        assert_eq!(on.exempt("notoffice.com"), None);
        assert_eq!(on.exempt("live.com"), None);
        assert_eq!(on.exempt("outlook.live.com"), None); // personal webmail stays inspected
        assert_eq!(on.exempt("www.outlook.com"), None);
        let hs = on.tenant_headers("login.windows.net");
        assert_eq!(
            hs.iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>(),
            vec![
                "Restrict-Access-To-Tenants: contoso.example,fabrikam.example".to_string(),
                format!("Restrict-Access-Context: {CTX}"),
                format!(
                    "sec-Restrict-Tenant-Access-Policy: {CTX}:00000000-0000-0000-0000-000000000002"
                ),
            ]
        );
        assert!(on.tenant_headers("outlook.office.com").is_empty());
        assert!(
            on.tenant_headers("login.microsoftonline.com.example")
                .is_empty()
        );
        // the admin's own exception wins
        let own = load(
            serde_json::json!({"m365_tenants": ["contoso.example"], "m365_context": CTX,
            "exempt": ["login.microsoftonline.com"]}),
        );
        assert_eq!(own.exempt("login.microsoftonline.com"), Some("exempt"));
        // a value that would break the request head is never sent
        let bad = load(
            serde_json::json!({"m365_tenants": ["contoso.example\r\nX-Evil: 1"], "m365_context": CTX,
            "m365_policy": "a b"}),
        );
        assert!(bad.tenant_headers("login.microsoftonline.com").is_empty());
        // the head sent on: the device's own restriction headers are replaced, others kept
        let mut r = Cursor::new(
            b"GET /common/oauth2 HTTP/1.1\r\nHost: login.microsoftonline.com\r\nRestrict-Access-To-Tenants: evil.example\r\n\
              sec-restrict-tenant-access-policy: x:y\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
                .to_vec(),
        );
        let req = proxy::parse_request(&mut r).unwrap().unwrap();
        let head = request_head(
            &req,
            "/common/oauth2",
            "login.microsoftonline.com",
            &hs,
            false,
        );
        assert!(
            !head.contains("evil.example") && !head.contains("x:y"),
            "{head}"
        );
        assert!(head.contains("Restrict-Access-To-Tenants: contoso.example,fabrikam.example\r\n"));
        assert!(
            head.contains("Accept: */*\r\n") && !head.to_ascii_lowercase().contains("connection:")
        );
        // without a restriction, nothing is touched
        let plain = request_head(
            &req,
            "/common/oauth2",
            "login.microsoftonline.com",
            &[],
            false,
        );
        assert!(plain.contains("Restrict-Access-To-Tenants: evil.example\r\n"));
    }

    #[test]
    fn waits_for_the_device_or_the_site_closing() {
        let pair = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (b, _) = l.accept().unwrap();
            (a, b)
        };
        let (dev, mut dev_peer) = pair();
        let (site, site_peer) = pair();
        let short = Duration::from_millis(300);
        // nothing either way: false after the wait
        let t = Instant::now();
        assert!(!wait_two(dev.as_raw_fd(), site.as_raw_fd(), short));
        assert!(t.elapsed() >= Duration::from_millis(250));
        // the site sends data (a session ticket, say): not a close, still waiting
        (&site_peer).write_all(b"ticket").unwrap();
        assert!(!wait_two(dev.as_raw_fd(), site.as_raw_fd(), short));
        // the device sends its next request: true
        dev_peer.write_all(b"GET").unwrap();
        assert!(wait_two(
            dev.as_raw_fd(),
            site.as_raw_fd(),
            Duration::from_secs(5)
        ));
        let (dev, _dev_peer2) = pair();
        // the site closes its side: false at once
        site_peer.shutdown(Shutdown::Write).unwrap();
        let t = Instant::now();
        assert!(!wait_two(
            dev.as_raw_fd(),
            site.as_raw_fd(),
            Duration::from_secs(5)
        ));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn inspected_https() {
        let dir = tempfile::tempdir().unwrap();
        let w = |name: &str, text: &str| {
            let p = dir.path().join(name);
            fs::write(&p, text).unwrap();
            p
        };
        // the inspection CA (what managed devices trust) and the public web's CA (what the box trusts)
        let (ins_pem, ins_key, _, _) = ca("Test inspection CA");
        let (web_pem, _, web_key, web_params) = ca("Test web root");
        let (good, good_rx) = site("localhost", Some((&web_key, &web_params)));
        let (bad, _) = site("localhost", None);
        let c = Config::parse(
            "[[group]]\nname = \"Students\"\nsubnets = [\"127.0.0.0/8\"]\nblock_categories = [\"gambling\", \"dl:programs\"]\n\
             deny = [\"localhost/games\"]",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.lists.add_domain("gambling", "casino.example");
        // virus scanning on, with a stand-in clamd (every answer below is a file to it, so scanned)
        p.scan = crate::scan::Scan {
            on: true,
            socket: crate::scan::tests::fake_clamd(dir.path()),
            ..Default::default()
        };
        let bp = TcpListener::bind("127.0.0.1:0").unwrap();
        let bp_addr = bp.local_addr().unwrap();
        let (bp_tx, bp_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for mut s in bp.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let req = proxy::parse_request(&mut r).unwrap().unwrap();
                let _ = bp_tx.send(format!(
                    "{} {} host={} client={} scheme={}{}",
                    req.method,
                    req.target,
                    req.header("host").unwrap_or(""),
                    req.header("x-wsa-client").unwrap_or(""),
                    req.header("x-wsa-scheme").unwrap_or(""),
                    req.header("x-wsa-download")
                        .map(|d| format!(" dl={d}"))
                        .unwrap_or_default()
                ));
                let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\nConnection: close\r\n\r\nblock page!\n");
            }
        });
        let conf = w(
            "inspect.json",
            &serde_json::json!({"enabled": true, "groups": ["Students"], "built_in": true,
                "ca_cert": w("ca.pem", &ins_pem), "ca_key": w("ca.key", &ins_key),
                "banking": dir.path().join("banking.txt")})
            .to_string(),
        );
        let pport = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let pconf = w(
            "proxy.json",
            &serde_json::json!({"enabled": true, "port": pport, "allow": [], "blockpage": bp_addr.to_string(),
                "connect_ports": [443, good, bad]})
            .to_string(),
        );
        let log = dir.path().join("flows.jsonl");
        let mut sh = Shared::new(
            Arc::new(RwLock::new(p)),
            log.clone(),
            Arc::new(AtomicU64::new(0)),
        );
        sh.dial_local = true;
        sh.inspect_conf = conf.clone();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(
            CertificateDer::pem_slice_iter(web_pem.as_bytes()).map(Result::unwrap),
        );
        sh.test_roots = Some(roots);
        let sh = Arc::new(sh);
        proxy::spawn(pconf, Arc::clone(&sh));
        let t0 = Instant::now();
        while TcpStream::connect(("127.0.0.1", pport)).is_err()
            || sh.inspect.read().unwrap().is_none()
        {
            assert!(t0.elapsed() < Duration::from_secs(5), "proxy did not start");
            std::thread::sleep(Duration::from_millis(50));
        }

        // a device that trusts the inspection CA sees the site, two requests on one connection
        let mut t = browse(pport, "localhost", good, &ins_pem).expect("trusts the inspection CA");
        let a = get(
            &mut t,
            "GET /one HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Dest: document\r\n\r\n",
        );
        assert_eq!(a, "HTTP/1.1 200 OK\npage /one");
        let a = get(
            &mut t,
            "POST /two HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
        );
        assert_eq!(a, "HTTP/1.1 200 OK\npage /two");
        assert!(
            good_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .starts_with("GET /one host=localhost")
        );
        assert!(
            good_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .ends_with("body=abc")
        );
        // Expect: 100-continue is answered by the box at once, before the body is sent
        t.write_all(
            b"POST /three HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap();
        t.flush().unwrap();
        let mut cont = [0u8; 25];
        t.read_exact(&mut cont).unwrap();
        assert_eq!(&cont, b"HTTP/1.1 100 Continue\r\n\r\n");
        let a = get(&mut t, "xyz");
        assert_eq!(a, "HTTP/1.1 200 OK\npage /three");
        assert!(
            good_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .ends_with("body=xyz")
        );
        // a path entry: the block page, inside HTTPS; nothing reaches the site
        let a = get(&mut t, "GET /games/x HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            a.starts_with("HTTP/1.1 403") && a.ends_with("block page!\n"),
            "{a}"
        );
        let got = bp_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            got,
            "GET /games/x host=localhost client=127.0.0.1 scheme=https"
        );
        assert!(good_rx.try_recv().is_err());

        // a program download (a rule for it in this group): the block page naming the file, and logged
        let mut t = browse(pport, "localhost", good, &ins_pem).unwrap();
        let a = get(
            &mut t,
            "GET /files/Setup%20Tool.exe?v=2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(a.ends_with("block page!\n"), "{a}");
        assert_eq!(
            bp_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "GET /files/Setup%20Tool.exe?v=2 host=localhost client=127.0.0.1 scheme=https \
             dl=category=dl:programs; file=Setup%20Tool.exe"
        );
        assert!(
            good_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .starts_with("GET /files/Setup%20Tool.exe")
        );
        // an upload answered with nothing ("Content-Length: 0", connection kept open) comes back at once: the
        // download check has no first bytes to wait for
        let mut t = browse(pport, "localhost", good, &ins_pem).unwrap();
        let t0 = Instant::now();
        let a = get(
            &mut t,
            "PUT /empty HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
        );
        assert_eq!(a, "HTTP/1.1 200 OK\n");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        let _ = good_rx.recv_timeout(Duration::from_secs(5));
        // a disk image: no rule for those here
        let mut t = browse(pport, "localhost", good, &ins_pem).unwrap();
        let a = get(&mut t, "GET /win.iso HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(a, "HTTP/1.1 200 OK\npage /win.iso");
        let _ = good_rx.recv_timeout(Duration::from_secs(5));
        let logged = fs::read_to_string(&log).unwrap();
        assert!(
            logged
                .lines()
                .any(|l| l.contains(r#""category":"dl:programs""#)
                    && l.contains(r#""file":"Setup Tool.exe""#)
                    && l.contains(r#""action":"block""#)),
            "{logged}"
        );

        // a file with a virus: the block page naming it, and logged
        let mut t = browse(pport, "localhost", good, &ins_pem).unwrap();
        let a = get(&mut t, "GET /eicar.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(a.ends_with("block page!\n"), "{a}");
        assert_eq!(
            bp_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "GET /eicar.txt host=localhost client=127.0.0.1 scheme=https \
             dl=category=virus; file=eicar.txt; virus=Eicar-Test-Signature"
        );
        let _ = good_rx.recv_timeout(Duration::from_secs(5));
        let logged = fs::read_to_string(&log).unwrap();
        assert!(
            logged.lines().any(|l| l.contains(r#""category":"virus""#)
                && l.contains(r#""virus":"Eicar-Test-Signature""#)
                && l.contains(r#""file":"eicar.txt""#)),
            "{logged}"
        );

        // WebSocket: both ways after the upgrade
        let mut t = browse(pport, "localhost", good, &ins_pem).unwrap();
        t.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap();
        t.flush().unwrap();
        let mut r = BufReader::new(t);
        let (status, _) = proxy::read_head(&mut r).unwrap().unwrap();
        assert!(status.contains("101"));
        r.get_mut().write_all(b"hello\n").unwrap();
        r.get_mut().flush().unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line, "echo hello\n");

        // a blocked site in an inspected group: the block page, for HTTPS too
        let mut t = browse(pport, "casino.example", 443, &ins_pem).expect("block page over HTTPS");
        let a = get(
            &mut t,
            "GET /tables HTTP/1.1\r\nHost: casino.example\r\n\r\n",
        );
        assert!(a.ends_with("block page!\n"), "{a}");
        assert!(
            bp_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .starts_with("GET /tables host=casino.example")
        );

        // a site with a bad certificate: refused with the reason, never passed on
        let mut t = browse(pport, "localhost", bad, &ins_pem).unwrap();
        let a = get(&mut t, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            a.starts_with("HTTP/1.1 502") && a.contains("is not valid"),
            "{a}"
        );

        // a device that does not trust the inspection CA cannot be fooled; it is logged
        assert!(browse(pport, "localhost", good, &web_pem).is_err());

        // an exempt site is not opened: the device sees the real certificate
        fs::write(
            &conf,
            serde_json::json!({"enabled": true, "groups": ["Students"], "exempt": ["localhost"],
                "ca_cert": dir.path().join("ca.pem"), "ca_key": dir.path().join("ca.key")})
            .to_string(),
        )
        .unwrap();
        let t0 = Instant::now();
        while sh
            .inspect
            .read()
            .unwrap()
            .as_ref()
            .is_none_or(|i| i.exempt("localhost").is_none())
        {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "settings not re-read"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut t =
            browse(pport, "localhost", good, &web_pem).expect("exempt: the real certificate");
        assert_eq!(
            get(&mut t, "GET /real HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            "HTTP/1.1 200 OK\npage /real"
        );

        // the log: pages with their paths, the block, the untrusted device
        std::thread::sleep(Duration::from_millis(300));
        let lines: Vec<serde_json::Value> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let has = |proto: &str, action: &str, path: Option<&str>| {
            lines.iter().any(|l| {
                l["proto"] == proto && l["action"] == action && path.is_none_or(|p| l["path"] == p)
            })
        };
        assert!(has("https", "allow", Some("/one")));
        assert!(!has("https", "allow", Some("/two"))); // not a page
        assert!(has("https", "block", Some("/games/x")));
        assert!(has("https", "bad-certificate", None));
        // the reason is kept apart: a category is only ever a list's name
        assert!(lines.iter().any(|l| l["action"] == "bad-certificate"
            && l["category"].is_null()
            && l["error"].as_str().is_some_and(|e| !e.is_empty())));
        assert!(has("https", "untrusted", None));
        assert!(has("https", "end", None));
    }

    /// An HTTP/2 site (only HTTP/2) for `name` with a certificate from the CA given. Answers "page <path>" (the
    /// EICAR file for /eicar...; /slow after a pause). Hands over every request it got.
    fn h2_site(name: &str, by: (&KeyPair, &CertificateParams)) -> (u16, mpsc::Receiver<String>) {
        let key = KeyPair::generate().unwrap();
        let p = CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = p.signed_by(&key, &Issuer::from_params(by.1, by.0)).unwrap();
        let mut cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        l.set_nonblocking(true).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(l).unwrap();
                loop {
                    let Ok((s, _)) = l.accept().await else {
                        continue;
                    };
                    let (acceptor, tx) = (acceptor.clone(), tx.clone());
                    tokio::spawn(async move {
                        let Ok(t) = acceptor.accept(s).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::handshake(t).await else {
                            return;
                        };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let tx = tx.clone();
                            tokio::spawn(async move {
                                let (parts, mut body) = req.into_parts();
                                let mut got = Vec::new();
                                while let Some(Ok(c)) = body.data().await {
                                    let _ = body.flow_control().release_capacity(c.len());
                                    got.extend_from_slice(&c);
                                }
                                let path = parts.uri.path().to_string();
                                let _ = tx.send(format!(
                                    "{} {} host={} body={}",
                                    parts.method,
                                    path,
                                    parts.uri.authority().map_or("", |a| a.as_str()),
                                    String::from_utf8_lossy(&got)
                                ));
                                if path == "/slow" {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                }
                                let text: Vec<u8> = if path.starts_with("/eicar") {
                                    crate::scan::tests::EICAR.to_vec()
                                } else {
                                    format!("page {path}").into_bytes()
                                };
                                let resp = http::Response::builder()
                                    .status(200)
                                    .header("content-length", text.len())
                                    .body(())
                                    .unwrap();
                                let mut send = respond.send_response(resp, false).unwrap();
                                let _ = send.send_data(bytes::Bytes::from(text), true);
                            });
                        }
                    });
                }
            });
        });
        (port, rx)
    }

    /// A browser that offers HTTP/2: CONNECT through the proxy, then TLS trusting `trust`. The protocol chosen and
    /// the TLS connection.
    async fn h2_browse(
        proxy: u16,
        site: &str,
        port: u16,
        trust: &str,
    ) -> (
        String,
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    ) {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
        write!(
            s,
            "CONNECT {site}:{port} HTTP/1.1\r\nHost: {site}:{port}\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert!(s.read(&mut b).unwrap() > 0);
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        s.set_nonblocking(true).unwrap();
        let s = tokio::net::TcpStream::from_std(s).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(
            CertificateDer::pem_slice_iter(trust.as_bytes()).map(Result::unwrap),
        );
        let mut cfg = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let t = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(site.to_string()).unwrap(), s)
            .await
            .unwrap();
        let alpn =
            String::from_utf8_lossy(t.get_ref().1.alpn_protocol().unwrap_or(b"")).into_owned();
        (alpn, t)
    }

    /// One HTTP/2 request: the status and the body.
    async fn h2_req(
        send: &h2::client::SendRequest<bytes::Bytes>,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        let mut send = send.clone().ready().await.unwrap();
        let mut b = http::Request::builder()
            .method(method)
            .uri(format!("https://localhost{path}"));
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let (resp, mut up) = send
            .send_request(b.body(()).unwrap(), body.is_empty())
            .unwrap();
        if !body.is_empty() {
            up.send_data(bytes::Bytes::from(body.to_string()), true)
                .unwrap();
        }
        let (parts, mut rb) = resp.await.unwrap().into_parts();
        let mut got = Vec::new();
        while let Some(Ok(c)) = rb.data().await {
            let _ = rb.flow_control().release_capacity(c.len());
            got.extend_from_slice(&c);
        }
        (
            parts.status.as_u16(),
            String::from_utf8_lossy(&got).into_owned(),
        )
    }

    #[test]
    fn inspected_http2() {
        let dir = tempfile::tempdir().unwrap();
        let w = |name: &str, text: &str| {
            let p = dir.path().join(name);
            fs::write(&p, text).unwrap();
            p
        };
        let (ins_pem, ins_key, _, _) = ca("Test inspection CA");
        let (web_pem, _, web_key, web_params) = ca("Test web root");
        let (h2port, h2_rx) = h2_site("localhost", (&web_key, &web_params));
        let (h1port, h1_rx) = site("localhost", Some((&web_key, &web_params)));
        let c = Config::parse(
            "[[group]]\nname = \"Students\"\nsubnets = [\"127.0.0.0/8\"]\nblock_categories = [\"dl:programs\"]\n\
             deny = [\"localhost/games\"]",
        )
        .unwrap();
        let mut p = c.build(&mut |_| {});
        p.scan = crate::scan::Scan {
            on: true,
            socket: crate::scan::tests::fake_clamd(dir.path()),
            ..Default::default()
        };
        let bp = TcpListener::bind("127.0.0.1:0").unwrap();
        let bp_addr = bp.local_addr().unwrap();
        let (bp_tx, bp_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for mut s in bp.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let req = proxy::parse_request(&mut r).unwrap().unwrap();
                let _ = bp_tx.send(format!(
                    "{} {} host={} client={} scheme={}{}",
                    req.method,
                    req.target,
                    req.header("host").unwrap_or(""),
                    req.header("x-wsa-client").unwrap_or(""),
                    req.header("x-wsa-scheme").unwrap_or(""),
                    req.header("x-wsa-download")
                        .map(|d| format!(" dl={d}"))
                        .unwrap_or_default()
                ));
                let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\nConnection: close\r\n\r\nblock page!\n");
            }
        });
        let conf = w(
            "inspect.json",
            &serde_json::json!({"enabled": true, "groups": ["Students"], "built_in": true,
                "ca_cert": w("ca.pem", &ins_pem), "ca_key": w("ca.key", &ins_key),
                "banking": dir.path().join("banking.txt")})
            .to_string(),
        );
        let pport = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let pconf = w(
            "proxy.json",
            &serde_json::json!({"enabled": true, "port": pport, "allow": [], "blockpage": bp_addr.to_string(),
                "connect_ports": [h2port, h1port]})
            .to_string(),
        );
        let log = dir.path().join("flows.jsonl");
        let mut sh = Shared::new(
            Arc::new(RwLock::new(p)),
            log.clone(),
            Arc::new(AtomicU64::new(0)),
        );
        sh.dial_local = true;
        sh.inspect_conf = conf.clone();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(
            CertificateDer::pem_slice_iter(web_pem.as_bytes()).map(Result::unwrap),
        );
        sh.test_roots = Some(roots);
        let sh = Arc::new(sh);
        proxy::spawn(pconf, Arc::clone(&sh));
        let t0 = Instant::now();
        while TcpStream::connect(("127.0.0.1", pport)).is_err()
            || sh.inspect.read().unwrap().is_none()
        {
            assert!(t0.elapsed() < Duration::from_secs(5), "proxy did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // the site speaks HTTP/2: so does the device, through the inspection CA
            let (alpn, t) = h2_browse(pport, "localhost", h2port, &ins_pem).await;
            assert_eq!(alpn, "h2");
            let (send, conn) = h2::client::handshake(t).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            // two requests at once on one connection: the quick one is not held up by the slow one
            let slow = h2_req(&send, "GET", "/slow", &[], "");
            let quick = async {
                let r = h2_req(&send, "GET", "/one", &[("sec-fetch-dest", "document")], "").await;
                (r, Instant::now())
            };
            let ((s, sd), ((q, qd), qt)) =
                tokio::join!(async { (slow.await, Instant::now()) }, quick);
            assert_eq!((s.0, s.1.as_str()), (200, "page /slow"));
            assert_eq!((q, qd.as_str()), (200, "page /one"));
            assert!(qt < sd, "the quick request waited for the slow one");
            let got: Vec<String> = (0..2)
                .map(|_| h2_rx.recv_timeout(Duration::from_secs(5)).unwrap())
                .collect();
            assert!(
                got.iter().any(|g| g.starts_with("GET /one host=localhost")),
                "{got:?}"
            );
            // a body goes up
            assert_eq!(
                h2_req(&send, "POST", "/two", &[], "abc").await,
                (200, "page /two".to_string())
            );
            assert!(
                h2_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .ends_with("body=abc")
            );
            // a path entry: the block page, nothing reaches the site
            let (st, b) = h2_req(
                &send,
                "GET",
                "/games/x",
                &[("referer", "https://www.shop.example/cart")],
                "",
            )
            .await;
            assert_eq!((st, b.as_str()), (403, "block page!\n"));
            assert_eq!(
                bp_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                "GET /games/x host=localhost client=127.0.0.1 scheme=https"
            );
            assert!(h2_rx.try_recv().is_err());
            // ...and the site the page came from "needed" it (What it needed)
            let parts = sh.policy.read().unwrap().redirects.parts("shop.example");
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].0, "localhost");
            // the connection goes on after a block
            assert_eq!(
                h2_req(&send, "GET", "/after", &[], "").await.1,
                "page /after"
            );
            let _ = h2_rx.recv_timeout(Duration::from_secs(5));
            // a program download (a rule for it): the block page naming the file
            let (_, b) = h2_req(&send, "GET", "/files/Setup%20Tool.exe?v=2", &[], "").await;
            assert_eq!(b, "block page!\n");
            assert_eq!(
                bp_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                "GET /files/Setup%20Tool.exe?v=2 host=localhost client=127.0.0.1 scheme=https \
                 dl=category=dl:programs; file=Setup%20Tool.exe"
            );
            let _ = h2_rx.recv_timeout(Duration::from_secs(5));
            // a file with a virus: the block page naming it
            let (_, b) = h2_req(&send, "GET", "/eicar.txt", &[], "").await;
            assert_eq!(b, "block page!\n");
            assert_eq!(
                bp_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                "GET /eicar.txt host=localhost client=127.0.0.1 scheme=https \
                 dl=category=virus; file=eicar.txt; virus=Eicar-Test-Signature"
            );
            drop(send);

            // a site that speaks only HTTP/1.1: the device that offered HTTP/2 gets HTTP/1.1, and it works
            let (alpn, mut t) = h2_browse(pport, "localhost", h1port, &ins_pem).await;
            assert_eq!(alpn, "http/1.1");
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            t.write_all(b"GET /old HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut a = Vec::new();
            let _ = t.read_to_end(&mut a).await;
            let a = String::from_utf8_lossy(&a);
            assert!(
                a.starts_with("HTTP/1.1 200") && a.ends_with("page /old"),
                "{a}"
            );
            assert!(
                h1_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .starts_with("GET /old")
            );
        });
        std::thread::sleep(Duration::from_millis(300));
        let lines: Vec<serde_json::Value> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let has = |action: &str, path: Option<&str>| {
            lines.iter().any(|l| {
                l["proto"] == "https"
                    && l["action"] == action
                    && path.is_none_or(|p| l["path"] == p)
            })
        };
        assert!(has("allow", Some("/one")));
        assert!(!has("allow", Some("/slow"))); // not a page
        assert!(has("block", Some("/games/x")));
        assert!(
            lines
                .iter()
                .any(|l| l["category"] == "virus" && l["file"] == "eicar.txt")
        );
        assert!(lines.iter().any(|l| l["category"] == "dl:programs"));
        assert!(has("end", None));
    }

    #[test]
    fn search_terms() {
        let t = |site, path| search_term(site, path).map(|(e, w)| format!("{e}: {w}"));
        assert_eq!(
            t("www.google.com", "/search?q=how+to+tie+a+tie&hl=en").as_deref(),
            Some("Google: how to tie a tie")
        );
        assert_eq!(
            t(
                "www.google.co.uk",
                "/search?client=x&q=caf%C3%A9%20near%20me"
            )
            .as_deref(),
            Some("Google: café near me")
        );
        assert_eq!(
            t("www.youtube.com", "/results?search_query=lofi++beats").as_deref(),
            Some("YouTube: lofi beats")
        );
        assert_eq!(
            t("www.bing.com", "/images/search?q=cats").as_deref(),
            Some("Bing: cats")
        );
        assert_eq!(
            t("duckduckgo.com", "/?q=100%25+sure&ia=web").as_deref(),
            Some("DuckDuckGo: 100% sure")
        );
        assert_eq!(
            t("search.yahoo.com", "/search?p=weather").as_deref(),
            Some("Yahoo: weather")
        );
        assert_eq!(t("www.google.com", "/maps?q=x"), None); // not a result page
        assert_eq!(t("www.google.com", "/search?q=+"), None); // nothing searched
        assert_eq!(t("notgoogle.example", "/search?q=x"), None);
        assert_eq!(t("google.evil.example.com", "/search?q=x"), None);
        assert_eq!(t("www.example.com", "/search?q=x"), None);
        assert_eq!(url_decode("a%zz%4"), "a%zz%4");
    }

    #[test]
    fn paths_and_pages() {
        assert_eq!(origin_path("/a?b"), Some("/a?b"));
        assert_eq!(origin_path("https://x.example/p"), Some("/p"));
        assert_eq!(origin_path("https://x.example"), Some("/"));
        assert_eq!(origin_path("ftp://x"), None);
        assert_eq!(dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), b"abcde");
    }
}
