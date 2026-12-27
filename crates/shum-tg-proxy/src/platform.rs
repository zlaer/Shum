use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream, lookup_host};

/// Resolves the pre-NAT original destination address of an accepted transparent socket.
pub trait OriginalDstResolver: Send + Sync + 'static {
    fn resolve(&self, stream: &TcpStream) -> io::Result<Option<SocketAddr>>;
}

/// Abstracts outbound TCP connection creation so Linux `SO_MARK` and host test hooks share one pipeline.
pub trait OutboundConnector: Send + Sync + 'static {
    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

    fn connect_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;

    fn prewarm_dns<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }

    fn clear_dns_cache(&self) {}
}

/// Production Linux `OriginalDstResolver` using `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxOriginalDstResolver;

impl OriginalDstResolver for LinuxOriginalDstResolver {
    fn resolve(&self, stream: &TcpStream) -> io::Result<Option<SocketAddr>> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::resolve_original_dst(stream)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream;
            Ok(None)
        }
    }
}

/// Deterministic `OriginalDstResolver` for host testing and CLI/env override (`--tg-orig-dst-override`).
#[derive(Debug, Clone, Copy)]
pub struct StaticOriginalDstResolver(pub SocketAddr);

impl OriginalDstResolver for StaticOriginalDstResolver {
    fn resolve(&self, stream: &TcpStream) -> io::Result<Option<SocketAddr>> {
        let local = stream.local_addr()?;
        if is_self_loop(self.0, local) {
            return Ok(None);
        }
        Ok(Some(self.0))
    }
}

const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const DNS_CACHE_MAX_ENTRIES: usize = 128;
const HAPPY_EYEBALLS_ADDR_STAGGER: Duration = Duration::from_millis(150);

/// Default `socket2`-based non-blocking TCP connector setting `TCP_NODELAY`, buffer sizes,
/// Linux `SO_MARK = bypass_mark`, and a short-lived in-memory DNS cache.
#[derive(Debug, Clone)]
pub struct Socket2OutboundConnector {
    pub buffer_size: usize,
    governor: Option<Arc<crate::performance::Governor>>,
    dns_cache: Arc<Mutex<HashMap<String, Vec<(u16, Vec<SocketAddr>, Instant)>>>>,
    dns_inflight: Arc<Mutex<HashMap<(String, u16), Arc<tokio::sync::Notify>>>>,
}

impl Default for Socket2OutboundConnector {
    fn default() -> Self {
        Self {
            buffer_size: 256 * 1024,
            governor: None,
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            dns_inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Socket2OutboundConnector {
    pub fn with_buffer_size(buffer_size: usize) -> Self {
        Self {
            buffer_size: buffer_size.max(64 * 1024),
            governor: None,
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            dns_inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn adaptive(governor: Arc<crate::performance::Governor>) -> Self {
        Self { governor: Some(governor), ..Self::default() }
    }

    async fn resolve_cached(&self, host: &str, port: u16) -> io::Result<(Vec<SocketAddr>, bool)> {
        let key = (host.to_string(), port);
        loop {
            let wait_notify = {
                let now = Instant::now();
                let mut cache = self.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(entries) = cache.get(host) {
                    if let Some((_, addrs, expires_at)) = entries.iter().find(|(p, _, _)| *p == port) {
                        if now < *expires_at {
                            return Ok((addrs.clone(), true));
                        }
                    }
                }
                cache.retain(|_, entries| {
                    entries.retain(|(_, _, exp)| now < *exp);
                    !entries.is_empty()
                });
                drop(cache);

                let mut inflight = self.dns_inflight.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(existing) = inflight.get(&key) {
                    Some(existing.clone())
                } else {
                    inflight.insert(key.clone(), Arc::new(tokio::sync::Notify::new()));
                    None
                }
            };

            if let Some(notify) = wait_notify {
                notify.notified().await;
                // Waiter wakes up: check cache first, if leader failed, fall through to fresh lookup.
                {
                    let now = Instant::now();
                    let cache = self.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(entries) = cache.get(host) {
                        if let Some((_, addrs, expires_at)) =
                            entries.iter().find(|(p, _, _)| *p == port)
                        {
                            if now < *expires_at {
                                return Ok((addrs.clone(), true));
                            }
                        }
                    }
                }
                let mut addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
                if addrs.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("DNS resolution returned no addresses for {host}:{port}"),
                    ));
                }
                addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
                return Ok((addrs, false));
            }

            struct InflightGuard<'a> {
                map: &'a Mutex<HashMap<(String, u16), Arc<tokio::sync::Notify>>>,
                key: (String, u16),
            }
            impl Drop for InflightGuard<'_> {
                fn drop(&mut self) {
                    if let Some(n) = self
                        .map
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&self.key)
                    {
                        n.notify_waiters();
                    }
                }
            }
            let _guard = InflightGuard {
                map: &self.dns_inflight,
                key: key.clone(),
            };

            let mut addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("DNS resolution returned no addresses for {host}:{port}"),
                ));
            }
            // Try IPv4 addresses first (matches OpenWrt / dual-stack reliability), then IPv6.
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
            let mut cache = self.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                let keys_to_drop: Vec<String> = cache.keys().take(cache.len() / 2).cloned().collect();
                for k in keys_to_drop {
                    cache.remove(&k);
                }
            }
            let exp = Instant::now() + DNS_CACHE_TTL;
            let entries = cache.entry(host.to_string()).or_default();
            if let Some(slot) = entries.iter_mut().find(|(p, _, _)| *p == port) {
                slot.1 = addrs.clone();
                slot.2 = exp;
            } else {
                entries.push((port, addrs.clone(), exp));
            }
            return Ok((addrs, false));
        }
    }

    fn invalidate_dns(&self, host: &str, port: u16) {
        let mut cache = self.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entries) = cache.get_mut(host) {
            entries.retain(|(p, _, _)| *p != port);
            if entries.is_empty() {
                cache.remove(host);
            }
        }
    }
    async fn connect_one(&self, addr: SocketAddr, bypass_mark: u32) -> io::Result<TcpStream> {
        let sock = match addr.ip() {
            IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
            IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
        };
        sock.set_nodelay(true)?;
        let size = self.governor.as_ref()
            .map_or(Some(self.buffer_size), |g| g.socket_buffer());
        if let Some(size) = size {
            let _ = sock.set_recv_buffer_size(size as u32);
            let _ = sock.set_send_buffer_size(size as u32);
        }
        let _ = socket2::SockRef::from(&sock).set_keepalive(true);

        #[cfg(target_os = "linux")]
        if bypass_mark != 0 {
            linux_impl::set_so_mark(&sock, bypass_mark)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = bypass_mark;

        sock.connect(addr).await
    }

    async fn connect_addrs_hedged(
        &self,
        addrs: Vec<SocketAddr>,
        bypass_mark: u32,
    ) -> io::Result<TcpStream> {
        if addrs.len() <= 1 {
            return match addrs.into_iter().next() {
                Some(addr) => self.connect_one(addr, bypass_mark).await,
                None => Err(io::Error::other("failed to connect to any resolved address")),
            };
        }

        let wave_len = addrs.len().min(3);
        let rest = addrs[wave_len..].to_vec();
        let mut wave = addrs[..wave_len].iter().copied();
        let mut set = tokio::task::JoinSet::new();

        if let Some(first) = wave.next() {
            let conn = self.clone();
            set.spawn(async move { conn.connect_one(first, bypass_mark).await });
        }

        let mut last_err = None;
        let delay = tokio::time::sleep(HAPPY_EYEBALLS_ADDR_STAGGER);
        tokio::pin!(delay);
        tokio::select! {
            _ = &mut delay => {}
            joined = set.join_next() => {
                match joined {
                    Some(Ok(Ok(stream))) => {
                        set.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(e))) => last_err = Some(e),
                    _ => {}
                }
            }
        }

        for addr in wave {
            let conn = self.clone();
            set.spawn(async move { conn.connect_one(addr, bypass_mark).await });
        }

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(stream)) => {
                    set.abort_all();
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {}
            }
        }

        for addr in rest {
            match self.connect_one(addr, bypass_mark).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err
            .unwrap_or_else(|| io::Error::other("failed to connect to any resolved address")))
    }
}

pub fn tune_client_socket(stream: &TcpStream, buffer_size: usize) {
    tune_socket(stream, Some(buffer_size));
}

pub(crate) fn tune_socket(stream: &TcpStream, buffer: Option<usize>) {
    let _ = stream.set_nodelay(true);
    let Some(buffer_size) = buffer else { return };
    let buf = buffer_size.max(64 * 1024);
    let sock = socket2::SockRef::from(stream);
    let _ = sock.set_recv_buffer_size(buf);
    let _ = sock.set_send_buffer_size(buf);
}

impl OutboundConnector for Socket2OutboundConnector {
    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        Box::pin(self.connect_one(addr, bypass_mark))
    }

    fn connect_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return self
                    .connect_one(SocketAddr::new(ip, port), bypass_mark)
                    .await;
            }
            let (addrs, from_cache) = self.resolve_cached(host, port).await?;
            match self.connect_addrs_hedged(addrs, bypass_mark).await {
                Ok(stream) => Ok(stream),
                Err(e) => {
                    if from_cache {
                        self.invalidate_dns(host, port);
                        if let Ok((fresh_addrs, _)) = self.resolve_cached(host, port).await {
                            if let Ok(stream) = self.connect_addrs_hedged(fresh_addrs, bypass_mark).await {
                                return Ok(stream);
                            }
                        }
                    }
                    Err(e)
                }
            }
        })
    }

    fn prewarm_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if host.parse::<IpAddr>().is_err() {
                let _ = self.resolve_cached(host, port).await;
            }
        })
    }

    fn clear_dns_cache(&self) {
        self.dns_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

/// Binds a non-blocking TCP listener; for IPv6, enforces `IPV6_V6ONLY` when `only_v6` is true
/// so `0.0.0.0:port` and `[::]:port` can bind concurrently on Linux without `EADDRINUSE`.
pub fn bind_tcp_listener(addr: SocketAddr, only_v6: bool) -> io::Result<TcpListener> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() && only_v6 {
        sock.set_only_v6(true)?;
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

pub fn is_self_loop(orig_dst: SocketAddr, local_addr: SocketAddr) -> bool {
    normalize_socket_addr(orig_dst) == normalize_socket_addr(local_addr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub host: String,
    pub port: u16,
    pub secure: bool,
}

impl ParsedEndpoint {
    pub fn parse(raw: &str, default_port: u16, default_secure: bool) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty endpoint".to_string());
        }
        let (secure, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = s.strip_prefix("ws://") {
            (false, r)
        } else {
            (default_secure, s)
        };
        let authority = rest.split('/').next().unwrap_or(rest).trim();
        if authority.is_empty() {
            return Err(format!("missing host in endpoint '{raw}'"));
        }

        // Bracketed IPv6: [::1]:443 or [::1]
        if let Some(after_bracket) = authority.strip_prefix('[') {
            let (ip_part, tail) = after_bracket
                .split_once(']')
                .ok_or_else(|| format!("unclosed IPv6 bracket in '{raw}'"))?;
            let port = if tail.is_empty() {
                default_port
            } else if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}' in '{raw}'"))?
            } else {
                return Err(format!("invalid IPv6 endpoint '{raw}'"));
            };
            return Ok(Self {
                host: ip_part.to_string(),
                port,
                secure,
            });
        }

        if let Some((host, port_str)) = authority.rsplit_once(':') {
            // Avoid splitting bare IPv6 without brackets
            if !host.contains(':') {
                let port = port_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{port_str}' in '{raw}'"))?;
                return Ok(Self {
                    host: host.to_string(),
                    port,
                    secure,
                });
            }
        }

        Ok(Self {
            host: authority.to_string(),
            port: default_port,
            secure,
        })
    }
}

/// Runtime overrides for testing, `shumd` CLI flags, and environment hooks.
#[derive(Clone, Default)]
pub struct TgProxyRuntimeOverrides {
    pub orig_dst_override: Option<SocketAddr>,
    pub orig_dst_resolver: Option<Arc<dyn OriginalDstResolver>>,
    pub outbound_connector: Option<Arc<dyn OutboundConnector>>,
    pub custom_ca_pem: Vec<u8>,
    pub wss_endpoint: Option<String>,
    pub wss_sni: Option<String>,
    pub wss_host: Option<String>,
    pub cf_h2_endpoint: Option<String>,
    pub cf_ws_endpoint: Option<String>,
    pub dc_tcp_endpoint: Option<SocketAddr>,
    pub mask_addr: Option<SocketAddr>,
    pub disable_startup_mask_probe: bool,
    pub connect_timeout_override: Option<Duration>,
    pub force_test_dc: bool,
}

impl std::fmt::Debug for TgProxyRuntimeOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TgProxyRuntimeOverrides")
            .field("orig_dst_override", &self.orig_dst_override)
            .field("has_orig_dst_resolver", &self.orig_dst_resolver.is_some())
            .field("has_outbound_connector", &self.outbound_connector.is_some())
            .field("custom_ca_pem_len", &self.custom_ca_pem.len())
            .field("wss_endpoint", &self.wss_endpoint)
            .field("wss_sni", &self.wss_sni)
            .field("wss_host", &self.wss_host)
            .field("cf_h2_endpoint", &self.cf_h2_endpoint)
            .field("cf_ws_endpoint", &self.cf_ws_endpoint)
            .field("dc_tcp_endpoint", &self.dc_tcp_endpoint)
            .field("mask_addr", &self.mask_addr)
            .field(
                "disable_startup_mask_probe",
                &self.disable_startup_mask_probe,
            )
            .field("connect_timeout_override", &self.connect_timeout_override)
            .field("force_test_dc", &self.force_test_dc)
            .finish()
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::mem::{size_of, zeroed};
    use std::os::unix::io::AsRawFd;

    pub fn set_so_mark<T: AsRawFd>(sock: &T, bypass_mark: u32) -> io::Result<()> {
        let fd = sock.as_raw_fd();
        let mark: libc::c_uint = bypass_mark;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const libc::c_uint as *const libc::c_void,
                size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // Unprivileged host test runs lack CAP_NET_ADMIN; on OpenWrt shumd runs as root.
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn resolve_original_dst(stream: &TcpStream) -> io::Result<Option<SocketAddr>> {
        let local_addr = stream.local_addr()?;
        let fd = stream.as_raw_fd();

        let orig = match local_addr {
            SocketAddr::V4(_) => getsockopt_orig_dst_v4(fd)?,
            SocketAddr::V6(local_v6) => {
                if local_v6.ip().to_ipv4_mapped().is_some() {
                    getsockopt_orig_dst_v4(fd)?
                } else {
                    match getsockopt_orig_dst_v6(fd) {
                        Ok(Some(addr)) => Some(addr),
                        Ok(None) => getsockopt_orig_dst_v4(fd)?,
                        Err(_) => getsockopt_orig_dst_v4(fd)?,
                    }
                }
            }
        };

        let Some(orig_dst) = orig else {
            return Ok(None);
        };
        if is_self_loop(orig_dst, local_addr) {
            return Ok(None);
        }
        Ok(Some(normalize_socket_addr(orig_dst)))
    }

    fn getsockopt_orig_dst_v4(fd: libc::c_int) -> io::Result<Option<SocketAddr>> {
        let mut addr: libc::sockaddr_in = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) {
                return Ok(None);
            }
            return Err(err);
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(Some(SocketAddr::new(IpAddr::V4(ip), port)))
    }

    fn getsockopt_orig_dst_v6(fd: libc::c_int) -> io::Result<Option<SocketAddr>> {
        let mut addr: libc::sockaddr_in6 = unsafe { zeroed() };
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                libc::IP6T_SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) {
                return Ok(None);
            }
            return Err(err);
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(Some(SocketAddr::new(IpAddr::V6(ip), port)))
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn _unused_ipv6_import_guard(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_loop_and_ipv4_mapped_normalization() {
        let v4: SocketAddr = "192.168.1.1:1443".parse().unwrap();
        let v6_mapped: SocketAddr = "[::ffff:192.168.1.1]:1443".parse().unwrap();
        assert!(is_self_loop(v4, v6_mapped));
        let other: SocketAddr = "149.154.167.51:443".parse().unwrap();
        assert!(!is_self_loop(other, v4));
    }

    #[test]
    fn test_endpoint_parse() {
        let e1 = ParsedEndpoint::parse("https://127.0.0.1:8443", 443, true).unwrap();
        assert_eq!(e1.host, "127.0.0.1");
        assert_eq!(e1.port, 8443);
        assert!(e1.secure);

        let e2 = ParsedEndpoint::parse("ws://[::1]:8080/apiws", 80, true).unwrap();
        assert_eq!(e2.host, "::1");
        assert_eq!(e2.port, 8080);
        assert!(!e2.secure);

        let e3 = ParsedEndpoint::parse("worker.example.com", 443, true).unwrap();
        assert_eq!(e3.host, "worker.example.com");
        assert_eq!(e3.port, 443);
        assert!(e3.secure);
    }

    #[tokio::test]
    async fn test_dual_stack_bind_v4_and_v6_only() {
        let l4 = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let port = l4.local_addr().unwrap().port();
        let v6_addr: SocketAddr = format!("[::1]:{port}").parse().unwrap();
        let l6 = bind_tcp_listener(v6_addr, true).unwrap();
        assert_eq!(l6.local_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn test_dns_cache_hits_then_invalidates() {
        let connector = Socket2OutboundConnector::default();
        let (addrs1, cached1) = connector.resolve_cached("localhost", 443).await.unwrap();
        assert!(!cached1);
        assert!(!addrs1.is_empty());
        let (addrs2, cached2) = connector.resolve_cached("localhost", 443).await.unwrap();
        assert!(cached2);
        assert_eq!(addrs1, addrs2);
        connector.invalidate_dns("localhost", 443);
        let (_, cached3) = connector.resolve_cached("localhost", 443).await.unwrap();
        assert!(!cached3);
    }

    #[tokio::test]
    async fn test_connect_host_races_past_stalled_ip() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let fast = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_addr = fast.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { fast.accept().await });

        let connector = Socket2OutboundConnector::default();
        let stream = tokio::time::timeout(
            Duration::from_secs(3),
            connector.connect_addrs_hedged(vec![dead_addr, fast_addr], 0),
        )
        .await
        .expect("hedged IP dial timed out")
        .expect("hedged IP dial should succeed via fast_addr");
        assert_eq!(stream.peer_addr().unwrap(), fast_addr);
        drop(stream);
        let _ = accept_task.await;
    }
}
