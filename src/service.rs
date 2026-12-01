//! Bounded service observations on already-open TCP ports.
//! Evidence is untrusted remote data, not an authoritative product/version claim.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use x509_parser::prelude::*;

const MAX_RESPONSE: usize = 16 * 1024;
const MAX_BANNER: usize = 200;
const HTTPS_DEFAULT: &[u16] = &[443, 8443, 9443];

#[derive(Debug, Clone, Serialize)]
pub struct HttpInfo {
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsInfo {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher_suite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub san_dns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TlsInfo {
    fn failure(error: String) -> Self {
        Self {
            verified: false,
            protocol: None,
            cipher_suite: None,
            alpn: None,
            certificate_sha256: None,
            subject: None,
            issuer: None,
            not_after: None,
            san_dns: Vec::new(),
            error: Some(clean(&error, MAX_BANNER)),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SshInfo {
    pub protocol: String,
    pub software: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    pub banner: String,
    pub confidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshInfo>,
}

fn info(
    name: &str,
    product: Option<String>,
    banner: String,
    confidence: &'static str,
) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        product,
        banner,
        confidence,
        http: None,
        tls: None,
        ssh: None,
    }
}

fn clean(input: &str, max: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Only use a validated hostname or IP literal in protocol headers and TLS SNI.
fn host_for(target_label: &str, ip: IpAddr) -> String {
    if !target_label.is_empty()
        && target_label.len() <= 253
        && target_label.is_ascii()
        && target_label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        target_label.to_owned()
    } else {
        ip.to_string()
    }
}

fn http_host_header(name: &str, ip: IpAddr) -> String {
    if name.contains(':') {
        format!("[{ip}]")
    } else {
        name.to_owned()
    }
}

fn header(response: &str, key: &str) -> Option<String> {
    response
        .lines()
        .skip(1)
        .take(100)
        .take_while(|l| !l.is_empty())
        .find_map(|line| {
            line.split_once(':')
                .and_then(|(k, v)| k.eq_ignore_ascii_case(key).then(|| clean(v.trim(), 160)))
        })
}

fn parse_http(data: &[u8]) -> Option<(String, HttpInfo)> {
    let response = String::from_utf8_lossy(data);
    let first = response.lines().next()?.trim_end_matches('\r');
    let mut words = first.split_ascii_whitespace();
    if !matches!(words.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = words.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status = code.parse::<u16>().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    let (headers, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let lower = body.to_ascii_lowercase();
    let title = lower
        .find("<title")
        .and_then(|start| {
            let open_end = lower[start..].find('>')? + start + 1;
            let close = lower[open_end..].find("</title>")? + open_end;
            Some(clean(body[open_end..close].trim(), 160))
        })
        .filter(|s| !s.is_empty());
    let parsed = HttpInfo {
        status,
        server: header(headers, "server"),
        title,
        content_type: header(headers, "content-type"),
    };
    Some((clean(first, MAX_BANNER), parsed))
}

async fn read_bounded<S: AsyncReadExt + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if result.len() >= MAX_RESPONSE {
            break;
        }
        let take = (MAX_RESPONSE - result.len()).min(buf.len());
        let n = stream.read(&mut buf[..take]).await?;
        if n == 0 {
            break;
        }
        result.extend_from_slice(&buf[..n]);
        // HTTP headers and a bounded body are all we need; don't wait for a huge body.
        if let Some(header_end) = result.windows(4).position(|w| w == b"\r\n\r\n") {
            let content_start = header_end + 4;
            let headers = String::from_utf8_lossy(&result[..header_end]);
            if let Some(length) =
                header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
                && result.len().saturating_sub(content_start) >= length
            {
                break;
            }
            if result[content_start..]
                .windows(8)
                .any(|w| w.eq_ignore_ascii_case(b"</title>"))
            {
                break;
            }
        }
        if result.len() >= 8192 {
            break;
        }
    }
    Ok(result)
}

async fn request_http<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    hostname: &str,
) -> Option<ServiceInfo> {
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: Nmor/0.3\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let data = read_bounded(stream).await.ok()?;
    let (banner, http) = parse_http(&data)?;
    let mut service = info("http", http.server.clone(), banner, "observed");
    service.http = Some(http);
    Some(service)
}

fn parse_ssh(first: &str) -> Option<ServiceInfo> {
    let line = first.trim().trim_end_matches('\r');
    let remaining = line.strip_prefix("SSH-")?;
    let (protocol, rest) = remaining.split_once('-')?;
    if !matches!(protocol, "1.5" | "1.99" | "2.0") || rest.is_empty() {
        return None;
    }
    let software = clean(rest.split_ascii_whitespace().next().unwrap_or(""), 120);
    let mut result = info(
        "ssh",
        Some(software.clone()),
        clean(line, MAX_BANNER),
        "observed",
    );
    result.ssh = Some(SshInfo {
        protocol: protocol.into(),
        software,
    });
    Some(result)
}

async fn probe_plain(
    ip: IpAddr,
    port: u16,
    limit: Duration,
    http_ports: &[u16],
    hostname: &str,
) -> Option<ServiceInfo> {
    let mut conn = TcpStream::connect(SocketAddr::new(ip, port)).await.ok()?;
    if http_ports.contains(&port) {
        return request_http(&mut conn, &http_host_header(hostname, ip)).await;
    }
    let mut buf = [0u8; 1024];
    let passive = timeout(limit.min(Duration::from_millis(350)), conn.read(&mut buf)).await;
    let n = passive.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let first = String::from_utf8_lossy(&buf[..n]);
    let line = first.lines().next().unwrap_or("");
    if let Some(ssh) = parse_ssh(line) {
        return Some(ssh);
    }
    if line.starts_with("220 ") || line.starts_with("220-") {
        return Some(info(
            "banner-220",
            None,
            clean(line.trim(), MAX_BANNER),
            "ambiguous",
        ));
    }
    if line.starts_with("HTTP/") {
        let (banner, parsed) = parse_http(&buf[..n])?;
        let mut result = info("http", parsed.server.clone(), banner, "observed");
        result.http = Some(parsed);
        return Some(result);
    }
    None
}

fn tls_cert_detail(der: &[u8], result: &mut TlsInfo) {
    result.certificate_sha256 = Some(format!("{:x}", Sha256::digest(der)));
    if let Ok((_, cert)) = parse_x509_certificate(der) {
        result.subject = Some(clean(&cert.subject().to_string(), 300));
        result.issuer = Some(clean(&cert.issuer().to_string(), 300));
        result.not_after = Some(cert.validity().not_after.to_string());
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            result.san_dns = san
                .value
                .general_names
                .iter()
                .filter_map(|name| {
                    if let x509_parser::extensions::GeneralName::DNSName(value) = name {
                        Some(clean(value, 150))
                    } else {
                        None
                    }
                })
                .take(20)
                .collect();
        }
    }
}

async fn probe_tls(
    ip: IpAddr,
    port: u16,
    hostname: &str,
    http_over_tls: bool,
) -> Option<ServiceInfo> {
    let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await.ok()?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = if http_over_tls {
        vec![b"http/1.1".to_vec()]
    } else {
        Vec::new()
    };
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(hostname.to_owned()).ok()?;
    let mut stream = match connector.connect(name, tcp).await {
        Ok(stream) => stream,
        Err(error) => {
            let mut output = info(
                "tls",
                None,
                "TLS handshake failed validation or negotiation".into(),
                "partial",
            );
            output.tls = Some(TlsInfo::failure(error.to_string()));
            return Some(output);
        }
    };
    let (_, state) = stream.get_ref();
    let mut tls = TlsInfo {
        verified: true,
        protocol: state.protocol_version().map(|p| format!("{p:?}")),
        cipher_suite: state
            .negotiated_cipher_suite()
            .map(|p| format!("{:?}", p.suite())),
        alpn: state
            .alpn_protocol()
            .map(|p| clean(&String::from_utf8_lossy(p), 80)),
        certificate_sha256: None,
        subject: None,
        issuer: None,
        not_after: None,
        san_dns: Vec::new(),
        error: None,
    };
    if let Some(cert) = state.peer_certificates().and_then(|certs| certs.first()) {
        tls_cert_detail(cert.as_ref(), &mut tls);
    }
    let mut result = info(
        "tls",
        None,
        format!("TLS {}", tls.protocol.as_deref().unwrap_or("negotiated")),
        "observed",
    );
    if http_over_tls
        && let Some(http) = request_http(&mut stream, &http_host_header(hostname, ip)).await
    {
        result.name = "https".into();
        result.product = http.product;
        result.banner = http.banner;
        result.http = http.http;
    }
    result.tls = Some(tls);
    Some(result)
}

/// One connection (and possibly a read-only HTTP GET) per already-open port.
/// All network I/O is subject to a single service timeout, including TLS handshake.
// Keep the explicit per-probe limits and shared resource gates visible at call sites.
#[allow(clippy::too_many_arguments)]
pub async fn probe(
    ip: IpAddr,
    port: u16,
    target_label: &str,
    limit: Duration,
    sockets: Arc<Semaphore>,
    service_slots: Arc<Semaphore>,
    http_ports: &[u16],
    tls_ports: &[u16],
) -> Option<ServiceInfo> {
    let _slot = service_slots.acquire().await.ok()?;
    let _permit = sockets.acquire().await.ok()?;
    let hostname = host_for(target_label, ip);
    timeout(limit, async {
        if tls_ports.contains(&port) {
            probe_tls(
                ip,
                port,
                &hostname,
                HTTPS_DEFAULT.contains(&port) || http_ports.contains(&port),
            )
            .await
        } else {
            probe_plain(ip, port, limit, http_ports, &hostname).await
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_http_headers_and_title() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: Mock/1.2\r\nContent-Type: text/html\r\n\r\n<html><title>Nmor test</title></html>";
        let (line, data) = parse_http(raw).unwrap();
        assert_eq!(line, "HTTP/1.1 200 OK");
        assert_eq!(data.server.as_deref(), Some("Mock/1.2"));
        assert_eq!(data.title.as_deref(), Some("Nmor test"));
    }

    #[test]
    fn rejects_invalid_http_status_lines() {
        assert!(parse_http(b"HTTP/nope 200 OK\r\n\r\n").is_none());
        assert!(parse_http(b"HTTP/1.1 999 Bad\r\n\r\n").is_none());
    }

    #[test]
    fn parses_ssh_protocol_and_software() {
        let info = parse_ssh("SSH-2.0-OpenSSH_9.7p1\r").unwrap();
        assert_eq!(info.ssh.unwrap().software, "OpenSSH_9.7p1");
    }

    #[tokio::test]
    async fn fingerprints_http_on_nonstandard_opt_in_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 512];
            let _ = peer.read(&mut request).await.unwrap();
            peer.write_all(b"HTTP/1.1 200 OK\r\nServer: Example/1.0\r\nContent-Type: text/html\r\nContent-Length: 28\r\nConnection: close\r\n\r\n<html><title>Hello</title></html>").await.unwrap();
        });
        let found = probe(
            addr.ip(),
            addr.port(),
            "localhost",
            Duration::from_secs(2),
            Arc::new(Semaphore::new(2)),
            Arc::new(Semaphore::new(1)),
            &[addr.port()],
            &[],
        )
        .await
        .unwrap();
        assert_eq!(found.name, "http");
        assert_eq!(found.http.unwrap().title.as_deref(), Some("Hello"));
        handle.await.unwrap();
    }
}
