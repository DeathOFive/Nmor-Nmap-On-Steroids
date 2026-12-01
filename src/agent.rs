//! Machine-readable scanning API, also used by the MCP stdio server.
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{StreamExt, stream};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::cli::Cli;
use crate::scanner::{
    discovery,
    tcp::{self, PortState},
};
use crate::{identity, ports, service, targets};

pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub targets: Vec<String>,
    pub input_file: Option<PathBuf>,
    pub ports: String,
    pub discovery_ports: String,
    pub skip_discovery: bool,
    pub discovery_only: bool,
    pub service_version: bool,
    pub timeout_ms: u64,
    pub service_timeout_ms: u64,
    pub service_concurrency: usize,
    pub http_ports: String,
    pub tls_ports: String,
    pub reverse_dns: bool,
    pub dns_timeout_ms: u64,
    pub concurrency: usize,
    pub host_concurrency: usize,
    pub max_hosts: usize,
}

impl From<&Cli> for ScanOptions {
    fn from(args: &Cli) -> Self {
        Self {
            targets: args.targets.clone(),
            input_file: args.input_file.clone(),
            ports: args.ports.clone(),
            discovery_ports: args.discovery_ports.clone(),
            skip_discovery: args.skip_discovery,
            discovery_only: args.discovery_only,
            service_version: args.service_version,
            timeout_ms: args.timeout_ms,
            service_timeout_ms: args.service_timeout_ms,
            service_concurrency: args.service_concurrency,
            http_ports: args.http_ports.clone(),
            tls_ports: args.tls_ports.clone(),
            reverse_dns: args.reverse_dns,
            dns_timeout_ms: args.dns_timeout_ms,
            concurrency: args.concurrency,
            host_concurrency: args.host_concurrency,
            max_hosts: args.max_hosts,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PortView {
    pub port: u16,
    pub protocol: &'static str,
    pub state: &'static str,
    pub latency_ms: u128,
    pub service_identity: identity::Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<service::ServiceInfo>,
}

#[derive(Debug, Serialize)]
pub struct HostView {
    pub event: &'static str,
    pub target: String,
    pub ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverse_dns: Option<String>,
    /// `responded`, `assumed_up`, or `no_tcp_response`. Silence is not proof of a down host.
    pub discovery: &'static str,
    pub scanned: bool,
    pub ports: Vec<PortView>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub event: &'static str,
    pub targets: usize,
    pub responded: usize,
    pub no_tcp_response: usize,
    pub scanned: usize,
    pub open: usize,
    pub closed: usize,
    pub filtered: usize,
    pub errors: usize,
    pub services_observed: usize,
    pub tls_errors: usize,
    pub elapsed_ms: u128,
}

impl Summary {
    fn add(&mut self, host: &HostView) {
        if host.discovery == "responded" {
            self.responded += 1;
        }
        if host.discovery == "no_tcp_response" {
            self.no_tcp_response += 1;
        }
        if host.scanned {
            self.scanned += 1;
        }
        for port in &host.ports {
            if let Some(service) = &port.service {
                if service.confidence == "observed" {
                    self.services_observed += 1;
                }
                if service.tls.as_ref().is_some_and(|tls| tls.error.is_some()) {
                    self.tls_errors += 1;
                }
            }
            match port.state {
                "open" => self.open += 1,
                "closed" => self.closed += 1,
                "filtered" => self.filtered += 1,
                _ => self.errors += 1,
            }
        }
    }
}

fn check_options(opts: &ScanOptions) -> Result<(), String> {
    if !(1..=4096).contains(&opts.concurrency) {
        return Err("--concurrency must be 1-4096".into());
    }
    if !(1..=128).contains(&opts.host_concurrency) {
        return Err("--host-concurrency must be 1-128".into());
    }
    if !(1..=65536).contains(&opts.max_hosts) {
        return Err("--max-hosts must be 1-65536".into());
    }
    if !(1..=512).contains(&opts.service_concurrency) {
        return Err("--service-concurrency must be 1-512".into());
    }
    if opts.timeout_ms == 0 || opts.service_timeout_ms == 0 || opts.dns_timeout_ms == 0 {
        return Err("timeouts must be positive".into());
    }
    Ok(())
}

pub async fn execute<F>(opts: &ScanOptions, mut on_host: F) -> Result<Summary, String>
where
    F: FnMut(&HostView) -> Result<(), String>,
{
    check_options(opts)?;
    let scan_ports = ports::parse_ports(&opts.ports)?;
    let discovery_ports = ports::parse_ports(&opts.discovery_ports)?;
    let http_ports = ports::parse_ports(&opts.http_ports)?;
    let tls_ports = ports::parse_ports(&opts.tls_ports)?;
    let targets =
        targets::expand_targets(&opts.targets, opts.input_file.as_deref(), opts.max_hosts).await?;
    let start = Instant::now();
    let mut summary = Summary {
        event: "summary",
        targets: targets.len(),
        ..Summary::default()
    };
    let sockets = Arc::new(Semaphore::new(opts.concurrency));
    let service_slots = Arc::new(Semaphore::new(opts.service_concurrency));
    let scan_ports = &scan_ports;
    let discovery_ports = &discovery_ports;
    let http_ports = &http_ports;
    let tls_ports = &tls_ports;
    let mut tasks = stream::iter(targets)
        .map(|target| {
            let sockets = Arc::clone(&sockets);
            let service_slots = Arc::clone(&service_slots);
            async move {
                let started = Instant::now();
                let response = if opts.skip_discovery {
                    true
                } else {
                    discovery::responds_to_tcp(
                        target.ip,
                        discovery_ports,
                        Duration::from_millis(opts.timeout_ms),
                        Arc::clone(&sockets),
                    )
                    .await
                };
                let discovery = if opts.skip_discovery {
                    "assumed_up"
                } else if response {
                    "responded"
                } else {
                    "no_tcp_response"
                };
                let scanned = response && !opts.discovery_only;
                let reverse_dns = if opts.reverse_dns {
                    let ip = target.ip;
                    tokio::time::timeout(
                        Duration::from_millis(opts.dns_timeout_ms),
                        tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok()),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten()
                } else {
                    None
                };
                let mut results = Vec::new();
                if scanned {
                    let scanned_ports = tcp::scan_with_limit(
                        target.ip,
                        scan_ports,
                        Duration::from_millis(opts.timeout_ms),
                        opts.concurrency,
                        Arc::clone(&sockets),
                    )
                    .await;
                    for result in scanned_ports.results {
                        let state = match result.state {
                            PortState::Open => "open",
                            PortState::Closed => "closed",
                            PortState::Filtered => "filtered",
                            PortState::Error => "error",
                        };
                        results.push(PortView {
                            port: result.port,
                            protocol: "tcp",
                            state,
                            latency_ms: result.latency_ms,
                            service_identity: identity::assess(
                                result.port,
                                state,
                                opts.service_version,
                                None,
                            ),
                            service: None,
                        });
                    }
                    if opts.service_version {
                        let active_ports: Vec<_> = results
                            .iter()
                            .filter(|p| p.state == "open")
                            .map(|p| p.port)
                            .collect();
                        let target_label = target.label.as_str();
                        let target_ip = target.ip;
                        let probes = stream::iter(active_ports)
                            .map(|port| {
                                let semaphore = Arc::clone(&sockets);
                                let service_slots = Arc::clone(&service_slots);
                                async move {
                                    (
                                        port,
                                        service::probe(
                                            target_ip,
                                            port,
                                            target_label,
                                            Duration::from_millis(opts.service_timeout_ms),
                                            semaphore,
                                            service_slots,
                                            http_ports,
                                            tls_ports,
                                        )
                                        .await,
                                    )
                                }
                            })
                            .buffer_unordered(opts.service_concurrency.min(32))
                            .collect::<Vec<_>>()
                            .await;
                        let mut fingerprints: std::collections::HashMap<_, _> =
                            probes.into_iter().collect();
                        for result in &mut results {
                            if let Some(probe) = fingerprints.get_mut(&result.port) {
                                result.service = probe.take();
                            }
                            result.service_identity = identity::assess(
                                result.port,
                                result.state,
                                true,
                                result.service.as_ref(),
                            );
                        }
                    }
                }
                HostView {
                    event: "host",
                    target: target.label,
                    ip: target.ip,
                    reverse_dns,
                    discovery,
                    scanned,
                    ports: results,
                    elapsed_ms: started.elapsed().as_millis(),
                }
            }
        })
        .buffer_unordered(opts.host_concurrency);

    while let Some(host) = tasks.next().await {
        summary.add(&host);
        on_host(&host)?;
    }
    summary.elapsed_ms = start.elapsed().as_millis();
    Ok(summary)
}

pub async fn collect(opts: &ScanOptions) -> Result<Value, String> {
    let mut hosts = Vec::new();
    let summary = execute(opts, |host| {
        hosts.push(serde_json::to_value(host).map_err(|e| e.to_string())?);
        Ok(())
    })
    .await?;
    Ok(json!({
        "schema_version": SCHEMA_VERSION,
        "nmor_version": env!("CARGO_PKG_VERSION"),
        "hosts": hosts,
        "summary": summary
    }))
}

pub async fn run(args: Cli) -> Result<(), String> {
    let format = if args.agent_mode {
        "jsonl"
    } else {
        args.format.as_str()
    };
    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(BufWriter::new(
            File::create(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?,
        )),
        None => Box::new(BufWriter::new(std::io::stdout())),
    };
    if format == "json" {
        write!(
            out,
            "{{\"schema_version\":\"{}\",\"nmor_version\":\"{}\",\"hosts\":[",
            SCHEMA_VERSION,
            env!("CARGO_PKG_VERSION")
        )
        .map_err(|e| e.to_string())?;
    }
    if format == "text" {
        writeln!(
            out,
            "Nmor {} | Linux TCP connect (development preview)",
            env!("CARGO_PKG_VERSION")
        )
        .map_err(|e| e.to_string())?;
    }
    let mut first = true;
    let opts = ScanOptions::from(&args);
    let summary = execute(&opts, |host| {
        match format {
            "json" => {
                if !first { write!(out, ",").map_err(|e| e.to_string())?; }
                first = false;
                serde_json::to_writer(&mut out, host).map_err(|e| e.to_string())?;
            }
            "jsonl" => {
                let record = json!({"schema_version": SCHEMA_VERSION, "nmor_version": env!("CARGO_PKG_VERSION"), "result": host});
                serde_json::to_writer(&mut out, &record).map_err(|e| e.to_string())?;
                writeln!(out).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
            _ => {
                writeln!(out, "\nNmor report for {} ({}) [{}]", host.target, host.ip, host.discovery).map_err(|e| e.to_string())?;
                if let Some(reverse) = &host.reverse_dns {
                    writeln!(out, "Reverse DNS: {}", reverse).map_err(|e| e.to_string())?;
                }
                if host.scanned {
                    writeln!(out, "{:<12} {:<14} {:<20} {:<20} PROBE / BANNER", "PORT", "STATE", "SERVICE", "EVIDENCE").map_err(|e| e.to_string())?;
                    for p in &host.ports {
                        let service = p.service.as_ref().map(|s| {
                            let mut detail = format!("{} {}", s.name, s.banner);
                            if let Some(http) = &s.http
                                && let Some(title) = &http.title { detail.push_str(&format!(" [title: {title}]")); }
                            if let Some(tls) = &s.tls {
                                if let Some(cipher) = &tls.cipher_suite { detail.push_str(&format!(" [cipher: {cipher}]")); }
                                if let Some(error) = &tls.error { detail.push_str(&format!(" [tls-error: {error}]")); }
                            }
                            detail
                        }).unwrap_or_default();
                        let state = if p.state == "filtered" { "filtered?" } else { p.state };
                        writeln!(out, "{:<12} {:<14} {:<20} {:<20} {} {} ({}ms)",format!("{}/tcp",p.port),state,p.service_identity.display_name,p.service_identity.evidence,p.service_identity.probe_status,service,p.latency_ms).map_err(|e| e.to_string())?;
                    }
                    writeln!(out, "Port hints are not verified services. filtered? means no response before timeout.").map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }).await?;
    match format {
        "json" => {
            write!(out, "],\"summary\":").map_err(|e| e.to_string())?;
            serde_json::to_writer(&mut out, &summary).map_err(|e| e.to_string())?;
            writeln!(out, "}}").map_err(|e| e.to_string())?;
        }
        "jsonl" => {
            let record = json!({"schema_version": SCHEMA_VERSION, "nmor_version": env!("CARGO_PKG_VERSION"), "result": summary});
            serde_json::to_writer(&mut out, &record).map_err(|e| e.to_string())?;
            writeln!(out).map_err(|e| e.to_string())?;
        }
        _ => writeln!(out, "\nNmor done: {} targets, {} scanned, {} open, {} closed, {} filtered, {} errors ({} ms)",
            summary.targets, summary.scanned, summary.open, summary.closed, summary.filtered, summary.errors, summary.elapsed_ms).map_err(|e| e.to_string())?,
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}
