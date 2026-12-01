//! Conventional TCP port hints and explicitly qualified protocol observations.
//! A hint is not a measurement, and an observation is not an authenticated version.
use crate::service::ServiceInfo;
use serde::Serialize;

pub const CATALOG_VERSION: &str = "nmor-common-tcp-1";

/// Small, deterministic catalog of common TCP port conventions; not exhaustive.
/// No network requests or Nmap database required.
pub fn port_hint(port: u16) -> Option<&'static str> {
    Some(match port {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        43 => "whois",
        53 => "domain",
        79 => "finger",
        80 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        119 => "nntp",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "microsoft-ds",
        465 => "submissions",
        514 => "shell",
        515 => "printer",
        554 => "rtsp",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        853 => "domain-s",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1433 => "ms-sql-s",
        1521 => "oracle",
        1883 => "mqtt",
        2049 => "nfs",
        2375 => "docker",
        2376 => "docker-tls",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        5672 => "amqp",
        5900 => "vnc",
        6379 => "redis",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-proxy",
        8081 => "http-alt",
        8443 => "https-alt",
        8883 => "secure-mqtt",
        8888 => "http-alt",
        9090 => "http-alt",
        9100 => "jetdirect",
        9443 => "https-alt",
        27017 => "mongodb",
        _ => return None,
    })
}

#[derive(Debug, Serialize)]
pub struct Identity {
    pub catalog_version: &'static str,
    pub port_hint: Option<&'static str>,
    pub observed_protocol: Option<String>,
    pub evidence: &'static str,
    pub probe_status: &'static str,
    pub display_name: String,
}

pub fn assess(
    port: u16,
    state: &str,
    requested: bool,
    observation: Option<&ServiceInfo>,
) -> Identity {
    let hint = port_hint(port);
    let observed =
        observation.filter(|s| state == "open" && requested && s.confidence == "observed");
    let probe_status = if state != "open" {
        "not_open"
    } else if !requested {
        "not_requested"
    } else if observed.is_some() {
        "protocol_observed"
    } else if observation.is_some() {
        "inconclusive"
    } else {
        "no_observation"
    };
    let evidence = if observed.is_some() {
        "protocol_observed"
    } else if hint.is_some() {
        "port_hint"
    } else {
        "unknown"
    };
    let display_name = observed
        .map(|s| s.name.clone())
        .unwrap_or_else(|| hint.unwrap_or("unknown").to_owned());
    Identity {
        catalog_version: CATALOG_VERSION,
        port_hint: hint,
        observed_protocol: observed.map(|s| s.name.clone()),
        evidence,
        probe_status,
        display_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn common_ports_are_hints_not_observations() {
        for (port, expected) in [
            (22, "ssh"),
            (80, "http"),
            (443, "https"),
            (8080, "http-proxy"),
        ] {
            let id = assess(port, "open", false, None);
            assert_eq!(id.display_name, expected);
            assert_eq!(id.evidence, "port_hint");
            assert_eq!(id.probe_status, "not_requested");
            assert!(id.observed_protocol.is_none());
        }
    }
    #[test]
    fn non_open_and_unknown_are_not_invented() {
        let id = assess(443, "filtered", true, None);
        assert_eq!(id.probe_status, "not_open");
        assert_eq!(id.evidence, "port_hint");
        let id = assess(49152, "open", true, None);
        assert_eq!(id.evidence, "unknown");
        assert_eq!(id.probe_status, "no_observation");
    }
}
