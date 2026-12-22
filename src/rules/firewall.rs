//! Firewall rules.

use serde_json::Value;

use super::{check_bool, wrong_type};
use crate::model::{Check, Outcome, Rule, Severity};

const FIREWALL_ENABLED: &str = "networking.firewall.enable";
const ALLOWED_TCP_PORTS: &str = "networking.firewall.allowedTCPPorts";
const ALLOWED_TCP_PORT_RANGES: &str = "networking.firewall.allowedTCPPortRanges";

/// TCP ports that should not be open on every interface: services that are
/// often unauthenticated or unencrypted by default, or that internet-wide
/// scanners look for. Each entry is (port, service name for the report).
/// The Docker API is not here: it has its own, critical rule (FW-007).
const RISKY_TCP_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (111, "rpcbind"),
    (135, "Microsoft RPC"),
    (139, "NetBIOS"),
    (445, "SMB"),
    (2049, "NFS"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (11211, "memcached"),
    (27017, "MongoDB"),
];

/// The Docker API without TLS or a password: whoever reaches it is root.
const DOCKER_API_PORT: &[(u16, &str)] = &[(2375, "Docker API without TLS")];

/// UDP ports that should not be exposed on every interface: unauthenticated
/// legacy services and classic DDoS amplification vectors.
const RISKY_UDP_PORTS: &[(u16, &str)] = &[
    (69, "TFTP"),
    (111, "rpcbind"),
    (137, "NetBIOS Name Service"),
    (138, "NetBIOS Datagram"),
    (161, "SNMP"),
    (1900, "SSDP / UPnP"),
    (11211, "memcached"),
];

pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "FW-001".to_string(),
            title: "The firewall is enabled".to_string(),
            option_path: FIREWALL_ENABLED.to_string(),
            applies_if: None,
            severity: Severity::High,
            rationale: "With the firewall off, every service that listens on a network \
                        interface is reachable from the network, including services that were \
                        only meant to be used locally. NixOS enables the firewall by default, \
                        so this usually means it was turned off on purpose."
                .to_string(),
            fix: "networking.firewall.enable = true;".to_string(),
            check: Check::One(check_firewall_enabled),
        },
        Rule {
            id: "FW-002".to_string(),
            title: "No risky TCP service ports are open on all interfaces".to_string(),
            option_path: ALLOWED_TCP_PORTS.to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "These ports belong to services that are often unauthenticated or \
                        unencrypted by default, or that internet-wide scanners look for: \
                        databases, file sharing, remote desktops and Telnet. \
                        A port in allowedTCPPorts is open on every interface, so anyone who \
                        can reach the host can reach the service."
                .to_string(),
            fix: "# Remove the port from networking.firewall.allowedTCPPorts and open it\n\
                  # only on the interface that needs it, for example a VPN:\n\
                  # networking.firewall.interfaces.\"wg0\".allowedTCPPorts = [ <port> ];"
                .to_string(),
            check: Check::One(check_risky_tcp_ports),
        },
        Rule {
            id: "FW-003".to_string(),
            title: "The host does not answer ping".to_string(),
            option_path: "networking.firewall.allowPing".to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::Low,
            rationale: "Answering ping confirms to simple network sweeps that the host is up. \
                        Turning it off hides the host from ping scans, not from port scans, \
                        and makes network troubleshooting harder, so this rule is low."
                .to_string(),
            fix: "networking.firewall.allowPing = false;".to_string(),
            check: Check::One(check_allow_ping),
        },
        Rule {
            id: "FW-004".to_string(),
            title: "No open TCP port range covers a risky service port".to_string(),
            option_path: ALLOWED_TCP_PORT_RANGES.to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::High,
            rationale: "Wide entries in allowedTCPPortRanges open every port between `from` and \
                        `to` on all interfaces, often accidentally exposing databases, Redis, \
                        SMB or RDP services that were never meant to be public."
                .to_string(),
            fix: "# Narrow networking.firewall.allowedTCPPortRanges so it excludes the risky\n\
                  # ports, or open the range only on one interface, for example a VPN:\n\
                  # networking.firewall.interfaces.\"wg0\".allowedTCPPortRanges = [ <range> ];"
                .to_string(),
            check: Check::One(check_risky_tcp_port_ranges),
        },
        Rule {
            id: "FW-005".to_string(),
            title: "No risky UDP service ports are open on all interfaces".to_string(),
            option_path: "networking.firewall.allowedUDPPorts".to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::Medium,
            rationale: "Unauthenticated UDP services such as TFTP, SNMP, rpcbind, NetBIOS, \
                        SSDP/UPnP, and memcached are common information-leak and reflection/\
                        amplification targets when exposed on all interfaces."
                .to_string(),
            fix: "# Remove the port from networking.firewall.allowedUDPPorts and open it\n\
                  # only on the interface that needs it, for example a VPN:\n\
                  # networking.firewall.interfaces.\"wg0\".allowedUDPPorts = [ <port> ];"
                .to_string(),
            check: Check::One(check_risky_udp_ports),
        },
        Rule {
            id: "FW-006".to_string(),
            title: "No open UDP port range covers a risky service port".to_string(),
            option_path: "networking.firewall.allowedUDPPortRanges".to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::Medium,
            rationale: "Entries in allowedUDPPortRanges open every port between `from` and `to` \
                        on all interfaces. A wide range can expose the same unauthenticated \
                        UDP services as FW-005 without naming them."
                .to_string(),
            fix: "# Narrow networking.firewall.allowedUDPPortRanges so it excludes the risky\n\
                  # ports, or open the range only on one interface, for example a VPN:\n\
                  # networking.firewall.interfaces.\"wg0\".allowedUDPPortRanges = [ <range> ];"
                .to_string(),
            check: Check::One(check_risky_udp_port_ranges),
        },
        Rule {
            id: "FW-007".to_string(),
            title: "The unencrypted Docker API port is not open on all interfaces".to_string(),
            option_path: ALLOWED_TCP_PORTS.to_string(),
            applies_if: Some(FIREWALL_ENABLED.to_string()),
            severity: Severity::Critical,
            rationale: "Port 2375 is the Docker API without TLS or a password. If Docker listens \
                        there, anyone who can reach the port can start a container that mounts \
                        the host filesystem, which makes them root in one step. Port ranges \
                        that cover 2375 count too."
                .to_string(),
            fix: "# Remove 2375 from networking.firewall.allowedTCPPorts and from any range in\n\
                  # allowedTCPPortRanges. Reach a remote Docker over SSH instead:\n\
                  # docker -H ssh://user@host ps"
                .to_string(),
            check: Check::Two {
                other_path: ALLOWED_TCP_PORT_RANGES.to_string(),
                check: check_docker_api_port,
            },
        },
    ]
}

fn check_firewall_enabled(value: &Value) -> Outcome {
    check_bool("networking.firewall.enable", value, true)
}

/// FW-002. Risky ports in `allowedTCPPorts`, see [`risky_ports`].
fn check_risky_tcp_ports(value: &Value) -> Outcome {
    match risky_ports("allowedTCPPorts", value, RISKY_TCP_PORTS) {
        Ok(found) => fail_if_any("risky ports open", &found),
        Err(outcome) => outcome,
    }
}

/// FW-005. Risky ports in `allowedUDPPorts`, see [`risky_ports`].
fn check_risky_udp_ports(value: &Value) -> Outcome {
    match risky_ports("allowedUDPPorts", value, RISKY_UDP_PORTS) {
        Ok(found) => fail_if_any("risky UDP ports open", &found),
        Err(outcome) => outcome,
    }
}

/// FW-004. Risky ports inside `allowedTCPPortRanges`, see [`risky_in_ranges`].
fn check_risky_tcp_port_ranges(value: &Value) -> Outcome {
    match risky_in_ranges("allowedTCPPortRanges", value, RISKY_TCP_PORTS) {
        Ok(found) => fail_if_any("TCP port ranges expose risky ports", &found),
        Err(outcome) => outcome,
    }
}

/// FW-006. Risky ports inside `allowedUDPPortRanges`, see [`risky_in_ranges`].
fn check_risky_udp_port_ranges(value: &Value) -> Outcome {
    match risky_in_ranges("allowedUDPPortRanges", value, RISKY_UDP_PORTS) {
        Ok(found) => fail_if_any("UDP port ranges expose risky ports", &found),
        Err(outcome) => outcome,
    }
}

/// FW-007. Port 2375 in `allowedTCPPorts` or inside `allowedTCPPortRanges`.
fn check_docker_api_port(ports: &Value, ranges: &Value) -> Outcome {
    let listed = risky_ports("allowedTCPPorts", ports, DOCKER_API_PORT);
    let covered = risky_in_ranges("allowedTCPPortRanges", ranges, DOCKER_API_PORT);
    match (listed, covered) {
        (Err(outcome), _) | (_, Err(outcome)) => outcome,
        (Ok(listed), Ok(covered)) if !listed.is_empty() || covered.is_empty() => {
            fail_if_any("open port", &listed)
        }
        (Ok(_), Ok(covered)) => fail_if_any("a TCP port range covers", &covered),
    }
}

/// Fails with `<problem>: 3306 (MySQL), 6379 (Redis)` when `found` has entries.
fn fail_if_any(problem: &str, found: &[String]) -> Outcome {
    if found.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("{problem}: {}", found.join(", ")))
    }
}

/// The entries of `risky` that are in the port list `value`, each once, as
/// `port (service)`. `Err` holds the `Error` outcome for a value that is not a
/// list of port numbers (`0..=65535`).
fn risky_ports(name: &str, value: &Value, risky: &[(u16, &str)]) -> Result<Vec<String>, Outcome> {
    let Some(elements) = value.as_array() else {
        return Err(wrong_type(name, "a list of port numbers", value));
    };
    let mut open_ports = Vec::new();
    for element in elements {
        match port_number(Some(element)) {
            Some(port) => open_ports.push(port),
            None => {
                return Err(Outcome::Error(format!(
                    "{name} contains a non-port value {element}"
                )));
            }
        }
    }
    Ok(describe(risky, |port| open_ports.contains(&port)))
}

/// Like [`risky_ports`], for a list of `{ from, to }` port ranges.
fn risky_in_ranges(
    name: &str,
    value: &Value,
    risky: &[(u16, &str)],
) -> Result<Vec<String>, Outcome> {
    let Some(elements) = value.as_array() else {
        return Err(wrong_type(name, "a list of port ranges", value));
    };
    let mut ranges = Vec::new();
    for element in elements {
        if !element.is_object() {
            return Err(Outcome::Error(format!(
                "{name} contains a non-range value {element}"
            )));
        }
        match (
            port_number(element.get("from")),
            port_number(element.get("to")),
        ) {
            (Some(from), Some(to)) if from <= to => ranges.push(from..=to),
            _ => {
                return Err(Outcome::Error(format!(
                    "{name} contains an invalid range {element}"
                )));
            }
        }
    }
    Ok(describe(risky, |port| {
        ranges.iter().any(|range| range.contains(&port))
    }))
}

fn port_number(value: Option<&Value>) -> Option<u16> {
    value?.as_u64().and_then(|n| u16::try_from(n).ok())
}

fn describe(risky: &[(u16, &str)], is_open: impl Fn(u16) -> bool) -> Vec<String> {
    risky
        .iter()
        .filter(|(port, _)| is_open(*port))
        .map(|(port, service)| format!("{port} ({service})"))
        .collect()
}

fn check_allow_ping(value: &Value) -> Outcome {
    check_bool("allowPing", value, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn firewall_enabled() {
        assert_eq!(check_firewall_enabled(&json!(true)), Outcome::Pass);
        assert_eq!(
            check_firewall_enabled(&json!(false)),
            Outcome::Fail("networking.firewall.enable is false".to_string())
        );
        assert_eq!(
            check_firewall_enabled(&json!("true")),
            Outcome::Error(
                "networking.firewall.enable: expected a boolean, got \"true\"".to_string()
            )
        );
    }

    #[test]
    fn allow_ping() {
        assert_eq!(check_allow_ping(&json!(false)), Outcome::Pass);
        assert_eq!(
            check_allow_ping(&json!(true)),
            Outcome::Fail("allowPing is true".to_string())
        );
        assert!(matches!(check_allow_ping(&json!(null)), Outcome::Error(_)));
    }

    #[test]
    fn no_ports_or_harmless_ports_pass() {
        assert_eq!(check_risky_tcp_ports(&json!([])), Outcome::Pass);
        assert_eq!(
            check_risky_tcp_ports(&json!([22, 80, 443, 8080, 65535])),
            Outcome::Pass
        );
    }

    #[test]
    fn one_risky_port_fails_with_its_service() {
        assert_eq!(
            check_risky_tcp_ports(&json!([22, 3306])),
            Outcome::Fail("risky ports open: 3306 (MySQL)".to_string())
        );
    }

    #[test]
    fn risky_ports_are_listed_in_table_order_not_input_order() {
        assert_eq!(
            check_risky_tcp_ports(&json!([6379, 22, 3306])),
            Outcome::Fail("risky ports open: 3306 (MySQL), 6379 (Redis)".to_string())
        );
    }

    #[test]
    fn a_duplicated_risky_port_is_listed_once() {
        assert_eq!(
            check_risky_tcp_ports(&json!([6379, 6379])),
            Outcome::Fail("risky ports open: 6379 (Redis)".to_string())
        );
    }

    #[test]
    fn every_risky_port_in_the_table_is_detected() {
        for (port, service) in RISKY_TCP_PORTS {
            assert_eq!(
                check_risky_tcp_ports(&json!([port])),
                Outcome::Fail(format!("risky ports open: {port} ({service})"))
            );
        }
    }

    #[test]
    fn a_value_that_is_not_a_list_is_an_error() {
        assert_eq!(
            check_risky_tcp_ports(&json!(22)),
            Outcome::Error("allowedTCPPorts: expected a list of port numbers, got 22".to_string())
        );
        assert_eq!(
            check_risky_tcp_ports(&json!(null)),
            Outcome::Error(
                "allowedTCPPorts: expected a list of port numbers, got null".to_string()
            )
        );
        assert!(matches!(
            check_risky_tcp_ports(&json!({"port": 22})),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn an_element_that_is_not_a_port_is_an_error() {
        let bad_elements = [
            (json!("22"), "\"22\""),
            (json!(-1), "-1"),
            (json!(65536), "65536"),
            (json!(22.5), "22.5"),
            (json!(null), "null"),
            (json!(true), "true"),
            (json!([22]), "[22]"),
        ];
        for (element, shown) in bad_elements {
            assert_eq!(
                check_risky_tcp_ports(&json!([element])),
                Outcome::Error(format!("allowedTCPPorts contains a non-port value {shown}"))
            );
        }
    }

    #[test]
    fn a_bad_element_is_an_error_even_next_to_a_risky_port() {
        assert_eq!(
            check_risky_tcp_ports(&json!([3306, "x"])),
            Outcome::Error("allowedTCPPorts contains a non-port value \"x\"".to_string())
        );
    }

    #[test]
    fn tcp_port_ranges_detect_risky_ports_and_validate_bounds() {
        assert_eq!(check_risky_tcp_port_ranges(&json!([])), Outcome::Pass);
        assert_eq!(
            check_risky_tcp_port_ranges(&json!([{"from": 8000, "to": 8100}])),
            Outcome::Pass
        );
        assert_eq!(
            check_risky_tcp_port_ranges(&json!([{"from": 6000, "to": 6500}])),
            Outcome::Fail("TCP port ranges expose risky ports: 6379 (Redis)".to_string())
        );
        assert!(matches!(
            check_risky_tcp_port_ranges(&json!([{"from": 9000, "to": 8000}])),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn udp_ports_detect_risky_services_and_allow_safe_ports() {
        assert_eq!(check_risky_udp_ports(&json!([5353, 41641])), Outcome::Pass);
        assert_eq!(
            check_risky_udp_ports(&json!([161, 11211])),
            Outcome::Fail("risky UDP ports open: 161 (SNMP), 11211 (memcached)".to_string())
        );
        assert!(matches!(
            check_risky_udp_ports(&json!(["161"])),
            Outcome::Error(_)
        ));
    }

    #[test]
    fn udp_port_ranges_that_cover_risky_ports_fail() {
        assert_eq!(check_risky_udp_port_ranges(&json!([])), Outcome::Pass);
        // KDE Connect's range is harmless.
        assert_eq!(
            check_risky_udp_port_ranges(&json!([{ "from": 1714, "to": 1764 }])),
            Outcome::Pass
        );
        assert_eq!(
            check_risky_udp_port_ranges(&json!([{ "from": 100, "to": 161 }])),
            Outcome::Fail(
                "UDP port ranges expose risky ports: 111 (rpcbind), \
                 137 (NetBIOS Name Service), 138 (NetBIOS Datagram), 161 (SNMP)"
                    .to_string()
            )
        );
        for bad in [json!(null), json!([53]), json!([{ "from": 9, "to": 1 }])] {
            assert!(
                matches!(check_risky_udp_port_ranges(&bad), Outcome::Error(_)),
                "{bad}"
            );
        }
    }

    #[test]
    fn docker_api_port_fails_when_listed_or_in_a_range() {
        let none = json!([]);
        assert_eq!(check_docker_api_port(&none, &none), Outcome::Pass);
        // 2376 is the Docker API with TLS.
        assert_eq!(check_docker_api_port(&json!([2376]), &none), Outcome::Pass);
        assert_eq!(
            check_docker_api_port(&json!([22, 2375]), &none),
            Outcome::Fail("open port: 2375 (Docker API without TLS)".to_string())
        );
        assert_eq!(
            check_docker_api_port(&none, &json!([{ "from": 2000, "to": 3000 }])),
            Outcome::Fail("a TCP port range covers: 2375 (Docker API without TLS)".to_string())
        );
        for (ports, ranges) in [(json!(null), &none), (json!([2375]), &json!("x"))] {
            assert!(matches!(
                check_docker_api_port(&ports, ranges),
                Outcome::Error(_)
            ));
        }
    }
}
