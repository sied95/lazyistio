//! What each port of a gateway is for (pure).
//!
//! The protocol and the TLS mode of a server decide everything else: who can
//! call it, whether it reads requests, whether policies apply there, and whom
//! the destination sees as the caller. Rules follow
//! `pilot/pkg/networking/core/gateway.go` of Istio 1.29.

use serde_json::Value;

type Ref = (String, String);

/// How a server treats what comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// Plain HTTP.
    Http,
    /// Plain HTTP that only answers with a redirect to HTTPS.
    HttpsRedirect,
    /// Ends the TLS of the client and reads the requests.
    Https,
    /// The same, and the client needs a certificate.
    HttpsWithClientCert,
    /// Ends the mTLS of the mesh and reads the requests.
    MeshHttp,
    /// Passes TLS on by the server name, as VirtualServices say (`tls`).
    Sni,
    /// Passes the mTLS of the mesh on to any service, by server name.
    EastWest,
    /// Connections, routed by VirtualServices (`tcp`).
    Tcp,
    /// The same, after ending the TLS of the client.
    TcpOverTls,
    /// The same, after ending the mTLS of the mesh.
    MeshTcp,
    /// Tunnel of ambient mode (waypoints, east-west).
    Hbone,
    Unknown,
}

impl Scenario {
    fn of(protocol: &str, mode: Option<&str>, redirect: bool) -> Self {
        let protocol = protocol.to_ascii_uppercase();
        let http = matches!(
            protocol.as_str(),
            "HTTP" | "HTTP2" | "GRPC" | "GRPC-WEB" | "HTTP_PROXY"
        );
        match (protocol.as_str(), mode) {
            ("HBONE", _) => Scenario::Hbone,
            _ if http => {
                if redirect {
                    Scenario::HttpsRedirect
                } else {
                    Scenario::Http
                }
            }
            ("HTTPS" | "TLS" | "TCP" | "MONGO" | "MYSQL" | "REDIS", Some("AUTO_PASSTHROUGH")) => {
                Scenario::EastWest
            }
            ("HTTPS" | "TLS" | "TCP" | "MONGO" | "MYSQL" | "REDIS", Some("PASSTHROUGH")) => {
                Scenario::Sni
            }
            ("HTTPS", Some("ISTIO_MUTUAL")) => Scenario::MeshHttp,
            ("HTTPS", Some("MUTUAL" | "OPTIONAL_MUTUAL")) => Scenario::HttpsWithClientCert,
            ("HTTPS", Some("SIMPLE")) => Scenario::Https,
            ("TLS" | "TCP" | "MONGO" | "MYSQL" | "REDIS", Some("ISTIO_MUTUAL")) => {
                Scenario::MeshTcp
            }
            ("TLS" | "TCP" | "MONGO" | "MYSQL" | "REDIS", Some(_)) => Scenario::TcpOverTls,
            ("TCP" | "MONGO" | "MYSQL" | "REDIS", None) => Scenario::Tcp,
            _ => Scenario::Unknown,
        }
    }

    /// Only workloads of the mesh get in: the ones of other clusters or
    /// networks, or of this one on their way out.
    pub fn is_for_mesh(self) -> bool {
        matches!(
            self,
            Scenario::MeshHttp | Scenario::MeshTcp | Scenario::EastWest | Scenario::Hbone
        )
    }

    /// Reads the requests: HTTP routes and HTTP rules of policies work.
    pub fn reads_http(self) -> bool {
        matches!(
            self,
            Scenario::Http
                | Scenario::Https
                | Scenario::HttpsWithClientCert
                | Scenario::MeshHttp
                | Scenario::HttpsRedirect
        )
    }

    pub fn clients(self) -> &'static str {
        match self {
            Scenario::Http
            | Scenario::HttpsRedirect
            | Scenario::Https
            | Scenario::Tcp
            | Scenario::TcpOverTls => "any client",
            Scenario::HttpsWithClientCert => "clients with a certificate",
            Scenario::Sni => "any client that speaks TLS",
            Scenario::MeshHttp | Scenario::MeshTcp | Scenario::EastWest => "workloads of the mesh",
            Scenario::Hbone => "workloads of the mesh (ambient)",
            Scenario::Unknown => "unknown",
        }
    }

    /// What happens there, and what it means for whoever debugs it.
    pub fn about(self) -> &'static str {
        match self {
            Scenario::Http => "HTTP routes and policies apply here",
            Scenario::HttpsRedirect => "only redirects to HTTPS",
            Scenario::Https | Scenario::HttpsWithClientCert => {
                "ends TLS here; HTTP routes and policies apply"
            }
            Scenario::MeshHttp => {
                "ends the caller's mTLS; HTTP routes and policies apply; the destination sees the gateway as the caller"
            }
            Scenario::Sni => {
                "passes TLS on by SNI, as `tls` rules of VirtualServices say; requests are not read"
            }
            Scenario::EastWest => {
                "passes mTLS on by SNI to any service it exposes; no routes or policies here; needs a sidecar at the destination"
            }
            Scenario::Tcp => {
                "connections routed by `tcp` rules of VirtualServices; requests are not read"
            }
            Scenario::TcpOverTls => {
                "ends TLS here, then `tcp` rules of VirtualServices; requests are not read"
            }
            Scenario::MeshTcp => {
                "ends the caller's mTLS, then `tcp` rules of VirtualServices; the destination sees the gateway as the caller"
            }
            Scenario::Hbone => "ambient tunnel: what it carries is not shown here",
            Scenario::Unknown => "combination of protocol and TLS mode not known to lazyistio",
        }
    }
}

/// One port of a gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    pub port: u64,
    pub name: String,
    pub protocol: String,
    /// TLS mode, empty without TLS.
    pub mode: String,
    pub hosts: Vec<String>,
    pub scenario: Scenario,
}

impl Server {
    /// `:443 HTTPS SIMPLE`.
    pub fn listens(&self) -> String {
        format!(":{} {} {}", self.port, self.protocol, self.mode)
            .trim_end()
            .to_string()
    }
}

/// `spec.servers` of an Istio Gateway.
pub fn servers_of(gateway: &Value) -> Vec<Server> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let servers = gateway["spec"]["servers"].as_array().into_iter().flatten();
    servers
        .map(|s| {
            let protocol = text(&s["port"]["protocol"]);
            // A certificate without a mode means the ordinary TLS.
            let redirect = s["tls"]["httpsRedirect"].as_bool() == Some(true);
            let mode = match &s["tls"] {
                Value::Null => None,
                tls => Some(tls["mode"].as_str().unwrap_or("SIMPLE").to_string()),
            };
            let scenario = Scenario::of(&protocol, mode.as_deref(), redirect);
            // `namespace/host` limits who may bind to it, not what it matches.
            let hosts = s["hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            Server {
                port: s["port"]["number"].as_u64().unwrap_or_default(),
                name: text(&s["port"]["name"]),
                protocol,
                mode: if scenario.reads_http()
                    && !matches!(
                        scenario,
                        Scenario::Https | Scenario::HttpsWithClientCert | Scenario::MeshHttp
                    ) {
                    String::new()
                } else {
                    mode.unwrap_or_default()
                },
                hosts: hosts
                    .map(|h| h.split_once('/').map_or(h, |(_, h)| h).to_string())
                    .collect(),
                scenario,
            }
        })
        .collect()
}

/// Listeners of a Gateway of the Gateway API.
pub fn listeners_of(gateway: &Value) -> Vec<Server> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    // The other way to ask for an east-west port: a gateway of a network.
    let labels = &gateway["metadata"]["labels"];
    let network = labels["topology.istio.io/network"].is_string();
    let cross_port = labels["networking.istio.io/gatewayPort"]
        .as_str()
        .unwrap_or("15443");
    let listeners = gateway["spec"]["listeners"]
        .as_array()
        .into_iter()
        .flatten();
    listeners
        .map(|l| {
            let protocol = text(&l["protocol"]);
            let option = l["tls"]["options"]["gateway.istio.io/tls-terminate-mode"].as_str();
            // Istio's own way of asking for other modes.
            let mode = match (l["tls"]["mode"].as_str(), option) {
                (Some("Passthrough"), _)
                    if l["tls"]["options"]["gateway.istio.io/listener-protocol"].as_str()
                        == Some("auto-passthrough")
                        || (network
                            && l["port"]
                                .as_u64()
                                .is_some_and(|p| p.to_string() == cross_port)) =>
                {
                    Some("AUTO_PASSTHROUGH")
                }
                (Some("Passthrough"), _) => Some("PASSTHROUGH"),
                // The same, with the certificate of the workload.
                (_, Some("ISTIO_SIMPLE")) => Some("SIMPLE"),
                (_, Some(mode)) => Some(mode),
                (Some(_), None) => Some("SIMPLE"),
                (None, None) if l["tls"].is_object() => Some("SIMPLE"),
                (None, None) => None,
            };
            let known = if protocol.ends_with("/HBONE") || protocol == "HBONE" {
                "HBONE"
            } else {
                &protocol
            };
            Server {
                port: l["port"].as_u64().unwrap_or_default(),
                name: text(&l["name"]),
                scenario: Scenario::of(known, mode, false),
                mode: mode.unwrap_or_default().to_string(),
                hosts: vec![l["hostname"].as_str().unwrap_or("*").to_string()],
                protocol: known.to_string(),
            }
        })
        .collect()
}

/// The server a route config of the gateway belongs to: `http.8080`, or
/// `https.<port>.<port name>.<gateway>.<namespace>`.
pub fn server_of<'a>(
    servers: &'a [Server],
    (ns, gateway): &Ref,
    config: &str,
) -> Option<&'a Server> {
    if let Some(rest) = config.strip_prefix("https.") {
        let own = |s: &&Server| rest.starts_with(&format!("{}.{}.{gateway}.{ns}", s.port, s.name));
        return servers.iter().filter(|s| s.scenario.reads_http()).find(own);
    }
    if config.starts_with("http.") {
        // The number is the port of the pod: it need not be the one here.
        return servers
            .iter()
            .find(|s| matches!(s.scenario, Scenario::Http | Scenario::HttpsRedirect));
    }
    None
}

/// A gateway of the cluster, whatever the API it was written in.
#[derive(Debug, Clone, PartialEq)]
pub struct Gateway {
    pub id: Ref,
    /// Class, for the ones of the Gateway API. `None` for `networking.istio.io`.
    pub class: Option<String>,
    pub servers: Vec<Server>,
    /// Pods that serve it, and whether each one is ready.
    pub pods: Result<Vec<(Ref, bool)>, String>,
}

impl Gateway {
    pub fn ready(&self) -> usize {
        self.pods
            .iter()
            .flatten()
            .filter(|(_, ready)| *ready)
            .count()
    }

    /// Who it is for, by its ports.
    pub fn clients(&self) -> &'static str {
        let mesh = self
            .servers
            .iter()
            .filter(|s| s.scenario.is_for_mesh())
            .count();
        match mesh {
            _ if self.servers.is_empty() => "nobody",
            0 => "outside",
            n if n == self.servers.len() => "mesh",
            _ => "outside + mesh",
        }
    }

    /// Whether its Envoy has something to list: routes or server names.
    pub fn has_routes(&self) -> bool {
        self.servers
            .iter()
            .any(|s| s.scenario.reads_http() || s.scenario == Scenario::Sni)
    }

    /// What is wrong with it, at first sight.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        match &self.pods {
            Err(e) => out.push(format!("unable to tell its pods: {e}")),
            Ok(pods) if pods.is_empty() => {
                out.push("no pod serves it: check its selector".to_string())
            }
            Ok(_) if self.ready() == 0 => out.push("none of its pods is ready".to_string()),
            Ok(_) => {}
        }
        if self.servers.is_empty() {
            out.push("it does not listen on any port".to_string());
        }
        for s in self
            .servers
            .iter()
            .filter(|s| s.scenario == Scenario::Unknown)
        {
            out.push(format!("{}: {}", s.listens(), s.scenario.about()));
        }
        out
    }
}

/// The routes of a gateway among the ones its pods have, which may serve
/// others too.
pub fn own_routes(
    rows: Vec<super::envoy::RouteRow>,
    gateway: &Gateway,
) -> Vec<super::envoy::RouteRow> {
    let mut rows = rows;
    // The Gateway API ones are renamed by Istio: nothing to compare.
    if gateway.class.is_none() {
        rows.retain(|r| {
            r.config == super::inbound::TLS_ROUTE
                || server_of(&gateway.servers, &gateway.id, &r.config).is_some()
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    #[rstest]
    #[case("HTTP", json!(null), Scenario::Http)]
    #[case("HTTP", json!({"httpsRedirect": true}), Scenario::HttpsRedirect)]
    #[case("GRPC", json!(null), Scenario::Http)]
    #[case("HTTPS", json!({"credentialName": "c"}), Scenario::Https)]
    #[case("HTTPS", json!({"mode": "SIMPLE"}), Scenario::Https)]
    #[case("HTTPS", json!({"mode": "MUTUAL"}), Scenario::HttpsWithClientCert)]
    #[case("HTTPS", json!({"mode": "ISTIO_MUTUAL"}), Scenario::MeshHttp)]
    #[case("HTTPS", json!({"mode": "PASSTHROUGH"}), Scenario::Sni)]
    #[case("TLS", json!({"mode": "PASSTHROUGH"}), Scenario::Sni)]
    #[case("TLS", json!({"mode": "AUTO_PASSTHROUGH"}), Scenario::EastWest)]
    #[case("TLS", json!({"mode": "ISTIO_MUTUAL"}), Scenario::MeshTcp)]
    #[case("TLS", json!({"mode": "SIMPLE"}), Scenario::TcpOverTls)]
    #[case("TCP", json!(null), Scenario::Tcp)]
    #[case("UDP", json!(null), Scenario::Unknown)]
    fn scenarios_of_istio_gateways(
        #[case] protocol: &str,
        #[case] tls: Value,
        #[case] expected: Scenario,
    ) {
        let gateway = json!({"spec": {"servers": [
            {"port": {"number": 1, "name": "p", "protocol": protocol}, "tls": tls, "hosts": ["ns/*.local"]}]}});
        let servers = servers_of(&gateway);
        assert_eq!(
            (servers[0].scenario, servers[0].hosts[0].as_str()),
            (expected, "*.local")
        );
    }

    #[rstest]
    #[case(json!({"protocol": "HTTP"}), Scenario::Http)]
    #[case(json!({"protocol": "HTTPS", "tls": {"certificateRefs": []}}), Scenario::Https)]
    #[case(json!({"protocol": "TLS", "tls": {"mode": "Passthrough"}}), Scenario::Sni)]
    #[case(json!({"protocol": "TLS", "tls": {"mode": "Passthrough",
        "options": {"gateway.istio.io/listener-protocol": "auto-passthrough"}}}), Scenario::EastWest)]
    #[case(json!({"protocol": "HTTPS", "tls": {"mode": "Terminate",
        "options": {"gateway.istio.io/tls-terminate-mode": "ISTIO_MUTUAL"}}}), Scenario::MeshHttp)]
    #[case(json!({"protocol": "HBONE"}), Scenario::Hbone)]
    fn scenarios_of_the_gateway_api(#[case] listener: Value, #[case] expected: Scenario) {
        assert_eq!(
            listeners_of(&json!({"spec": {"listeners": [listener]}}))[0].scenario,
            expected
        );
    }

    #[test]
    fn a_gateway_of_a_network_is_east_west() {
        let gateway = json!({"metadata": {"labels": {"topology.istio.io/network": "n1"}}, "spec": {"listeners": [
            {"port": 15443, "protocol": "TLS", "tls": {"mode": "Passthrough"}},
            {"port": 443, "protocol": "TLS", "tls": {"mode": "Passthrough"}}]}});
        let found: Vec<Scenario> = listeners_of(&gateway).iter().map(|s| s.scenario).collect();
        assert_eq!(found, [Scenario::EastWest, Scenario::Sni]);
    }

    #[test]
    fn the_server_behind_a_route_config() {
        let servers = servers_of(&json!({"spec": {"servers": [
            {"port": {"number": 80, "name": "web", "protocol": "HTTP"}},
            {"port": {"number": 443, "name": "public", "protocol": "HTTPS"}, "tls": {"mode": "SIMPLE"}},
            {"port": {"number": 443, "name": "mesh", "protocol": "HTTPS"}, "tls": {"mode": "ISTIO_MUTUAL"}}]}}));
        let id = ("edge".to_string(), "main".to_string());
        let scenario = |config: &str| server_of(&servers, &id, config).map(|s| s.scenario);
        assert_eq!(scenario("http.8080"), Some(Scenario::Http));
        assert_eq!(
            scenario("https.443.mesh.main.edge"),
            Some(Scenario::MeshHttp)
        );
        assert_eq!(
            scenario("https.443.public.main.edge"),
            Some(Scenario::Https)
        );
        // Another Gateway on the same pods.
        assert_eq!(scenario("https.443.public.other.edge"), None);
    }
}
