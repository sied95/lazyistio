//! Starts the background tasks, and decides when something has to be asked
//! again.

use super::events::AppEvent;
use super::loaded::Ticket;
use super::{ACCESS_TAB, App, ClusterState, LOGS_TAB, MTLS_TAB};
use crate::commands::Outcome;
use crate::k8s;
use crate::mesh::diagnose;
use crate::mesh::envoy::EnvoyView;
use crate::mesh::inbound::Ref;
use anyhow::Result;
use ratatui::widgets::ListState;
use std::future::Future;
use std::time::{Duration, Instant};
use tokio::task::AbortHandle;

/// How long a namespace must stay selected before it is loaded.
pub(super) const SETTLE: Duration = Duration::from_millis(200);

impl App {
    /// Run a fetch in the background, recording it in the command log. `text`
    /// is the command and `executed` whether it is a real process (false: an
    /// equivalent of what goes through the Kubernetes API). `partial` tells
    /// what is missing from a successful answer, if anything.
    pub(super) fn spawn_logged<T: Send + 'static>(
        &mut self,
        (text, executed): (String, bool),
        fetch: impl Future<Output = Result<T>> + Send + 'static,
        partial: impl FnOnce(&T) -> Option<String> + Send + 'static,
        event: impl FnOnce(Result<T>) -> AppEvent + Send + 'static,
    ) -> (u64, AbortHandle) {
        let id = self.commands.start(text, executed);
        let tx = self.tx.clone();
        let task = tokio::spawn(async move {
            let started = Instant::now();
            let result = fetch.await;
            let elapsed = started.elapsed();
            let outcome = match &result {
                Err(e) => Outcome::Failed(elapsed, format!("{e:#}")),
                Ok(value) => match partial(value) {
                    Some(missing) => Outcome::Partial(elapsed, missing),
                    None => Outcome::Done(elapsed),
                },
            };
            let _ = tx.send(AppEvent::Command { id, outcome });
            let _ = tx.send(event(result));
        });
        (id, task.abort_handle())
    }

    /// Detect the conventions of the mesh before the first fetch.
    pub fn spawn_discover(&mut self) {
        self.discover_status = "detecting mesh configuration...".to_string();
        self.discover_gen += 1;
        let generation = self.discover_gen;
        let client = self.client.clone();
        let custom = self.custom.clone();
        let command = format!(
            "kubectl get deploy -A -l app=istiod; kubectl get ns --show-labels; kubectl get cm -n {} istio -o yaml",
            self.profile.istiod_namespace
        );
        self.spawn_logged(
            (command, false),
            async move { k8s::discover(client, &custom).await },
            |(detected, _)| {
                let mut errors: Vec<&str> = detected
                    .values()
                    .filter(|f| f.failed)
                    .filter_map(|f| f.note.as_deref())
                    .collect();
                errors.dedup();
                (!errors.is_empty()).then(|| errors.join("; "))
            },
            move |result| AppEvent::Discovered { generation, result },
        );
    }

    /// Fetch cluster and namespace data. `known` are the namespaces, when they
    /// were just listed.
    pub fn spawn_fetch(&mut self, known: Option<Vec<k8s::NamespaceLabels>>) {
        self.fetch_gen += 1;
        let generation = self.fetch_gen;
        if !matches!(self.cluster, ClusterState::Idle) {
            self.cluster = ClusterState::Loading;
        }
        self.discover_status = "loading istiod and namespaces...".to_string();
        let client = self.client.clone();
        let context = self.context_name();
        let profile = self.profile.clone();
        let mut command = format!(
            "kubectl get deploy {} -n {}",
            profile.istiod_name, profile.istiod_namespace
        );
        if known.is_none() {
            command = format!("kubectl get namespaces; {command}");
        }
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch(client, context, &profile, known).await },
            |(cluster, _)| cluster.istiod.error.clone(),
            move |result| AppEvent::Data { generation, result },
        );
    }

    /// Read again everything the detail view shows. Clearing the guards makes
    /// the lazy fetches run on the next frame.
    pub fn refresh_detail(&mut self) {
        self.resources_ns = None;
        self.sync.expire();
        self.sync_from_istioctl = false;
        // What it said may no longer hold. It is slow: only if it was asked for.
        self.analysis.due = self.analyze.expire();
        self.logs.clear();
        self.authz.clear();
        self.peer_auth.clear();
        self.inbound.expire();
        self.ambient.expire();
        self.ztunnel.expire();
        self.waypoint.expire();
        if self.istiod.open {
            self.spawn_istiod_fetch();
        }
        self.spawn_diagnosis();
        if self.selected_workload.is_some() {
            // The current config stays on screen until the new one lands.
            self.envoy_err = None;
            self.spawn_config_dump_fetch();
        }
    }

    /// Watch the pods of `ns` until the scope changes.
    pub(super) fn spawn_pod_watcher(&mut self, ns: String) {
        self.watch_id = self
            .commands
            .start(format!("kubectl get pods -n {ns} --watch"), false);
        let (tx, watched) = (self.tx.clone(), ns.clone());
        let send = move |result| {
            let _ = tx.send(AppEvent::Workloads {
                ns: watched.clone(),
                result,
            });
        };
        let task = tokio::spawn(k8s::watch_pods(self.client.clone(), ns, send));
        self.scope_tasks.push((self.watch_id, task.abort_handle()));
    }

    /// Follow the selected namespace: show what is known about it at once, and
    /// load it when the selection settles. Returns whether anything changed on
    /// screen.
    pub fn sync_namespace(&mut self, now: Instant) -> bool {
        let Some(ns) = self.selected_namespace().map(String::from) else {
            return false;
        };
        let mut changed = false;
        if self.selected_since.as_ref().map(|(n, _)| n) != Some(&ns) {
            self.selected_since = Some((ns.clone(), now));
            self.workloads = self.visited.get(&ns).cloned().unwrap_or_default();
            // Back before the scope moved on: its watch is still the live one.
            self.workloads_loaded =
                self.scope.as_ref() == Some(&ns) && self.visited.contains_key(&ns);
            changed = true;
        }
        let since = self
            .selected_since
            .as_ref()
            .map_or(now, |(_, since)| *since);
        // The very first namespace has nothing to wait for.
        let settled = self.scope.is_none() || now.duration_since(since) >= SETTLE;
        if settled && self.scope.as_ref() != Some(&ns) {
            for (id, task) in self.scope_tasks.drain(..) {
                task.abort();
                self.commands.cancel(id);
            }
            // Results of the cancelled work will not come: ask again if the
            // user returns.
            self.resources_ns = None;
            self.sync.expire();
            self.analyze.clear();
            self.analysis.cursor = 0;
            self.analysis.due = false;
            self.err = None;
            self.scope = Some(ns.clone());
            self.spawn_pod_watcher(ns);
            changed = true;
        }
        changed
    }

    /// The namespace to fetch data for, once the selection settled.
    pub(super) fn settled_namespace(&self) -> Option<String> {
        let ns = self.selected_namespace()?;
        (self.scope.as_deref() == Some(ns)).then(|| ns.to_string())
    }

    pub fn spawn_resources_fetch(&mut self) {
        let Some(ns) = self.settled_namespace() else {
            return;
        };
        if self.resources_ns.as_deref() == Some(ns.as_str()) {
            return;
        }
        // Another namespace: what is listed does not belong to it. A refresh
        // of the same one keeps the list until the new one lands.
        if self.resources.first().is_some_and(|r| r.namespace != ns) {
            self.resources.clear();
            self.resources_list = ListState::default();
            self.resources_err = None;
        }
        self.resources_loaded = false;
        self.resources_ns = Some(ns.clone());
        self.resources_gen += 1;
        let generation = self.resources_gen;
        let client = self.client.clone();
        let command = format!(
            "kubectl get httproutes,grpcroutes,vs,dr,gw,gateways.gateway.networking.k8s.io,se,ap,\
             pa,ra,sidecars,telemetries,wasmplugins,envoyfilters -n {ns} -o yaml"
        );
        let task = self.spawn_logged(
            (command, false),
            async move { k8s::fetch_istio_resources(client, &ns).await },
            |(_, skipped)| {
                let reasons: Vec<String> = skipped
                    .iter()
                    .map(|s| format!("{}: {}", s.kind, s.error))
                    .collect();
                (!reasons.is_empty()).then(|| format!("unable to read: {}", reasons.join("; ")))
            },
            move |result| AppEvent::Resources { generation, result },
        );
        self.scope_tasks.push(task);
    }

    pub(super) fn spawn_diagnosis(&mut self) {
        let (Some(request), Some(w)) = (&mut self.request, &self.selected_workload) else {
            return;
        };
        let Some(entry) = request.entry.clone() else {
            return;
        };
        self.request_id += 1;
        let id = self.request_id;
        request.id = id;
        request.diagnosis = None;

        let (namespace, pod) = (w.namespace.clone(), w.name.clone());
        let home = namespace.clone();
        let root = self.profile.root_namespace.clone();
        let client = self.client.clone();
        if diagnose::is_inbound(&entry) {
            // Everything needed is in the line itself.
            let diagnosis = diagnose::diagnose(&entry, &Default::default(), &home);
            request.diagnosis = Some(diagnosis);
            return;
        }
        let admin_port = self.profile.envoy_admin_port;
        let mut command = self.proxy_config_command("all", &namespace, &pod);
        if let Some((ns, _)) = diagnose::kubernetes_service(&entry.cluster) {
            command += &format!("; kubectl get svc,pods,vs,dr -n {ns}");
        }
        if diagnose::needs_upstream_log(&entry) {
            command += "; kubectl logs <destination pod> -c istio-proxy --tail=2000";
        }
        let line = entry.clone();
        self.spawn_logged(
            (command, false),
            async move {
                Ok(k8s::gather_evidence(client, namespace, pod, line, root, admin_port).await)
            },
            |ev| {
                let errors = ev.errors();
                (!errors.is_empty()).then(|| errors.join("; "))
            },
            move |ev| AppEvent::Diagnosed {
                id,
                diagnosis: diagnose::diagnose(&entry, &ev.unwrap_or_default(), &home),
            },
        );
    }

    pub(super) fn refresh(&mut self) {
        self.spawn_fetch(None);
        self.refresh_detail();
    }

    /// The command that reads the same from a proxy.
    pub(super) fn proxy_config_command(&self, what: &str, namespace: &str, pod: &str) -> String {
        let port = match self.profile.envoy_admin_port {
            15000 => String::new(),
            port => format!(" --proxy-admin-port {port}"),
        };
        format!("istioctl proxy-config {what} {pod}.{namespace} -o json{port}")
    }

    pub(super) fn spawn_config_dump_fetch(&mut self) {
        let Some(w) = &self.selected_workload else {
            return;
        };
        if self.is_ambient(w) {
            self.envoy_err = Some("no Envoy: this pod is in ambient mode".to_string());
            return;
        }
        let client = self.client.clone();
        let namespace = w.namespace.clone();
        let pod = w.name.clone();
        let port = self.profile.envoy_admin_port;
        let command = self.proxy_config_command("all", &namespace, &pod);
        let name = pod.clone();
        self.spawn_logged(
            (command, false),
            async move {
                let dump = k8s::fetch_config_dump(client, &namespace, &pod, port).await?;
                Ok(EnvoyView::new(&dump))
            },
            |_| None,
            move |result| AppEvent::ConfigDump { pod: name, result },
        );
    }

    pub(super) fn spawn_analyze_fetch(&mut self) {
        let Some(ns) = self.settled_namespace() else {
            return;
        };
        let Some(ticket) = self.analyze.start(&ns) else {
            return;
        };
        self.analysis.due = false;
        if !self.istioctl {
            let missing = anyhow::anyhow!(k8s::NO_ISTIOCTL);
            self.analyze.receive(ticket, Err(missing));
            return;
        }
        let args = k8s::analyze_args(
            &ns,
            self.kube_context.as_deref(),
            &self.profile.istiod_namespace,
        );
        let task = self.spawn_logged(
            (format!("istioctl {}", args.join(" ")), true),
            async move { k8s::fetch_analyze(&args).await },
            |_| None,
            move |result| AppEvent::Analyze(ticket, result),
        );
        self.scope_tasks.push(task);
    }

    pub(super) fn spawn_logs_fetch(&mut self) {
        let Some(w) = &self.selected_workload else {
            return;
        };
        let key = format!("{}/{}", w.namespace, w.name);
        let ambient = self.is_ambient(w);
        let Some(ticket) = self.logs.start(&key) else {
            return;
        };
        if ambient {
            let (client, w) = (self.client.clone(), w.clone());
            let near = self.profile.istiod_namespace.clone();
            let lines = self.profile.log_lines;
            let command = format!(
                "kubectl logs -n {near} <ztunnel of {}> --tail={} | grep {}",
                w.enrolment.node,
                k8s::shared_tail(lines),
                w.name
            );
            self.spawn_logged(
                (command, false),
                async move { k8s::fetch_ztunnel_logs(client, w, near, lines).await },
                |_| None,
                move |result| AppEvent::Logs(ticket, result),
            );
            return;
        }
        let client = self.client.clone();
        let namespace = w.namespace.clone();
        let pod = w.name.clone();
        let tail = self.profile.log_lines;
        let command = format!("kubectl logs {pod} -n {namespace} -c istio-proxy --tail={tail}");
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_recent_logs(client, &namespace, &pod, tail).await },
            |_| None,
            move |result| AppEvent::Logs(ticket, result),
        );
    }

    pub(super) fn spawn_inbound_fetch(&mut self) {
        let Some(w) = self.selected_workload.clone() else {
            return;
        };
        let key = format!("{}/{}", w.namespace, w.name);
        let Some(ticket) = self.inbound.start(&key) else {
            return;
        };
        let client = self.client.clone();
        let places = self.profile.route_namespaces(&w.namespace);
        let port = self.profile.envoy_admin_port;
        let ambient = self.is_ambient(&w).then(|| {
            let p = &self.profile;
            (p.istiod_namespace.clone(), p.root_namespace.clone())
        });
        let command = format!(
            "istioctl experimental describe pod {}.{}",
            w.name, w.namespace
        );
        self.spawn_logged(
            (command, false),
            async move { Ok(k8s::fetch_inbound(client, w, places, port, ambient).await) },
            |found| (!found.problems.is_empty()).then(|| found.problems.join("; ")),
            move |result| AppEvent::Inbound(ticket, result),
        );
    }

    pub(super) fn spawn_authz_fetch(&mut self) {
        let Some(ns) = self.selected_workload.as_ref().map(|w| w.namespace.clone()) else {
            return;
        };
        let Some(ticket) = self.authz.start(&ns) else {
            return;
        };
        let client = self.client.clone();
        let root = self.profile.root_namespace.clone();
        let mut command = format!("kubectl get ap -n {ns} -o yaml");
        if ns != root {
            command += &format!("; kubectl get ap -n {root} -o yaml");
        }
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_authorization_policies(client, &ns, &root).await },
            |(_, missing)| missing.clone(),
            move |result| AppEvent::Authz(ticket, result),
        );
    }

    pub(super) fn spawn_ambient_fetch(&mut self) {
        let Some(w) = self.selected_workload.clone() else {
            return;
        };
        if !self.has_ways(&w) {
            return;
        }
        let key = format!("{}/{}", w.namespace, w.name);
        let Some(ticket) = self.ambient.start(&key) else {
            return;
        };
        let client = self.client.clone();
        let istiod = self.profile.istiod_namespace.clone();
        let root = self.profile.root_namespace.clone();
        if w.is_waypoint() {
            let port = self.profile.envoy_admin_port;
            let command = format!(
                "istioctl waypoint status {} -n {ns}; istioctl proxy-config clusters {}.{ns}; \
                 kubectl get ap,se -A -o yaml",
                w.gateway_name().unwrap_or("waypoint"),
                w.name,
                ns = w.namespace
            );
            self.spawn_logged(
                (command, false),
                async move { Ok(k8s::gather_waypoint(client, w, port, root).await) },
                |ev| (!ev.missing.is_empty()).then(|| ev.missing.join("; ")),
                move |result| AppEvent::Ambient(ticket, result),
            );
            return;
        }
        let command = format!(
            "kubectl get ns {ns} --show-labels; kubectl get svc,gtw -n {ns} -o yaml; \
             kubectl get gatewayclass --show-labels; kubectl get pods -A -l app=ztunnel -o wide",
            ns = w.namespace
        );
        self.spawn_logged(
            (command, false),
            async move { Ok(k8s::gather_ambient(client, w, istiod, root).await) },
            |ev| (!ev.missing.is_empty()).then(|| ev.missing.join("; ")),
            move |result| AppEvent::Ambient(ticket, result),
        );
    }

    pub(super) fn spawn_ztunnel_fetch(&mut self) {
        let Some(w) = self.selected_workload.clone() else {
            return;
        };
        if !self.is_ambient(&w) {
            return;
        }
        let key = format!("{}/{}", w.namespace, w.name);
        let Some(ticket) = self.ztunnel.start(&key) else {
            return;
        };
        let client = self.client.clone();
        let near = self.profile.istiod_namespace.clone();
        let command = format!(
            "istioctl ztunnel-config all --node {} -o json",
            w.enrolment.node
        );
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_ztunnel(client, w, near).await },
            |_| None,
            move |result| AppEvent::Ztunnel(ticket, result),
        );
    }

    fn spawn_waypoint_fetch(&mut self, id: Ref) {
        let Some(ticket) = self.waypoint.start(&format!("{}/{}", id.0, id.1)) else {
            return;
        };
        let client = self.client.clone();
        let port = self.profile.envoy_admin_port;
        let command = format!(
            "istioctl proxy-config all deploy/{} -n {} -o json",
            id.1, id.0
        );
        self.spawn_logged(
            (command, false),
            async move { k8s::fetch_waypoint(client, id, port).await },
            |_| None,
            move |result| AppEvent::Waypoint(ticket, result),
        );
    }

    pub(super) fn spawn_peer_auth_fetch(&mut self) {
        let ns = self.selected_workload.as_ref().map(|w| w.namespace.clone());
        let Some(ns) = ns else {
            return;
        };
        let Some(ticket) = self.peer_auth.start(&ns) else {
            return;
        };
        let client = self.client.clone();
        let root = self.profile.root_namespace.clone();
        let mut command = format!("kubectl get pa -n {ns} -o yaml");
        if ns != root {
            command += &format!("; kubectl get pa -n {root} -o yaml");
        }
        self.spawn_logged(
            (command, false),
            async move { Ok(k8s::fetch_peer_authentications(client, &ns, &root).await) },
            |(_, missing)| missing.clone(),
            move |result| AppEvent::PeerAuth(ticket, result),
        );
    }

    pub(super) fn spawn_sync_fetch(&mut self) {
        let Some(ns) = self.settled_namespace() else {
            return;
        };
        let Some(ticket) = self.sync.start(&ns) else {
            return;
        };
        if self.sync_from_istioctl {
            self.spawn_istioctl_sync_fetch(ticket);
            return;
        }
        let client = self.client.clone();
        let istiod = self.profile.istiod_namespace.clone();
        let port = self.profile.istiod_metrics_port;
        let task = self.spawn_logged(
            (format!("istioctl proxy-status -n {ns} -v 1"), false),
            async move { k8s::fetch_sync(client, &istiod, port, &ns).await },
            |(_, silent)| (!silent.is_empty()).then(|| silent.join("; ")),
            move |result| AppEvent::Sync(ticket, result),
        );
        self.scope_tasks.push(task);
    }

    /// For an istiod that cannot be asked, such as one outside the cluster.
    /// Slower: `istioctl` asks one replica at a time about the whole mesh.
    pub(super) fn spawn_istioctl_sync_fetch(&mut self, ticket: Ticket) {
        let Some(ns) = self.sync.of().map(String::from) else {
            return;
        };
        let args = k8s::proxy_status_args(
            &ns,
            self.kube_context.as_deref(),
            &self.profile.istiod_namespace,
        );
        let task = self.spawn_logged(
            (format!("istioctl {}", args.join(" ")), true),
            async move { k8s::fetch_proxy_status(&args).await },
            |_| None,
            move |result| AppEvent::ProxyStatus(ticket, result),
        );
        self.scope_tasks.push(task);
    }

    /// Start the fetches for what is on screen. Each is a no-op when it is
    /// already there or on its way.
    pub fn fetch_what_shows(&mut self) {
        self.spawn_resources_fetch();

        self.spawn_sync_fetch();

        // Slow, and it reads the whole namespace: only when asked for.
        self.check_migration();
        if (self.analysis.open && !self.analysis.migration) || self.analysis.due {
            self.spawn_analyze_fetch();
        }

        if self.detail_tab == LOGS_TAB {
            self.spawn_logs_fetch();
        }

        // What comes in is read from other pods: only when asked for.
        if self.showing_inbound() || self.simulating_gateway() {
            self.spawn_inbound_fetch();
        }

        let tab = !matches!(self.detail_tab, LOGS_TAB | ACCESS_TAB) && !self.showing_inbound();
        if tab || self.simulating_ambient() {
            self.spawn_ztunnel_fetch();
        }
        if let Some(id) = self.waypoint_on_the_way() {
            self.spawn_waypoint_fetch(id);
        }

        if self.detail_tab == ACCESS_TAB {
            self.spawn_authz_fetch();
            self.spawn_peer_auth_fetch();
            self.spawn_ambient_fetch();
        }

        if self.detail_tab == MTLS_TAB {
            self.spawn_peer_auth_fetch();
        }
    }
}
