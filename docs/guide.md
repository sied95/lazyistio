# Guide

Everything lazyistio shows and how it gets there. For an overview, see the
[README](../README.md). Inside the app, `?` explains the current screen.

- [Keys](#keys) · [Going places with `:`](#going-places-with-) · [Copying](#copying-with-y)
- [Panels](#panels) · [Tabs of a workload](#detail-view-press-enter-on-a-workload)
- [Simulation](#simulation-s-on-routes-or-simulate) · [Diagnosis of a request](#request-view-press-enter-on-a-log-line)
- [Gateways](#gateways-gws) · [istiod](#istiod-istiod-or-enter-on-the-cluster-panel) · [Where a service runs](#where-a-service-runs-where-reviews-or-w-on-a-route)
- [Codes of Envoy](#what-a-code-means-explain-uh-or-x) · [Analyze](#problems-in-the-configuration-analyze) · [Settings](#settings-config)

## Keys

| Key                 | Action                                  |
| ------------------- | --------------------------------------- |
| `q`                 | quit                                    |
| `Esc`               | close what is open, clear filters, quit |
| `e`                 | Routes: switch between Outbound and Inbound |
| `r`                 | refresh (re-fetch resources)            |
| `Tab` / `→`         | next panel                              |
| `Shift+Tab` / `←`   | previous panel                          |
| `↑` / `↓`           | move / scroll                           |
| `PgUp` / `PgDn`     | move / scroll 15 rows                   |
| `Enter`             | open workload, resource, log line, istiod (Cluster) |
| `1`–`7`             | switch detail tab                       |
| `:`                 | go to… (see below)                      |
| `/`                 | filter the focused list, routes, logs or xDS |
| `s`                 | simulate a request (Routes)             |
| `w`                 | where the service runs (Routes, simulation) |
| `?`                 | help: what this screen shows, its keys and symbols |
| `x`                 | explain the code in sight (`UH`, `NR`…) |
| `y`                 | copy what is in focus (see below)       |
| `t` / `T`           | next / previous kind (Resources, xDS)   |

### Copying with `y`

Copies the selected item of the focused panel as plain text: context,
namespace or pod name, the YAML of a resource, a command from the log. In the
detail view: the YAML, the diagnosis (with its log line), the log line, the
path of the selected route, the status of a pushed resource, or the content of the tab.

Uses `pbcopy` on macOS, `wl-copy` (package `wl-clipboard`) on Wayland, and `xclip`
or `xsel` on X11. Over SSH, or without any of them, the text goes to the terminal
(OSC 52), which must allow clipboard access.

### Going places with `:`

| Command                     | Goes to                                       |
| --------------------------- | --------------------------------------------- |
| `:ns payments`, `:payments` | a namespace (`:ns` alone: the panel)          |
| `:vs` `:dr` `:gw` `:se` `:ap` `:pa` `:sc` `:ef` | only that kind in Resources |
| `:vs reviews`               | opens that resource                           |
| `:vs payments`              | that kind in another namespace                |
| `:all`                    | every kind again                              |
| `:pods`, `:pods reviews-…`  | the workloads, or one of them                 |
| `:simulate`                 | where a request would go                      |
| `:inbound` `:outbound` | how traffic reaches the pod, where it can call |
| `:routes` `:clusters` `:endpoints` `:logs` `:access` `:mtls` `:xds` | a tab of the open workload |
| `:gws`                      | gateways of the cluster and what they route   |
| `:where reviews`            | clusters where a service runs                 |
| `:explain UH`               | what a code of the Envoy log means            |
| `:analyze`                  | what `istioctl analyze` finds in the namespace |
| `:migrate`                  | what the namespace has to change to go to ambient mode |
| `:istiod`                   | health of the control plane, and of ztunnel on each node |
| `:config`                   | settings for the current cluster              |
| `:commands` `:refresh` `:q` | command log, refresh, quit                  |

`Tab` completes, `↑`/`↓` pick a suggestion, and `Enter` on a partial name goes
to the best match. An empty `:` lists everything.

## Panels

- **Cluster** — kube context, istiod presence/version/readiness
  (`ready/desired`), plus any fetch or watch errors.
- **Namespaces** — dataplane mode per namespace: `ambient`
  (`istio.io/dataplane-mode=ambient`) supersedes sidecar injection
  (`rev` > `enabled` > `disabled`); injected namespaces first.
- **Workloads** — live pods in the selected namespace (watch-driven, no
  polling; only that namespace is watched, so cluster size does not matter)
  with their xDS sync state (`SYNCED`/`REJECTED`/`STALE`/`NOT SENT`). Pods
  missing a sidecar in an injected namespace show `NO SIDECAR` in red
  (ambient namespaces are exempt). Ambient is told pod by pod, from the
  annotation istio-cni leaves once traffic goes through ztunnel: `ambient`,
  `ambient pending`, or `NOT ENROLLED` in red when the labels ask for it and it
  did not happen. One without a network yet is `starting`. Pods on the
  network of the node cannot be enrolled, and show `host network`.
- **Istio resources** — Istio CRDs in the namespace with one-line summaries,
  routing first (HTTPRoute, GRPCRoute, VirtualService, DestinationRule, the
  Gateways of Istio and of the Gateway API, ServiceEntry, AuthorizationPolicy,
  PeerAuthentication, RequestAuthentication, Sidecar, Telemetry, WasmPlugin,
  EnvoyFilter). The first
  row counts each kind; `t` shows one at a time.

- **Command log** — what the app asked the cluster, how long it took and
  what failed. `$` marks an `istioctl` process that really ran; `≈` marks the
  command equivalent to a direct Kubernetes API call, ready to run by hand.
  With the panel focused, the selected entry shows the whole command and the
  error. Hidden on terminals shorter than 31 rows unless focused.

The focused panel grows when its list does not fit.

## Detail view (press `Enter` on a workload)

- `1` **Routes** — two sides, switched with `e`:
  - **Outbound** — where this pod can call: every route its sidecar uses to send
    requests out, flagging destinations without healthy endpoints. Below the
    table, the path of a request through the selected route: the listener and route
    inside its own sidecar, then where it
    leaves the pod, the destinations with their health, and who receives it there
    (a sidecar, the app, a gateway or an external host). A route to a
    cluster the sidecar does not have is flagged (`503 NC`) with the reason: no
    such subset, unknown service, or a port the Service does not have. The last
    one is not an alert: Istio repeats every VirtualService on port 80. `↑`/`↓` pick the route and `/` filters. A catch-all
    repeated on several ports is one row (`allow_any ×3`). Read from the Envoy
    config, so it shows what is in effect. Outlier ejections are not part of
    `/config_dump` and are not shown.
  - **Inbound** — how traffic reaches this pod, which its own sidecar does not
    know: Services that select it → VirtualServices → Gateway → the HTTP routes
    in the Envoy of one ready gateway pod. `◀ this pod` marks the destinations
    it serves. Same table, path box, cursor and filter as Outbound. Health comes
    from what the pod's sidecar knows about the same clusters. Loaded only when
    opened. VirtualServices are looked for in the
    pod's namespace, the root one and the `gatewayNamespaces` of `:config`; Gateway API routes are not covered.
- `2` **Clusters** — Envoy clusters, type and load-balancing policy.
- `3` **Endpoints** — EDS endpoints with health status.
- `4` **Logs** — recent `istio-proxy` log, one row per request, plus the
  meaning of the response flags that showed up. `Enter` on a line opens the
  request view below.
- `5` **Access** — who can call this pod: one row for each caller that its
  AuthorizationPolicies name (workload, namespace, IP, JWT), with the requests
  they may make. DENY rules first, then CUSTOM, ALLOW, and what happens to
  everyone else. An ALLOW that a DENY cancels, or that asks for an identity
  while mTLS is off, is marked. It starts from the policies, not from the pods,
  so callers of other namespaces and clusters are there. `Enter` opens the
  policy. Assumes a single trust domain. For pods in ambient mode, see
  [below](#access-in-ambient-mode).
- `6` **mTLS** — the certificates the proxy really has (SPIFFE identity,
  validity, issuer, root CAs, gateway secrets), what the workload accepts
  (PeerAuthentication in effect, and which one sets it), and which outbound
  destinations do not use mTLS. Certificates come from the Envoy config, where
  private keys are redacted. Issuers are matched by name; signatures are not
  verified.
- `7` **xDS** — the configuration istiod pushed to this proxy: every dynamic
  listener, route, cluster, endpoint set, secret and extension, with when it was
  applied and the push that last changed it. Rejected updates come first, with
  the reason Envoy gave, then what is still warming, then the most recent, which
  answers "did my change reach this pod?". `t` shows one type, `/` filters by
  name, and `Enter` opens the YAML Envoy holds. Nothing is asked of the cluster
  beyond the Envoy config the other tabs already use; resources from the
  bootstrap are not listed.

## Access in ambient mode

A pod in ambient mode can be called in more than one way, and each has another
enforcer, so Access has a section for each:

- **Through a waypoint**, one for each Service of the pod that has one, and one
  for the IP of the pod if the waypoint takes that traffic. It enforces the
  policies attached to it with `targetRefs` (its Gateway, the Service, or the
  `istio-waypoint` GatewayClass from the root namespace), HTTP included.
- **Straight to the pod**, by the ztunnel of its node. It enforces the policies
  without `targetRefs`, and reads no HTTP. Istio drops an ALLOW rule with
  anything of HTTP in it, so what it lists is refused. A DENY rule keeps the
  rest, so it can refuse more than it says.

A DENY rule left with nothing depends on the version of ztunnel, which is read
from its image: it refuses everything from 1.31.6 in 1.31, from 1.32.2 in 1.32,
and from 1.33 on; before, it has no effect. When the version cannot be read, the
rule is marked `?`.

`source.trustDomain` gets to ztunnel from Istio 1.30.9, 1.31.5 and 1.32.1 on: istiod
turns it into principals. Before, istiod treats it as HTTP. Here it is the version of
istiod that counts. A wildcard other than `*` or one at the end is not sent either.
The same goes for `trustDomains` and `notTrustDomains` of a source, but there an old
istiod leaves out only the field, and sends the rest: **an ALLOW for a namespace of
one trust domain lets in that namespace of any other**. The box says when a rule lets
in more than it says. Next to `principals`, `trustDomains` works only when these are
whole names, one of them in one of the trust domains.

Rules that ztunnel does not apply are marked `○`, and the box says why. Policies
without any effect are listed on top: `CUSTOM` and `AUDIT` for ztunnel, dry runs,
and the ones attached to something without a waypoint. It also warns when:

- ztunnel refuses the waypoint, which calls the pod with an identity of its own.
  Nothing gets through it then.
- the waypoint can be bypassed, because ztunnel lets in others too.
- a waypoint is asked for and not in use: it does not exist, has no address, or
  does not admit the namespace.

## Other tabs in ambient mode

A pod in ambient mode has no Envoy, so these tabs show what the ztunnel of its
node knows: the services, their waypoints and endpoints, the policies it received,
the certificate of the pod, and the connections in its log. In the simulation,
**Path** shows each hop, ztunnel → waypoint → ztunnel → pod, and where the
request stops. A pod of a waypoint is an Envoy, and its tabs are those of one.

## istiod (`:istiod`, or `Enter` on the Cluster panel)

Health of the control plane, from the metrics each istiod pod exposes on port
15014. Read when the view opens and on `r`, never in the background; from the
second reading on, it shows what happened in between, so old errors are not
mistaken for current ones.

- Replicas: connected proxies, uptime, restarts, memory, version. Warns when the
  proxies are concentrated in one replica.
- Delivery: `push p99`, the time in which 99% of the pushes got from a change to
  the proxies (`pilot_proxy_convergence_time`), and p50; rejected updates and by
  which pod, push errors, size of the configuration.
- Ambient data plane, when there is a ztunnel: nodes where ztunnel or istio-cni is
  missing, not ready or restarted, pods that ztunnel is still waiting for, and its
  versions. A node without any of the two can only be told with permission to list
  nodes, and a missing istio-cni with permission to list pods where it runs. The
  nodes are read apart from istiod, and only 16 ztunnels are asked for their pods.
- Activity: pushes by type, what triggered them, what istiod received.
- Configuration conflicts istiod had to resolve, and resources its webhook
  rejected.
- Root CA expiry, failed certificate requests, unreadable gateway secrets,
  failed sidecar injections.

Times are upper bounds of histogram buckets. Needs `pods/portforward` in the
istiod namespace. Metric names follow Istio 1.29; a counter that is absent is
taken as zero.

## Gateways (`:gws`)

Every gateway of the cluster, Istio's and Gateway API, with its ready pods, who
it is for (`outside`, `mesh`) and its ports. The box tells what each port does,
which follows from its protocol and TLS mode:

| Port | Clients | What happens there |
| ---- | ------- | ------------------ |
| `HTTP` | anyone | HTTP routes and policies |
| `HTTPS` `SIMPLE` / `MUTUAL` | anyone / with a certificate | ends TLS; HTTP routes and policies |
| `HTTPS` `ISTIO_MUTUAL` | the mesh | the same; the destination sees the gateway as the caller |
| `TLS` `PASSTHROUGH` | anyone | routed by SNI, requests are not read |
| `TLS` `AUTO_PASSTHROUGH` | the mesh | east-west: mTLS passed on by SNI, no routes or policies |
| `TCP`, or `TLS` ended there | depends | `tcp` rules; requests are not read |

`Enter` lists what the Envoy of one of its ready pods routes: host, match,
destinations and the VirtualService behind it. `/` filters, `r` reads again.
Loaded only when opened. The Inbound side and the simulation use the same
classification, port by port. HTTPRoutes of the Gateway API show up here, but
Inbound only follows VirtualServices.

## Where a service runs (`:where reviews`, or `w` on a route)

In which clusters of the mesh a service exists, and how many of its pods are
ready in each. Answers "is it down, or is it the mesh?": a service with no ready
pod anywhere is told apart from one whose endpoints did not get to the sidecar.

It comes from the debug interface of one istiod (`registryz` and
`endpointShardz`), which watches every cluster, so no access to the others is
needed. That interface has no filter: istiod sends every service of the mesh,
tens of megabytes in a big one. It is read only when asked, a small index is
kept, and other services are then answered from it; `r` reads again. istiod does
not know why a pod is missing.

## Problems in the configuration (`:analyze`)

Runs `istioctl analyze` for the namespace, only when asked. `Enter` on a message
opens its resource. Afterwards the resources with problems are marked (`✗`, `▲`)
in the Istio resources panel, with the message on top of their details. `r` runs
it again; changing namespace forgets it.

## What a code means (`:explain UH`, or `x`)

What Envoy writes in the access log, explained in terms of Istio: every response
flag of Envoy 1.37, plus the details that have no flag, such as a denial by an
AuthorizationPolicy, `via_upstream` and `BlackHoleCluster`. Each entry has the
common causes, what to check, and how many requests in the log of the open
workload have it. `x` explains the selected log line, request, route or
simulation; with nothing to explain, or with `:explain` alone, it lists every
code, the ones in the log first. Nothing is asked of the cluster.

The texts are in `src/explain/envoy-codes.md` and are embedded in the binary.

## Simulation (`s` on Routes, or `:simulate`)

Follows a request without sending it: `GET reviews:9080/reviews/0 end-user=jason`,
or a pasted `curl` with `-X` and `-H`. The prompt starts from a request that
takes the selected route. `e` switches the caller between this workload and a
client outside the mesh, through the gateway.

- Virtual host and route are picked the way Envoy does, from the routes the
  proxy really has, with the reason each earlier route did not match. Rewrites
  are applied before looking at the destination.
- A host the sidecar does not know is not taken to be outside the mesh. The
  `Sidecar` resource in effect (of the namespace of the workload) tells whether
  its `egress` leaves the host out or lists it on another port. Ports that are not HTTP,
  and TLS started by the application, are followed by service or SNI.
- At the gateway and at each destination, mTLS and AuthorizationPolicies are
  evaluated for that request, by pod.
- Through an east-west gateway (`AUTO_PASSTHROUGH`) the caller is a workload in
  another network. That gateway passes mTLS on by SNI: no routes or policies
  apply there. What decides is whether the caller's sidecar knows the host and
  the policies at the destination; rules about who calls are reported as conditions.
- A gateway is followed by the port that takes that kind of request (see
  Gateways). With `ISTIO_MUTUAL` the caller is a workload of the mesh, hosts are
  only known by the full name in the VirtualService, and the destination sees the
  identity of the gateway. With `PASSTHROUGH`, `tls` rules are followed by SNI.
- In a mesh of several clusters, istiod gives the sidecar the address of the
  gateway of each remote cluster (port 15443) in place of the pods there. Routes,
  Endpoints and the simulation tell those apart, name the cluster when istiod
  does (`⇄` in the tables), and estimate how the traffic is split. Gateways and policies of the other
  clusters are not visible from here. A service that runs elsewhere does not come
  in by the gateway of this cluster, and the simulation says so.
- What the request does not tell (client address, JWT, external authorizers) is
  reported as such instead of being guessed. EnvoyFilter, JWT validation, fault
  injection, retries and timeouts are not simulated, and only the gateways that
  route to this workload are considered.

## Request view (press `Enter` on a log line)

- `1` **Diagnosis** — why the request failed. The response flag gives the
  family of problem and the current config shows where it is: route →
  destination → Service → subset → pods. For errors that came from the other
  side, the same request is looked up in the destination's own log, which tells
  the application from its sidecar and names the policy behind a 403.
  Conclusions that are only the usual cause are marked `Likely`, and a config
  that looks fine by now is reported as such.
- `2` **Full line** — the raw line and its fields.

`Enter` opens the resource to blame, when there is one. Needs the access log
on, in Istio's default text format or JSON.

## Resource view (press `Enter` on an Istio resource)

- `1` **Details** — the spec in readable form, with implicit defaults spelled
  out (e.g. no `action` in an AuthorizationPolicy means ALLOW). Every field of
  the spec is shown, including the ones without a dedicated rendering.
- `2` **YAML** — the full resource, minus `managedFields` and
  `last-applied-configuration`.

With a resource open, `↑`/`↓` in the Resources panel switch to the next one.
`Esc` goes back to the workload.

## Leaving sidecars for ambient mode (`:migrate`)

What the open namespace has to change first, from its resources, pods and labels.
Nothing is changed. `Enter` opens the resource.

| Code | Meaning |
| --- | --- |
| `ATTACH` | HTTP policies, tokens or plugins: they need `targetRefs`, to be enforced by a waypoint |
| `WAYPOINT` | it only works with a waypoint, or changes with one |
| `UNSUPPORTED` | nothing in ambient mode does it, such as an `EnvoyFilter` |
| `IGNORED` | it has no effect in ambient mode |
| `ENROLL` | labels and pods |

Policies, plugins and filters whose selector picks only pods of gateways are left
out: gateways keep their Envoy.

It covers one namespace: run it in the root namespace too. Resources elsewhere that
apply here, such as a DestinationRule of a client, are not read.

## Settings (`:config`)

How lazyistio reads the mesh, and where each value comes from: `custom` (yours),
`detected` (in the cluster) or `default` (Istio's). `▲` marks a default used
because detection failed, with the reason below the table. `Enter` edits, `d`
goes back to automatic, `r` reads the file and the cluster again.

| Setting              | Detected from                                         |
| -------------------- | ----------------------------------------------------- |
| `istiodNamespace`, `istiodDeployment` | deployments labeled `app=istiod`, in `istio-system` first |
| `injectionLabels`    | labels in use on the namespaces                       |
| `rootNamespace`      | mesh config (ConfigMap `istio` or `istio-<revision>`) |
| `envoyAdminPort`     | mesh config, `defaultConfig.proxyAdminPort`; 15000 otherwise |
| `gatewayNamespaces`  | – (more places to look for VirtualServices in Inbound) |
| `istiodMetricsPort`  | – (15014; also used by `:where`)                      |
| `eastWestPort`       | – (15443; endpoints on it count as another cluster)   |
| `logLines`           | –                                                     |

Custom values are stored per kube context in
`~/.config/lazyistio/config.yaml` (or under `$XDG_CONFIG_HOME`):

```yaml
contexts:
  kind-lazyistio-lab:
    gatewayNamespaces: [istio-ingress]
    logLines: 500
```

Saving from the app rewrites the file, so comments in it are lost. A file with
mistakes is reported and never overwritten.
