<!--
What `?` says about each screen.

Each entry starts with `# id | Title`; the ids are in `src/app/help.rs`. Then
what the screen shows, one paragraph per line, and the lists `## Keys` and
`## Symbols`, with items as `- key | meaning`. A symbol is listed where it needs
more than its color to be understood. `# everywhere` is the second tab.
-->

# cluster | Cluster
The cluster of the current kube context, and the istiod that controls its mesh: version, and ready replicas out of the desired ones.
Errors that affect the whole app show up here too.
## Keys
- enter | health of istiod (:istiod)

# namespaces | Namespaces
Namespaces of the cluster, the ones in the mesh first. The selected one decides what Workloads and Istio resources show. Only that one is loaded.
## Keys
- ↑↓ | change namespace
- / | filter by name
## Symbols
- ● injection | new pods get a sidecar
- ● ambient | in the mesh without sidecars
- ○ no injection | not in the mesh, unless a pod asks for it

# workloads | Workloads
Pods of the namespace, updated live, and whether each proxy has the latest configuration from istiod.
## Keys
- ↑↓ | choose a pod
- enter | open it on the right
- / | filter by name
## Symbols
- ● SYNCED | the proxy confirmed the latest configuration
- ✗ REJECTED | the proxy refused what istiod sent, and keeps what it had; the type follows, and the xDS tab says why
- ▲ STALE | istiod sent something that the proxy did not confirm; the type follows (CDS, RDS…)
- ✗ NOT SENT | istiod has not sent any configuration to it
- ✗ NO SIDECAR | the namespace is injected, but this pod is not
- ambient | in the mesh through the ztunnel of its node, without a sidecar
- ▲ ambient pending | on its way to be ambient
- ○ starting | its labels ask for ambient, and it has no network yet
- ✗ NOT ENROLLED | its labels ask for ambient, but its traffic does not go through ztunnel
- host network | its labels ask for ambient, which does not cover pods on the network of the node
- ○ sync ? | istiod did not report on this pod

# resources | Istio resources
Istio resources of the namespace, routing first, with what each one says in a line. The first row counts the kinds.
## Keys
- ↑↓ | choose a resource
- enter | open it: details and YAML
- t | next kind (T: previous)
- / | filter by name or content
## Symbols
- ✗ ▲ | :analyze found a problem in it; open it to read

# commands | Command log
Everything the app asked of the cluster, the newest at the bottom, with how long it took. The selected entry shows the whole command and its error. y copies it, ready to run.
## Keys
- ↑↓ | choose an entry
## Symbols
- $ | an istioctl process that really ran
- ≈ | the kubectl or istioctl command equivalent to a direct call to the API
- ● live | a watch that is still open
- ▲ | answered in part: open the entry to see what is missing
- ✗ | failed

# empty | Detail
Nothing is open. Choose a pod in Workloads, or a resource in Istio resources, and press enter.

# outbound | Routes · Outbound
Where this pod can call. Each row is a route its sidecar uses to send requests out; the box below follows a request through the selected one, from the application to who receives it.
It is read from the Envoy of the pod, so it is what is in effect, not what the YAML says.
## Keys
- ↑↓ | choose a route
- e | switch to Inbound: who calls this pod
- s | simulate a request, starting from this route
- w | in which clusters the service runs
- x | explain the code a request would get, if any
- / | filter by host, match, destination or source
- 1-7 | tabs
## Symbols
- ▲1/2 | endpoints that are healthy, out of all
- ✗0/2 | no healthy endpoint: 503 UH
- ✗NC | the destination does not exist for this sidecar: 503 NC
- ⇄ | in another cluster, by the gateway there
- ×3 | the same route on 3 ports

# inbound | Routes · Inbound
How traffic reaches this pod through the gateways: Service, VirtualService, Gateway and route. Its own sidecar does not know this, so it is read from a gateway.
Other pods of the mesh can also call it directly: see Access.
## Keys
- ↑↓ | choose a route
- e | switch to Outbound: where this pod can call
- s | simulate a request, starting from this route
- w | in which clusters the service runs
- x | explain the code a request would get, if any
- / | filter by host, match, destination or source
- 1-7 | tabs
## Symbols
- ◀ this pod | destination that this pod serves
- ⇄ | in another cluster, by the gateway there
- ▲1/2 | endpoints that are healthy, out of all

# clusters | Clusters
Destinations the Envoy of this pod knows: one for each service, port and subset, with how it finds the endpoints and spreads the load. An Envoy cluster is not a Kubernetes cluster.
## Keys
- ↑↓ | scroll
- 1-7 | tabs

# endpoints | Endpoints
Addresses behind each destination, with the health istiod reported. Endpoints ejected by outlierDetection are not marked: Envoy does not tell here.
## Keys
- ↑↓ | scroll
- 1-7 | tabs
## Symbols
- ⇄ | gateway of another cluster: it stands for the pods there
- · | pod of another cluster, on the same network
- ▲ | draining or degraded
- ○ | health not known

# logs | Logs
Recent requests in the log of the sidecar, the newest at the bottom: time (UTC), request, status, code, duration and destination. Below, what the codes mean.
Both sides show up: requests this pod made and requests it received.
## Keys
- ↑↓ | choose a request
- enter | diagnose it: what failed, and which resource is behind it
- x | explain its code
- / | filter by any text of the line
- 1-7 | tabs

# access | Access
Who can call this pod: what its AuthorizationPolicies let in, one row for each caller they name. DENY rules come first, because they always win; the last row is everyone the rules do not mention. The line on top is what comes before any policy: whether mTLS is required.
It is read from the policies, so callers from other namespaces and clusters are there too. For one precise request, simulate it (s on Routes).
In ambient mode there is a section for each way to get to the pod. ztunnel enforces the policies without targetRefs, and does not read HTTP; a waypoint enforces the ones attached to it, only on what goes through it.
## Keys
- ↑↓ | choose a rule
- enter | open its policy
- / | filter by caller, request or policy
- 1-7 | tabs
## Symbols
- ✓ | gets in, with the request shown
- ✗ | refused by a DENY rule, or for not being in any ALLOW rule
- ? | an external authorizer decides, or it depends on the version of ztunnel
- ○ | rule that matches nobody, or that ztunnel does not apply

# analyze | Analyze
What istioctl analyze says about the configuration of the namespace. It checks the resources, not the traffic, and only runs when asked for here.
From then on, the resources with problems are marked in Istio resources, and r runs it again.
## Keys
- ↑↓ | choose a message
- enter | open its resource
- / | filter by code, resource or text
- esc | close
## Symbols
- ✗ | error: it does not work as written
- ▲ | warning: it may not do what is expected
- ○ | worth knowing

# migrate | To ambient mode
What this namespace has to change to leave sidecars for ambient mode, from its resources, pods and labels. Nothing is changed. Resources of the root namespace apply here too, and are checked there.
ATTACH needs targetRefs, WAYPOINT needs a waypoint, UNSUPPORTED has no equivalent, IGNORED has no effect, and ENROLL is about labels and pods.
## Keys
- ↑↓ | choose a message
- enter | open its resource
- / | filter by code, resource or text
- esc | close
## Symbols
- ✗ | it stops working, or is no longer enforced
- ▲ | it changes, or needs a waypoint
- ○ | worth knowing

# mtls | mTLS
Certificates this proxy really has, what the pod accepts from callers, and which destinations it calls without mTLS.
## Keys
- ↑↓ | scroll
- 1-7 | tabs

# xds | xDS
What istiod sent to this proxy, and when. It answers "did my change reach this pod?". Rejected updates come first, then the most recent.
LDS is listeners, RDS routes, CDS destinations, EDS endpoints.
## Keys
- ↑↓ | choose a resource
- enter | its YAML, as Envoy has it
- t | next type (T: previous)
- / | filter by name
- 1-7 | tabs
## Symbols
- ✗ | rejected: the proxy keeps the previous version
- ▲ | warming: received, waiting for something it depends on

# pushed | YAML of a pushed resource
The resource as Envoy has it. When an update was rejected, the reason is on top.
## Keys
- ↑↓ | scroll
- esc | back to the list

# request | Request
A line of the log. Diagnosis tells what happened to the request and the evidence for it; Full line has the original.
## Keys
- enter | open the resource behind the failure, when there is one
- x | explain its code
- 1-2 | tabs
- ↑↓ | scroll
- esc | back to the log
## Symbols
- ? | could not be checked

# simulation | Simulation
Where a request would go and who would let it in. Nothing is sent: routes come from the real Envoy, and policies are evaluated for this request.
Filters added by an EnvoyFilter, such as rate limits or Lua, are not taken into account.
## Keys
- s | edit the request
- e | send it from this workload, or through a gateway
- w | in which clusters the service runs
- x | explain the code the request would get, if any
- ↑↓ | scroll
- esc | close
## Symbols
- ✓ ✗ | routes are tried in order: the first ✓ is the one taken
- ? | it depends on something that cannot be told from here
- ○ | no sidecar: policies are not enforced

# resource | Istio resource
What the resource does, in words, and its YAML in the second tab.
## Keys
- 1-2 | tabs
- ↑↓ | scroll
- esc | close

# gateways | Gateways
Every gateway of the cluster: Istio Gateways and those of the Gateway API. The box tells, for each port, who it is for and what it does to the connection. The title is the name of the Gateway resource; the pods are the ones its selector matches.
## Keys
- ↑↓ | choose a gateway
- enter | the routes in one of its pods
- / | filter
- esc | close
## Symbols
- ● pod | ready pod that serves it
- ▲ | something keeps it from working, such as no pod

# gateway-routes | Routes of a gateway
Hosts and routes in the Envoy of one ready pod of this gateway, and where each one leads.
## Keys
- ↑↓ | choose a route
- / | filter
- esc | back to the gateways

# istiod | istiod
Health of the control plane, from its own metrics: replicas, connected proxies, rejected configuration and how long pushes take (push p99: 99% of them get from a change to the proxy within that). Read when opened, and again with r. The second reading tells what is happening now from what happened before.
## Keys
- ↑↓ | scroll
- esc | close

# where | Where
In which clusters of the mesh a service exists, and its ready pods in each, according to istiod. It tells a service that is down from one that does not reach the sidecar.
## Keys
- r | ask istiod again (large in a big mesh)
- ↑↓ | scroll
- esc | close
## Symbols
- 2/3 | ready pods, out of all
- – | the cluster has endpoints for it, but no Service

# settings | Settings
How lazyistio reads this cluster: what it found by itself, and what you changed. Kept for each cluster.
## Keys
- ↑↓ | choose a setting
- enter | edit it
- d | go back to the detected value
- esc | close
## Symbols
- ▲ | detection failed, so the default is a guess

# explain-list | Explain
Codes that Envoy writes in its log. The ones in the log of the open pod come first, with how many requests have them.
## Keys
- ↑↓ | choose a code
- enter | read about it
- / | filter: try 503 or timeout
- esc | close

# explain | Explain
What a code means in Istio, common causes and what to check. "Here" counts the requests that have it in the log of the open pod.
## Keys
- ↑↓ | scroll
- esc | back

# everywhere | Everywhere
Panels on the left choose, the one on the right shows. lazyistio only reads: nothing in the cluster is changed.
## Keys
- tab → | next panel
- shift+tab ← | previous panel
- pgup pgdn | move 15 rows
- : | go to anything; with nothing typed, it lists every command
- esc | go back one step, clear the filter, quit
- y | copy what is selected
- r | read again
- 1-7 | tabs of the open pod, from any panel
- e s w | with Routes open, from any panel: other side, simulate, where
- ? | this help
- q | quit
## Symbols
- ● ✓ | healthy, allowed, up to date
- ▲ | needs attention
- ✗ | broken, refused or denied
- ○ | off, or not known
- VS DR GW SE | VirtualService, DestinationRule, Gateway, ServiceEntry
- AP PA SC EF | AuthorizationPolicy, PeerAuthentication, Sidecar, EnvoyFilter
