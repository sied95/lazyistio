<!--
What `:explain` says about the codes of the Envoy access log.

Each entry starts with `# CODE | Name | HTTP status`. The first line of the
text is also shown alone (Logs tab, diagnosis), so it must make sense by
itself. `## Common causes` and `## Check` are lists, one item per line.
`See:` names other entries. The most common codes come first.
-->

# UH | No healthy upstream | 503
The destination has no endpoint that can take the request.
Envoy knows the service, but its list of endpoints is empty or has none that is healthy. Nothing was sent: the application never saw the request.
## Common causes
- the Deployment is scaled to zero, or no pod is ready
- the Service selector, or the labels of the subset, match no pod
- outlierDetection ejected the endpoints after errors
- with several clusters: no cluster has a ready pod, or remote pods have no sidecar
- on TCP, cluster BlackHoleCluster: an unknown host with REGISTRY_ONLY
## Check
- :where <service> tells in which clusters it has ready pods
- Endpoints tab: what this sidecar has for it
- kubectl get endpointslices -n <namespace> -l kubernetes.io/service-name=<service>
See: NC, UF, BlackHoleCluster

# UF | Upstream connection failure | 503
The connection to the destination could not be opened.
An endpoint was chosen, but connecting to it failed: refused, timed out, or the TLS handshake did not complete. The full log line says which, in "connection error".
## Common causes
- the application does not listen on the targetPort, or listens only on 127.0.0.1
- one side uses mTLS and the other does not: DestinationRule tls.mode against PeerAuthentication
- a NetworkPolicy, security group or firewall drops the packets (the error is a timeout)
- the pod had just stopped, and its address was still in use
## Check
- open the log line and read "connection error"
- mTLS tab: destinations that do not use mTLS
- logged by the sidecar of the destination (inbound), it means that its own application refused
See: UH, UC, URX

# UC | Upstream connection terminated | 503
The destination closed the connection before it answered.
The request was sent on an open connection, which was then closed. The application may or may not have processed it.
## Common causes
- the application closes idle connections before Envoy does, just as a request arrives (occasional 503s)
- the application crashed, or was killed for memory, during the request
- the pod was stopping and did not wait for open requests
## Check
- the keep-alive timeout of the application, against connectionPool.http.idleTimeout in the DestinationRule
- restarts of the destination pod: kubectl get pods, column RESTARTS
- whether the request can be repeated safely before adding retries to the VirtualService
See: UF, UR, LR

# NR | No route found | 404
No route matched the request.
Envoy had nowhere to send it. When the detail is filter_chain_not_found, the connection itself was refused, before any request was read.
## Common causes
- at a gateway: no VirtualService for the host, or it is bound to another gateway or namespace
- the VirtualService has matches, none fits, and there is no default route
- at a gateway: the port or the host is not in any server of the Gateway
## Check
- simulate the request (s on Routes): it tells why each route did not match
- :gws lists which hosts each gateway accepts
- the hosts and gateways fields of the VirtualService
See: filter_chain_not_found, NC, PassthroughCluster

# NC | No cluster found | 503
The route points to a destination that this proxy does not have.
A route matched, but the Envoy cluster it names does not exist here. In Istio, a cluster is a service, a port and a subset.
## Common causes
- the VirtualService uses a subset that no DestinationRule defines
- the port is not one of the Service, or the host is misspelled
- a Sidecar resource or exportTo hides the service from this workload
- the DestinationRule was applied after the VirtualService: it lasts a moment
## Check
- Routes tab: the route is marked as missing, with the reason
- :analyze reports references to subsets that do not exist
See: NR, UH

# UAEX | Unauthorized by external service | 403
The external authorization service denied the request.
The proxy asked another service (ext_authz) and it said no, or did not answer. In Istio this comes from an AuthorizationPolicy with action CUSTOM, or from an EnvoyFilter. The status is the one that service chose; 403 is the default when it fails.
## Common causes
- the credentials of the request are missing, expired or not accepted
- the authorization service is down or slow, and failing means denying
## Check
- the log of the authorization service for this request
- policies with action CUSTOM, here and in the root namespace: :ap
- extensionProviders in the mesh config: address, timeout and failOpen
See: rbac_access_denied, RL

# rbac_access_denied | Denied by an AuthorizationPolicy | 403
An AuthorizationPolicy denied the request.
There is no flag for this one: it is in the detail of the line, as rbac_access_denied_matched_policy, followed by the policy and the rule. [none] means that ALLOW policies apply and no rule matched.
## Common causes
- the caller is not among the principals or namespaces of any ALLOW rule
- the caller has no mTLS identity, so rules by principal or namespace never match
- method, path or port are not the ones in the rule
- through a gateway that ends mTLS, the caller is the gateway, not the original workload
## Check
- Access tab, on the pod being called: who its policies let in
- simulate the request (s on Routes): policies are evaluated for it
- it is logged by the destination; the caller only sees a 403 with via_upstream
See: via_upstream, UAEX, filter_chain_not_found

# UT | Upstream request timeout | 504
The destination took longer to answer than the timeout allows.
Envoy gave up waiting. The application may still be working on the request, so repeating it may do the work twice.
## Common causes
- timeout in the VirtualService, or perTryTimeout in its retries, is shorter than the response time
- the destination, or something it calls, is slow
## Check
- the duration in the log line: it equals the timeout that ended it
- timeout and retries in the VirtualService; without a timeout, Istio sets none
See: UC, DC, SI

# URX | Upstream retry limit exceeded | any
Every retry was used, and the last one failed too.
It comes with another flag, which is the real cause: UF,URX is a connection failure that happened on every attempt. The status is the one of the last attempt. Istio retries twice by default, for failures such as a refused connection.
## Check
- the other flag of the line
- retries in the VirtualService: attempts and retryOn
See: UF, UC, UT, UO

# UO | Upstream overflow | 503
A connection or request limit was reached (circuit breaking).
Envoy refused to queue more for this destination. The destination may be fine: the limit is counted in the proxy that calls it. Istio sets no limit by default, so a DestinationRule does.
## Common causes
- connectionPool in the DestinationRule is too low: http1MaxPendingRequests, http2MaxRequests, maxConnections, maxRetries
- the destination became slow, and requests piled up
## Check
- connectionPool in the DestinationRule: :dr
- the limit is per proxy, not for the whole mesh
See: UT, URX, UH

# DC | Downstream connection terminated | 0
The client closed the connection before the response.
"Client" is whoever connected to this proxy: the application of this pod, another sidecar, or a load balancer. There was nobody left to answer, so the status is usually 0.
## Common causes
- the client has a shorter timeout than the time the response takes
- the client was stopped, or the user cancelled
- a load balancer in front of the gateway has its own idle timeout
## Check
- the duration of the lines with DC: if it is always the same, it is a timeout of the client
See: UT, DR

# RL | Rate limited | 429
The request was rate limited.
A rate limit filter refused it, by a local count or by asking a rate limit service. Istio has no API for this: it comes from an EnvoyFilter. A 429 without RL was answered by the application.
## Check
- EnvoyFilters here and in the root namespace: :ef
- the counters of the rate limit service: which descriptor reached its limit
See: RLSE, UAEX, UO

# RLSE | Rate limit service error | 500
The rate limit service failed, and that denies the request.
The filter could not get an answer. By default it lets the request pass; this flag shows up when failure_mode_deny is set.
## Check
- the pods and the log of the rate limit service
- failure_mode_deny and timeout in the EnvoyFilter: :ef
See: RL

# FI | Fault injected | from the rule
The request was aborted on purpose, by fault injection.
Nothing is broken: a VirtualService has fault.abort, and Envoy answered with its status without calling the destination.
## Check
- fault in the VirtualService of the host: it may be left over from a test
See: DI

# DI | Delay injected | from the destination
The request was delayed on purpose, by fault injection.
A VirtualService has fault.delay. The request then followed its way, so the status comes from the destination.
## Check
- fault in the VirtualService of the host: it may be left over from a test
See: FI

# UR | Upstream remote reset | 503
The destination reset the request.
The connection stayed open, but the other side cancelled this request (an HTTP/2 or gRPC stream).
## Common causes
- a gRPC server that is stopping, or that reached its limit of concurrent requests
- a proxy on the other side that gave up on the request
## Check
- the log of the destination, application and sidecar, at the same time
See: UC, LR

# LR | Local reset | 503
This proxy reset the request itself.
The connection or the request to the destination was ended from this side, before a complete response.
## Check
- the detail of the log line, which tells why
- the log of the destination at the same time
See: UR, UC

# DR | Downstream remote reset | 0
The client cancelled the request.
It reset the HTTP/2 stream and kept the connection. It is common with gRPC, when a deadline ends or a call is cancelled.
## Check
- the deadline that the client uses
See: DC

# UPE | Upstream protocol error | 502
The answer of the destination is not valid HTTP.
## Common causes
- the port is declared as http and the application speaks something else, or HTTP/2 on a port declared as HTTP/1
- the application sends an invalid or repeated header, such as both Content-Length and Transfer-Encoding
## Check
- the port name or appProtocol in the Service: http, http2, grpc, tcp
- the detail of the log line, which names what was wrong
See: DPE

# DPE | Downstream protocol error | 400
The request is not valid HTTP.
## Common causes
- the client speaks something else on an HTTP port, such as TLS or plain TCP
- a malformed header or path
## Check
- the detail of the log line, which names what was wrong
- the port name or appProtocol in the Service
See: UPE

# SI | Stream idle timeout | 408 or 504
The request was open for too long with nothing being sent.
It is 504 when the whole request had arrived, and 408 when it had not. It affects long requests that go silent: streaming, long polling, large uploads.
## Check
- keep-alive messages in the protocol, or a longer stream_idle_timeout by EnvoyFilter
See: UT, UMSDR

# UMSDR | Upstream maximum stream duration reached | 408 or 504
The request reached the maximum duration set for it.
It counts even while data is flowing, so it also ends streams that are working. Istio sets it from the timeout of the VirtualService, along with the ordinary timeout.
## Check
- timeout in the VirtualService, for streams and gRPC in particular
See: UT, SI

# DT | Duration timeout | -
The connection reached its maximum duration.
## Check
- maxConnectionDuration in the DestinationRule, or max_connection_duration by EnvoyFilter
See: UMSDR

# DF | DNS resolution failed | 503
The name of the destination could not be resolved.
The proxy looks the name up itself for destinations that are resolved on each request.
## Check
- whether the name resolves inside the pod
- the resolution field of the ServiceEntry
See: UH

# NFCF | No filter configuration found | 500
A filter was still waiting for its configuration.
Istio sends some extensions apart from the listener, such as a WasmPlugin. Until it arrives, requests are refused.
## Check
- xDS tab: extensions that are warming or were rejected
- whether the image of the WasmPlugin can be downloaded
See: UAEX

# OM | Terminated by the overload manager | 503
The proxy is short of resources and refused the request.
## Check
- memory and CPU of istio-proxy, against its limits
- open connections: a leak shows up here
See: UO

# IH | Invalid Envoy header | 400
A header reserved for Envoy has an invalid value.
Only happens when strict checking of x-envoy-* headers is on.
## Check
- the x-envoy-* headers that the client sends
See: DPE

# LH | Failed local health check | 503
The proxy considers its own application unhealthy.
It comes from the health check filter of Envoy, which Istio does not use by default.
## Check
- EnvoyFilters that add a health check: :ef
See: UH

# DO | Dropped for overload | 503
A share of the requests is being dropped on purpose.
The control plane told the proxy to drop part of the traffic of this destination. Istio does not do this.
See: UDO, UO

# UDO | Dropped for overload, all of them | 503
Every request to this destination is being dropped on purpose.
The same as DO, at 100%.
See: DO

# RFCF | Response from cache | from the cache
Envoy answered from its cache.
The destination was not called. The cache filter is not part of Istio: it comes from an EnvoyFilter.
See: via_upstream

# via_upstream | Answered by the other side | any
The response came from the destination, not from this proxy.
Envoy only passed it on, so an error here is not a matter of routes or of this sidecar. The other side may be the application, but also its sidecar or a gateway: a 403 or 503 can still be from the mesh, one step ahead.
## Check
- open the log line: the log of the destination is read too, and tells who answered
- the log of the application
See: rbac_access_denied, UF

# filter_chain_not_found | Connection refused by the listener | -
No part of the listener accepts this kind of connection.
Envoy looks at the port, the SNI and whether there is mTLS before it reads a request. None of what it has fits, so it closes the connection. It comes with NR.
## Common causes
- the caller sends plain text, and PeerAuthentication is STRICT here
- the caller has no sidecar, or its DestinationRule disables TLS
- at a gateway: the client sent no SNI, or a host that no server lists
## Check
- mTLS tab: what this workload accepts, and which policy sets it
- :gws lists the hosts and ports of each gateway
See: NR, rbac_access_denied

# direct_response | Answered by the route | from the route
The route has a fixed answer, and no destination was called.
## Common causes
- a VirtualService with directResponse
- 502 for a host that is not in the mesh, with outboundTrafficPolicy REGISTRY_ONLY
## Check
- Routes tab: the route shows the status it answers with
- for an external host, a ServiceEntry, and the egress of the Sidecar resource
See: BlackHoleCluster, PassthroughCluster

# PassthroughCluster | Unknown host, sent as is | any
The host is unknown to this sidecar, and the connection was let through.
It went straight to the address the application asked for. It happens with outboundTrafficPolicy ALLOW_ANY. No VirtualService, DestinationRule or mTLS of the mesh applies. For a service of the mesh, it means that something hides it from this workload.
## Common causes
- an external host without a ServiceEntry
- the egress of a Sidecar resource, or exportTo, leaves the service out
- the application called an IP address, or a port that the Service does not have
## Check
- simulate the request (s on Routes): it tells when a Sidecar leaves the host out
See: BlackHoleCluster, NR

# BlackHoleCluster | Unknown host, dropped | -
The host is unknown to this sidecar, and unknown hosts are blocked.
It happens with outboundTrafficPolicy REGISTRY_ONLY. TCP and TLS connections are closed, with the flag UH; HTTP requests get 502 by direct_response instead.
## Common causes
- an external host without a ServiceEntry
- the egress of a Sidecar resource, or exportTo, leaves the service out
## Check
- simulate the request (s on Routes): it tells when a Sidecar leaves the host out
See: PassthroughCluster, direct_response, UH
