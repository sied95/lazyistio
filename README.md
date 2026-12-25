<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="lazyistio" width="480">
  </picture>
</p>

<p align="center">
  <b>Understand and debug an Istio service mesh without leaving the terminal.</b>
</p>

<p align="center">
  <a href="https://github.com/sied95/lazyistio/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/sied95/lazyistio/ci.yml?branch=main&style=flat-square&labelColor=0f1318"></a>
  <img alt="Rust 2024" src="https://img.shields.io/badge/Rust-2024-79c0ff?style=flat-square&labelColor=0f1318">
  <img alt="Istio 1.29" src="https://img.shields.io/badge/Istio-1.29-79c0ff?style=flat-square&labelColor=0f1318">
  <img alt="Read-only" src="https://img.shields.io/badge/cluster-read--only-7ee787?style=flat-square&labelColor=0f1318">
</p>

<p align="center">
  <a href="#requirements">Requirements</a> ·
  <a href="#install">Install</a> ·
  <a href="#getting-started">Getting started</a> ·
  <a href="#access-to-the-cluster">Permissions</a> ·
  <a href="docs/guide.md">Guide</a>
</p>

![Routes of a workload, with the path a request takes](docs/images/overview.png)

I have always been a huge fan of management TUIs, like Lazygit, K9s, and many others.
As I have been working more with Istio, it occurred to me that having such a tool for Istio could help myself and other people, as depending on your setup Istio can be super critical.

Debugging can get very tricky, and being a very visual person, tried to create a tool that would help me, maybe it could help others as well.

lazyistio reads what is **really in effect**, from Envoy, istiod and the
cluster, and explains it in terms of Istio.

## What it answers

| Question | Where |
| --- | --- |
| Where does this pod send its requests, and who receives them? | **Routes**, `1` |
| How does traffic reach this pod? | **Routes**, `e` for Inbound |
| Why did this request fail? | **Logs**, `Enter` on the line |
| Where would this request go, and who would let it in? | **Simulation**, `s` |
| Who can call this pod? | **Access**, `5` |
| Is mTLS really on? Until when is the certificate valid? | **mTLS**, `6` |
| Did my change reach this pod? | **xDS**, `7` |
| Is the service down, or is it the mesh? | `:where reviews` |
| What does each gateway do, and what does it route? | `:gws` |
| Is the control plane healthy? | `:istiod` |
| What does `UH` mean? | `:explain UH` |

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>From an error to its cause</h4>
      Opens a line of the access log and follows it through the route, the
      destination, the Service, the subset and the pods.
    </td>
    <td width="50%" valign="top">
      <h4>Requests simulated, not sent</h4>
      Picks the route the way Envoy does, from the sidecar or through a gateway,
      then checks mTLS and policies at the destination.
    </td>
  </tr>
  <tr>
    <td><img alt="Diagnosis of a 503" src="docs/images/diagnosis.png"></td>
    <td><img alt="Simulation through an east-west gateway" src="docs/images/simulation.png"></td>
  </tr>
  <tr>
    <td valign="top">
      <h4>Who gets in</h4>
      AuthorizationPolicies from the side of the callers, with the DENY rules that
      cancel an ALLOW.
    </td>
    <td valign="top">
      <h4>Several clusters</h4>
      Tells a service that is down from one that does not reach the sidecar, and
      marks what runs in another cluster.
    </td>
  </tr>
  <tr>
    <td><img alt="Who can call a workload" src="docs/images/access.png"></td>
    <td><img alt="Clusters where a service runs" src="docs/images/where.png"></td>
  </tr>
</table>

<sub>The screens use sample data.</sub>

Also:

- **Help where you are.** `?` explains the screen, its keys and its symbols;
  `x` explains the Envoy code in sight.
- **Nothing hidden.** The Command log shows everything asked of the cluster as a
  `kubectl` or `istioctl` command you can run yourself.
- **It says when it does not know.** What cannot be told from the configuration is
  reported as such, never guessed.

## Requirements

| | What for | Without it |
| --- | --- | --- |
| A kubeconfig with a current context | the cluster to read | it does not start, and says what to fix |
| Permission to list namespaces | everything starts there | only the error is shown |
| [Other permissions](#access-to-the-cluster) | each screen | the rest works, and it says what is missing |
| The command your context signs in with, such as `aws` or `gke-gcloud-auth-plugin` | signing in | it does not start, and names the command |
| [`istioctl`](https://istio.io/latest/docs/setup/getting-started/#download) on the `PATH` (optional) | sync state in Workloads, `:analyze` | those two are unavailable |
| Linux: `wl-clipboard`, `xclip` or `xsel` (optional) | copying with `y` | the terminal is asked to copy (OSC 52), which not all support |

`HTTPS_PROXY` and `NO_PROXY` are respected.

## Install

On macOS and Linux, Intel or ARM:

```sh
curl -fsSL "https://github.com/sied95/lazyistio/releases/latest/download/lazyistio-$(uname -s)-$(uname -m).tar.gz" | tar xz lazyistio
sudo mv lazyistio /usr/local/bin/
```

All the files, with their checksums, are in the
[releases](https://github.com/sied95/lazyistio/releases).

Or build it from a clone of this repository, with [Rust](https://rustup.rs) 1.89 or
later:

```sh
cargo install --path . --locked
```

## Getting started

lazyistio uses the current context of your kubeconfig:

```sh
kubectl config use-context my-cluster
lazyistio
```

Choose a namespace, then a workload, and press `Enter`.

| Key | Action |
| --- | --- |
| `Tab` `↑` `↓` `Enter` | move between panels, choose, open |
| `1`–`7` | tabs of the workload |
| `:` | go to anything: `:ns payments`, `:vs reviews`, `:gws` |
| `/` | filter the list |
| `s` | simulate a request |
| `y` | copy what is selected |
| `?` | help for the current screen |
| `Esc` / `q` | go back / quit |

All the keys and commands are in the [guide](docs/guide.md#keys).

### No mesh at hand?

With `docker`, `kind`, `kubectl` and `istioctl` installed, this creates a local cluster with
Istio and the bookinfo sample. It also makes it the current context:

```sh
lab/up.sh
lazyistio

kind delete cluster --name lazyistio-lab   # when you are done
```

## Access to the cluster

lazyistio never creates, changes or deletes anything. It opens port-forwards to read
the configuration of Envoy and the metrics of istiod, so read permissions alone are
not enough:

| Resource | Verbs | For |
| --- | --- | --- |
| `namespaces` | `list` | the namespaces and their injection |
| `pods` | `get` `list` `watch` | workloads, kept up to date |
| `pods/portforward` | `create` | Envoy (15000) and istiod (15014) |
| `pods/log` | `get` | the access log of the sidecar |
| `services` `deployments` `configmaps` | `get` `list` | Services, istiod and its mesh config |
| Istio and Gateway API resources | `get` `list` | routes, policies, gateways |

Only `namespaces` is essential. Without some of the others it still works, and says
what is missing. The `istioctl`
commands it runs need their own permissions.

**It is light on the API server.** Only the pods of the open namespace are watched,
nothing is polled, and each tab is read when it is opened. The heaviest reading,
`:where`, asks istiod instead, and only on request.

## Settings

The namespace of istiod, the injection labels and the root namespace are detected.
To change any of them, use `:config`: values are kept for each context in
`~/.config/lazyistio/config.yaml`. See [Settings](docs/guide.md#settings-config).

## Limitations

lazyistio is young, and developed against Istio 1.29.

- **Ambient mode has limited support.** Ambient namespaces and waypoints are recognized,
  but the pods have no Envoy of their own to read: Routes, Clusters, Endpoints, Logs and
  xDS do not work for them, and the simulation does not follow ztunnel or waypoints.
  Access applies the rules of a sidecar, which can be wrong for HTTP rules enforced by
  ztunnel, and does not evaluate policies attached with `targetRefs`.
- The simulation does not run what an `EnvoyFilter` adds, such as rate limits or Lua,
  nor JWT validation, fault injection, retries and timeouts.
- The simulation does not read the `Sidecar` resource of the root namespace.
- Inbound follows VirtualServices, not HTTPRoutes of the Gateway API.
- Routes and policies of other clusters are not visible: only where services run.

## Development

```sh
cargo run
cargo test                             # no cluster needed
cargo test -- --ignored --nocapture    # against the lab cluster
cargo clippy --all-targets
```

| Path | What is there |
| --- | --- |
| `src/mesh/` | what Envoy and Istio data means: routes, policies, mTLS, simulation. No I/O, no screen |
| `src/k8s/` | everything asked of the cluster |
| `src/app/` | state, keys and background tasks |
| `src/ui/` | rendering, one file for each tab or panel |
| `src/explain/` | texts of the help and of `:explain`, in Markdown |

To look at the screens without a cluster, the tests can write them as HTML:

```sh
mkdir -p /tmp/shots
LAZYISTIO_SHOTS=/tmp/shots cargo test --bin lazyistio ui::tests
```

## License

[Apache License 2.0](LICENSE)

---

<sub>lazyistio is an independent project, not affiliated with or endorsed by Istio.
Inspired by <a href="https://github.com/jesseduffield/lazygit">lazygit</a> and
<a href="https://github.com/derailed/k9s">k9s</a>.</sub>
