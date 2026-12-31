# Changelog

What changed for those who use lazyistio. The section of a version is what
`:update` shows after installing it, and the start of its notes on GitHub.

## 0.1.3

### New

- **Timeouts and retries**: Routes and the simulation tell the ones of each route, the
  defaults of Istio included, and what happens when the destination does not answer.
- **Retries that do nothing**: a warning when `retryOn` does not cover a slow destination,
  or when the tries do not fit in the timeout.
- **Injected faults**: `▲ fault` marks the routes that have one.
- **What is new**: `:update` tells it after installing a version.

## 0.1.2

### New

- **`:update`**: tells when there is a new version, and installs it. To turn the check off,
  set `LAZYISTIO_NO_UPDATE_CHECK=1`.
- **Log level**: Logs tell the level of the proxy, and whether it logs requests. `L` copies
  the command that changes the level.
- **Nix flake**: `nix run github:sied95/lazyistio`.

### Improved

- Large namespaces open faster, and the sync state is read from istiod itself.

### Fixed

- A proxy that rejected its configuration was shown as synced.
- A late answer about the configuration of a proxy could replace a newer one.

## 0.1.1

### New

- **Ports**: the ones of Envoy, istiod and east-west gateways can be changed in `:config`.

### Fixed

- Gateways are told by the role of their proxy, not by their name.
- Routes are filtered by the host as it is shown.
- `:where` looks for a short name in the chosen namespace.

## 0.1.0

First version.
