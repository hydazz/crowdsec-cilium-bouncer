# Changelog

## [0.2.0](https://github.com/hydazz/crowdsec-cilium-bouncer/compare/v0.1.0...v0.2.0) (2026-12-27)


### Features

* **helm:** ship a signed OCI chart for the bouncer ([419e9d0](https://github.com/hydazz/crowdsec-cilium-bouncer/commit/419e9d0fd8b20a17e9c534224b0de80a6a288a08))


### Bug Fixes

* **container:** update image mirror.gcr.io/crowdsecurity/crowdsec (v1.8.2 → v1.8.3) ([#16](https://github.com/hydazz/crowdsec-cilium-bouncer/issues/16)) ([f1bbc09](https://github.com/hydazz/crowdsec-cilium-bouncer/commit/f1bbc09196247bbe234658b187f0be4ecbfb5da1))
* include the bouncer version in the CrowdSec User-Agent ([3c97458](https://github.com/hydazz/crowdsec-cilium-bouncer/commit/3c97458a89c043db751147e29702e9ef9e58dde6))

## [0.1.0](https://github.com/hydazz/crowdsec-cilium-bouncer/compare/0.0.4...v0.1.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* Replace the clusterwide policy and its RBAC with the new deployment and a separate deny policy. The operator chooses the protected workloads and ports.

### Features

* sync CrowdSec bans to Cilium CIDR groups ([c82b31e](https://github.com/hydazz/crowdsec-cilium-bouncer/commit/c82b31e87788cba072cb23cca3b6a60d75cd2bde))
