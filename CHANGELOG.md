# Changelog

## [0.1.0](https://github.com/hydazz/crowdsec-cilium-bouncer/compare/0.0.4...v0.1.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* Replace the clusterwide policy and its RBAC with the new deployment and a separate deny policy. The operator chooses the protected workloads and ports.

### Features

* sync CrowdSec bans to Cilium CIDR groups ([c82b31e](https://github.com/hydazz/crowdsec-cilium-bouncer/commit/c82b31e87788cba072cb23cca3b6a60d75cd2bde))
