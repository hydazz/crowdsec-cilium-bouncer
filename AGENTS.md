# crowdsec-cilium-bouncer

A single Go process publishes CrowdSec bans as Cilium CIDR groups. Network policies belong to the operator. Keep pod selectors, ports and default-deny decisions in the policy examples.

## Contracts

- `cmd/crowdsec-cilium-bouncer` owns configuration, the in-cluster client, signals and HTTP lifecycle.
- `internal/bouncer` owns the LAPI stream and group reconciliation. Track decisions by ID and deduplicate prefixes only when building the groups.
- A failed request can still have advanced the LAPI cursor or committed a Kubernetes write. Recover from both sources before resuming deltas.
- The group names and label are shared with RBAC and network policies. Keep the examples and README in sync. Never take over an unrelated group.
- Readiness reports the last sync. Packet verdicts come from Cilium.

## Development

Use `mise run check` for Go, workflows and Helm lint and unit tests. Use `mise run tidy` after dependency changes. Run `mise run helm-test` for packaging changes. It includes `mise run container-check` and tests the packaged chart with Kind and a disposable LAPI.

Edit the chart under `charts/crowdsec-cilium-bouncer`. Run `mise run generate` to refresh the chart README, values schema and `examples/install.yaml`. Release Please updates both versions in `Chart.yaml`. The release workflow pins the image digest in the published package.

Keep normal tests independent of a cluster. Use synthetic decisions and documentation addresses. For live verification use a dedicated LAPI key and a disposable workload. CIDR groups are cluster-scoped, even when the test policy is namespaced.

Follow Conventional Commits. Release Please maintains the changelog and release manifest. Mise owns its lockfile.
