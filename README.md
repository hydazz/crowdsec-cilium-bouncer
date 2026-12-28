# crowdsec-cilium-bouncer

[![Release](https://img.shields.io/github/v/release/hydazz/crowdsec-cilium-bouncer?display_name=tag&sort=semver)](https://github.com/hydazz/crowdsec-cilium-bouncer/releases/latest)
[![CI](https://github.com/hydazz/crowdsec-cilium-bouncer/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/hydazz/crowdsec-cilium-bouncer/actions/workflows/ci.yaml)
[![Go](https://img.shields.io/github/go-mod/go-version/hydazz/crowdsec-cilium-bouncer?logo=go)](go.mod)
[![Container](https://img.shields.io/badge/container-ghcr.io-2496ED?logo=github&logoColor=white)](https://github.com/users/hydazz/packages/container/package/crowdsec-cilium-bouncer)
[![License](https://img.shields.io/github/license/hydazz/crowdsec-cilium-bouncer)](LICENSE)

Publishes CrowdSec IP and range bans as [Cilium CIDR groups](https://docs.cilium.io/en/stable/network/kubernetes/ciliumcidrgroup/). Your network policies decide which pods and ports to protect.

## 🚀 Installation

Use a cluster that serves `cilium.io/v2` for `CiliumCIDRGroup` and supports `cidrGroupSelector`. Tested with Cilium 1.20.6 and CrowdSec 1.8.2.

Install once per cluster. The [Helm chart](charts/crowdsec-cilium-bouncer) expects CrowdSec's Local API at `http://crowdsec-service:8080` in the release namespace. Register a dedicated bouncer key once and store it in a Secret.

```sh
set -o pipefail
kubectl -n crowdsec exec deploy/crowdsec-lapi -- cscli bouncers add cilium -o raw |
  tr -d '\r\n' |
  kubectl -n crowdsec create secret generic crowdsec-cilium-bouncer --from-file=api-key=/dev/stdin

helm upgrade --install crowdsec-cilium-bouncer \
  oci://ghcr.io/hydazz/charts/crowdsec-cilium-bouncer \
  --namespace crowdsec --wait

kubectl -n crowdsec rollout status deploy/crowdsec-cilium-bouncer
kubectl -n crowdsec logs deploy/crowdsec-cilium-bouncer
```

Each published chart pins the matching Linux amd64/arm64 image by digest. Use `--version` to select a release. To reuse a Secret or change the LAPI address, set `crowdsec.existingSecret`, `crowdsec.existingSecretKey` and `crowdsec.url` in your [values](charts/crowdsec-cilium-bouncer/README.md#values).

For a standalone install, create the same Secret and run `kubectl apply -f examples/install.yaml` in place of the Helm command. The [generated manifest](examples/install.yaml) uses the `rolling` tag.

## 🛡️ Enforcement

Only policies that reference the groups enforce the bans. The [mail example](examples/mail.yaml) selects Maddy pods on IMAP and submission ports. SMTP delivery on TCP 25 stays open.

```sh
kubectl -n mail apply -f examples/mail.yaml
```

For another workload, change the example's `endpointSelector` and `toPorts`. The `cidrGroupSelector` matches all groups labelled `app.kubernetes.io/managed-by: crowdsec-cilium-bouncer`. Keep `enableDefaultDeny.ingress` off so the rule alone does not put the selected pods into default-deny mode.

CIDR groups are cluster-wide. A ban applies in every namespace with a matching policy. An HTTP ban can block mail, and a mail ban can reach an HTTP bouncer. Leave HTTP with your reverse proxy if you want it to serve a ban page. Cilium drops matching packets before the application can reply.

Check that the original client IP reaches the selected pod. A proxy or source NAT can hide it. With Hubble enabled, use `hubble observe --to-pod mail/maddy-0` to check the source and verdict. The bouncer reads decisions from CrowdSec. Configure log acquisition and detection in CrowdSec separately.

To stop enforcement, remove the policy first. Stopping the deployment leaves the last groups in place.

**Upgrading from 0.0.x** requires replacing the old deployment and RBAC. Stop the old writer and review its `CiliumClusterwideNetworkPolicy` before switching over. Remove that policy once the new rules are in place. The bouncer has no permission to change or remove it.

## ⚙️ Configuration

| Environment variable       | Purpose                                            | Default  |
| -------------------------- | -------------------------------------------------- | -------- |
| `CROWDSEC_URL`             | LAPI base URL, e.g. `http://crowdsec-service:8080` | Required |
| `CROWDSEC_BOUNCER_API_KEY` | Dedicated bouncer key                              | Required |
| `SYNC_INTERVAL`            | Time between polls                                 | `10s`    |
| `LOG_LEVEL`                | JSON log level (`debug`, `info`, `warn`, `error`)  | `info`   |

Run 1 replica with the `Recreate` strategy. The bouncer polls the [LAPI decision stream](https://docs.crowdsec.net/docs/local_api/bouncers/) for active `ban` decisions from all origins. It skips malformed, private, loopback, link-local and shared address space. Overlapping decisions remain effective until the last matching ban is lifted.

Each prefix maps to 1 of 16 groups, `crowdsec-00` through `crowdsec-15`. Groups are created on demand. Only changed groups are written. The service account has access to those names alone.

On startup, hourly and after a failed sync the bouncer reads the groups and requests a full snapshot. It checks removals from a full snapshot against the active decision list. During a LAPI outage existing bans can outlive their expiry. A failed Kubernetes write can leave some groups updated until the next successful sync.

## 📈 Monitoring

Port 8080 serves `/healthz`, `/readyz` and `/metrics`. Readiness reports whether the last sync succeeded. Liveness is independent of CrowdSec and Kubernetes availability.

With Prometheus Operator installed, set `monitoring.serviceMonitor.enabled` to `true` to create a Service and ServiceMonitor.

| Metric                                                   | Meaning                                     |
| -------------------------------------------------------- | ------------------------------------------- |
| `crowdsec_cilium_bouncer_prefixes`                       | Unique prefixes at the last successful sync |
| `crowdsec_cilium_bouncer_last_success_timestamp_seconds` | Unix timestamp of the last successful sync  |
| `crowdsec_cilium_bouncer_sync_errors_total`              | Failed syncs                                |
| `crowdsec_cilium_bouncer_group_writes_total`             | Successful group writes                     |

## 🛠️ Development

```sh
mise install
mise run check
mise run helm-test
```

`mise run check` runs the Go and chart checks without a cluster. `mise run helm-test` builds the container, installs the packaged chart in a disposable Kind cluster and checks a ban and its removal against CrowdSec. It needs Docker. The test installs the Cilium CIDR group CRD and leaves packet enforcement to Cilium.

Run `mise run generate` after editing the chart to refresh its README, values schema and standalone manifest.
