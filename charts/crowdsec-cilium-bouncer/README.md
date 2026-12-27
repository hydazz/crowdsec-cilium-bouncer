# crowdsec-cilium-bouncer

Publishes CrowdSec IP and range bans as Cilium CIDR groups.

Install once per cluster. The bouncer needs a dedicated CrowdSec key in a Secret
and the `cilium.io/v2` CiliumCIDRGroup CRD. The default Secret is
`crowdsec-cilium-bouncer` with the key in `api-key`.

```sh
helm upgrade --install crowdsec-cilium-bouncer \
  oci://ghcr.io/hydazz/charts/crowdsec-cilium-bouncer -n crowdsec
```

See the [installation and policy guide](https://github.com/hydazz/crowdsec-cilium-bouncer#-installation) to register
the key and choose which traffic to protect. Network policies and the CIDR groups
remain in the cluster after uninstall.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| crowdsec.existingSecret | string | `"crowdsec-cilium-bouncer"` | Secret in the release namespace containing a dedicated bouncer key. |
| crowdsec.existingSecretKey | string | `"api-key"` | Key within the Secret. |
| crowdsec.url | string | `"http://crowdsec-service:8080"` | CrowdSec Local API base URL. |
| deploymentAnnotations | object | `{}` | Annotations on the Deployment, e.g. for a Secret reloader. |
| image.digest | string | Matching image digest in published charts | Clear the digest to use a different tag. |
| image.pullPolicy | string | `"IfNotPresent"` | Kubernetes image pull policy. |
| image.repository | string | `"ghcr.io/hydazz/crowdsec-cilium-bouncer"` | Container image repository. |
| image.tag | string | `""` | Image tag. Defaults to the chart appVersion. |
| logLevel | string | `"info"` | JSON log level. |
| monitoring.serviceMonitor.enabled | bool | `false` | Create a ClusterIP Service and a Prometheus Operator ServiceMonitor. |
| monitoring.serviceMonitor.labels | object | `{}` | Additional labels for Prometheus discovery. |
| resources | object | `{"limits":{"memory":"128Mi"},"requests":{"cpu":"10m","memory":"32Mi"}}` | Container resource requests and limits. |
| syncInterval | string | `"10s"` | Time between polls, expressed as a Go duration. |
