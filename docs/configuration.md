# Configuration

KubeUser is configured through environment variables on the controller. With Helm
you set them through chart values; with Kustomize, edit
`config/manager/manager.yaml`. All chart values are listed, with comments, in
[`values.yaml`](../helm/kubeuser/values.yaml).

## Environment variables

| Variable | Helm value | Default | Description |
|---|---|---|---|
| `KUBERNETES_API_SERVER` | `env.KUBERNETES_API_SERVER` | `https://kubernetes.default.svc` in code; Helm and Kustomize set `https://127.0.0.1:6443` | API server address written into generated kubeconfigs. Set it to the URL your users actually reach |
| `KUBEUSER_CLUSTER_NAME` | `clusterName` | `cluster` | Cluster name in generated kubeconfigs; the context is `<user>@<cluster>`. Must be a DNS-1123 label, or the controller exits at startup |
| `KUBEUSER_NAMESPACE` | release namespace (set by the chart) | `kubeuser` | Namespace where kubeconfig Secrets are written. It must exist |
| `KUBEUSER_SIGNER_NAME` | `signerName` | `kubernetes.io/kube-apiserver-client` | Signer used for every CSR. A custom signer must also be listed in `rbac.signerResourceNames`, and must answer within 24 hours and within the lifetime of the controller pod, because in-flight private keys are held only in controller memory. See [Cluster compatibility](cluster-compatibility.md) |
| `KUBEUSER_DEFAULT_TTL` | `authDefaults.ttl` | `2160h` | TTL the mutating webhook writes into Users that don't set one |
| `KUBEUSER_DEFAULT_AUTORENEW` | `authDefaults.autoRenew` | `true` | `autoRenew` the mutating webhook writes into Users that don't set it. Only `false`, `False`, `NO`, `no` and `0` mean false |
| `CLUSTER_DOMAIN` | `env.CLUSTER_DOMAIN` | `cluster.local` | Cluster DNS domain. Used only for a startup check, run only in-cluster, that `kubernetes.default.svc.<domain>` resolves; the controller exits if it does not |
| `KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT` | `manager.gracefulShutdownTimeoutSeconds` | `30s` | How long the controller waits for running work on shutdown. Helm checks that `terminationGracePeriodSeconds` is at least 5s longer |

Changes to `authDefaults` only affect Users created afterwards; existing Users keep
the values stored in their spec.

## Other common Helm values

| Value | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Controller replicas. Only the leader reconciles; all replicas serve the webhooks |
| `podDisruptionBudget.enabled` | `true` | Keeps one webhook pod available during node drains |
| `metrics.enabled` | `false` | Expose the metrics Service and, optionally, a ServiceMonitor. See [Accessing metrics](accessing-metrics.md) |
| `rbac.signerResourceNames` | the default signer | Signers KubeUser may approve CSRs for. Must include `signerName` |
| `crds.install` | `true` | Install the User CRD with the release |

## Certificate lifetime limits

| Limit | Value |
|---|---|
| Minimum `ttl` | `24h` |
| Maximum `ttl` | `8760h` (1 year), or less if the signer caps it |
| Default renewal point | when 33% of the lifetime is left, or `renewBefore` |
| Maximum `renewBefore` | 90% of `ttl` |

Details: [User API reference](reference/user-api.md#certificate-lifetime-limits) and
[Auto-renewal](auto-renewal.md).
