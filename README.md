# KubeUser

[![Latest Release](https://img.shields.io/github/v/release/openkube-hub/KubeUser?label=latest%20release&sort=semver)](https://github.com/openkube-hub/KubeUser/releases)
[![Tests](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml/badge.svg)](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml)
[![Coverage Status](https://coveralls.io/repos/github/openkube-hub/KubeUser/badge.svg?branch=main)](https://coveralls.io/github/openkube-hub/KubeUser?branch=main)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubeuser)](https://artifacthub.io/packages/search?repo=kubeuser)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/openkube-hub/KubeUser/badge)](https://scorecard.dev/viewer/?uri=github.com/openkube-hub/KubeUser)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11871/badge)](https://www.bestpractices.dev/projects/11871)

English | [简体中文](./README-zh_CN.md)

KubeUser is a Kubernetes operator that manages users, client certificates, RBAC and
kubeconfigs declaratively, without an external identity provider.

## Why KubeUser

Giving someone access to a cluster usually means signing a certificate by hand,
assembling a kubeconfig and keeping RBAC in sync. That is error-prone, hard to audit
and does not fit GitOps.

With KubeUser you declare a `User` resource. The operator gets a client certificate
from the Kubernetes CSR API, binds the roles you listed, writes a ready-to-use
kubeconfig Secret and rotates the certificate before it expires.

It is built for self-managed clusters (bare metal, kubeadm, k3s, RKE2, Talos, edge
and air-gapped sites) that want Kubernetes-native access control without running an
IAM or OIDC stack.

> [!IMPORTANT]
> KubeUser needs a cluster signer that issues `client auth` certificates. Upstream and
> self-managed distributions have one; **Amazon EKS does not**. On a managed cluster,
> run the [preflight check](docs/cluster-compatibility.md#preflight-check) first.

## Features

- **Declarative users**: one `User` resource gives you a certificate, a kubeconfig
  Secret and RBAC bindings, with status conditions, events and `kubectl get users`
  columns. See the [User guide](docs/user-guide.md).
- **Native CSR API**: certificates are signed by the cluster's own signer, or by a
  [custom signer](docs/cluster-compatibility.md) the API server trusts.
- **Automatic rotation**: new private keys stay in controller memory and the new
  kubeconfig lands in a single write. See [Auto-renewal](docs/auto-renewal.md).
- **RBAC reconciliation**: RoleBindings and ClusterRoleBindings follow the spec.
- **Admission webhooks**: defaults are written into the spec and invalid Users are
  rejected. See [Webhook validation](docs/webhook-validation.md).
- **High availability**: leader election and two replicas by default with Helm.
- **Observability**: Prometheus metrics, alert rules and a Grafana dashboard. See
  [Metrics](docs/metrics.md).
- **Signed releases**: cosign-signed images and PGP-signed Helm charts. See
  [Release verification](docs/release-verification.md).

## Quick start

On a cluster that passes the [preflight check](docs/cluster-compatibility.md#preflight-check)
(upstream, kubeadm, k3s, kind, ...):

```bash
# 1. Install cert-manager (the webhooks use it for TLS)
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.19.6/cert-manager.yaml
kubectl wait --for=condition=Available deployment --all -n cert-manager --timeout=120s

# 2. Install KubeUser, using the API server address from your current kubeconfig
helm repo add kubeuser https://openkube-hub.github.io/KubeUser
helm install kubeuser kubeuser/kubeuser --wait \
  --namespace kubeuser --create-namespace \
  --set env.KUBERNETES_API_SERVER="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"

# 3. Create a User
cat <<EOF | kubectl apply -f -
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: alice
spec:
  auth:
    type: x509
  clusterRoles:
    - existingClusterRole: view
EOF

# 4. Wait for the certificate, then get the kubeconfig and use it
kubectl wait --for=jsonpath='{.status.expiryTime}' user/alice --timeout=120s
kubectl get secret alice-kubeconfig -n kubeuser \
  -o jsonpath='{.data.config}' | base64 -d > alice.kubeconfig
kubectl --kubeconfig alice.kubeconfig get pods -A
```

Next: [Installation](docs/installation.md) for production setups, and the
[User guide](docs/user-guide.md) for more examples.

## How it works

```
   User CR ──► Admission webhooks ──► User controller ──┬──► CSR API (certificate)
               (defaults, rules)      (reconcile loop)  ├──► Secret (kubeconfig)
                                                        └──► RoleBindings / ClusterRoleBindings
```

Deleting a User removes its bindings and Secret right away, but certificates already
issued stay valid until they expire. Read [Architecture](docs/architecture.md) for
the full picture.

## Documentation

All docs are indexed in [docs/README.md](docs/README.md). The most used pages:

- [Installation](docs/installation.md)
- [User guide](docs/user-guide.md)
- [User API reference](docs/reference/user-api.md)
- [Configuration](docs/configuration.md)
- [Cluster compatibility](docs/cluster-compatibility.md)
- [Troubleshooting](docs/troubleshooting.md)

## Roadmap

Planned work, such as the self-service `kubeuser` CLI, is in [ROADMAP.md](./ROADMAP.md).

## Community and contributing

Contributions of all kinds are welcome: bug reports, features, docs and tests.

| Document | What it covers |
|---|---|
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local setup, code style, commits, tests, PR checklist |
| [GOVERNANCE.md](./GOVERNANCE.md) | Roles, decision-making, release process |
| [MAINTAINERS.md](./MAINTAINERS.md) | Current and emeritus maintainers |
| [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) | Community standards |

Using KubeUser? Tell us in [#122](https://github.com/openkube-hub/KubeUser/issues/122).

## Security

To report a vulnerability, follow [SECURITY.md](./SECURITY.md). Please do not open a
public issue.

## License

KubeUser is licensed under the [Apache License 2.0](./LICENSE).

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser.svg?type=large&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser?ref=badge_large&issueType=license)
