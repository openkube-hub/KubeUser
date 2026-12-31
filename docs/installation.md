# Installation

This page covers production installs. To try KubeUser in a few commands, use the
[Quick start](../README.md#quick-start).

## Prerequisites

- Kubernetes v1.28 or newer
- `kubectl` with cluster-admin rights
- A cluster signer that issues `client auth` certificates. Run the
  [preflight check](cluster-compatibility.md#preflight-check) on managed clusters;
  Amazon EKS is not supported.
- cert-manager, which the admission webhooks use for TLS

### Install cert-manager

```bash
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.19.6/cert-manager.yaml
kubectl wait --for=condition=ready pod -l app=cert-manager -n cert-manager --timeout=60s
```

cert-manager v1.20 and newer need Kubernetes v1.32 or newer. On v1.28 to v1.31 stay on
v1.19.x; see [Kubernetes versions](cluster-compatibility.md#kubernetes-versions).

## Option 1: Helm (recommended)

```bash
helm repo add kubeuser https://openkube-hub.github.io/KubeUser
helm repo update

helm upgrade --install kubeuser kubeuser/kubeuser \
  --namespace kubeuser --create-namespace \
  --version <version> \
  --set env.KUBERNETES_API_SERVER="https://<api-server-your-users-reach>:6443"

# Verify
kubectl get pods -n kubeuser
kubectl get certificates -n kubeuser
```

- `env.KUBERNETES_API_SERVER` is the address written into every generated kubeconfig.
  The chart default, `https://127.0.0.1:6443`, only works from a control-plane node.
- List chart versions with `helm search repo kubeuser --versions`.
- All resource names are prefixed with the Helm release name.
- To check the chart signature before installing, see
  [Release verification](release-verification.md).

Every chart value is described in the [chart README](../helm/kubeuser/README.md); the
settings most installs change are in [Configuration](configuration.md).

## Option 2: Kustomize

```bash
git clone https://github.com/openkube-hub/KubeUser.git
cd KubeUser
kubectl apply -k config/default
kubectl wait --for=condition=ready pod -l control-plane=controller-manager -n kubeuser --timeout=120s
```

`config/default` creates the `kubeuser` namespace. Edit `KUBERNETES_API_SERVER` in
`config/manager/manager.yaml` before applying, for the same reason as with Helm.

## Local development

For a kind cluster with cert-manager and a locally built controller, run
`./hack/setup-cluster.sh` (see [hack/setup-cluster.md](../hack/setup-cluster.md)). To run
the controller from your machine against any cluster, see
[CONTRIBUTING.md](../CONTRIBUTING.md#getting-started).

## Upgrading

```bash
helm repo update
helm upgrade kubeuser kubeuser/kubeuser --namespace kubeuser --version <version> --reuse-values
```

Changing `authDefaults` only affects Users created after the upgrade. Existing Users
keep the defaults written into their spec when they were created.

## Uninstalling

Delete your `User` resources first so the controller can remove their bindings and
Secrets, then remove the release:

```bash
kubectl delete users --all
helm uninstall kubeuser --namespace kubeuser
```

With the default `crds.install: true`, the CRD is part of the release, so
`helm uninstall` also deletes the `users.auth.openkube.io` CRD and any User objects
that are left. Certificates already issued stay valid until they expire; see
[Security model](architecture.md#security-model).
