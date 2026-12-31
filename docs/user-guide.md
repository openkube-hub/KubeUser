# User guide

How to describe users with the `User` resource and hand out their kubeconfigs. Every
field is listed in the [User API reference](reference/user-api.md).

`User` is cluster-scoped. Its kubeconfig Secret is created in the namespace KubeUser
runs in (`kubeuser` by default).

## How defaults work

A mutating webhook writes defaults into the spec when a User is created:

```yaml
# You submit:
spec:
  auth:
    type: x509

# The webhook stores:
spec:
  auth:
    type: x509
    ttl: "2160h"      # from KUBEUSER_DEFAULT_TTL
    autoRenew: true   # from KUBEUSER_DEFAULT_AUTORENEW
```

Check what was stored with `kubectl get user <name> -o yaml`. To change the defaults
with Helm:

```bash
helm upgrade kubeuser kubeuser/kubeuser --namespace kubeuser --reuse-values \
  --set authDefaults.ttl=720h \
  --set authDefaults.autoRenew=false
```

New defaults only apply to Users created after the change. Existing Users keep the
values stored in their spec.

## Namespace-scoped access

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: alice
spec:
  auth:
    type: x509        # required; x509 is the only type
    ttl: "72h"        # optional, default 2160h (90 days)
    autoRenew: false  # optional, default true
  defaultNamespace: "development"  # optional; namespace of the kubeconfig context
  roles:
    - namespace: "development"
      existingRole: "developer"
    - namespace: "staging"
      existingRole: "viewer"
```

## Cluster-wide access

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: bob-admin
spec:
  auth:
    type: x509
  clusterRoles:
    - existingClusterRole: "cluster-admin"
```

## Mixed permissions

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: contractor-jane
spec:
  auth:
    type: x509
    ttl: "720h"         # 30 days
    autoRenew: true
    renewBefore: "72h"  # renew 3 days before expiry instead of at 33% remaining
  roles:
    - namespace: "project-x"
      existingRole: "developer"
    - namespace: "monitoring"
      existingClusterRole: "view"   # a ClusterRole bound inside one namespace
  clusterRoles:
    - existingClusterRole: "view"
```

Each `roles[]` entry sets exactly one of `existingRole` or `existingClusterRole`. The
referenced roles must already exist; [`examples/rbac/`](../examples/rbac/) has starter
ClusterRoles, and [`examples/users/`](../examples/users/) has more User manifests.

## Get a user's kubeconfig

The Secret appears once the certificate is issued, usually within seconds. Wait for
`status.expiryTime` to be set:

```bash
kubectl wait --for=jsonpath='{.status.expiryTime}' user/<username> --timeout=120s

kubectl get secret <username>-kubeconfig -n kubeuser \
  -o jsonpath='{.data.config}' | base64 -d > <username>.kubeconfig

kubectl --kubeconfig <username>.kubeconfig auth whoami
```

When the certificate is renewed, the Secret is rewritten in place. Users who copied
the kubeconfig earlier need to fetch it again before the old certificate expires.

## Check a user's state

```bash
kubectl get users              # Phase, AutoRenew, Expiry, NextRenewal, Age
kubectl get users -o wide      # adds Bootstrap and Message
kubectl describe user alice    # conditions and events
```

Phase `Active` and the `Ready` condition are set as soon as the role bindings exist,
before the certificate is issued, so don't use them to wait for a new user's
kubeconfig; wait for `status.expiryTime` as shown above. While a certificate is being
renewed, `status.phase` is `Renewing` and `status.rotationStep` shows the step.
Renewal timing is explained in [Auto-renewal](auto-renewal.md).

## Removing access

Deleting a User removes its RoleBindings, ClusterRoleBindings and kubeconfig Secret
right away. **The certificate itself stays cryptographically valid until it
expires**, because Kubernetes does not check revocation for client certificates. With
the bindings gone the user is authenticated but not authorized.

For short-lived access, use a short `ttl` with `autoRenew: false`. More detail is in
[Security model](architecture.md#security-model).
