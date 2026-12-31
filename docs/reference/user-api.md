# User API reference

`User` (`auth.openkube.io/v1alpha1`) is a cluster-scoped resource. For examples, see
the [User guide](../user-guide.md). The source of truth is
[`api/v1alpha1/user_types.go`](../../api/v1alpha1/user_types.go).

## Spec

| Field | Type | Required | Description |
|---|---|---|---|
| `spec.auth` | `AuthSpec` | **Yes** | Authentication settings |
| `spec.auth.type` | `string` | **Yes** | Auth method. Only `x509` is supported |
| `spec.auth.ttl` | `string` | No | Certificate lifetime as a Go duration (no `d` unit). Default `2160h`, written by the mutating webhook |
| `spec.auth.autoRenew` | `boolean` | No | Renew the certificate before it expires. Default `true`, written by the mutating webhook |
| `spec.auth.renewBefore` | `duration` | No | Renew this long before expiry instead of at 33% of the lifetime remaining. At most 90% of `ttl` |
| `spec.defaultNamespace` | `string` | No | Namespace of the generated kubeconfig context (default `default`). Must be a DNS-1123 label; the namespace does not have to exist. Changing it updates the kubeconfig without reissuing the certificate |
| `spec.email` | `string` | No | Reserved for the planned self-service bootstrap flow ([#111](https://github.com/openkube-hub/KubeUser/issues/111)); setting it has no effect yet. See [`spec.email` rules](#specemail-rules) |
| `spec.roles` | `[]RoleSpec` | No | Namespace-scoped bindings |
| `spec.roles[].namespace` | `string` | Yes | Target namespace |
| `spec.roles[].existingRole` | `string` | One of the two | An existing Role in that namespace |
| `spec.roles[].existingClusterRole` | `string` | One of the two | A ClusterRole bound inside that namespace |
| `spec.clusterRoles` | `[]ClusterRoleSpec` | No | Cluster-wide bindings |
| `spec.clusterRoles[].existingClusterRole` | `string` | Yes | An existing ClusterRole |

Each `spec.roles[]` entry sets exactly one of `existingRole` or `existingClusterRole`.

### Certificate lifetime limits

| Limit | Value | Notes |
|---|---|---|
| Minimum `ttl` | `24h` | Enforced by the validating webhook, to avoid renewal loops |
| Maximum `ttl` | `8760h` (1 year) | Enforced by the validating webhook. The signer may issue less (`kube-controller-manager --cluster-signing-duration`); KubeUser then keeps the shorter certificate and emits a `CertificateTTLCapped` warning. See [Signing duration caps](../cluster-compatibility.md#signing-duration-caps) |
| Default `ttl` | `2160h` (90 days) | Set with `authDefaults.ttl` in Helm, or `KUBEUSER_DEFAULT_TTL` |

All validation rules and their error messages are in
[Webhook validation](../webhook-validation.md).

### `spec.email` rules

A single plain ASCII address such as `user@example.com`: no display name, quotes,
spaces, IP literal or non-ASCII characters, and the local part starts with a letter,
digit or `_`. At most 254 characters, at most 64 before the `@`. Omit the field to
clear it.

The address is stored in plain text and visible to anyone who can read User objects.
Once the bootstrap flow ships, whoever can create or update a User decides where that
user's credential link is sent.

## Status

| Field | Description |
|---|---|
| `status.phase` | `Pending`, `Active`, `Renewing`, `Expired` or `Error`. `Active` is set once the bindings exist, before the certificate is issued. (`Ready` is in the enum but never set) |
| `status.message` | Human-readable detail for the current phase |
| `status.expiryTime` | `NotAfter` of the current certificate. Empty until the first certificate is issued; wait on this field for a new user's kubeconfig |
| `status.nextRenewalAt` | When the next automatic renewal is due |
| `status.rotationStep` | Progress of a running renewal: `CreatingCSR`, `WaitingForApproval`, `PerformingAtomicFlip`, `Finalizing` |
| `status.conditions` | `Ready` (set `True` once the bindings exist, before the certificate is issued) and `Renewing` (set to `False` once a renewal finishes) |
| `status.renewalHistory` | The last 10 renewal attempts, with result and CSR name |
| `status.renewalBackoff` | Set while renewal waits after denied or failed requests |
| `status.bootstrapPhase` | Reserved for the planned bootstrap flow |

## Printer columns

`kubectl get users` shows `Phase`, `AutoRenew`, `Expiry`, `NextRenewal` and `Age`.
`-o wide` adds `Bootstrap` and `Message`.

## Objects created per User

| Object | Name | Namespace |
|---|---|---|
| Secret with the kubeconfig (data key `config`, which also holds the private key) | `<user>-kubeconfig` | KubeUser's namespace (`kubeuser` by default) |
| Issuance CSR | `<user>-csr` | cluster-scoped |
| Renewal CSR, deleted after a successful renewal | `<user>-renewal-<uid prefix>` | cluster-scoped |
| RoleBinding per `spec.roles[]` entry | `<user>-<role>-<hash>-rb` | the entry's `namespace` |
| ClusterRoleBinding per `spec.clusterRoles[]` entry | `<user>-<role>-<hash>-crb` | cluster-scoped |

All objects carry the label `auth.openkube.io/user=<user>` except the kubeconfig
Secret, and all are removed when the User is deleted.
