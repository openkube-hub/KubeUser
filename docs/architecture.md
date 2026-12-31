# Architecture

KubeUser is a single controller binary built with controller-runtime. It serves two
admission webhooks and runs one reconciler for the cluster-scoped `User` resource.

```
   ┌──────────────┐
   │   User CR    │   kubectl apply -f user.yaml
   └──────┬───────┘
          │
          ▼
   ┌──────────────────────────┐
   │   Admission webhooks     │   TLS via cert-manager
   │   • Mutating  (defaults) │
   │   • Validating (rules)   │
   └──────┬───────────────────┘
          │
          ▼
   ┌──────────────────────────┐
   │     User controller      │   reconcile loop
   └──┬─────────┬──────────┬──┘
      │         │          │
      ▼         ▼          ▼
   ┌──────┐ ┌──────────┐ ┌────────────┐
   │ CSR  │ │  Secret  │ │   RBAC     │
   │ API  │ │ kubecfg  │ │  Role &    │
   │      │ │ (+ key)  │ │  Cluster   │
   │signed│ │          │ │  Bindings  │
   └──────┘ └──────────┘ └────────────┘
```

## Components

| Component | What it does |
|---|---|
| Mutating webhook | Writes `ttl` and `autoRenew` defaults into new Users |
| Validating webhook | Rejects invalid Users: unknown auth type, TTL outside 24h–8760h, `renewBefore` over 90% of TTL, missing roles, reserved `system:` names. See [Webhook validation](webhook-validation.md) |
| User controller | Issues certificates, writes kubeconfigs, reconciles bindings, renews certificates and cleans up on delete |
| Leader election | With several replicas only the leader reconciles; every replica serves the webhooks |

## Issuing a certificate

1. RoleBindings and ClusterRoleBindings are created for the roles in the spec. From
   here the User shows phase `Active` and `Ready=True`, although no certificate
   exists yet.
2. The controller generates a private key and keeps it **only in memory**.
3. It creates a CSR for the configured signer (`kubernetes.io/kube-apiserver-client`
   by default) with `CN=<user>` and no groups.
4. Before approving, it checks the CSR against the key it holds: signer, usages,
   subject and public key. A CSR that does not match, for example one someone else
   created at the expected name, is deleted and replaced.
5. Once the signer has issued the certificate, the controller writes
   `<user>-kubeconfig` (certificate, key, cluster CA, API server address) in one write
   and sets `status.expiryTime`.

The kubeconfig Secret is the only place the private key is stored at rest.

## Renewing a certificate

Renewal is due when 33% of the lifetime is left, or at `spec.auth.renewBefore`. The
controller repeats the steps above with a new key and a new CSR, then replaces the
whole kubeconfig in a single write, so clients never see a half-updated Secret. If
the controller restarts mid-renewal, the in-memory key is gone and the renewal starts
again with a new key; the current kubeconfig stays valid meanwhile.

Requeues are aligned to `status.nextRenewalAt` with jitter, so many Users created at
once do not renew at the same moment. Denied or failed requests back off, and the
wait is shown in `status.renewalBackoff`. Details: [Auto-renewal](auto-renewal.md)
and [Certificate management](certificate-management.md).

## Deleting a User

A finalizer makes the controller remove the bindings, the kubeconfig Secret, any
in-flight key and the User's CSRs before the User goes away.

## Security model

- **Deleting a User does not revoke its certificate.** Kubernetes does not check
  revocation for client certificates, so a deleted user stays authenticated until the
  certificate expires, but has no bindings left. Use short TTLs where that matters.
- **Creating Users is a privileged action.** Anyone who can create or update a User
  can bind any existing Role or ClusterRole to it; KubeUser checks that the role
  exists, not whether the requester may grant it. Treat `create`/`update` on `users`
  like cluster-admin.
- **Kubeconfig Secrets hold private keys.** Anyone who can read Secrets in KubeUser's
  namespace can act as any user. Restrict Secret access there.
- **The controller is highly privileged.** It can read and write Secrets, approve
  CSRs for the configured signers and bind any role. Keep `rbac.signerResourceNames`
  narrow when you use a custom signer.

Deployment advice and how to report a vulnerability are in
[SECURITY.md](../SECURITY.md).
