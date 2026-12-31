# Roadmap

This roadmap lists planned work. It is not a promise of dates; priorities are discussed
in issues. Open an issue to propose something new.

## Next: self-service kubeconfig bootstrap and sync

Tracking epic: [#111](https://github.com/openkube-hub/KubeUser/issues/111).

A user receives a single-use bootstrap link by email, runs `kubeuser init` to fetch
their kubeconfig, and later runs `kubeuser sync` to pick up renewed credentials. `sync`
reads the user's own kubeconfig Secret through the API server (RBAC self-read), so no
admin has to copy Secrets by hand.

Done so far: the redundant `<user>-key` Secret was removed (#101), and `spec.email` and
`status.bootstrapPhase` were added to the API (#102). Remaining pieces are tracked in
the epic.

## Planned

- **kubectl plugin**: `kubectl kubeuser kubeconfig <name>` instead of the manual
  `kubectl get secret | base64 -d` flow.
- **Deletion warning**: an admission warning and a Warning event when a User is
  deleted, stating that issued certificates stay valid until they expire.
- **Key algorithm choice**: ECDSA keys through a `spec.auth.keyAlgorithm` field
  ([#68](https://github.com/openkube-hub/KubeUser/issues/68)).

## Ideas, not yet scheduled

- Rotation of the signing CA
- Integration with external certificate authorities
- Notifications for renewal events

## Not planned

- **OIDC authentication** ([#22](https://github.com/openkube-hub/KubeUser/issues/22),
  closed). The webhook rejects `type: oidc`.
- **A UserGroup resource** ([#21](https://github.com/openkube-hub/KubeUser/issues/21),
  closed).
