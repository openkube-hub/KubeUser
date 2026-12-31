# Changelog

All notable changes to this project will be documented in this file.
The format is loosely based on [Keep a Changelog](https://keepachangelog.com/).

Sections before 0.1.0 list only changes with upgrade impact; the full notes
for those releases are on the
[GitHub Releases](https://github.com/openkube-hub/KubeUser/releases) page.

## [Unreleased]

### Upgrade notes
- **The `<user>-key` Secret is gone; read the private key from the
  kubeconfig.** The key now lives only in `<user>-kubeconfig`, as the
  `client-key-data` of the kubeconfig under the `config` data key. Anything
  that read `key.pem` from `<user>-key` must read `client-key-data` instead.
  After the upgrade, the first reconcile of each User whose kubeconfig exists
  deletes a leftover `<user>-key`, but only when that Secret is owned by the
  User or holds the same key as the kubeconfig; any other Secret at that name
  is left in place and logged. The upgrade does not rewrite
  `<user>-kubeconfig`: certificates and keys already handed out stay valid.
- **Deleting `<user>-kubeconfig` out of band now yields a new key.** The
  controller still reissues the credential, but with no second copy of the key
  to reuse it generates a fresh one.
- **Downgrading to v0.2.0** recreates a `<user>-key` Secret holding a new key
  unrelated to the one in the kubeconfig. This is harmless for credentials:
  the existing kubeconfig keeps working, and the next rotation on v0.2.0
  overwrites both Secrets with a matching pair. An address in `spec.email` is
  a separate matter, see the note on re-applying the CRD below.
- **Restarting the controller restarts issuances and rotations that are in
  flight.** The private key of a credential that is being issued or rotated is
  now held only in the memory of the controller process. After a restart, a
  crash or a leader change, an unfinished issuance or rotation starts over
  with a new key and a new CSR. During a rotation the existing kubeconfig is
  not touched until the new one is written, so a credential in use stays
  valid; a User waiting for its first kubeconfig, or for the near-expiry
  reissue used when `autoRenew` is off (which deletes the old kubeconfig
  first), waits a little longer. This applies
  to the upgrade itself: an issuance or rotation in flight during the upgrade
  starts over, and a `<user>-rotation-temp` Secret left by the old version is
  deleted without being read. A key is not used after 24 hours, so a signer
  that needs longer than that, or longer than the controller stays up, can
  never complete a request. See #146.
- **Leader election is required with more than one replica.** It is on by
  default. With `--leader-elect=false` and several replicas, each pod would
  hold a different in-memory key for the same User and they would keep
  replacing each other's CSR. The controller logs a warning at startup when
  leader election is off. See #146.
- **`<user>-issuance-temp` and `<user>-rotation-temp` are reserved Secret
  names in the operator namespace.** The controller creates nothing there,
  never reads what it finds there, and deletes it when it reconciles that
  User. Do not use these names for your own Secrets. It is still good practice
  to grant `create` on Secrets in the operator namespace to the controller
  only. See #146.
- **The fix for #146 is complete only when every old controller pod is gone.**
  During a rolling update a pod of the old version that still holds the leader
  lease keeps trusting `<user>-rotation-temp`.
- **Re-apply the CRD if Helm does not manage it for you, and set `spec.email`
  only after the new controller is fully rolled out.** This release adds
  `spec.email`, `status.bootstrapPhase` and `status.bootstrapTokenExpiresAt` to
  the `User` CRD. `helm upgrade` updates the CRD automatically while
  `crds.install: true` (the default). With `crds.install: false`, kustomize
  (`kubectl apply -k config/default`) or `make install`, apply the new CRD
  first, otherwise the API server prunes the new fields on write. A controller
  from an earlier release does not know the new fields. It removes
  `spec.email` from a User when it adds the finalizer, which affects Users
  created while an old controller is still running (during the rollout or
  after a rollback), and it clears `status.bootstrapPhase` and
  `status.bootstrapTokenExpiresAt` on every status write. Both happen without
  an error. Nothing writes the status fields in this release, so today only
  the address can be lost.

- **The Helm chart now checks values against `values.schema.json`.** An
  unknown key at the top level or inside a chart-owned block (`image`,
  `serviceAccount`, `podDisruptionBudget`, `manager`, `webhook`, `metrics`,
  `authDefaults`, `rbac`, `crds`), or a value of the wrong type, now fails
  `helm install` / `helm upgrade` instead of being ignored. Kubernetes objects
  passed through (`resources`, probes, `affinity`, `tolerations`,
  `nodeSelector`, security contexts, labels and annotations) and `env` are not
  restricted. Run `helm template` with your values file before upgrading.

### Security
- **A planted key Secret can no longer supply the private key of a user's
  certificate.** A caller with `create` on Secrets in the operator namespace
  and `get` on Users could create `<user>-rotation-temp` holding their own
  private key and an owner reference forged from the User's UID, which is
  readable. The operator took the Secret for its own unfinished rotation,
  requested and approved a certificate for that key and wrote the key into
  `<user>-kubeconfig`, giving the caller a working credential for that user.
  Affected: every release that resumes a rotation from `<user>-rotation-temp`,
  including v0.1.0 and v0.2.0; the owner-reference check added for #115 does
  not prevent it. The controller now never reads key material from the API
  server: in-flight keys are generated and held in process memory, and
  anything at the two reserved names is deleted unread. Kubernetes cannot
  revoke a client certificate that was already issued, so the upgrade does not
  invalidate a certificate obtained this way. If you suspect abuse, force a
  reissue of the affected Users (delete `<user>-kubeconfig`, or change
  `spec.auth.ttl` by more than 10%, and check that `client-key-data` changed)
  so that the kubeconfig holds a key only the controller generated, and review
  the API server audit log for Secrets created at these names and for the
  CSRs of those Users. The earlier certificate stays valid until it expires;
  to cut access off sooner, remove the User's role bindings or replace the
  User with one of a different name. See #146.

### Added
- **`values.schema.json` for the Helm chart.** Artifact Hub shows the values
  reference, and Helm rejects misspelled keys, wrong types and values outside
  the allowed set (`image.pullPolicy`, the webhook failure policies, Service
  types). A new `helm` job in the Lint workflow runs `hack/test-helm-chart.sh`
  on pull requests, which lints and renders the chart, including
  `values-example.yaml` (it set the removed `webhook.failurePolicy` key and no
  longer rendered), and checks that invalid values are rejected. See #172.
- **`spec.email`, `status.bootstrapPhase` and
  `status.bootstrapTokenExpiresAt`** prepare the `User` API for the
  self-service kubeconfig bootstrap (#111). Nothing reads or writes them yet,
  so existing Users reconcile exactly as before. `spec.email` is optional and
  must be a single plain ASCII address such as `user@example.com`, enforced by
  both the CRD schema and the validating webhook; the accepted grammar is
  deliberately narrower than RFC 5322 and may be widened later.
  `status.bootstrapPhase` is one of `NotConfigured`, `Pending`, `Sent` or
  `Consumed`, and is shown as the `Bootstrap` column of
  `kubectl get users -o wide`. See #102.

### Changed
- **Shorter README; details moved to `docs/`.** Installation, the user guide,
  the User API reference, configuration and architecture now have their own
  pages, indexed in `docs/README.md`; planned work is in `ROADMAP.md`. Stale
  facts were corrected: the code default of `KUBERNETES_API_SERVER`, three
  undocumented environment variables, the cert-manager version, and a
  non-existent `AutoRenewal` condition. `docs/metrics-implementation.md` was
  removed.
- **The private key is stored in one Secret instead of two.** Initial issuance
  no longer writes `<user>-key`. While the CSR is created, approved and signed,
  the key is held in controller memory and nowhere else; it is written once,
  into `<user>-kubeconfig`. The finalizer still deletes a `<user>-key` by name
  for one more release, to cover Users deleted before their first reconcile on
  this version; this also removes a Secret the migration left in place. See
  #101.
- **Rotation no longer writes `<user>-rotation-temp`.** The new key of a
  rotation is held in controller memory until the flip writes it into
  `<user>-kubeconfig`, and the renewal CSR name is derived from the User on
  every pass. The label `auth.openkube.io/shadow` and the annotation
  `auth.openkube.io/csr-name` are no longer written or read. The finalizer
  deletes both reserved names by name. See #146.
- **Rotation error metric values changed.** The `error_type` label of the
  rotation error counter no longer takes the values `shadow_secret_check` and
  `shadow_secret_untrusted`; `key_generation` is new. Update dashboards or
  alerts that filter on the removed values. The Warning events
  `ShadowSecretUntrusted` and `RotationCorrupted` are gone as well: a Secret
  found at a reserved name is deleted and reported in the controller log
  only. `status.rotationStep` no longer takes the value `GeneratingKey`; it
  stays in the CRD enum for compatibility. See #146.
- **A CSR that the controller replaces is removed even when it carries
  finalizers.** A CSR found under a deterministic name that does not match
  the controller's key is stripped of its finalizers and deleted by UID before
  a new one is created, and a CSR that is already terminating is never
  approved. See #146.

### Fixed
- **A denied or failed renewal CSR no longer stalls rotation for 24 hours.**
  The rotation kept the key of the request and resumed the same denied CSR on
  every pass until the key aged out; a CSR the signer marked `Failed` waited
  for a certificate that never came. Such a CSR now ends the attempt: the key
  is dropped, the CSR deleted, and the next attempt uses a new key and a new
  CSR after a backoff of 1 minute, doubling to at most 1 hour, recorded in
  the new optional `status.renewalBackoff`. A completed rotation, a spec
  change, or no rotation being due clears it. When no rotation is due, a key
  left by a failed attempt is now dropped and a stale `status.rotationStep`
  cleared whatever the phase, so a later rotation always starts with a new key.
- **A signer that caps certificate lifetimes no longer causes an endless
  rotation loop.** When the signer issued a certificate shorter than
  `spec.auth.ttl` (for example `kube-controller-manager
  --cluster-signing-duration=720h` with the default `2160h`), the TTL-change
  check saw a different TTL after every rotation and rewrote the kubeconfig
  about once a second. The kubeconfig Secret now records the TTL its
  certificate was requested with (`auth.openkube.io/requested-ttl`); a
  certificate requested with the current TTL is kept, and a
  `Warning CertificateTTLCapped` event reports the cap. After a rotation,
  renewal is scheduled from the issued lifetime instead of `spec.auth.ttl`,
  which otherwise rotated a capped certificate every few hours. With
  `autoRenew: false` the near-expiry reissue threshold is now a quarter of
  the issued lifetime: a quarter of the spec TTL could exceed the whole
  capped certificate (540h against a 500h cap), so every new certificate was
  deleted and reissued at once. A kubeconfig
  written by an older release is rotated once to record the annotation. See
  #151.
- **A short `renewBefore` no longer deletes the kubeconfig at 75% of its
  life.** The near-expiry reissue deletes `<user>-kubeconfig` and issues a new
  credential once a quarter of the TTL is left. It ran for every User, so an
  `autoRenew: true` User with `renewBefore` below a quarter of the TTL lost its
  kubeconfig for a few seconds and got a credential from scratch, before the
  rotation manager would renew it in place at the time `renewBefore` sets.
  With `autoRenew: true` the reissue now only replaces a certificate that has
  already expired; renewal goes through the rotation manager. `autoRenew:
  false` keeps the reissue at 75% of life. Every reissue now emits a
  `CertificateReissued` event on the User with the reason. See #152.
- **A User no longer stays in `Renewing` when no rotation is due.** A rotation
  only makes progress while its trigger holds (renewal due, or a TTL change).
  A User left in `Renewing` after that trigger went away, after a restart, or
  after a lost status write stayed there until the next renewal, or forever
  with `autoRenew: false`. Such a User is now put back to its normal phase,
  and an unfinished rotation starts over if it becomes due again. See #146.
- **The rotation flip is a single atomic write.** Rotation used to update
  `<user>-key` and then `<user>-kubeconfig`, with a best-effort rollback if the
  second write failed, so a crash between the two could leave the Secrets
  holding different keys. The flip now updates only `<user>-kubeconfig`, which
  the API server applies entirely or not at all; there is no rollback path, and
  a failed write is retried on the next reconcile with the same key and
  certificate, as long as the controller process is still the same. See #101.
- **An unowned leftover `<user>-key` no longer blocks reconciliation.**
  Releases before v0.1.0 wrote `<user>-key` without an owner reference, and
  since v0.1.0 such a Secret was refused as untrusted on every reconcile, which
  failed the User until someone deleted it by hand. `<user>-key` is no longer
  read as a key source: a leftover that holds the same key as the kubeconfig is
  deleted, and any other one is ignored. See #101.
- **A missing `<user>-kubeconfig` is reissued instead of failing every
  reconcile.** When the kubeconfig Secret was absent while
  `status.expiryTime` was still set (the Secret was deleted out of band, or
  removed by the near-expiry reissue of a User with `autoRenew: false`), the
  TTL check panicked with an integer division by zero on every pass. With the
  default `renewBefore` the User stayed without a kubeconfig until the old
  certificate was within four days of expiry. The check now skips a missing
  kubeconfig and issuance recreates it.
- **A certificate is checked against the private key before the kubeconfig is
  written.** Issuance and rotation read the signed certificate from a CSR with
  a deterministic name. A leftover CSR of an interrupted attempt could be
  paired with a newer key, producing a kubeconfig that cannot authenticate
  while the User reports `Active`. A certificate whose public key does not
  match is now rejected, its CSR is deleted, and the next reconcile requests a
  new one for the same key.

## [0.2.0] - 2026-12-02

### Upgrade notes
- **Re-apply the CRD if you did not install with Helm.** This release adds a
  field to the `User` CRD. `helm upgrade` updates it automatically (the chart
  ships the CRD as a template while `crds.install: true`, the default). With
  `crds.install: false`, kustomize (`kubectl apply -k config/default`) or
  `make install`, apply the new CRD before rolling out the controller,
  otherwise the API server prunes `spec.defaultNamespace` on write.

### Added
- **`spec.defaultNamespace`** sets the namespace of the generated kubeconfig
  context, so `kubectl` commands land in the user's working namespace without
  `-n`. Optional; when unset the context namespace stays `default`, and
  existing kubeconfigs are unchanged. Must be a DNS-1123 label (enforced by the
  CRD schema and the validating webhook); the namespace is not required to
  exist or to match a `spec.roles[].namespace`. Changing the field on an
  existing User rewrites the context namespace of its current kubeconfig in
  place, keeping the same certificate and key; rotations keep the configured
  namespace. See #89.

## [0.1.3] - 2026-11-05

### Upgrade notes
- **The CRD schema is stricter.** Re-apply the CRD if you did not install with
  Helm (see 0.2.0). Objects the controller wrote are unaffected; values that
  only a direct API write could have produced are now rejected:
  - `status.phase` and `status.rotationStep` are enums. Every value the
    controller has ever written is in them, including `Ready`.
  - `status.renewalHistory` is capped at 10 entries. A history already over
    the cap is trimmed to the newest 10 the next time the controller records
    a renewal attempt.
  - Each `spec.roles[]` entry must set exactly one of `existingRole` or
    `existingClusterRole`, now enforced by a CEL rule in the CRD even when the
    webhook is unavailable. An entry that violated this could never reconcile
    its RBAC anyway.

### Changed
- **`status.expiryTime` is typed as a timestamp.** It serializes to the same
  RFC3339 string as before, so the change is wire-compatible; the schema gains
  `format: date-time`. See #61.
- **`status.phase` and `status.rotationStep` are named types with CRD enums**
  (`UserPhase`, `RotationStep` in `api/v1alpha1`). Go consumers can compare
  against typed constants instead of importing controller internals. See #62.
- **Managed-Kubernetes support claims corrected.** The README advertised
  "Managed K8s Support — configurable CSR signers for EKS, GKE, and vanilla
  clusters". That was wrong for EKS: AWS does not expose a signer that issues
  client certificates (`beta.eks.amazonaws.com/app-serving` permits only
  `["key encipherment", "digital signature", "server auth"]` and the AWS docs
  state "Client certificate signing is not supported"), so CSRs reach
  `Approved`, are never issued, and no kubeconfig is ever produced —
  reproduced on a real EKS cluster. Docs now state the actual requirement (a
  signer issuing `client auth` certs from a CA in the API server's
  `--client-ca-file`), mark EKS unsupported with alternatives, mark GKE/AKS
  unverified, and ship a copy-paste preflight check. New doc:
  `docs/cluster-compatibility.md`. See
  [aws/containers-roadmap#1856](https://github.com/aws/containers-roadmap/issues/1856).
- Renewal and requeue jitter use `math/rand/v2`. An already-expired
  certificate no longer makes the exported `GetRequeueAfter` panic. See #67.

### Added
- CRD validation: enums on `status.phase` / `status.rotationStep` (#62),
  `MaxItems=10` on `status.renewalHistory` (#71), and the CEL exclusivity rule
  on `spec.roles[]` (#70). See the upgrade notes above.

### Removed
- `beta.eks.amazonaws.com/app-client` from the default CSR signer RBAC grant
  (`config/rbac/role.yaml`, kubebuilder marker) and from the Helm values
  comments. No such signer exists — the EKS signer is
  `beta.eks.amazonaws.com/app-serving`, and it is serving-only — so the grant
  was dead configuration that only widened what the controller could approve.
  Clusters with a genuine custom signer continue to set `signerName` and
  `rbac.signerResourceNames` explicitly.

## [0.1.2] - 2026-09-26

### Changed
- **Generated RoleBinding/ClusterRoleBinding names.** The scheme moved from
  `<user>-<role>-rb` / `<user>-<role>-crb` to
  `<user>-<sanitized-role>-<digest>-rb` / `-crb`, where the digest covers
  (user, RoleRef kind, namespace, reference name). The old format omitted the
  RoleRef kind, so a `Role` and a `ClusterRole` of the same name in the same
  namespace collided on a single object name (see below). Secondarily, the old
  format interpolated the reference verbatim: the apiserver accepts that —
  binding names are validated with the laxer RBAC path-segment rules, so
  `alice-system:basic-user-rb` is legal — but the result was neither a valid
  DNS subdomain nor length-bounded. Generated names are now valid DNS
  subdomains for every valid reference and stay within the 253-char budget.
  **Migration is automatic:** on first reconcile after upgrade the controller
  creates the new-scheme binding and reaps the legacy one in the same pass, so
  the grant is never absent in between. Operators or tooling that hardcode
  generated binding names must switch to the `auth.openkube.io/user` label
  selector, which is unchanged. See #93.
- **`spec.roles` uniqueness now includes the RoleRef kind.** A namespaced
  `Role` and a `ClusterRole` of the same name in the same namespace are
  distinct grants and are admitted as two bindings. This relaxes the blanket
  rejection added in #91, which was a stopgap for the fact that both collapsed
  onto one generated object name. Genuine duplicates are still rejected at
  admission and by the controller backstop. See #93.

## [0.1.1] - 2026-09-13

### Upgrade notes
- **Helm: `webhook.failurePolicy` was removed** and the chart now fails
  install/upgrade if it is still set. Use `webhook.mutating.failurePolicy`
  (default `Ignore`) and `webhook.validating.failurePolicy` (default `Fail`).
  See #38.
- **Helm: a PodDisruptionBudget is created by default**
  (`podDisruptionBudget.enabled: true`, `minAvailable: 1`). With the default
  2 replicas this allows one voluntary disruption at a time; single-replica
  installs should disable it, or node drains will block.
- **Go 1.26** is required to build from source. See #87.

### Changed
- **The mutating webhook fails open** (`failurePolicy: Ignore`). It only fills
  in TTL and autoRenew defaults, which the controller re-derives on every
  reconcile, so a controller restart or node drain no longer blocks User
  create/update cluster-wide. The validating webhook stays `Fail`. See #38.
- **Error retries go through the workqueue rate limiter**: per-item
  exponential backoff (1s to 5m) plus an overall 10 QPS / 100 burst bucket.
  Previously failing Users all requeued at a fixed 5s, which caused a
  thundering herd during CSR API or control-plane outages. See #41.
- **Renewal safety floor unified at 15 minutes.** `status.nextRenewalAt` and
  the requeue timer now come from the same calculation; for short-lived
  certificates the status field could previously show a renewal time up to
  13 minutes earlier than the actual one. See #60.
- The controller ClusterRole grants `create` and `patch` on `events`
  cluster-wide. Events for cluster-scoped Users are written outside the
  controller namespace, so every event emitted before this was rejected.

### Fixed
- Switching a `spec.roles[]` entry between `existingRole` and
  `existingClusterRole` with the same name left the User stuck in `Error`,
  because `RoleRef` is immutable. The RoleBinding is now recreated, with a
  `RoleBindingRecreated` event. See #92.
- Removed a data race in the reconciler's lazy initialization of its auth and
  renewal managers. See #64.

### Added
- `examples/` with ready-to-apply Users and curated Roles/ClusterRoles
  (`kubeuser-viewer`, `-developer`, `-namespace-admin`, `-readonly`). See #27.
- Simplified Chinese README (`README-zh_CN.md`).

## [0.1.0] - 2026-08-25

### Security
- **Planted shadow or key Secrets are no longer trusted.** A caller with
  `create` on Secrets in the operator namespace could plant
  `<user>-rotation-temp` or `<user>-key` with their own private key, and the
  operator would sign a certificate for it and write that key into the target
  user's kubeconfig. Both Secrets are now reused only when their
  OwnerReference matches the User's UID; a planted shadow Secret is deleted
  and a Warning event is emitted. See #115.
- **Planted CSRs are no longer approved.** A caller who could create CSRs
  (but not approve them) could pre-create one under a user's deterministic CSR
  name with their own key, and the operator would approve it. Both issuance
  and renewal now verify the CSR's public key, signer, usages, CN and empty
  Organization against the operator-held key before approval, and recreate the
  CSR on any mismatch. See #114.

## [0.0.11] - 2026-07-22

### Added
- Configurable kubeconfig cluster name: Helm `clusterName` /
  `KUBEUSER_CLUSTER_NAME` (default `cluster`), which also names the context
  `<user>@<clusterName>`. See #88.
- CRD bounds: `MaxItems=100` on `spec.roles` and `spec.clusterRoles`,
  `MaxLength=253` on namespace and role names, and `spec.clusterRoles` is a
  list map keyed on `existingClusterRole`, so duplicates are rejected by the
  API server.

### Changed
- Duplicate `spec.roles` / `spec.clusterRoles` entries are rejected (at
  admission and by the controller) instead of being silently dropped. See #91.
- User names with the reserved `system:` prefix are rejected.

## [0.0.6] - 2026-05-16

### Changed
- **Pod termination behavior.** `terminationGracePeriodSeconds` increased from
  `10` to `45` to accommodate the new `GracefulShutdownTimeout: 30s` drain
  window. SREs running this operator with strict PodDisruptionBudgets or
  tight rolling-update budgets should be aware that node drains and rolling
  updates may now wait up to ~45s per pod (was ~10s). Configurable via
  `terminationGracePeriodSeconds` and `manager.gracefulShutdownTimeoutSeconds`
  in the Helm chart, or via `KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT` env var on
  the binary. See #51.

### Added
- Manager voluntarily releases the leader-election lease on SIGTERM
  (`LeaderElectionReleaseOnCancel: true`). Leader handoff on graceful pod
  termination drops from ~15s to <1s in HA deployments. See #51.
- Helm chart enforces `terminationGracePeriodSeconds > GracefulShutdownTimeout`
  with a `fail` template at install/upgrade time. Misconfigurations now error
  at deploy time instead of producing a pod kubelet will SIGKILL mid-drain.
- `--graceful-shutdown-timeout` CLI flag and `KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT`
  env var expose the drain window without rebuilding the binary.

### Removed
- Package-level `activeReconcileCount` counter. Replaced by controller-runtime's
  built-in `workqueue_depth{name="user"}` metric. Existing Prometheus alerts
  referencing `kubeuser_workqueue_depth` must be repointed to `workqueue_depth`.

[Unreleased]: https://github.com/openkube-hub/KubeUser/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/openkube-hub/KubeUser/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/openkube-hub/KubeUser/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/openkube-hub/KubeUser/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/openkube-hub/KubeUser/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/openkube-hub/KubeUser/compare/v0.0.12...v0.1.0
[0.0.11]: https://github.com/openkube-hub/KubeUser/compare/v0.0.10...v0.0.11
[0.0.6]: https://github.com/openkube-hub/KubeUser/releases/tag/v0.0.6
