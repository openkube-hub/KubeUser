/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package v1alpha1

// GroupName is the API group for all KubeUser resources. Single source of
// truth — every label, annotation, and finalizer constant in this file
// derives from it, and groupversion_info.go uses the same value for the
// CRD GroupVersion. Changing this string is a breaking API change.
const GroupName = "auth.openkube.io"

// Labels identify operator-managed resources. Treated as public contract:
// external tooling, dashboards, and kubectl selectors may depend on these
// values — they cannot be changed without a major-version bump.
const (
	UserLabel     = GroupName + "/user"     // value: <username>
	RotationLabel = GroupName + "/rotation" // value: "true" during a rotation
	ShadowLabel   = GroupName + "/shadow"   // retired: no longer written, see below
	RenewalLabel  = GroupName + "/renewal"  // value: "true" on the renewal CSR
)

// ShadowLabel (above) and CSRNameAnnotation are retired. Up to v0.2.0 the
// controller parked the private key of a rotation in progress in the Secret
// <user>-rotation-temp, marked it with ShadowLabel and recorded the name of
// the in-flight CSR in CSRNameAnnotation. Since the fix for issue #146 the key
// of an in-flight rotation lives in controller memory only, no such Secret is
// created, and the renewal CSR name is derived from the User on every pass.
// The controller neither writes nor reads either value. The constants are
// kept because the label is part of the public contract described above and
// objects created by older releases may still carry them.
const CSRNameAnnotation = GroupName + "/csr-name"

// RequestedTTLAnnotation is set on <user>-kubeconfig to the certificate
// lifetime the controller asked the signer for (the CSR's
// spec.expirationSeconds), as a Go duration. A signer may issue a shorter
// certificate than requested; this records what the certificate in the
// Secret was requested with, so a capped certificate is not mistaken for one
// issued for an older spec.auth.ttl.
const RequestedTTLAnnotation = GroupName + "/requested-ttl"

// UserFinalizer holds User deletion until controller cleanup completes.
// Stored on User.Finalizers; removed only after CleanupUserResources
// successfully purges every managed resource.
const UserFinalizer = GroupName + "/finalizer"
