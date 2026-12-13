/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// Earlier releases parked the private key of an in-flight request in a Secret
// and resumed from it on the next reconcile. Whether such a Secret was the
// operator's own could only be judged from metadata its creator controls, so
// a planted Secret could supply the key of a user's certificate (issue #146).
// In-flight keys now live in process memory only (package keystore). The two
// names stay reserved: nothing is created there any more, nothing found there
// is ever read, and whatever appears is deleted.
const (
	// IssuanceKeySecretSuffix names the retired pending-key Secret of an
	// initial issuance.
	IssuanceKeySecretSuffix = "-issuance-temp"
	// RotationKeySecretSuffix names the retired shadow Secret of a rotation.
	RotationKeySecretSuffix = "-rotation-temp"
)

// RetiredKeySecretNames returns the reserved Secret names of a User.
func RetiredKeySecretNames(username string) []string {
	return []string{username + IssuanceKeySecretSuffix, username + RotationKeySecretSuffix}
}

// RemoveRetiredKeySecrets deletes whatever sits at the reserved names of a
// User in the operator namespace: a leftover of an older release, or an
// object somebody else created. It looks at the object's identity only, never
// at its data, labels, annotations or owner references. No decision about key
// material, issuing, approving or flipping may depend on its outcome; a caller
// may only use the error to retry this housekeeping. A Secret that is already terminating is
// left alone, so one pinned by a finalizer costs no repeated delete.
func RemoveRetiredKeySecrets(ctx context.Context, c client.Client, username string) error {
	var errs []error
	for _, name := range RetiredKeySecretNames(username) {
		if err := removeRetiredKeySecret(ctx, c, name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func removeRetiredKeySecret(ctx context.Context, c client.Client, name string) error {
	var secret corev1.Secret
	key := types.NamespacedName{Name: name, Namespace: GetKubeUserNamespace()}
	if err := c.Get(ctx, key, &secret); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil
		}
		return fmt.Errorf("failed to look up reserved secret %s/%s: %w", key.Namespace, key.Name, err)
	}
	if !secret.DeletionTimestamp.IsZero() {
		return nil
	}
	if err := DeleteExactSecret(ctx, c, &secret); err != nil {
		return fmt.Errorf("failed to delete reserved secret %s/%s: %w", secret.Namespace, secret.Name, err)
	}
	logf.FromContext(ctx).Info("Deleted a secret at a reserved key-secret name; it was not read", "secret", secret.Name)
	return nil
}

// DeleteExactSecret deletes the object that was read, never a same-named
// Secret created after the read: the request carries the resourceVersion (and
// UID) that were observed. An object that is already gone counts as deleted.
func DeleteExactSecret(ctx context.Context, c client.Client, secret *corev1.Secret) error {
	resourceVersion := secret.ResourceVersion
	if resourceVersion == "" {
		return errors.New("refusing to delete a secret without an observed resourceVersion")
	}
	preconditions := client.Preconditions{ResourceVersion: &resourceVersion}
	if uid := secret.UID; uid != "" {
		preconditions.UID = &uid
	}
	return client.IgnoreNotFound(c.Delete(ctx, secret, preconditions))
}
