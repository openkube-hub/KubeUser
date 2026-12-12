/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package certs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// The private key of an issued credential lives in exactly one place: the
// client-key-data of <user>-kubeconfig. Initial issuance needs the key to
// survive several reconcile passes before that Secret can be written (create
// CSR, approve, wait for the signer), so until then it is parked in a
// transient <user>-issuance-temp Secret that is removed as soon as the
// kubeconfig exists.
const (
	// PendingKeySecretSuffix names the transient Secret that holds the private
	// key of an in-flight initial issuance.
	PendingKeySecretSuffix = "-issuance-temp"
	// LegacyKeySecretSuffix names the Secret that releases up to v0.2.0 kept
	// as a permanent second copy of the private key (issue #101). It is never
	// written any more; leftovers are removed once the kubeconfig exists.
	LegacyKeySecretSuffix = "-key"

	keySecretDataKey = "key.pem"
)

func pendingKeySecretName(username string) string { return username + PendingKeySecretSuffix }

func legacyKeySecretName(username string) string { return username + LegacyKeySecretSuffix }

// ensurePendingKey returns the private key of the in-flight initial issuance,
// generating and persisting a new 2048-bit RSA key when none is pending.
func ensurePendingKey(ctx context.Context, r client.Client, user *authv1alpha1.User) ([]byte, error) {
	name := pendingKeySecretName(user.Name)
	var secret corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: helpers.GetKubeUserNamespace()}, &secret)
	if err == nil {
		return loadPendingKey(ctx, r, &secret, user)
	}
	if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("failed to get pending key secret: %w", err)
	}
	return createPendingKey(ctx, r, user, name)
}

// loadPendingKey returns the key held by an existing pending-key Secret after
// checking that this operator created it for this User and that it holds a
// usable key. Anything else sitting at the deterministic name is deleted and
// reported: resuming from it would sign a certificate for key material the
// operator did not generate (the key-planting impersonation of issue #115),
// and leaving it in place would block issuance until someone removed it by
// hand. The next pass starts over with a fresh key.
func loadPendingKey(ctx context.Context, r client.Client, secret *corev1.Secret, user *authv1alpha1.User) ([]byte, error) {
	reason := pendingKeyRejection(secret, user)
	if reason == "" {
		logf.FromContext(ctx).Info("Using pending private key", "secret", secret.Name)
		return secret.Data[keySecretDataKey], nil
	}
	if err := deleteExactSecret(ctx, r, secret); err != nil {
		return nil, fmt.Errorf("pending key secret %s/%s %s and could not be deleted: %w",
			secret.Namespace, secret.Name, reason, err)
	}
	return nil, fmt.Errorf("pending key secret %s/%s %s; deleted it, issuance restarts with a fresh key",
		secret.Namespace, secret.Name, reason)
}

// pendingKeyRejection explains why a pending-key Secret must not be used, or
// returns "" when it is trustworthy.
func pendingKeyRejection(secret *corev1.Secret, user *authv1alpha1.User) string {
	if !helpers.IsControlledByUser(secret, user) {
		return fmt.Sprintf("is not controlled by user %s (uid=%s), refusing potentially planted key material", user.Name, user.UID)
	}
	if !isRSAPrivateKeyPEM(secret.Data[keySecretDataKey]) {
		return "does not hold a usable RSA private key"
	}
	return ""
}

func isRSAPrivateKeyPEM(keyPEM []byte) bool {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return false
	}
	_, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	return err == nil
}

func createPendingKey(ctx context.Context, r client.Client, user *authv1alpha1.User, name string) ([]byte, error) {
	logger := logf.FromContext(ctx)
	logger.Info("Generating new private key", "secret", name)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	if err := r.Create(ctx, newPendingKeySecret(user, name, keyPEM)); err != nil {
		return nil, fmt.Errorf("failed to create pending key secret: %w", err)
	}
	logger.Info("Created pending key secret", "secret", name)
	return keyPEM, nil
}

// newPendingKeySecret builds the transient Secret. The owner reference is the
// anchor of the trust check in loadPendingKey and lets garbage collection
// remove the Secret with its User; the user label lets the finalizer find it.
func newPendingKeySecret(user *authv1alpha1.User, name string, keyPEM []byte) *corev1.Secret {
	isTrue := true
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: helpers.GetKubeUserNamespace(),
			Labels:    map[string]string{authv1alpha1.UserLabel: user.Name},
			OwnerReferences: []metav1.OwnerReference{
				{
					// Hardcoded: cache-returned objects have empty TypeMeta and GC ignores refs with empty APIVersion/Kind.
					APIVersion:         authv1alpha1.GroupVersion.String(),
					Kind:               "User",
					Name:               user.Name,
					UID:                user.UID,
					Controller:         &isTrue,
					BlockOwnerDeletion: &isTrue,
				},
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{keySecretDataKey: keyPEM},
	}
}

// removePendingKey deletes the pending-key Secret once the kubeconfig holds
// the key. A steady-state call finds nothing in the cache and sends no request.
func removePendingKey(ctx context.Context, r client.Client, username string) error {
	var secret corev1.Secret
	key := types.NamespacedName{Name: pendingKeySecretName(username), Namespace: helpers.GetKubeUserNamespace()}
	if err := r.Get(ctx, key, &secret); err != nil {
		return client.IgnoreNotFound(err)
	}
	if err := deleteExactSecret(ctx, r, &secret); err != nil {
		return fmt.Errorf("failed to delete pending key secret %s/%s: %w", secret.Namespace, secret.Name, err)
	}
	logf.FromContext(ctx).Info("Deleted pending key secret, the kubeconfig now holds the key", "secret", secret.Name)
	return nil
}

// removeLegacyKeySecret deletes a <user>-key Secret left behind by a release
// that kept the private key in two Secrets. cfgSecret is the User's existing
// kubeconfig Secret: callers only reach this once it exists, so the copy being
// deleted is never the only one.
//
// Only a Secret that is provably this operator's leftover is deleted: one that
// carries this User's owner reference, or one whose key is byte-identical to
// the kubeconfig's client key (releases before v0.1.0 wrote no owner
// reference). Anything else at that name is not ours to remove and is left
// alone.
func removeLegacyKeySecret(ctx context.Context, r client.Client, user *authv1alpha1.User, cfgSecret *corev1.Secret) error {
	var legacy corev1.Secret
	key := types.NamespacedName{Name: legacyKeySecretName(user.Name), Namespace: helpers.GetKubeUserNamespace()}
	if err := r.Get(ctx, key, &legacy); err != nil {
		return client.IgnoreNotFound(err)
	}
	logger := logf.FromContext(ctx)
	if !isOperatorLegacyKey(&legacy, user, cfgSecret) {
		logger.Info("Leaving a secret at the legacy key name in place: it is not owned by this User and does not hold the kubeconfig's key",
			"secret", legacy.Name)
		return nil
	}
	if err := deleteExactSecret(ctx, r, &legacy); err != nil {
		return fmt.Errorf("failed to delete legacy key secret %s/%s: %w", legacy.Namespace, legacy.Name, err)
	}
	logger.Info("Deleted legacy key secret, the kubeconfig is the only home of the private key", "secret", legacy.Name)
	return nil
}

func isOperatorLegacyKey(legacy *corev1.Secret, user *authv1alpha1.User, cfgSecret *corev1.Secret) bool {
	if helpers.IsOwnedByUser(legacy, user) {
		return true
	}
	legacyKey := legacy.Data[keySecretDataKey]
	return len(legacyKey) > 0 && bytes.Equal(legacyKey, kubeconfigClientKey(cfgSecret))
}

// kubeconfigClientKey returns the client key embedded in a kubeconfig Secret's
// current context, or nil when the Secret holds no parsable kubeconfig.
func kubeconfigClientKey(cfgSecret *corev1.Secret) []byte {
	cfg, err := clientcmd.Load(cfgSecret.Data["config"])
	if err != nil {
		return nil
	}
	kubeContext, ok := cfg.Contexts[cfg.CurrentContext]
	if !ok {
		return nil
	}
	authInfo, ok := cfg.AuthInfos[kubeContext.AuthInfo]
	if !ok {
		return nil
	}
	return authInfo.ClientKeyData
}

// deleteExactSecret deletes the object that was read, never a same-named
// Secret created after the read: the request carries the resourceVersion (and
// UID) that were observed. An object that is already gone counts as deleted.
func deleteExactSecret(ctx context.Context, r client.Client, secret *corev1.Secret) error {
	resourceVersion := secret.ResourceVersion
	if resourceVersion == "" {
		return errors.New("refusing to delete a secret without an observed resourceVersion")
	}
	preconditions := client.Preconditions{ResourceVersion: &resourceVersion}
	if uid := secret.UID; uid != "" {
		preconditions.UID = &uid
	}
	return client.IgnoreNotFound(r.Delete(ctx, secret, preconditions))
}
