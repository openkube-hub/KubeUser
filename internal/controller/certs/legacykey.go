/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package certs

import (
	"bytes"
	"context"
	"fmt"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// The private key of an issued credential lives in exactly one place at rest:
// the client-key-data of <user>-kubeconfig. While a certificate is being
// requested the key is held in process memory (package keystore) and is never
// written to a Secret of its own.
const (
	// LegacyKeySecretSuffix names the Secret that releases up to v0.2.0 kept
	// as a permanent second copy of the private key (issue #101). It is never
	// written any more; leftovers are removed once the kubeconfig exists.
	LegacyKeySecretSuffix = "-key"

	keySecretDataKey = "key.pem"
)

func legacyKeySecretName(username string) string { return username + LegacyKeySecretSuffix }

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
	if err := helpers.DeleteExactSecret(ctx, r, &legacy); err != nil {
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
