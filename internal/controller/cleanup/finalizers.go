/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package cleanup

import (
	"context"
	"errors"
	"fmt"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// CleanupUserResources deletes resources owned by the user. All per-resource
// failures are logged AND aggregated into the returned error so the caller can
// block finalizer removal — otherwise a partial cleanup would silently orphan
// Secrets, CSRs, or RoleBindings the moment the finalizer is stripped.
func CleanupUserResources(ctx context.Context, r client.Client, user *authv1alpha1.User) error {
	// Finalizer cleanup must complete promptly to unblock the deletion path.
	// The caller's context may already be bounded; this adds a firm local ceiling.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	logger := logf.FromContext(ctx).WithName("cleanup")
	username := user.Name
	userNamespace := helpers.GetKubeUserNamespace()
	selector := client.MatchingLabels{authv1alpha1.UserLabel: username}

	var errs []error

	// Delete secrets by name. The kubeconfig is not labelled at creation, so
	// the label-selector pass below won't catch it. The two reserved
	// key-secret names are no longer written, but a leftover of an older
	// release (or an object somebody else put there) need not carry the
	// label, so they are named here as well.
	// TODO(#101): drop the <user>-key entry one release after v0.3.0. Nothing
	// creates that secret any more; the entry covers Users deleted before
	// their first reconcile on a version that migrates it away, and it also
	// removes a secret the migration left in place because it could not be
	// shown to be the operator's.
	fixed := []client.Object{
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + certs.LegacyKeySecretSuffix, Namespace: userNamespace}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + helpers.IssuanceKeySecretSuffix, Namespace: userNamespace}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + helpers.RotationKeySecretSuffix, Namespace: userNamespace}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-kubeconfig", username), Namespace: userNamespace}},
	}
	for _, obj := range fixed {
		if err := r.Delete(ctx, obj); client.IgnoreNotFound(err) != nil {
			logger.Error(err, "failed to delete fixed resource",
				"kind", "Secret", "name", obj.GetName(), "namespace", obj.GetNamespace())
			errs = append(errs, fmt.Errorf("delete Secret %s/%s: %w", obj.GetNamespace(), obj.GetName(), err))
		}
	}

	// Delete any other user-labelled Secrets in the operator namespace.
	var secrets corev1.SecretList
	if err := r.List(ctx, &secrets, selector, client.InNamespace(userNamespace)); err != nil {
		logger.Error(err, "failed to list user-labelled secrets", "namespace", userNamespace)
		errs = append(errs, fmt.Errorf("list labelled Secrets in %s: %w", userNamespace, err))
	} else {
		for i := range secrets.Items {
			if err := r.Delete(ctx, &secrets.Items[i]); client.IgnoreNotFound(err) != nil {
				logger.Error(err, "failed to delete labelled secret", "name", secrets.Items[i].Name)
				errs = append(errs, fmt.Errorf("delete Secret %s/%s: %w", secrets.Items[i].Namespace, secrets.Items[i].Name, err))
			}
		}
	}

	// Delete user-labelled CSRs cluster-wide; closes the orphan window
	// where a signed renewal cert could outlive the User.
	var csrs certv1.CertificateSigningRequestList
	if err := r.List(ctx, &csrs, selector); err != nil {
		logger.Error(err, "failed to list user-labelled CSRs")
		errs = append(errs, fmt.Errorf("list labelled CSRs: %w", err))
	} else {
		for i := range csrs.Items {
			if err := r.Delete(ctx, &csrs.Items[i]); client.IgnoreNotFound(err) != nil {
				logger.Error(err, "failed to delete labelled CSR", "name", csrs.Items[i].Name)
				errs = append(errs, fmt.Errorf("delete CSR %s: %w", csrs.Items[i].Name, err))
			}
		}
	}

	// Delete RoleBindings across namespaces.
	var rbs rbacv1.RoleBindingList
	if err := r.List(ctx, &rbs, selector); err != nil {
		logger.Error(err, "failed to list user RoleBindings")
		errs = append(errs, fmt.Errorf("list labelled RoleBindings: %w", err))
	} else {
		for i := range rbs.Items {
			if err := r.Delete(ctx, &rbs.Items[i]); client.IgnoreNotFound(err) != nil {
				logger.Error(err, "failed to delete RoleBinding",
					"name", rbs.Items[i].Name, "namespace", rbs.Items[i].Namespace)
				errs = append(errs, fmt.Errorf("delete RoleBinding %s/%s: %w", rbs.Items[i].Namespace, rbs.Items[i].Name, err))
			}
		}
	}

	// Delete ClusterRoleBindings.
	var crbs rbacv1.ClusterRoleBindingList
	if err := r.List(ctx, &crbs, selector); err != nil {
		logger.Error(err, "failed to list user ClusterRoleBindings")
		errs = append(errs, fmt.Errorf("list labelled ClusterRoleBindings: %w", err))
	} else {
		for i := range crbs.Items {
			if err := r.Delete(ctx, &crbs.Items[i]); client.IgnoreNotFound(err) != nil {
				logger.Error(err, "failed to delete ClusterRoleBinding", "name", crbs.Items[i].Name)
				errs = append(errs, fmt.Errorf("delete ClusterRoleBinding %s: %w", crbs.Items[i].Name, err))
			}
		}
	}

	return errors.Join(errs...)
}
