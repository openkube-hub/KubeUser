/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"testing"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Regression test for issue #54: when CleanupUserResources fails, handleDeletion
// must retain the finalizer and surface the error, so a later reconcile can
// retry. Pre-fix, the cleanup error was silently discarded and the finalizer
// was always removed, permanently orphaning any resource whose delete failed.
func TestHandleDeletion_KeepsFinalizerWhenCleanupFails(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, certv1.AddToScheme, rbacv1.AddToScheme, authv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}

	now := metav1.Now()
	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "alice",
			Namespace:         "default",
			Finalizers:        []string{authv1alpha1.UserFinalizer},
			DeletionTimestamp: &now,
		},
	}
	leaked := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-key", Namespace: "kubeuser"}}

	injected := errors.New("simulated etcd unavailable")
	cli := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, leaked).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if s, ok := obj.(*corev1.Secret); ok && s.Name == "alice-key" {
					return injected
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build()

	r := &UserReconciler{Client: cli, Scheme: scheme}

	err := r.handleDeletion(context.Background(), user)
	if err == nil {
		t.Fatal("expected error from handleDeletion when cleanup fails, got nil; finalizer would be stripped and Secret orphaned")
	}
	if !errors.Is(err, injected) {
		t.Errorf("expected error chain to wrap the injected cleanup failure, got %v", err)
	}

	var persisted authv1alpha1.User
	if getErr := cli.Get(context.Background(), types.NamespacedName{Name: "alice", Namespace: "default"}, &persisted); getErr != nil {
		t.Fatalf("get user after failed deletion: %v", getErr)
	}
	found := false
	for _, f := range persisted.Finalizers {
		if f == authv1alpha1.UserFinalizer {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("issue #54 regression: finalizer %q was removed despite cleanup failure; resources would be orphaned; finalizers=%v",
			authv1alpha1.UserFinalizer, persisted.Finalizers)
	}
}

// Companion happy-path spec: when cleanup succeeds, the finalizer is removed
// and the User is fully deleted. This pairs with the failure case above so a
// reader sees both invariants side by side.
func TestHandleDeletion_RemovesFinalizerWhenCleanupSucceeds(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, certv1.AddToScheme, rbacv1.AddToScheme, authv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}

	now := metav1.Now()
	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "alice",
			Namespace:         "default",
			Finalizers:        []string{authv1alpha1.UserFinalizer},
			DeletionTimestamp: &now,
		},
	}

	cli := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user).
		Build()

	r := &UserReconciler{Client: cli, Scheme: scheme}

	if err := r.handleDeletion(context.Background(), user); err != nil {
		t.Fatalf("handleDeletion returned unexpected error: %v", err)
	}

	// With finalizer removed and DeletionTimestamp set, the fake client GCs the object.
	err := cli.Get(context.Background(), types.NamespacedName{Name: "alice", Namespace: "default"}, &authv1alpha1.User{})
	if err == nil {
		t.Fatal("expected user to be gone after successful cleanup + finalizer removal")
	}
}

// TestHandleDeletion_ForgetsInFlightKey guards the cleanup of in-memory key
// material (issue #146): the private key of an issuance in progress lives only
// in the controller process, so deleting the User has to drop it. Without the
// ForgetKeys call in handleDeletion the key of a deleted User would stay in
// memory for up to keystore.MaxKeyAge. The store is not visible from here, so
// the test observes it through the CSR: a second issuance for the same UID
// must request a certificate for a different key.
func TestHandleDeletion_ForgetsInFlightKey(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, certv1.AddToScheme, rbacv1.AddToScheme, authv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}
	authType := "x509"
	newUser := func() *authv1alpha1.User {
		return &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{
				Name:       "alice",
				UID:        "12345678-1234-1234-1234-123456789012",
				Finalizers: []string{authv1alpha1.UserFinalizer},
			},
			Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{Type: &authType, TTL: "2160h"}},
		}
	}
	deleting := newUser()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now

	cli := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(deleting, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kubeuser"}}).
		Build()
	r := &UserReconciler{
		Client:      cli,
		Scheme:      scheme,
		AuthManager: auth.NewManager(cli, record.NewFakeRecorder(100), "", "", nil),
	}
	requestedKey := func() []byte {
		t.Helper()
		if _, _, err := r.AuthManager.Ensure(ctx, newUser()); err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		csr := &certv1.CertificateSigningRequest{}
		if err := cli.Get(ctx, types.NamespacedName{Name: "alice-csr"}, csr); err != nil {
			t.Fatalf("issuance did not create alice-csr: %v", err)
		}
		return csr.Spec.Request
	}

	first := requestedKey()
	if again := requestedKey(); !bytes.Equal(again, first) {
		t.Fatal("two passes of one issuance requested different keys; the test cannot tell a forgotten key from a normal pass")
	}

	if err := r.handleDeletion(ctx, deleting); err != nil {
		t.Fatalf("handleDeletion: %v", err)
	}
	if err := cli.Get(ctx, types.NamespacedName{Name: "alice-csr"}, &certv1.CertificateSigningRequest{}); err == nil {
		// The CSR carries the user label, so the finalizer removes it; if it
		// is still here the comparison below would read the old request.
		t.Fatal("alice-csr survived the deletion cleanup")
	}

	if second := requestedKey(); bytes.Equal(second, first) {
		t.Fatal("the key of the deleted User was reused: handleDeletion did not forget it")
	}
}
