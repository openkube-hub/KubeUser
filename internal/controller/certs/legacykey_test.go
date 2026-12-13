/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package certs

import (
	"context"
	"errors"
	"testing"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	testNamespace = "kubeuser"
	testUserUID   = types.UID("12345678-1234-1234-1234-123456789012")
	otherUserUID  = types.UID("99999999-9999-9999-9999-999999999999")
	testCAPEM     = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
)

// callRecorder records the Create and Delete requests a test client receives.
// It fails the Deletes whose object name is listed in failDelete and the
// Creates whose object name is listed in failCreate (with the listed error).
// blindDeletes lists the Deletes that carried no resourceVersion precondition.
// staleGets makes the next n Gets of the named Secret answer NotFound, like a
// cache that has not yet seen the object, or fail with getErr when it is set.
// lateCreateErr lists the Creates that are carried out and then reported as
// failed, like a request that timed out after the API server stored the object.
type callRecorder struct {
	lateCreateErr map[string]error
	staleGets     map[string]int
	getErr        error
	creates       []string
	deletes       []string
	blindDeletes  []string
	failDelete    map[string]bool
	failCreate    map[string]error
}

func (c *callRecorder) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		Get: func(ctx context.Context, cli client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if c.staleGets[key.Name] > 0 {
				c.staleGets[key.Name]--
				if c.getErr != nil {
					return c.getErr
				}
				return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
			}
			return cli.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			c.creates = append(c.creates, obj.GetName())
			if err := c.failCreate[obj.GetName()]; err != nil {
				return err
			}
			if err := cli.Create(ctx, obj, opts...); err != nil {
				return err
			}
			return c.lateCreateErr[obj.GetName()]
		},
		Delete: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			c.deletes = append(c.deletes, obj.GetName())
			if !hasResourceVersionPrecondition(opts) {
				c.blindDeletes = append(c.blindDeletes, obj.GetName())
			}
			if c.failDelete[obj.GetName()] {
				return errors.New("injected delete failure")
			}
			return cli.Delete(ctx, obj, opts...)
		},
	}
}

func hasResourceVersionPrecondition(opts []client.DeleteOption) bool {
	applied := (&client.DeleteOptions{}).ApplyOptions(opts)
	return applied.Preconditions != nil && applied.Preconditions.ResourceVersion != nil
}

// newRecordingClient builds a fake client with the operator namespace and the
// cluster CA seeded, CSR status as a subresource, and all Create and Delete
// calls routed through rec.
func newRecordingClient(t *testing.T, rec *callRecorder, objs ...client.Object) client.Client {
	t.Helper()
	t.Setenv("KUBEUSER_NAMESPACE", testNamespace)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1 scheme: %v", err)
	}
	if err := certv1.AddToScheme(scheme); err != nil {
		t.Fatalf("certv1 scheme: %v", err)
	}
	seed := make([]client.Object, 0, 2+len(objs))
	seed = append(seed,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
			Data:       map[string]string{"ca.crt": testCAPEM},
		},
	)
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(append(seed, objs...)...).
		WithStatusSubresource(&certv1.CertificateSigningRequest{}).
		WithInterceptorFuncs(rec.funcs()).
		Build()
}

func aliceUser() *authv1alpha1.User {
	return &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: testUserUID}}
}

func userOwnerRef(uid types.UID) []metav1.OwnerReference {
	return []metav1.OwnerReference{{
		APIVersion: authv1alpha1.GroupVersion.String(),
		Kind:       "User",
		Name:       "alice",
		UID:        uid,
	}}
}

// userControllerRef is the reference the operator itself writes: the same
// owner, marked as the controller.
func userControllerRef(uid types.UID) []metav1.OwnerReference {
	refs := userOwnerRef(uid)
	isController := true
	refs[0].Controller = &isController
	return refs
}

// keySecret builds a Secret in the operator namespace holding data, with the
// given owner references (nil for an unowned Secret).
func keySecret(name string, owners []metav1.OwnerReference, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, OwnerReferences: owners},
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}

// kubeconfigSecretFor builds alice-kubeconfig around the given credential.
func kubeconfigSecretFor(t *testing.T, certPEM, keyPEM []byte) *corev1.Secret {
	t.Helper()
	kcfg, err := buildCertKubeconfig("https://kubernetes.default.svc", []byte(testCAPEM), certPEM, keyPEM, "alice", "", "")
	if err != nil {
		t.Fatalf("buildCertKubeconfig: %v", err)
	}
	return keySecret("alice-kubeconfig", nil, map[string][]byte{"config": kcfg})
}

// getSecret returns the named Secret, or nil when it does not exist.
func getSecret(t *testing.T, cli client.Client, name string) *corev1.Secret {
	t.Helper()
	secret := &corev1.Secret{}
	err := cli.Get(context.Background(), client.ObjectKey{Name: name, Namespace: testNamespace}, secret)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get secret %s: %v", name, err)
	}
	return secret
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// TestRemoveLegacyKeySecret guards the migration of issue #101. The redundant
// alice-key copy must go when it is provably the operator's (owner reference,
// or the same key the kubeconfig holds for pre-v0.1.0 leftovers), while a
// Secret that merely sits at that name with other content, or that belongs to
// another User, is somebody else's data and must survive.
func TestRemoveLegacyKeySecret(t *testing.T) {
	cfgKeyPEM, _ := makeKeyPEM(t)
	otherKeyPEM, _ := makeKeyPEM(t)
	tests := []struct {
		name        string
		legacy      *corev1.Secret
		wantDeleted bool
	}{
		{
			name:        "owned is deleted",
			legacy:      keySecret("alice-key", userOwnerRef(testUserUID), map[string][]byte{"key.pem": otherKeyPEM}),
			wantDeleted: true,
		},
		{
			name:        "unowned with the kubeconfig key is deleted",
			legacy:      keySecret("alice-key", nil, map[string][]byte{"key.pem": cfgKeyPEM}),
			wantDeleted: true,
		},
		{
			name:        "unowned with different key material is left",
			legacy:      keySecret("alice-key", nil, map[string][]byte{"key.pem": otherKeyPEM}),
			wantDeleted: false,
		},
		{
			name:        "owned by other UID with different key material is left",
			legacy:      keySecret("alice-key", userOwnerRef(otherUserUID), map[string][]byte{"key.pem": otherKeyPEM}),
			wantDeleted: false,
		},
		{
			name:        "unowned without key.pem is left",
			legacy:      keySecret("alice-key", nil, map[string][]byte{}),
			wantDeleted: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &callRecorder{}
			cfgSecret := kubeconfigSecretFor(t, []byte(testCAPEM), cfgKeyPEM)
			bobKey := keySecret("bob-key", nil, map[string][]byte{"key.pem": cfgKeyPEM})
			cli := newRecordingClient(t, rec, cfgSecret, tt.legacy, bobKey)

			if err := removeLegacyKeySecret(context.Background(), cli, aliceUser(), cfgSecret); err != nil {
				t.Fatalf("removeLegacyKeySecret: %v", err)
			}
			if deleted := getSecret(t, cli, "alice-key") == nil; deleted != tt.wantDeleted {
				t.Errorf("alice-key deleted = %v, want %v", deleted, tt.wantDeleted)
			}
			if !tt.wantDeleted && len(rec.deletes) != 0 {
				t.Errorf("Delete calls = %v, want none for a secret that is not the operator's", rec.deletes)
			}
			if len(rec.blindDeletes) != 0 {
				t.Errorf("Delete calls without a resourceVersion precondition = %v, a Secret created at that name after the read could be deleted", rec.blindDeletes)
			}
			if getSecret(t, cli, "bob-key") == nil {
				t.Error("bob-key was deleted while migrating alice")
			}
			if getSecret(t, cli, "alice-kubeconfig") == nil {
				t.Error("alice-kubeconfig was deleted by the migration")
			}
		})
	}
}

// TestRemoveLegacyKeySecret_AbsentSendsNoDelete guards the steady state after
// the migration: an already migrated User must not cost a Delete per pass.
func TestRemoveLegacyKeySecret_AbsentSendsNoDelete(t *testing.T) {
	keyPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{}
	cfgSecret := kubeconfigSecretFor(t, []byte(testCAPEM), keyPEM)
	cli := newRecordingClient(t, rec, cfgSecret)

	if err := removeLegacyKeySecret(context.Background(), cli, aliceUser(), cfgSecret); err != nil {
		t.Fatalf("removeLegacyKeySecret with no legacy secret: %v", err)
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none when alice-key does not exist", rec.deletes)
	}
}

// TestRemoveLegacyKeySecret_SurfacesDeleteFailure guards against a failed
// migration delete being reported as success, which would stop the caller from
// requeueing and leave the second key copy behind.
func TestRemoveLegacyKeySecret_SurfacesDeleteFailure(t *testing.T) {
	keyPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{failDelete: map[string]bool{"alice-key": true}}
	cfgSecret := kubeconfigSecretFor(t, []byte(testCAPEM), keyPEM)
	legacy := keySecret("alice-key", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
	cli := newRecordingClient(t, rec, cfgSecret, legacy)

	if err := removeLegacyKeySecret(context.Background(), cli, aliceUser(), cfgSecret); err == nil {
		t.Error("removeLegacyKeySecret returned nil although the Delete failed")
	}
}
