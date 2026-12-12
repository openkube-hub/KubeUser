/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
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

// callRecorder records the Create and Delete requests a test client receives
// and fails the Deletes whose object name is listed in failDelete.
type callRecorder struct {
	creates    []string
	deletes    []string
	failDelete map[string]bool
}

func (c *callRecorder) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		Create: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			c.creates = append(c.creates, obj.GetName())
			return cli.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			c.deletes = append(c.deletes, obj.GetName())
			if c.failDelete[obj.GetName()] {
				return errors.New("injected delete failure")
			}
			return cli.Delete(ctx, obj, opts...)
		},
	}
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

// TestEnsurePendingKey_CreatesOwnedLabelledSecret guards the create path of the
// trust check: without a complete controller owner reference the next pass
// would reject the operator's own key (issuance never converges) and garbage
// collection would ignore the Secret; without the user label the finalizer's
// label sweep would miss it; a non PKCS#1 key would be rejected by csrFromKey.
func TestEnsurePendingKey_CreatesOwnedLabelledSecret(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	user := aliceUser()

	keyPEM, err := ensurePendingKey(context.Background(), cli, user)
	if err != nil {
		t.Fatalf("ensurePendingKey (create path): %v", err)
	}
	if !containsName(rec.creates, "alice-issuance-temp") || containsName(rec.creates, "alice-key") {
		t.Fatalf("Create calls = %v, want alice-issuance-temp and never alice-key", rec.creates)
	}

	got := getSecret(t, cli, "alice-issuance-temp")
	if got == nil {
		t.Fatal("pending key secret alice-issuance-temp was not created")
	}
	if !bytes.Equal(got.Data["key.pem"], keyPEM) {
		t.Error("stored key.pem differs from the key returned to the caller")
	}
	block, _ := pem.Decode(got.Data["key.pem"])
	if block == nil {
		t.Fatal("stored key.pem is not PEM")
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		t.Errorf("stored key.pem is not a PKCS#1 RSA key: %v", err)
	}
	if got.Labels[authv1alpha1.UserLabel] != "alice" {
		t.Errorf("label %s = %q, want alice (the finalizer label sweep would miss the secret)", authv1alpha1.UserLabel, got.Labels[authv1alpha1.UserLabel])
	}
	if len(got.OwnerReferences) != 1 {
		t.Fatalf("OwnerReferences count = %d, want 1", len(got.OwnerReferences))
	}
	ref := got.OwnerReferences[0]
	if ref.APIVersion != authv1alpha1.GroupVersion.String() || ref.Kind != "User" {
		t.Errorf("OwnerReference = (APIVersion=%q, Kind=%q), want (%q, User): GC skips refs with empty type", ref.APIVersion, ref.Kind, authv1alpha1.GroupVersion.String())
	}
	if ref.Name != "alice" || ref.UID != user.UID {
		t.Errorf("OwnerReference = (Name=%q, UID=%q), want (alice, %q)", ref.Name, ref.UID, user.UID)
	}
	if ref.Controller == nil || !*ref.Controller {
		t.Error("OwnerReference.Controller is not true")
	}
}

// TestEnsurePendingKey_ReusesExistingKey guards key stability across reconcile
// passes: a key regenerated on every pass would never match the CSR created in
// an earlier pass, so the CSR would be replaced forever and nothing issued.
func TestEnsurePendingKey_ReusesExistingKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	user := aliceUser()

	first, err := ensurePendingKey(context.Background(), cli, user)
	if err != nil {
		t.Fatalf("first ensurePendingKey: %v", err)
	}
	second, err := ensurePendingKey(context.Background(), cli, user)
	if err != nil {
		t.Fatalf("second ensurePendingKey refused the operator-created key: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Error("second call returned a different key, issuance would restart on every pass")
	}
	if len(rec.creates) != 1 || len(rec.deletes) != 0 {
		t.Errorf("creates=%v deletes=%v, want exactly one Create and no Delete", rec.creates, rec.deletes)
	}
}

// TestEnsurePendingKey_RejectsUntrustedSecret is the regression guard for the
// initial-issuance variant of issue #115 at the new Secret name. A Secret
// planted at alice-issuance-temp (no owner, another User's UID, or an owner
// reference that is not the controller reference and so never wakes the
// reconciler) must never become the key of alice's certificate, and an owned Secret without a usable
// key must not wedge issuance: each is deleted, reported, and the following
// pass starts over with a key the operator generated.
func TestEnsurePendingKey_RejectsUntrustedSecret(t *testing.T) {
	plantedPEM, _ := makeKeyPEM(t)
	tests := []struct {
		name    string
		owners  []metav1.OwnerReference
		data    map[string][]byte
		wantErr string
	}{
		{name: "unowned", owners: nil, data: map[string][]byte{"key.pem": plantedPEM}, wantErr: "not controlled by user"},
		{name: "controlled by other UID", owners: userControllerRef(otherUserUID), data: map[string][]byte{"key.pem": plantedPEM}, wantErr: "not controlled by user"},
		{name: "owner reference without the controller flag", owners: userOwnerRef(testUserUID), data: map[string][]byte{"key.pem": plantedPEM}, wantErr: "not controlled by user"},
		{name: "missing key.pem", owners: userControllerRef(testUserUID), data: map[string][]byte{}, wantErr: "usable RSA private key"},
		{name: "non-PEM garbage", owners: userControllerRef(testUserUID), data: map[string][]byte{"key.pem": []byte("garbage")}, wantErr: "usable RSA private key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &callRecorder{}
			cli := newRecordingClient(t, rec, keySecret("alice-issuance-temp", tt.owners, tt.data))
			user := aliceUser()

			keyPEM, err := ensurePendingKey(context.Background(), cli, user)
			if err == nil {
				t.Fatal("ensurePendingKey accepted an untrusted pending key secret")
			}
			if keyPEM != nil {
				t.Error("ensurePendingKey returned key material together with the rejection")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to mention %q", err, tt.wantErr)
			}
			if getSecret(t, cli, "alice-issuance-temp") != nil {
				t.Fatal("rejected secret was left in place, issuance would stay blocked until someone removed it by hand")
			}

			fresh, err := ensurePendingKey(context.Background(), cli, user)
			if err != nil {
				t.Fatalf("ensurePendingKey after the rejection: %v", err)
			}
			if !isRSAPrivateKeyPEM(fresh) || bytes.Equal(fresh, plantedPEM) {
				t.Error("key after the rejection is not a fresh operator-generated RSA key")
			}
			if got := getSecret(t, cli, "alice-issuance-temp"); got == nil || !bytes.Equal(got.Data["key.pem"], fresh) {
				t.Error("fresh key was not persisted to alice-issuance-temp")
			}
		})
	}
}

// TestEnsurePendingKey_UntrustedSecretDeleteFailure guards the branch where a
// planted Secret cannot be removed: the pass must fail without handing back
// the planted key, otherwise a delete error would turn into trusting it.
func TestEnsurePendingKey_UntrustedSecretDeleteFailure(t *testing.T) {
	plantedPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{failDelete: map[string]bool{"alice-issuance-temp": true}}
	cli := newRecordingClient(t, rec,
		keySecret("alice-issuance-temp", nil, map[string][]byte{"key.pem": plantedPEM}))

	keyPEM, err := ensurePendingKey(context.Background(), cli, aliceUser())
	if err == nil {
		t.Fatal("ensurePendingKey succeeded although the planted secret could not be deleted")
	}
	if keyPEM != nil {
		t.Error("ensurePendingKey returned key material together with the failure")
	}
	if !strings.Contains(err.Error(), "could not be deleted") {
		t.Errorf("error = %v, want it to report the failed delete", err)
	}
}

// TestRemovePendingKey_AbsentSendsNoDelete guards the steady state: every
// reconcile of every issued User calls removePendingKey, so a blind Delete
// would cost one API write per User per pass.
func TestRemovePendingKey_AbsentSendsNoDelete(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)

	if err := removePendingKey(context.Background(), cli, "alice"); err != nil {
		t.Fatalf("removePendingKey with nothing pending: %v", err)
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none when no pending key secret exists", rec.deletes)
	}
}

// TestRemovePendingKey_DeletesOnlyThatUsersSecret guards against a private key
// outliving its issuance, and against the delete reaching another User's
// in-flight key.
func TestRemovePendingKey_DeletesOnlyThatUsersSecret(t *testing.T) {
	keyPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec,
		keySecret("alice-issuance-temp", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM}),
		keySecret("bob-issuance-temp", nil, map[string][]byte{"key.pem": keyPEM}),
	)

	if err := removePendingKey(context.Background(), cli, "alice"); err != nil {
		t.Fatalf("removePendingKey: %v", err)
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("alice-issuance-temp still exists")
	}
	if getSecret(t, cli, "bob-issuance-temp") == nil {
		t.Error("bob-issuance-temp was deleted by alice's cleanup")
	}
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

// TestDeleteExactSecret_RefusesEmptyResourceVersion guards the "delete what
// was read" contract: without a resourceVersion the request carries no
// precondition and would delete whatever Secret holds that name by then, for
// example a pending key created after the read.
func TestDeleteExactSecret_RefusesEmptyResourceVersion(t *testing.T) {
	keyPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec,
		keySecret("alice-issuance-temp", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM}))

	unobserved := keySecret("alice-issuance-temp", nil, nil)
	if err := deleteExactSecret(context.Background(), cli, unobserved); err == nil {
		t.Error("deleteExactSecret accepted an object without a resourceVersion")
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none without an observed resourceVersion", rec.deletes)
	}
	if getSecret(t, cli, "alice-issuance-temp") == nil {
		t.Error("the secret was deleted without a precondition")
	}
}

// TestDeleteExactSecret_StaleResourceVersionDoesNotDelete guards the race the
// precondition exists for: a Secret replaced after it was read must survive a
// delete that was decided on the old content.
func TestDeleteExactSecret_StaleResourceVersionDoesNotDelete(t *testing.T) {
	keyPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec,
		keySecret("alice-issuance-temp", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM}))

	stale := getSecret(t, cli, "alice-issuance-temp")
	stale.ResourceVersion = "1"
	if err := deleteExactSecret(context.Background(), cli, stale); err == nil {
		t.Error("deleteExactSecret reported success for a stale resourceVersion")
	}
	if getSecret(t, cli, "alice-issuance-temp") == nil {
		t.Error("a secret newer than the one that was read was deleted")
	}
}
