package renewal

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestRotationManager_generateUniqueCSRName(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)

	tests := []struct {
		name     string
		username string
		userUID  string
		want     string
	}{
		{
			name:     "normal case",
			username: "alice",
			userUID:  "12345678-1234-1234-1234-123456789012",
			want:     "alice-renewal-12345678",
		},
		{
			name:     "short UID",
			username: "bob",
			userUID:  "abcd1234",
			want:     "bob-renewal-abcd1234",
		},
		{
			// A UID shorter than the 8-character prefix used to panic with a
			// slice-bounds error; the whole UID is used instead.
			name:     "UID shorter than the prefix",
			username: "carol",
			userUID:  "abc",
			want:     "carol-renewal-abc",
		},
		{
			name:     "long username",
			username: "very-long-username",
			userUID:  "87654321-4321-4321-4321-210987654321",
			want:     "very-long-username-renewal-87654321",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rm.generateUniqueCSRName(tt.username, tt.userUID)
			if got != tt.want {
				t.Errorf("generateUniqueCSRName() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestRotationManager_concurrentRotationsIsPerInstance pins the invariant that
// each RotationManager owns its own in-flight counter. When the counter was a
// package-level var, parallel tests observed each other's increments and one
// manager's metric reading reflected the sum across every manager in the
// process rather than its own workload.
func TestRotationManager_concurrentRotationsIsPerInstance(t *testing.T) {
	rmA := NewRotationManager(nil, nil, "", "", nil)
	rmB := NewRotationManager(nil, nil, "", "", nil)

	rmA.concurrentRotations.Add(1)
	rmA.concurrentRotations.Add(1)

	if got := rmA.concurrentRotations.Load(); got != 2 {
		t.Errorf("rmA.concurrentRotations = %d, want 2", got)
	}
	if got := rmB.concurrentRotations.Load(); got != 0 {
		t.Errorf("rmB.concurrentRotations = %d, want 0; counter leaked between RotationManager instances", got)
	}

	rmB.concurrentRotations.Add(5)
	if got := rmA.concurrentRotations.Load(); got != 2 {
		t.Errorf("rmA.concurrentRotations = %d after mutating rmB, want 2; counter leaked between RotationManager instances", got)
	}
	if got := rmB.concurrentRotations.Load(); got != 5 {
		t.Errorf("rmB.concurrentRotations = %d, want 5", got)
	}
}

func TestRotationManagerBuildKubeconfigUsesConfiguredClusterName(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "production", nil)

	rawKubeconfig, err := rm.buildKubeconfig(
		"https://kubernetes.default.svc",
		[]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"),
		[]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"),
		[]byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"),
		"alice",
		"default",
	)
	if err != nil {
		t.Fatalf("buildKubeconfig() unexpected error: %v", err)
	}
	got := string(rawKubeconfig)

	expectedStrings := []string{
		"  name: production",
		"    cluster: production",
		"  name: alice@production",
		"current-context: alice@production",
	}
	for _, expected := range expectedStrings {
		if !strings.Contains(got, expected) {
			t.Fatalf("buildKubeconfig() missing expected string %q in:\n%s", expected, got)
		}
	}
}

func TestRotationManager_GetRotationRequeueDelay(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)

	tests := []struct {
		name         string
		certDuration time.Duration
		want         time.Duration
	}{
		{
			name:         "short-lived certificate",
			certDuration: 30 * time.Minute,
			want:         10 * time.Second,
		},
		{
			name:         "medium-lived certificate",
			certDuration: 12 * time.Hour,
			want:         30 * time.Second,
		},
		{
			name:         "long-lived certificate",
			certDuration: 7 * 24 * time.Hour, // 7 days
			want:         2 * time.Minute,
		},
		{
			name:         "very long-lived certificate",
			certDuration: 365 * 24 * time.Hour, // 1 year
			want:         2 * time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rm.GetRotationRequeueDelay(tt.certDuration)
			if got != tt.want {
				t.Errorf("GetRotationRequeueDelay() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRotationManager_recordUniqueAttempt_Basic(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)

	// Test basic functionality - adding first attempt
	user := &authv1alpha1.User{
		Status: authv1alpha1.UserStatus{
			RenewalHistory: []authv1alpha1.RenewalAttempt{},
		},
	}

	attempt := authv1alpha1.RenewalAttempt{
		Timestamp: metav1.Now(),
		Success:   true,
		Message:   "Test attempt",
		CSRName:   "test-csr",
	}

	rm.recordUniqueAttempt(user, attempt)

	if len(user.Status.RenewalHistory) != 1 {
		t.Errorf("Expected 1 attempt in history, got %d", len(user.Status.RenewalHistory))
	}

	if user.Status.RenewalHistory[0].Message != "Test attempt" {
		t.Errorf("Expected message 'Test attempt', got %s", user.Status.RenewalHistory[0].Message)
	}
}

// The CRD caps status.renewalHistory at maxItems=10, so the recorder must
// never produce a longer list, including when it starts from a history that
// is already over the cap (written directly to the status subresource, or
// persisted before the schema bound existed). Otherwise every subsequent
// status update on that User is rejected by the API server.
func TestRotationManager_recordUniqueAttempt_CapsHistory(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)

	history := func(n int) []authv1alpha1.RenewalAttempt {
		h := make([]authv1alpha1.RenewalAttempt, n)
		for i := range h {
			h[i] = authv1alpha1.RenewalAttempt{Message: fmt.Sprintf("attempt-%d", i)}
		}
		return h
	}

	tests := []struct {
		name       string
		existing   int
		wantLen    int
		wantOldest string
	}{
		{name: "below cap appends", existing: 3, wantLen: 4, wantOldest: "attempt-0"},
		{name: "at cap drops oldest", existing: 10, wantLen: 10, wantOldest: "attempt-1"},
		{name: "over cap converges to cap", existing: 15, wantLen: 10, wantOldest: "attempt-6"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &authv1alpha1.User{Status: authv1alpha1.UserStatus{RenewalHistory: history(tt.existing)}}

			rm.recordUniqueAttempt(user, authv1alpha1.RenewalAttempt{Message: "new"})

			got := user.Status.RenewalHistory
			if len(got) != tt.wantLen {
				t.Fatalf("history length = %d, want %d (CRD maxItems is %d)", len(got), tt.wantLen, maxRenewalHistory)
			}
			if got[0].Message != tt.wantOldest {
				t.Errorf("oldest entry = %q, want %q", got[0].Message, tt.wantOldest)
			}
			if got[len(got)-1].Message != "new" {
				t.Errorf("newest entry = %q, want %q", got[len(got)-1].Message, "new")
			}
		})
	}
}

func TestRotationManager_validateCSRForApproval(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)

	tests := []struct {
		name    string
		csr     *certv1.CertificateSigningRequest
		wantErr bool
	}{
		{
			name: "valid CSR",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":     "alice",
						"auth.openkube.io/renewal":  "true",
						"auth.openkube.io/rotation": "true",
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: certv1.KubeAPIServerClientSignerName,
					Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
					// Skip CSR content validation for this test - focus on metadata validation
					Request: []byte("fake-csr-content"),
				},
			},
			wantErr: true, // Will fail on CSR content parsing, but that's expected
		},
		{
			name: "invalid signer name",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":     "alice",
						"auth.openkube.io/renewal":  "true",
						"auth.openkube.io/rotation": "true",
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: "invalid-signer",
					Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
					Request:    []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIICWjCCAUICAQAwFTETMBEGA1UEAwwKYWxpY2UudGVzdDCCASIwDQYJKoZIhvcN\n-----END CERTIFICATE REQUEST-----"),
				},
			},
			wantErr: true,
		},
		{
			name: "invalid usage",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":     "alice",
						"auth.openkube.io/renewal":  "true",
						"auth.openkube.io/rotation": "true",
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: certv1.KubeAPIServerClientSignerName,
					Usages:     []certv1.KeyUsage{certv1.UsageServerAuth}, // Wrong usage
					Request:    []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIICWjCCAUICAQAwFTETMBEGA1UEAwwKYWxpY2UudGVzdDCCASIwDQYJKoZIhvcN\n-----END CERTIFICATE REQUEST-----"),
				},
			},
			wantErr: true,
		},
		{
			name: "missing renewal label",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":     "alice",
						"auth.openkube.io/rotation": "true",
						// Missing renewal label
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: certv1.KubeAPIServerClientSignerName,
					Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
					Request:    []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIICWjCCAUICAQAwFTETMBEGA1UEAwwKYWxpY2UudGVzdDCCASIwDQYJKoZIhvcN\n-----END CERTIFICATE REQUEST-----"),
				},
			},
			wantErr: true,
		},
		{
			name: "missing rotation label",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":    "alice",
						"auth.openkube.io/renewal": "true",
						// Missing rotation label
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: certv1.KubeAPIServerClientSignerName,
					Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
					Request:    []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIICWjCCAUICAQAwFTETMBEGA1UEAwwKYWxpY2UudGVzdDCCASIwDQYJKoZIhvcN\n-----END CERTIFICATE REQUEST-----"),
				},
			},
			wantErr: true,
		},
		{
			name: "invalid CSR format",
			csr: &certv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "alice-renewal-12345678",
					Labels: map[string]string{
						"auth.openkube.io/user":     "alice",
						"auth.openkube.io/renewal":  "true",
						"auth.openkube.io/rotation": "true",
					},
				},
				Spec: certv1.CertificateSigningRequestSpec{
					SignerName: certv1.KubeAPIServerClientSignerName,
					Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
					Request:    []byte("invalid-csr-data"),
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rm.validateCSRForApproval(tt.csr, "alice", nil)

			if (err != nil) != tt.wantErr {
				t.Errorf("validateCSRForApproval() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestRotationManager_CSRHasValidOwnerReference is the regression guard for the
// silent GC-orphan bug on renewal CSRs. The cache-backed client strips TypeMeta
// on returned objects, so reading user.APIVersion/user.Kind at runtime yields
// empty strings, and Kubernetes GC ignores OwnerReferences with an empty
// APIVersion or Kind. A regression to those fields would orphan the renewal
// CSR of a deleted User.
func TestRotationManager_CSRHasValidOwnerReference(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1 scheme: %v", err)
	}
	if err := certv1.AddToScheme(scheme); err != nil {
		t.Fatalf("certv1 scheme: %v", err)
	}

	cli := fake.NewClientBuilder().WithScheme(scheme).Build()
	rm := NewRotationManager(cli, nil, "kubernetes.io/kube-apiserver-client", "", nil)

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "alice",
			UID:  "12345678-1234-1234-1234-123456789012",
		},
	}

	keyPEM, _ := genKeyPEM(t)

	csrName := rm.generateUniqueCSRName(user.Name, string(user.UID))
	got, err := rm.ensureCSRExists(context.Background(), user, csrName, user.Name, keyPEM, time.Hour)
	if err != nil {
		t.Fatalf("ensureCSRExists: %v", err)
	}
	// Also re-read from the client so we assert what the API actually persisted, not just what we constructed.
	if err := cli.Get(context.Background(), client.ObjectKey{Name: csrName}, got); err != nil {
		t.Fatalf("get csr: %v", err)
	}

	if len(got.OwnerReferences) != 1 {
		t.Fatalf("expected exactly 1 OwnerReference, got %d", len(got.OwnerReferences))
	}
	ref := got.OwnerReferences[0]
	if ref.APIVersion != authv1alpha1.GroupVersion.String() {
		t.Errorf("OwnerReference.APIVersion = %q, want %q: empty or wrong APIVersion causes GC to skip this ref", ref.APIVersion, authv1alpha1.GroupVersion.String())
	}
	if ref.Kind != "User" {
		t.Errorf("OwnerReference.Kind = %q, want %q: empty or wrong Kind causes GC to skip this ref", ref.Kind, "User")
	}
	if ref.Name != user.Name {
		t.Errorf("OwnerReference.Name = %q, want %q", ref.Name, user.Name)
	}
	if ref.UID != user.UID {
		t.Errorf("OwnerReference.UID = %q, want %q", ref.UID, user.UID)
	}
	// The CSR ref is deliberately non-controller (per rotation.go comment) but
	// must still block foreground deletion so orphaned certs cannot outlive the User.
	if ref.BlockOwnerDeletion == nil || !*ref.BlockOwnerDeletion {
		t.Errorf("OwnerReference.BlockOwnerDeletion = %v, want *true", ref.BlockOwnerDeletion)
	}
}

// secretWrite is one mutating Secret request seen by the fake API server.
type secretWrite struct {
	verb string
	name string
}

// recordSecretWrites returns interceptor funcs that log every mutating Secret
// request before it is served. failWith, when it returns a non-nil error for a
// request, makes that request fail without reaching the store.
func recordSecretWrites(log *[]secretWrite, failWith func(secretWrite) error) interceptor.Funcs {
	observe := func(verb string, obj client.Object) error {
		if _, ok := obj.(*corev1.Secret); !ok {
			return nil
		}
		w := secretWrite{verb: verb, name: obj.GetName()}
		*log = append(*log, w)
		if failWith == nil {
			return nil
		}
		return failWith(w)
	}
	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := observe("create", obj); err != nil {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := observe("update", obj); err != nil {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if err := observe("patch", obj); err != nil {
				return err
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := observe("delete", obj); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			if err := observe("deleteallof", obj); err != nil {
				return err
			}
			return c.DeleteAllOf(ctx, obj, opts...)
		},
	}
}

// newFlipClient builds a fake client seeded with the cluster CA ConfigMap that
// atomicSecretUpdate reads, plus any extra objects, behind the given interceptor.
func newFlipClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1 scheme: %v", err)
	}
	if err := certv1.AddToScheme(scheme); err != nil {
		t.Fatalf("certv1 scheme: %v", err)
	}
	caCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
		Data:       map[string]string{"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"},
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(append([]client.Object{caCM}, objs...)...).
		WithInterceptorFuncs(funcs).
		Build()
}

// flipUser is the User every atomic-flip test rotates.
func flipUser() *authv1alpha1.User {
	authType := "x509"
	return &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "alice",
			Namespace: "kubeuser",
			UID:       "12345678-1234-1234-1234-123456789012",
		},
		Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{Type: &authType, TTL: "1h"}},
	}
}

// kubeuserSecret builds a Secret in the operator namespace.
func kubeuserSecret(name string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubeuser"},
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}

// getKubeuserSecret reads a Secret from the operator namespace, failing the
// test when it is missing.
func getKubeuserSecret(t *testing.T, cli client.Client, name string) *corev1.Secret {
	t.Helper()
	got := &corev1.Secret{}
	if err := cli.Get(context.Background(), client.ObjectKey{Name: name, Namespace: "kubeuser"}, got); err != nil {
		t.Fatalf("get secret %s: %v", name, err)
	}
	return got
}

// selfSignedCertPEM issues a short-lived client certificate for key, so tests
// that run past the flip can parse a real expiry out of it.
func selfSignedCertPEM(t *testing.T, key *rsa.PrivateKey, cn string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestRotationManager_AtomicSecretUpdate_WritesOnlyKubeconfig pins the issue
// #101 invariant: the rotation flip is exactly one Secret write and it targets
// <user>-kubeconfig. It guards against a regression that reintroduces a second
// write (the old <user>-key copy), which would bring back the window where the
// key Secret and the kubeconfig disagree and the rollback logic that came with it.
func TestRotationManager_AtomicSecretUpdate_WritesOnlyKubeconfig(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	newKeyPEM, _ := genKeyPEM(t)
	signedCert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")

	tests := []struct {
		name     string
		seed     []client.Object
		wantVerb string
	}{
		{name: "no kubeconfig yet", wantVerb: "create"},
		{
			name:     "existing kubeconfig",
			seed:     []client.Object{kubeuserSecret("alice-kubeconfig", map[string][]byte{"config": []byte("old-kubeconfig")})},
			wantVerb: "update",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var writes []secretWrite
			cli := newFlipClient(t, recordSecretWrites(&writes, nil), tc.seed...)
			rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)

			if err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, signedCert, 0); err != nil {
				t.Fatalf("atomicSecretUpdate: %v", err)
			}

			want := []secretWrite{{verb: tc.wantVerb, name: "alice-kubeconfig"}}
			if !reflect.DeepEqual(writes, want) {
				t.Errorf("Secret writes during the flip = %+v, want exactly %+v: more than one write makes the flip non-atomic", writes, want)
			}

			err := cli.Get(context.Background(), client.ObjectKey{Name: "alice-key", Namespace: "kubeuser"}, &corev1.Secret{})
			if !apierrors.IsNotFound(err) {
				t.Errorf("alice-key after the flip: get err = %v, want NotFound: the flip must not recreate the redundant key Secret", err)
			}

			if got := getKubeuserSecret(t, cli, "alice-kubeconfig").Data["config"]; bytes.Equal(got, []byte("old-kubeconfig")) || len(got) == 0 {
				t.Errorf("alice-kubeconfig was not replaced by the flip, config = %q", got)
			}
		})
	}
}

// TestRotationManager_AtomicSecretUpdate_LeavesLegacyKeyUntouched guards
// against the flip touching a leftover <user>-key from a pre-#101 install.
// Removing that Secret is the migration's job (it checks ownership and content
// first), so a flip that updates or deletes it would either resurrect the
// two-secret write or destroy a Secret the operator has not proven is its own.
func TestRotationManager_AtomicSecretUpdate_LeavesLegacyKeyUntouched(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	legacyKeyPEM, _ := genKeyPEM(t)
	newKeyPEM, _ := genKeyPEM(t)
	signedCert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")

	var writes []secretWrite
	cli := newFlipClient(t, recordSecretWrites(&writes, nil),
		kubeuserSecret("alice-key", map[string][]byte{"key.pem": legacyKeyPEM}),
		kubeuserSecret("alice-kubeconfig", map[string][]byte{"config": []byte("old-kubeconfig")}),
	)
	rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)
	before := getKubeuserSecret(t, cli, "alice-key")

	if err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, signedCert, 0); err != nil {
		t.Fatalf("atomicSecretUpdate: %v", err)
	}

	after := getKubeuserSecret(t, cli, "alice-key")
	if after.ResourceVersion != before.ResourceVersion {
		t.Errorf("alice-key resourceVersion changed from %q to %q: the flip wrote to the legacy key Secret", before.ResourceVersion, after.ResourceVersion)
	}
	if !reflect.DeepEqual(after.Data, before.Data) {
		t.Errorf("alice-key data changed during the flip")
	}
	for _, w := range writes {
		if w.name == "alice-key" {
			t.Errorf("flip issued a %s on alice-key, want no request against the legacy key Secret", w.verb)
		}
	}
}

// TestRotationManager_AtomicSecretUpdate_FailureLeavesOldKubeconfigIntact is
// the no-partial-state guarantee of issue #101. When the single write fails
// the user must still hold the previous, working credential and nothing else
// may have been written, because there is no rollback step any more. It guards
// against a regression that writes anything before (or after) the kubeconfig
// Update and so leaves half a rotation behind on failure.
func TestRotationManager_AtomicSecretUpdate_FailureLeavesOldKubeconfigIntact(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	newKeyPEM, _ := genKeyPEM(t)
	signedCert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	oldConfig := []byte("old-kubeconfig-still-valid")

	injected := errors.New("simulated etcd unavailable")
	var writes []secretWrite
	failUpdates := func(w secretWrite) error {
		if w.verb == "update" {
			return injected
		}
		return nil
	}
	cli := newFlipClient(t, recordSecretWrites(&writes, failUpdates),
		kubeuserSecret("alice-kubeconfig", map[string][]byte{"config": oldConfig}),
	)
	rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)
	before := getKubeuserSecret(t, cli, "alice-kubeconfig")

	err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, signedCert, 0)
	if err == nil {
		t.Fatal("atomicSecretUpdate returned nil although the kubeconfig Update failed: the rotation would be finalized without the new credential being stored")
	}
	if !errors.Is(err, injected) {
		t.Errorf("error = %v, want it to wrap the injected Update failure", err)
	}

	after := getKubeuserSecret(t, cli, "alice-kubeconfig")
	if !bytes.Equal(after.Data["config"], oldConfig) {
		t.Errorf("old kubeconfig bytes changed after a failed flip, got %q", after.Data["config"])
	}
	if after.ResourceVersion != before.ResourceVersion {
		t.Errorf("alice-kubeconfig resourceVersion changed from %q to %q after a failed flip", before.ResourceVersion, after.ResourceVersion)
	}

	want := []secretWrite{{verb: "update", name: "alice-kubeconfig"}}
	if !reflect.DeepEqual(writes, want) {
		t.Errorf("Secret writes during the failed flip = %+v, want only the failed %+v: any other write is partial state with nothing to roll it back", writes, want)
	}
	secrets := &corev1.SecretList{}
	if err := cli.List(context.Background(), secrets, client.InNamespace("kubeuser")); err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	if len(secrets.Items) != 1 {
		t.Errorf("found %d Secrets after a failed flip, want only alice-kubeconfig", len(secrets.Items))
	}
}

// TestRotationManager_AtomicSecretUpdate_ReplayIsIdempotent covers a flip
// whose write reached the API server but was reported as failed (a timeout on
// the response): the key is still held in memory, so the next pass replays the
// flip with the same key and certificate. It guards against the replay failing (for example on a stale
// resourceVersion) or producing a different kubeconfig, either of which would
// wedge or churn a rotation that had in fact already succeeded.
func TestRotationManager_AtomicSecretUpdate_ReplayIsIdempotent(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	newKeyPEM, _ := genKeyPEM(t)
	signedCert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")

	var writes []secretWrite
	cli := newFlipClient(t, recordSecretWrites(&writes, nil),
		kubeuserSecret("alice-kubeconfig", map[string][]byte{"config": []byte("old-kubeconfig")}),
	)
	rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)

	if err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, signedCert, 0); err != nil {
		t.Fatalf("first atomicSecretUpdate: %v", err)
	}
	first := getKubeuserSecret(t, cli, "alice-kubeconfig").Data["config"]

	if err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, signedCert, 0); err != nil {
		t.Fatalf("replayed atomicSecretUpdate failed, a crash between the write and the status update would wedge the rotation: %v", err)
	}
	second := getKubeuserSecret(t, cli, "alice-kubeconfig").Data["config"]

	if !bytes.Equal(first, second) {
		t.Errorf("replayed flip produced a different kubeconfig:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	want := []secretWrite{{verb: "update", name: "alice-kubeconfig"}, {verb: "update", name: "alice-kubeconfig"}}
	if !reflect.DeepEqual(writes, want) {
		t.Errorf("Secret writes across flip and replay = %+v, want %+v", writes, want)
	}
}

// TestRotationManager_AtomicSecretUpdate_EmbedsGivenKeyAndCert guards the
// reason the <user>-key Secret could be dropped at all: the kubeconfig is now
// the only place the private key lives, so the flip must embed exactly the key
// and certificate it was handed. A kubeconfig carrying the previous key (or a
// file path instead of inline data) would pair the new certificate with the
// wrong key and lock the user out with no second copy to recover from.
func TestRotationManager_AtomicSecretUpdate_EmbedsGivenKeyAndCert(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	oldKeyPEM, oldKey := genKeyPEM(t)
	newKeyPEM, newKey := genKeyPEM(t)
	oldCert := selfSignedCertPEM(t, oldKey, "alice")
	newCert := selfSignedCertPEM(t, newKey, "alice")

	cli := newFlipClient(t, interceptor.Funcs{})
	rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)

	// Previous credential first, so the assertion below proves replacement
	// rather than a first write.
	if err := rm.atomicSecretUpdate(context.Background(), flipUser(), oldKeyPEM, oldCert, 0); err != nil {
		t.Fatalf("seed atomicSecretUpdate: %v", err)
	}
	if err := rm.atomicSecretUpdate(context.Background(), flipUser(), newKeyPEM, newCert, 0); err != nil {
		t.Fatalf("atomicSecretUpdate: %v", err)
	}

	cfg, err := clientcmd.Load(getKubeuserSecret(t, cli, "alice-kubeconfig").Data["config"])
	if err != nil {
		t.Fatalf("rotated kubeconfig does not parse: %v", err)
	}
	if len(cfg.AuthInfos) != 1 {
		t.Fatalf("rotated kubeconfig has %d users, want exactly 1", len(cfg.AuthInfos))
	}
	for name, auth := range cfg.AuthInfos {
		if !bytes.Equal(auth.ClientKeyData, newKeyPEM) {
			t.Errorf("user %q client-key-data is not the key passed to the flip", name)
		}
		if bytes.Equal(auth.ClientKeyData, oldKeyPEM) {
			t.Errorf("user %q still carries the pre-rotation key", name)
		}
		if !bytes.Equal(auth.ClientCertificateData, newCert) {
			t.Errorf("user %q client-certificate-data is not the certificate passed to the flip", name)
		}
		if auth.ClientKey != "" || auth.ClientCertificate != "" {
			t.Errorf("user %q references credential files (%q, %q), want inline data only", name, auth.ClientKey, auth.ClientCertificate)
		}
	}
}

// TestRotationManager_AtomicSecretUpdate_PreservesDefaultNamespace guards that a
// rotated kubeconfig keeps spec.defaultNamespace as its context namespace. If
// the flip ever rebuilds the kubeconfig with a hardcoded namespace, every
// renewal silently resets users back to "default".
func TestRotationManager_AtomicSecretUpdate_PreservesDefaultNamespace(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1 scheme: %v", err)
	}
	caCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
		Data:       map[string]string{"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"},
	}
	cli := fake.NewClientBuilder().WithScheme(scheme).WithObjects(caCM).Build()
	rm := NewRotationManager(cli, record.NewFakeRecorder(10), "kubernetes.io/kube-apiserver-client", "", nil)

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "12345678-1234-1234-1234-123456789012"},
		Spec:       authv1alpha1.UserSpec{DefaultNamespace: "team-payments"},
	}
	newKeyPEM := []byte("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")
	signedCert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")

	if err := rm.atomicSecretUpdate(context.Background(), user, newKeyPEM, signedCert, 0); err != nil {
		t.Fatalf("atomicSecretUpdate: %v", err)
	}

	got := &corev1.Secret{}
	if err := cli.Get(context.Background(), client.ObjectKey{Name: "alice-kubeconfig", Namespace: "kubeuser"}, got); err != nil {
		t.Fatalf("get kubeconfig secret: %v", err)
	}
	if !strings.Contains(string(got.Data["config"]), "    namespace: team-payments") {
		t.Errorf("rotated kubeconfig dropped spec.defaultNamespace; context namespace must be team-payments, got:\n%s", got.Data["config"])
	}
}
