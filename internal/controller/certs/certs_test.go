package certs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestGetRotationThreshold(t *testing.T) {
	tests := []struct {
		name         string
		certDuration time.Duration
		want         time.Duration
	}{
		{
			name:         "1 hour certificate",
			certDuration: 1 * time.Hour,
			want:         15 * time.Minute, // 25% of 1 hour
		},
		{
			name:         "24 hour certificate",
			certDuration: 24 * time.Hour,
			want:         6 * time.Hour, // 25% of 24 hours
		},
		{
			name:         "7 day certificate",
			certDuration: 7 * 24 * time.Hour,
			want:         42 * time.Hour, // 25% of 7 days
		},
		{
			name:         "3 month certificate",
			certDuration: 90 * 24 * time.Hour,
			want:         540 * time.Hour, // 25% of 90 days = 22.5 days
		},
		{
			name:         "10 minute certificate",
			certDuration: 10 * time.Minute,
			want:         150 * time.Second, // 25% of 10 minutes = 2.5 minutes
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getRotationThreshold(tt.certDuration)
			if got != tt.want {
				t.Errorf("getRotationThreshold() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExtractCertificateExpiryWithFormatDetection(t *testing.T) {
	// Test certificate in PEM format (base64 encoded DER)
	pemCert := []byte(`-----BEGIN CERTIFICATE-----
MIICljCCAX4CCQDKg8N8VhCjVDANBgkqhkiG9w0BAQsFADCBjTELMAkGA1UEBhMC
VVMxCzAJBgNVBAgMAkNBMRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRAwDgYDVQQK
DAdDb21wYW55MRAwDgYDVQQLDAdTZWN0aW9uMQ8wDQYDVQQDDAZhbGljZTEkMCIG
CSqGSIb3DQEJARYVYWxpY2VAZXhhbXBsZS5jb20wHhcNMjQwMTAxMDAwMDAwWhcN
MjUwMTAxMDAwMDAwWjCBjTELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRYwFAYD
VQQHDA1TYW4gRnJhbmNpc2NvMRAwDgYDVQQKDAdDb21wYW55MRAwDgYDVQQLDAdT
ZWN0aW9uMQ8wDQYDVQQDDAZhbGljZTEkMCIGCSqGSIb3DQEJARYVYWxpY2VAZXhh
bXBsZS5jb20wXDANBgkqhkiG9w0BAQEFAANLADBIAkEAw8N8VhCjVDANBgkqhkiG
9w0BAQsFAANBAMPDfFYQo1QwDQYJKoZIhvcNAQELBQADQQDDw3xWEKNUMA0GCSqG
SIb3DQEBCwUAA0EAw8N8VhCjVDANBgkqhkiG9w0BAQsFAANBAMPDfFYQo1QwDQYJ
KoZIhvcNAQELBQADQQDDw3xWEKNUMA0GCSqGSIb3DQEBCwUAA0EAw8N8VhCjVDA=
-----END CERTIFICATE-----`)

	tests := []struct {
		name     string
		certData []byte
		wantErr  bool
	}{
		{
			name:     "valid PEM certificate",
			certData: pemCert,
			wantErr:  true, // This will fail because it's a mock cert, but tests the parsing logic
		},
		{
			name:     "invalid certificate data",
			certData: []byte("invalid-cert-data"),
			wantErr:  true,
		},
		{
			name:     "empty certificate data",
			certData: []byte(""),
			wantErr:  true,
		},
		{
			name:     "malformed PEM",
			certData: []byte("-----BEGIN CERTIFICATE-----\ninvalid-base64\n-----END CERTIFICATE-----"),
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ExtractCertificateExpiryWithFormatDetection(tt.certData)

			if (err != nil) != tt.wantErr {
				t.Errorf("ExtractCertificateExpiryWithFormatDetection() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestBuildCertKubeconfig(t *testing.T) {
	// Raw PEM bytes — clientcmd.Write handles the base64 wrapping on YAML
	// emit, so callers pass raw data straight through.
	caData := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	certData := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	keyData := []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----")

	tests := []struct {
		name      string
		apiServer string
		username  string
	}{
		{
			name:      "valid kubeconfig generation",
			apiServer: "https://kubernetes.default.svc",
			username:  "alice",
		},
		{
			name:      "empty username",
			apiServer: "https://kubernetes.default.svc",
			username:  "",
		},
		{
			name:      "empty API server",
			apiServer: "",
			username:  "alice",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BuildCertKubeconfig(tt.apiServer, caData, certData, keyData, tt.username)
			if err != nil {
				t.Fatalf("BuildCertKubeconfig() unexpected error: %v", err)
			}
			if len(got) == 0 {
				t.Fatalf("BuildCertKubeconfig() returned empty bytes")
			}

			kubeconfigStr := string(got)
			expectedStrings := []string{
				"apiVersion: v1",
				"kind: Config",
				"clusters:",
				"users:",
				"contexts:",
				"current-context:",
				"  name: cluster",
				"    cluster: cluster",
				"    namespace: default",
			}
			for _, expected := range expectedStrings {
				if !contains(kubeconfigStr, expected) {
					t.Errorf("BuildCertKubeconfig() missing expected string: %s", expected)
				}
			}
		})
	}
}

func TestBuildCertKubeconfigWithClusterName(t *testing.T) {
	caData := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	certData := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	keyData := []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----")

	rawKubeconfig, err := BuildCertKubeconfigWithClusterName(
		"https://kubernetes.default.svc",
		caData,
		certData,
		keyData,
		"alice",
		"production",
		"team-payments",
	)
	if err != nil {
		t.Fatalf("BuildCertKubeconfigWithClusterName() unexpected error: %v", err)
	}
	got := string(rawKubeconfig)

	expectedStrings := []string{
		"  name: production",
		"    cluster: production",
		"  name: alice@production",
		"current-context: alice@production",
		"    namespace: team-payments",
	}
	for _, expected := range expectedStrings {
		if !contains(got, expected) {
			t.Errorf("BuildCertKubeconfigWithClusterName() missing expected string: %s", expected)
		}
	}
}

func newKubeconfigTestClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	caCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
		Data:       map[string]string{"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"},
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objs, caCM)...).Build()
}

func currentContextNamespace(t *testing.T, kubeconfig []byte) string {
	t.Helper()
	cfg, err := clientcmd.Load(kubeconfig)
	if err != nil {
		t.Fatalf("parse kubeconfig: %v", err)
	}
	kubeContext, ok := cfg.Contexts[cfg.CurrentContext]
	if !ok {
		t.Fatalf("current context %q missing from kubeconfig", cfg.CurrentContext)
	}
	return kubeContext.Namespace
}

// TestPersistKubeconfig_UsesDefaultNamespace guards that initial issuance
// resolves spec.defaultNamespace into the kubeconfig context, and that an
// unset field keeps the historical "default".
func TestPersistKubeconfig_UsesDefaultNamespace(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	certPEM := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----")

	tests := []struct {
		name             string
		defaultNamespace string
		want             string
	}{
		{name: "unset falls back to default", defaultNamespace: "", want: "default"},
		{name: "custom namespace", defaultNamespace: "team-payments", want: "team-payments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := newKubeconfigTestClient(t)
			user := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec:       authv1alpha1.UserSpec{DefaultNamespace: tt.defaultNamespace},
			}
			if err := persistKubeconfig(context.Background(), cli, user, certPEM, keyPEM, "cluster"); err != nil {
				t.Fatalf("persistKubeconfig: %v", err)
			}
			got := &corev1.Secret{}
			if err := cli.Get(context.Background(), client.ObjectKey{Name: "alice-kubeconfig", Namespace: "kubeuser"}, got); err != nil {
				t.Fatalf("get kubeconfig secret: %v", err)
			}
			if ns := currentContextNamespace(t, got.Data["config"]); ns != tt.want {
				t.Errorf("kubeconfig context namespace = %q, want %q (spec.defaultNamespace not applied at issuance)", ns, tt.want)
			}
		})
	}
}

// TestSyncKubeconfigNamespace guards that changing spec.defaultNamespace on an
// existing User reaches its kubeconfig. EnsureCertKubeconfigWithDuration
// returns early once the kubeconfig secret exists, so without this sync the
// new namespace would only appear after the next certificate rotation.
func TestSyncKubeconfigNamespace(t *testing.T) {
	ctx := context.Background()
	kcfg, err := BuildCertKubeconfig("https://kubernetes.default.svc",
		[]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"),
		[]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"),
		[]byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"),
		"alice")
	if err != nil {
		t.Fatalf("BuildCertKubeconfig: %v", err)
	}
	existing := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-kubeconfig", Namespace: "kubeuser"},
		Data:       map[string][]byte{"config": kcfg},
	}
	cli := newKubeconfigTestClient(t, existing)
	key := client.ObjectKeyFromObject(existing)

	got := &corev1.Secret{}
	if err := cli.Get(ctx, key, got); err != nil {
		t.Fatalf("get kubeconfig secret: %v", err)
	}
	rv := got.ResourceVersion

	sync := func(namespace string) *corev1.Secret {
		t.Helper()
		if err := syncKubeconfigNamespace(ctx, cli, got, namespace); err != nil {
			t.Fatalf("syncKubeconfigNamespace(%q): %v", namespace, err)
		}
		fresh := &corev1.Secret{}
		if err := cli.Get(ctx, key, fresh); err != nil {
			t.Fatalf("get kubeconfig secret: %v", err)
		}
		return fresh
	}

	got = sync("default")
	if got.ResourceVersion != rv {
		t.Errorf("sync rewrote the secret although the namespace already matched; it must be a no-op to avoid reconcile churn")
	}

	got = sync("team-payments")
	if ns := currentContextNamespace(t, got.Data["config"]); ns != "team-payments" {
		t.Errorf("kubeconfig context namespace = %q after sync, want team-payments (spec.defaultNamespace change not applied to existing kubeconfig)", ns)
	}
	cfg, err := clientcmd.Load(got.Data["config"])
	if err != nil {
		t.Fatalf("parse kubeconfig: %v", err)
	}
	if authInfo := cfg.AuthInfos["alice"]; authInfo == nil || len(authInfo.ClientCertificateData) == 0 || len(authInfo.ClientKeyData) == 0 {
		t.Errorf("sync lost the client credentials from the kubeconfig")
	}
}

const testCertDuration = 90 * 24 * time.Hour

// signClientCert returns a PEM client certificate for alice over pub, signed
// by a throwaway CA and valid until notAfter.
func signClientCert(t *testing.T, pub *rsa.PublicKey, notAfter time.Time) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throwaway-ca"}}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatalf("sign client certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// issuedKubeconfig builds an alice-kubeconfig Secret holding a real key and a
// certificate valid until notAfter, and returns it with the key.
func issuedKubeconfig(t *testing.T, notAfter time.Time) (*corev1.Secret, []byte) {
	t.Helper()
	keyPEM, key := makeKeyPEM(t)
	return kubeconfigSecretFor(t, signClientCert(t, &key.PublicKey, notAfter), keyPEM), keyPEM
}

func ensureCert(cli client.Client, user *authv1alpha1.User) (bool, bool, error) {
	return EnsureCertKubeconfigWithDuration(context.Background(), cli, user, testCertDuration, "", "")
}

// getCSR returns alice-csr, or nil when it does not exist.
func getCSR(t *testing.T, cli client.Client) *certv1.CertificateSigningRequest {
	t.Helper()
	csr := &certv1.CertificateSigningRequest{}
	err := cli.Get(context.Background(), client.ObjectKey{Name: "alice-csr"}, csr)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get CSR: %v", err)
	}
	return csr
}

func rsaPublicKeyOfKeyPEM(t *testing.T, keyPEM []byte) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("private key is not PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	return &key.PublicKey
}

func rsaPublicKeyOfCSR(t *testing.T, csr *certv1.CertificateSigningRequest) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode(csr.Spec.Request)
	if block == nil {
		t.Fatal("CSR Spec.Request is not PEM")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	pub, ok := req.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("CSR public key is %T, want RSA", req.PublicKey)
	}
	return pub
}

// requeuePass runs one issuance pass that is expected to end in a requeue and
// returns the pending key and the CSR request as they stand afterwards.
func requeuePass(t *testing.T, cli client.Client, user *authv1alpha1.User) (keyPEM, csrRequest []byte) {
	t.Helper()
	statusChanged, requeue, err := ensureCert(cli, user)
	if err != nil || statusChanged || !requeue {
		t.Fatalf("issuance pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	pending := getSecret(t, cli, "alice-issuance-temp")
	csr := getCSR(t, cli)
	if pending == nil || csr == nil {
		t.Fatalf("after an issuance pass: pending secret present=%v, CSR present=%v, want both", pending != nil, csr != nil)
	}
	return pending.Data["key.pem"], csr.Spec.Request
}

// signApprovedCSR plays the cluster signer: it checks that the operator
// approved alice-csr, signs the CSR's public key with a throwaway CA and
// stores the certificate in the CSR status. It returns the certificate PEM.
func signApprovedCSR(t *testing.T, cli client.Client) []byte {
	t.Helper()
	csr := getCSR(t, cli)
	if csr == nil {
		t.Fatal("alice-csr does not exist")
	}
	if needsApproval(csr) {
		t.Fatal("alice-csr was not approved by the operator")
	}
	certPEM := signClientCert(t, rsaPublicKeyOfCSR(t, csr), time.Now().Add(365*24*time.Hour))
	csr.Status.Certificate = certPEM
	if err := cli.Status().Update(context.Background(), csr); err != nil {
		t.Fatalf("store signed certificate: %v", err)
	}
	return certPEM
}

// kubeconfigCredential returns the client certificate and key embedded in the
// stored alice-kubeconfig.
func kubeconfigCredential(t *testing.T, cli client.Client) (certPEM, keyPEM []byte) {
	t.Helper()
	secret := getSecret(t, cli, "alice-kubeconfig")
	if secret == nil {
		t.Fatal("alice-kubeconfig does not exist")
	}
	cfg, err := clientcmd.Load(secret.Data["config"])
	if err != nil {
		t.Fatalf("parse kubeconfig: %v", err)
	}
	authInfo := cfg.AuthInfos["alice"]
	if authInfo == nil {
		t.Fatal("kubeconfig has no credentials for alice")
	}
	return authInfo.ClientCertificateData, authInfo.ClientKeyData
}

// TestEnsureCertKubeconfig_SteadyStateWritesNothing guards the common pass: a
// User with a valid kubeconfig must cost no API writes, must not get the
// dropped alice-key back (issue #101), and must not have a new key generated
// next to a working credential.
func TestEnsureCertKubeconfig_SteadyStateWritesNothing(t *testing.T) {
	cfgSecret, _ := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret)
	before := getSecret(t, cli, "alice-kubeconfig")

	statusChanged, requeue, err := ensureCert(cli, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("steady state = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if len(rec.creates) != 0 || len(rec.deletes) != 0 {
		t.Errorf("creates=%v deletes=%v, want no Create and no Delete in steady state", rec.creates, rec.deletes)
	}
	if getSecret(t, cli, "alice-key") != nil || getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("a key secret exists next to the kubeconfig after a steady-state pass")
	}
	after := getSecret(t, cli, "alice-kubeconfig")
	if after == nil || !bytes.Equal(after.Data["config"], before.Data["config"]) || after.ResourceVersion != before.ResourceVersion {
		t.Error("steady-state pass rewrote the kubeconfig secret")
	}
}

// TestEnsureCertKubeconfig_SteadyStateDeletesOwnedLegacyKey guards the #101
// migration on upgrade: the alice-key copy written by an older release must be
// removed once the kubeconfig exists, without touching the credential or
// marking the User as changed.
func TestEnsureCertKubeconfig_SteadyStateDeletesOwnedLegacyKey(t *testing.T) {
	cfgSecret, keyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	legacy := keySecret("alice-key", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, legacy)
	before := getSecret(t, cli, "alice-kubeconfig")

	statusChanged, requeue, err := ensureCert(cli, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("migration pass = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-key") != nil {
		t.Error("legacy alice-key still exists, the private key is still stored twice")
	}
	after := getSecret(t, cli, "alice-kubeconfig")
	if after == nil || !bytes.Equal(after.Data["config"], before.Data["config"]) {
		t.Error("migration changed or removed the kubeconfig")
	}
	if len(rec.creates) != 0 {
		t.Errorf("Create calls = %v, want none during migration", rec.creates)
	}
}

// TestEnsureCertKubeconfig_LegacyKeyIgnoredWithoutKubeconfig guards two
// things while no kubeconfig exists: alice-key is not deleted (it may be the
// only copy of a key someone still needs), and it is never used as the key of
// a new certificate, which would reopen the key-planting hole of issue #115
// at the old name.
func TestEnsureCertKubeconfig_LegacyKeyIgnoredWithoutKubeconfig(t *testing.T) {
	legacyPEM, legacyKey := makeKeyPEM(t)
	legacy := keySecret("alice-key", userOwnerRef(testUserUID), map[string][]byte{"key.pem": legacyPEM})
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, legacy)

	pendingPEM, _ := requeuePass(t, cli, aliceUser())

	if got := getSecret(t, cli, "alice-key"); got == nil || !bytes.Equal(got.Data["key.pem"], legacyPEM) {
		t.Error("legacy alice-key was deleted or changed although no kubeconfig exists")
	}
	if bytes.Equal(pendingPEM, legacyPEM) {
		t.Error("the legacy key was copied into the pending key secret")
	}
	csrPub := rsaPublicKeyOfCSR(t, getCSR(t, cli))
	if !csrPub.Equal(rsaPublicKeyOfKeyPEM(t, pendingPEM)) {
		t.Error("CSR public key does not match the pending key")
	}
	if csrPub.Equal(&legacyKey.PublicKey) {
		t.Error("CSR was built from the legacy alice-key")
	}
}

// TestEnsureCertKubeconfig_SteadyStateReapsLeftoverPendingKey guards the crash
// window between writing the kubeconfig and deleting the pending key: the
// leftover must be removed by the next pass instead of keeping a second copy
// of the private key forever.
func TestEnsureCertKubeconfig_SteadyStateReapsLeftoverPendingKey(t *testing.T) {
	cfgSecret, keyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	pending := keySecret("alice-issuance-temp", userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, pending)

	statusChanged, requeue, err := ensureCert(cli, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("reap pass = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("leftover pending key secret was not reaped")
	}
	if _, gotKey := kubeconfigCredential(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("reaping the pending key changed the kubeconfig key")
	}
}

// TestEnsureCertKubeconfig_FailedStaleKeyDeleteRequeues guards that a failed
// housekeeping delete on a User whose credential works is retried instead of
// being swallowed (the copy would stay) or returned as an error (the User
// would be marked failed).
func TestEnsureCertKubeconfig_FailedStaleKeyDeleteRequeues(t *testing.T) {
	for _, name := range []string{"alice-issuance-temp", "alice-key"} {
		t.Run(name, func(t *testing.T) {
			cfgSecret, keyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
			stale := keySecret(name, userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
			rec := &callRecorder{failDelete: map[string]bool{name: true}}
			cli := newRecordingClient(t, rec, cfgSecret, stale)

			statusChanged, requeue, err := ensureCert(cli, aliceUser())
			if err != nil || statusChanged || !requeue {
				t.Fatalf("pass with failing delete = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
			}
			if !containsName(rec.deletes, name) {
				t.Errorf("Delete calls = %v, want an attempt on %s", rec.deletes, name)
			}
		})
	}
}

// TestEnsureCertKubeconfig_FullIssuance drives the whole initial issuance and
// guards its invariants: the key and CSR stay the same across passes (else the
// signer never catches up), the issued kubeconfig holds exactly the pending
// key and a certificate for it, the pending key is gone in the pass that
// issues, the status is reported as changed, and alice-key is never written
// again (issue #101).
func TestEnsureCertKubeconfig_FullIssuance(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	user := aliceUser()

	keyPEM, csrRequest := requeuePass(t, cli, user) // creates the key and the CSR
	for pass := 2; pass <= 3; pass++ {              // approves, then waits for the signer
		gotKey, gotRequest := requeuePass(t, cli, user)
		if !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(gotRequest, csrRequest) {
			t.Fatalf("pass %d changed the pending key or the CSR request", pass)
		}
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Fatal("kubeconfig was written before the certificate was signed")
	}
	signedPEM := signApprovedCSR(t, cli)

	statusChanged, requeue, err := ensureCert(cli, user)
	if err != nil || !statusChanged || requeue {
		t.Fatalf("issuing pass = (%v, %v, %v), want (true, false, nil)", statusChanged, requeue, err)
	}
	gotCert, gotKey := kubeconfigCredential(t, cli)
	if !bytes.Equal(gotKey, keyPEM) {
		t.Error("kubeconfig client-key-data is not the pending key")
	}
	if !bytes.Equal(gotCert, signedPEM) {
		t.Error("kubeconfig client-certificate-data is not the signed certificate")
	}
	block, _ := pem.Decode(gotCert)
	if block == nil {
		t.Fatal("kubeconfig client certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse kubeconfig client certificate: %v", err)
	}
	if !rsaPublicKeyOfKeyPEM(t, gotKey).Equal(cert.PublicKey) {
		t.Error("certificate public key does not match the kubeconfig private key")
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("pending key secret survived the issuing pass")
	}
	if user.Status.ExpiryTime == nil || !user.Status.ExpiryTime.Time.Equal(cert.NotAfter) {
		t.Errorf("user.Status.ExpiryTime = %v, want %v", user.Status.ExpiryTime, cert.NotAfter)
	}
	if containsName(rec.creates, "alice-key") || getSecret(t, cli, "alice-key") != nil {
		t.Errorf("alice-key was created during issuance, Create calls = %v", rec.creates)
	}

	statusChanged, requeue, err = ensureCert(cli, user)
	if err != nil || statusChanged || requeue {
		t.Errorf("pass after issuance = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
}

// TestEnsureCertKubeconfig_FailedPendingDeleteAfterPersist guards the tail of
// the issuing pass: when the kubeconfig is written but the pending key cannot
// be deleted, the status change must still reach the caller (else ExpiryTime
// is never persisted, since later passes take the steady-state path) and the
// pass must requeue without an error so the leftover is reaped.
func TestEnsureCertKubeconfig_FailedPendingDeleteAfterPersist(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	user := aliceUser()
	for pass := 1; pass <= 3; pass++ {
		requeuePass(t, cli, user)
	}
	signApprovedCSR(t, cli)
	rec.failDelete = map[string]bool{"alice-issuance-temp": true}

	statusChanged, requeue, err := ensureCert(cli, user)
	if err != nil || !statusChanged || !requeue {
		t.Fatalf("issuing pass with failing pending delete = (%v, %v, %v), want (true, true, nil)", statusChanged, requeue, err)
	}
	if user.Status.ExpiryTime == nil {
		t.Error("user.Status.ExpiryTime was not set")
	}
	if getSecret(t, cli, "alice-kubeconfig") == nil {
		t.Fatal("kubeconfig was not persisted")
	}

	rec.failDelete = nil
	statusChanged, requeue, err = ensureCert(cli, user)
	if err != nil || statusChanged || requeue {
		t.Fatalf("retry pass = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("pending key secret was not reaped by the retry pass")
	}
}

// TestEnsureCertKubeconfig_NearExpiryRotationEndsPass guards the legacy
// rotation path: the expiring kubeconfig and its CSR are removed and the pass
// ends there. Continuing in the same pass would read the just-deleted
// kubeconfig from the cache as an issued credential, or start an issuance
// before the deletion is observed.
func TestEnsureCertKubeconfig_NearExpiryRotationEndsPass(t *testing.T) {
	cfgSecret, _ := issuedKubeconfig(t, time.Now().Add(time.Hour))
	oldCSR := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "alice-csr"}}
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, oldCSR)

	statusChanged, requeue, err := ensureCert(cli, aliceUser())
	if err != nil || statusChanged || !requeue {
		t.Fatalf("rotation pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Error("expiring kubeconfig was not deleted")
	}
	if getCSR(t, cli) != nil {
		t.Error("CSR of the expiring certificate was not deleted")
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil || len(rec.creates) != 0 {
		t.Errorf("rotation pass started a new issuance, Create calls = %v", rec.creates)
	}
}

// TestEnsureCertKubeconfig_NearExpiryRotationDiscardsParkedPendingKey is the
// regression guard for key planting on the near-expiry reissue. The expiry is
// public in status, so a Secret holding a foreign key can be parked at
// alice-issuance-temp just before the pass that deletes the kubeconfig. It
// carries a complete controller reference, the best forgery available to
// someone who can create Secrets. That pass must remove it, otherwise the
// following pass resumes from it and alice's new certificate is issued for a
// key somebody else holds.
func TestEnsureCertKubeconfig_NearExpiryRotationDiscardsParkedPendingKey(t *testing.T) {
	cfgSecret, _ := issuedKubeconfig(t, time.Now().Add(time.Hour))
	plantedPEM, _ := makeKeyPEM(t)
	planted := keySecret("alice-issuance-temp", userControllerRef(testUserUID), map[string][]byte{"key.pem": plantedPEM})
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, planted,
		&certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "alice-csr"}})
	user := aliceUser()

	statusChanged, requeue, err := ensureCert(cli, user)
	if err != nil || statusChanged || !requeue {
		t.Fatalf("rotation pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Fatal("the Secret parked at the pending-key name survived the pass that deleted the kubeconfig")
	}

	for pass := 1; pass <= 3; pass++ { // new key and CSR, approval, wait for the signer
		if gotKey, _ := requeuePass(t, cli, user); bytes.Equal(gotKey, plantedPEM) {
			t.Fatalf("issuance pass %d resumed from the planted key", pass)
		}
	}
	signApprovedCSR(t, cli)
	if _, _, err := ensureCert(cli, user); err != nil {
		t.Fatalf("issuing pass: %v", err)
	}
	if _, gotKey := kubeconfigCredential(t, cli); bytes.Equal(gotKey, plantedPEM) {
		t.Fatal("the reissued kubeconfig holds the planted key")
	}
}

// TestEnsureCertKubeconfig_NearExpiryKeepsKubeconfigUntilPendingKeyIsCleared
// guards the order of the two deletes. If the kubeconfig went first and the
// pending-key delete then failed, the next pass would find no kubeconfig and
// resume from whatever was parked at the pending name.
func TestEnsureCertKubeconfig_NearExpiryKeepsKubeconfigUntilPendingKeyIsCleared(t *testing.T) {
	cfgSecret, keyPEM := issuedKubeconfig(t, time.Now().Add(time.Hour))
	plantedPEM, _ := makeKeyPEM(t)
	planted := keySecret("alice-issuance-temp", userControllerRef(testUserUID), map[string][]byte{"key.pem": plantedPEM})
	rec := &callRecorder{failDelete: map[string]bool{"alice-issuance-temp": true}}
	cli := newRecordingClient(t, rec, cfgSecret, planted)

	_, requeue, err := ensureCert(cli, aliceUser())
	if err == nil || requeue {
		t.Fatalf("rotation pass = (requeue %v, err %v), want an error and no requeue", requeue, err)
	}
	if _, gotKey := kubeconfigCredential(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("kubeconfig changed although the pending key could not be cleared")
	}
	if containsName(rec.deletes, "alice-kubeconfig") {
		t.Errorf("Delete calls = %v, the kubeconfig must not be deleted before the pending key is cleared", rec.deletes)
	}
}

// TestEnsureCertKubeconfig_RejectsCertificateOfAnotherKey guards the last
// check before the kubeconfig is written. A CSR read under the deterministic
// name can carry a certificate that was signed for a different key (a leftover
// of an earlier attempt served by a lagging cache). Writing it next to the
// pending key would produce a kubeconfig that cannot authenticate while the
// User reports Active. The pass must fail, discard that CSR, keep the key, and
// the following passes must still converge.
func TestEnsureCertKubeconfig_RejectsCertificateOfAnotherKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	user := aliceUser()

	keyPEM, _ := requeuePass(t, cli, user)
	requeuePass(t, cli, user) // approves
	_, otherKey := makeKeyPEM(t)
	csr := getCSR(t, cli)
	csr.Status.Certificate = signClientCert(t, &otherKey.PublicKey, time.Now().Add(time.Hour))
	if err := cli.Status().Update(context.Background(), csr); err != nil {
		t.Fatalf("store foreign certificate: %v", err)
	}

	statusChanged, requeue, err := ensureCert(cli, user)
	if err == nil || statusChanged || requeue {
		t.Fatalf("pass with a foreign certificate = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	if !containsSubstring(err.Error(), "does not match operator-held private key") {
		t.Errorf("error = %v, want it to name the key mismatch", err)
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Fatal("a kubeconfig was written from a certificate that does not belong to the key")
	}
	if user.Status.ExpiryTime != nil {
		t.Error("status.expiryTime was set from the rejected certificate")
	}
	if getCSR(t, cli) != nil {
		t.Error("the CSR carrying the foreign certificate was not discarded")
	}
	if pending := getSecret(t, cli, "alice-issuance-temp"); pending == nil || !bytes.Equal(pending.Data["key.pem"], keyPEM) {
		t.Error("the pending key was lost or replaced by the rejection")
	}

	for pass := 1; pass <= 3; pass++ { // fresh CSR, approval, wait for the signer
		requeuePass(t, cli, user)
	}
	signApprovedCSR(t, cli)
	if _, _, err := ensureCert(cli, user); err != nil {
		t.Fatalf("issuing pass after the rejection: %v", err)
	}
	if _, gotKey := kubeconfigCredential(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("issuance after the rejection did not finish with the original pending key")
	}
}

// Helper function to check if string contains substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) &&
		(s == substr ||
			(len(s) > len(substr) &&
				(s[:len(substr)] == substr ||
					s[len(s)-len(substr):] == substr ||
					containsSubstring(s, substr))))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
