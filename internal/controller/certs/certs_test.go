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
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/keystore"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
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
	// Raw PEM bytes: clientcmd.Write handles the base64 wrapping on YAML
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
			if err := persistKubeconfig(context.Background(), cli, user, certPEM, keyPEM, "cluster", 0); err != nil {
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
	return signClientCertWindow(t, pub, time.Now().Add(-time.Minute), notAfter)
}

// signClientCertWindow signs a client certificate for pub valid from
// notBefore to notAfter.
func signClientCertWindow(t *testing.T, pub *rsa.PublicKey, notBefore, notAfter time.Time) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throwaway-ca"}}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    notBefore,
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

// expiringKubeconfig builds alice-kubeconfig with a certificate issued for
// lifetime that has only left of it remaining.
func expiringKubeconfig(t *testing.T, lifetime, left time.Duration) (*corev1.Secret, []byte) {
	t.Helper()
	keyPEM, key := makeKeyPEM(t)
	notAfter := time.Now().Add(left)
	return kubeconfigSecretFor(t, signClientCertWindow(t, &key.PublicKey, notAfter.Add(-lifetime), notAfter), keyPEM), keyPEM
}

// manualRenewAlice is alice with auto-renewal off: the User the near-expiry
// reissue is for. With auto-renewal on, the rotation manager renews instead.
func manualRenewAlice() *authv1alpha1.User {
	user := aliceUser()
	autoRenew := false
	user.Spec.Auth = &authv1alpha1.AuthSpec{AutoRenew: &autoRenew}
	return user
}

func ensureCert(cli client.Client, keys *keystore.Store, user *authv1alpha1.User) (bool, bool, error) {
	statusChanged, requeue, _, err := EnsureCertKubeconfigWithDuration(context.Background(), cli, keys, user, testCertDuration, "", "")
	return statusChanged, requeue, err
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

func rsaPublicKeyOfCert(t *testing.T, certPEM []byte) *rsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("certificate public key is %T, want RSA", cert.PublicKey)
	}
	return pub
}

// heldKey returns the key the store holds for alice's issuance in progress.
// It fails the test when the store holds none, so it never puts a key there
// that the code under test did not ask for.
func heldKey(t *testing.T, keys *keystore.Store) []byte {
	t.Helper()
	before := keys.Len()
	keyPEM, fresh, err := keys.Acquire(testUserUID)
	if err != nil {
		t.Fatalf("read the held key: %v", err)
	}
	if fresh || keys.Len() != before {
		t.Fatal("the store holds no key for alice, the issuance in progress lost its key")
	}
	return keyPEM
}

// requeuePass runs one issuance pass that is expected to end in a requeue. It
// checks that alice-csr exists afterwards and carries the public key of the
// key held in the store, and returns that key and the CSR request.
func requeuePass(t *testing.T, cli client.Client, keys *keystore.Store, user *authv1alpha1.User) (keyPEM, csrRequest []byte) {
	t.Helper()
	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err != nil || statusChanged || !requeue {
		t.Fatalf("issuance pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	csr := getCSR(t, cli)
	if csr == nil {
		t.Fatal("alice-csr does not exist after an issuance pass")
	}
	keyPEM = heldKey(t, keys)
	if !rsaPublicKeyOfCSR(t, csr).Equal(rsaPublicKeyOfKeyPEM(t, keyPEM)) {
		t.Fatal("alice-csr does not carry the public key of the key held in the store")
	}
	return keyPEM, csr.Spec.Request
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

// issuingPass runs the pass that is expected to write the kubeconfig.
func issuingPass(t *testing.T, cli client.Client, keys *keystore.Store, user *authv1alpha1.User) {
	t.Helper()
	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err != nil || !statusChanged || requeue {
		t.Fatalf("issuing pass = (%v, %v, %v), want (true, false, nil)", statusChanged, requeue, err)
	}
}

// runIssuance drives a whole issuance on one store: the pass that creates the
// CSR, the pass that approves it, a pass that waits for the signer, the
// signer, and the pass that writes the kubeconfig. It returns the key the
// store held while the request was in flight and the signed certificate.
func runIssuance(t *testing.T, cli client.Client, keys *keystore.Store, user *authv1alpha1.User) (keyPEM, signedPEM []byte) {
	t.Helper()
	keyPEM, csrRequest := requeuePass(t, cli, keys, user)
	for pass := 2; pass <= 3; pass++ {
		gotKey, gotRequest := requeuePass(t, cli, keys, user)
		if !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(gotRequest, csrRequest) {
			t.Fatalf("pass %d changed the held key or the CSR request", pass)
		}
	}
	signedPEM = signApprovedCSR(t, cli)
	issuingPass(t, cli, keys, user)
	return keyPEM, signedPEM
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

// matchedKubeconfigKey returns the private key in alice-kubeconfig after
// checking that the certificate next to it was issued for that key.
func matchedKubeconfigKey(t *testing.T, cli client.Client) []byte {
	t.Helper()
	certPEM, keyPEM := kubeconfigCredential(t, cli)
	if !rsaPublicKeyOfCert(t, certPEM).Equal(rsaPublicKeyOfKeyPEM(t, keyPEM)) {
		t.Fatal("the kubeconfig certificate was not issued for the kubeconfig private key")
	}
	return keyPEM
}

// plantedKeySecret is the best forgery available to someone who can create
// Secrets in the operator namespace: a reserved name, the user label, a
// complete controller owner reference with alice's real UID, and a valid
// PKCS#1 key under the data key older releases read.
func plantedKeySecret(name string, keyPEM []byte) *corev1.Secret {
	secret := keySecret(name, userControllerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
	secret.Labels = map[string]string{authv1alpha1.UserLabel: "alice"}
	return secret
}

// plant creates the forged Secrets that are not present, as an attacker who
// keeps re-creating them between reconcile passes would.
func plant(t *testing.T, cli client.Client, planted map[string][]byte) {
	t.Helper()
	for name, keyPEM := range planted {
		if getSecret(t, cli, name) != nil {
			continue
		}
		if err := cli.Create(context.Background(), plantedKeySecret(name, keyPEM)); err != nil {
			t.Fatalf("plant %s: %v", name, err)
		}
	}
}

// assertNoPlantedKey fails when alice-csr or alice-kubeconfig, whichever
// exist, carry one of the planted keys. These are the two places where a
// planted key would turn into a credential somebody else can use.
func assertNoPlantedKey(t *testing.T, cli client.Client, planted map[string][]byte) {
	t.Helper()
	csr := getCSR(t, cli)
	hasKubeconfig := getSecret(t, cli, "alice-kubeconfig") != nil
	for name, plantedPEM := range planted {
		plantedPub := rsaPublicKeyOfKeyPEM(t, plantedPEM)
		if csr != nil && rsaPublicKeyOfCSR(t, csr).Equal(plantedPub) {
			t.Fatalf("alice-csr requests a certificate for the key planted at %s", name)
		}
		if !hasKubeconfig {
			continue
		}
		certPEM, keyPEM := kubeconfigCredential(t, cli)
		if bytes.Equal(keyPEM, plantedPEM) || rsaPublicKeyOfKeyPEM(t, keyPEM).Equal(plantedPub) {
			t.Fatalf("alice-kubeconfig holds the key planted at %s", name)
		}
		if rsaPublicKeyOfCert(t, certPEM).Equal(plantedPub) {
			t.Fatalf("alice-kubeconfig holds a certificate for the key planted at %s", name)
		}
	}
}

// secretNames lists the Secrets in the operator namespace.
func secretNames(t *testing.T, cli client.Client) []string {
	t.Helper()
	var list corev1.SecretList
	if err := cli.List(context.Background(), &list, client.InNamespace(testNamespace)); err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	return names
}

// foreignCSR builds a request at alice-csr that looks like the operator's own
// in every field but is bound to somebody else's key.
func foreignCSR(t *testing.T, key *rsa.PrivateKey) *certv1.CertificateSigningRequest {
	t.Helper()
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "alice-csr",
			Labels: map[string]string{authv1alpha1.UserLabel: "alice"},
		},
		Spec: certv1.CertificateSigningRequestSpec{
			Request:    makeCSRPEM(t, key, pkix.Name{CommonName: "alice"}),
			Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
			SignerName: certv1.KubeAPIServerClientSignerName,
		},
	}
}

// TestEnsureCertKubeconfig_SteadyStateWritesNothing guards the common pass: a
// User with a valid kubeconfig must cost no API writes, must not get the
// dropped alice-key back (issue #101), and must not have a new key generated
// next to a working credential.
func TestEnsureCertKubeconfig_SteadyStateWritesNothing(t *testing.T) {
	cfgSecret, _ := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret)
	keys := keystore.New()
	before := getSecret(t, cli, "alice-kubeconfig")

	statusChanged, requeue, err := ensureCert(cli, keys, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("steady state = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if len(rec.creates) != 0 || len(rec.deletes) != 0 {
		t.Errorf("creates=%v deletes=%v, want no Create and no Delete in steady state", rec.creates, rec.deletes)
	}
	if got := secretNames(t, cli); len(got) != 1 || got[0] != "alice-kubeconfig" {
		t.Errorf("secrets after a steady-state pass = %v, want only alice-kubeconfig", got)
	}
	if keys.Len() != 0 {
		t.Errorf("the store holds %d keys after a steady-state pass, want none: a key was generated next to a working credential", keys.Len())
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

	statusChanged, requeue, err := ensureCert(cli, keystore.New(), aliceUser())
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
// at the old name. Without the guard the issued kubeconfig could hold a key
// that whoever wrote alice-key also holds.
func TestEnsureCertKubeconfig_LegacyKeyIgnoredWithoutKubeconfig(t *testing.T) {
	legacyPEM, _ := makeKeyPEM(t)
	legacy := keySecret("alice-key", userControllerRef(testUserUID), map[string][]byte{"key.pem": legacyPEM})
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, legacy)
	keys := keystore.New()
	user := aliceUser()
	legacyAsPlant := map[string][]byte{"alice-key": legacyPEM}

	requeuePass(t, cli, keys, user)
	assertNoPlantedKey(t, cli, legacyAsPlant)
	if got := getSecret(t, cli, "alice-key"); got == nil || !bytes.Equal(got.Data["key.pem"], legacyPEM) {
		t.Error("legacy alice-key was deleted or changed although no kubeconfig exists")
	}

	requeuePass(t, cli, keys, user)
	requeuePass(t, cli, keys, user)
	signApprovedCSR(t, cli)
	issuingPass(t, cli, keys, user)
	assertNoPlantedKey(t, cli, legacyAsPlant)
	matchedKubeconfigKey(t, cli)
}

// TestIssuance_IgnoresPlantedPendingKeySecret is the reproduction of issue
// #146. Before the first pass a Secret sits at alice-issuance-temp with a
// complete controller owner reference, alice's real UID and a valid key that
// the attacker also holds. Releases that resumed an issuance from that Secret
// judged it by exactly this metadata, adopted the key, and issued alice's
// certificate for it, which let the attacker authenticate as alice. The CSR
// and the kubeconfig must carry a key the controller generated, and the
// planted Secret must be removed.
func TestIssuance_IgnoresPlantedPendingKeySecret(t *testing.T) {
	plantedPEM, _ := makeKeyPEM(t)
	planted := map[string][]byte{"alice-issuance-temp": plantedPEM}
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, plantedKeySecret("alice-issuance-temp", plantedPEM))
	keys := keystore.New()
	user := aliceUser()

	firstKey, _ := requeuePass(t, cli, keys, user)
	assertNoPlantedKey(t, cli, planted)
	if bytes.Equal(firstKey, plantedPEM) {
		t.Fatal("the store holds the planted key")
	}
	if getSecret(t, cli, "alice-issuance-temp") != nil {
		t.Error("the planted Secret survived the first issuance pass")
	}
	if containsName(rec.blindDeletes, "alice-issuance-temp") {
		t.Error("the planted Secret was deleted without a resourceVersion precondition")
	}

	requeuePass(t, cli, keys, user)
	requeuePass(t, cli, keys, user)
	signApprovedCSR(t, cli)
	issuingPass(t, cli, keys, user)

	assertNoPlantedKey(t, cli, planted)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, firstKey) {
		t.Error("the kubeconfig key is not the key the controller generated in the first pass")
	}
	if !containsName(rec.creates, "alice-csr") || containsName(rec.creates, "alice-issuance-temp") {
		t.Errorf("Create calls = %v, want alice-csr and never alice-issuance-temp", rec.creates)
	}
}

// TestIssuance_PlantBetweenPassesNeverChangesKey guards the window an attacker
// has while the signer works: the forged Secret appears after the CSR was
// created and again after it was approved. If any later pass looked at the
// reserved name for its key, the CSR would be replaced by one for the planted
// key or the kubeconfig would be written with it. The request and the key
// must stay the ones of the first pass, and each plant must be removed.
func TestIssuance_PlantBetweenPassesNeverChangesKey(t *testing.T) {
	plantedPEM, _ := makeKeyPEM(t)
	planted := map[string][]byte{"alice-issuance-temp": plantedPEM}
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	keyPEM, csrRequest := requeuePass(t, cli, keys, user) // creates the CSR
	for _, stage := range []string{"after the CSR was created", "after the CSR was approved"} {
		plant(t, cli, planted)
		gotKey, gotRequest := requeuePass(t, cli, keys, user)
		if !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(gotRequest, csrRequest) {
			t.Fatalf("a Secret planted %s changed the held key or the CSR request", stage)
		}
		assertNoPlantedKey(t, cli, planted)
		if getSecret(t, cli, "alice-issuance-temp") != nil {
			t.Errorf("the Secret planted %s survived the next pass", stage)
		}
	}

	signApprovedCSR(t, cli)
	plant(t, cli, planted) // once more, right before the pass that writes the kubeconfig
	issuingPass(t, cli, keys, user)

	assertNoPlantedKey(t, cli, planted)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("the kubeconfig key is not the key of the first pass")
	}
	if got := secretNames(t, cli); len(got) != 1 || got[0] != "alice-kubeconfig" {
		t.Errorf("secrets after the issuance = %v, want only alice-kubeconfig", got)
	}
}

// TestIssuance_PlantedKeysNeverReachCSROrKubeconfig is the mechanical check of
// the invariant behind issue #146 for the issuance path. Both reserved names
// hold forged Secrets before the first pass and are planted again before
// every later pass, so at each point the planted keys are the only private
// keys the API server can offer. If any code path used an API object as a key
// source, one of them would show up in the CSR or in the kubeconfig.
func TestIssuance_PlantedKeysNeverReachCSROrKubeconfig(t *testing.T) {
	issuancePEM, _ := makeKeyPEM(t)
	rotationPEM, _ := makeKeyPEM(t)
	planted := map[string][]byte{"alice-issuance-temp": issuancePEM, "alice-rotation-temp": rotationPEM}
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	for pass := 1; pass <= 3; pass++ { // CSR, approval, wait for the signer
		plant(t, cli, planted)
		requeuePass(t, cli, keys, user)
		assertNoPlantedKey(t, cli, planted)
	}
	signApprovedCSR(t, cli)
	plant(t, cli, planted)
	issuingPass(t, cli, keys, user)
	assertNoPlantedKey(t, cli, planted)
	issuedKey := matchedKubeconfigKey(t, cli)

	plant(t, cli, planted)
	if _, requeue, err := ensureCert(cli, keys, user); err != nil || requeue {
		t.Fatalf("steady-state pass = (requeue %v, err %v), want (false, nil)", requeue, err)
	}
	assertNoPlantedKey(t, cli, planted)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, issuedKey) {
		t.Error("a Secret planted after the issuance changed the kubeconfig key")
	}
	if got := secretNames(t, cli); len(got) != 1 || got[0] != "alice-kubeconfig" {
		t.Errorf("secrets at the end = %v, want only alice-kubeconfig", got)
	}
}

// TestIssuance_NoKeySecretIsEverCreated guards the core of the fix: the key of
// an issuance in progress exists in process memory only. A release that parks
// it in a Secret again has to decide on a later pass whether a Secret at that
// name is its own, which is the decision issue #146 showed cannot be made
// from metadata. The only Secret an issuance may ever create is the
// kubeconfig, and no Secret may exist before it.
func TestIssuance_NoKeySecretIsEverCreated(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	for pass := 1; pass <= 3; pass++ {
		requeuePass(t, cli, keys, user)
		if got := secretNames(t, cli); len(got) != 0 {
			t.Fatalf("secrets after pass %d = %v, want none before the certificate is signed", pass, got)
		}
	}
	signApprovedCSR(t, cli)
	issuingPass(t, cli, keys, user)

	if got := secretNames(t, cli); len(got) != 1 || got[0] != "alice-kubeconfig" {
		t.Errorf("secrets after the issuance = %v, want only alice-kubeconfig", got)
	}
	if len(rec.creates) != 2 || rec.creates[0] != "alice-csr" || rec.creates[1] != "alice-kubeconfig" {
		t.Errorf("Create calls = %v, want exactly [alice-csr alice-kubeconfig]", rec.creates)
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none in an undisturbed issuance", rec.deletes)
	}
}

// TestEnsureCertKubeconfig_FullIssuance drives the whole initial issuance and
// guards its invariants: the key and CSR stay the same across passes (else the
// signer never catches up), the issued kubeconfig holds exactly the key the
// store held and the certificate signed for it, the store forgets the key in
// the pass that issues (the kubeconfig is then its only home), the status is
// reported as changed, and the pass after it is a quiet steady state.
func TestEnsureCertKubeconfig_FullIssuance(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	keyPEM, signedPEM := runIssuance(t, cli, keys, user)

	gotCert, _ := kubeconfigCredential(t, cli)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("kubeconfig client-key-data is not the key held during the issuance")
	}
	if !bytes.Equal(gotCert, signedPEM) {
		t.Error("kubeconfig client-certificate-data is not the signed certificate")
	}
	if keys.Len() != 0 {
		t.Errorf("the store still holds %d keys after the issuing pass, want none", keys.Len())
	}
	block, _ := pem.Decode(gotCert)
	if block == nil {
		t.Fatal("kubeconfig client certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse kubeconfig client certificate: %v", err)
	}
	if user.Status.ExpiryTime == nil || !user.Status.ExpiryTime.Time.Equal(cert.NotAfter) {
		t.Errorf("user.Status.ExpiryTime = %v, want %v", user.Status.ExpiryTime, cert.NotAfter)
	}

	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err != nil || statusChanged || requeue {
		t.Errorf("pass after issuance = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if keys.Len() != 0 {
		t.Errorf("the steady-state pass left %d keys in the store, want none", keys.Len())
	}
}

// TestIssuance_RestartStartsOver guards convergence after a crash, restart or
// leader change in the middle of an issuance. The key of the old process is
// gone with it; the new process (a second Store) must not approve, wait on or
// use the CSR left behind, because it has no private key for it. Without the
// replacement the issuance would either never finish or write a kubeconfig
// whose key and certificate do not belong together.
func TestIssuance_RestartStartsOver(t *testing.T) {
	tests := []struct {
		name        string
		signFirst   bool
		passesFirst int
	}{
		{name: "restart after the CSR was created", passesFirst: 1},
		{name: "restart after the CSR was approved", passesFirst: 2},
		{name: "restart after the certificate was signed", passesFirst: 3, signFirst: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &callRecorder{}
			cli := newRecordingClient(t, rec)
			user := aliceUser()

			before := keystore.New()
			var lostKey []byte
			for pass := 1; pass <= tt.passesFirst; pass++ {
				lostKey, _ = requeuePass(t, cli, before, user)
			}
			if tt.signFirst {
				signApprovedCSR(t, cli)
			}
			lostPub := rsaPublicKeyOfKeyPEM(t, lostKey)

			after := keystore.New() // the restarted process
			newKey, _ := requeuePass(t, cli, after, user)
			csr := getCSR(t, cli)
			if rsaPublicKeyOfCSR(t, csr).Equal(lostPub) {
				t.Fatal("the restarted process kept the CSR of a key it does not hold")
			}
			if !needsApproval(csr) || len(csr.Status.Certificate) != 0 {
				t.Fatal("the replacement CSR inherited the approval or the certificate of the old one")
			}
			if getSecret(t, cli, "alice-kubeconfig") != nil {
				t.Fatal("a kubeconfig was written in the pass that replaced the CSR")
			}

			requeuePass(t, cli, after, user)
			requeuePass(t, cli, after, user)
			signApprovedCSR(t, cli)
			issuingPass(t, cli, after, user)

			gotKey := matchedKubeconfigKey(t, cli)
			if !bytes.Equal(gotKey, newKey) {
				t.Error("the kubeconfig key is not the key of the restarted process")
			}
			if rsaPublicKeyOfKeyPEM(t, gotKey).Equal(lostPub) {
				t.Error("the kubeconfig holds the key of the process that went away")
			}
			if after.Len() != 0 {
				t.Errorf("the store of the restarted process still holds %d keys, want none", after.Len())
			}
		})
	}
}

// TestIssuance_PersistFailureKeepsKey guards the order of the last two steps:
// the key is forgotten only after the kubeconfig write succeeded. If it were
// dropped on a failed write, the retry would generate a new key, the signed
// certificate would no longer match and the whole CSR cycle would start over
// on every transient API error. The retry must write the same key with the
// same certificate.
func TestIssuance_PersistFailureKeepsKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()

	var keyPEM []byte
	for pass := 1; pass <= 3; pass++ {
		keyPEM, _ = requeuePass(t, cli, keys, aliceUser())
	}
	signedPEM := signApprovedCSR(t, cli)
	rec.failCreate = map[string]error{"alice-kubeconfig": errors.New("injected create failure")}

	statusChanged, requeue, err := ensureCert(cli, keys, aliceUser())
	if err == nil || statusChanged || requeue {
		t.Fatalf("pass with a failing kubeconfig write = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Fatal("a kubeconfig exists although its Create failed")
	}
	if keys.Len() != 1 || !bytes.Equal(heldKey(t, keys), keyPEM) {
		t.Fatal("the failed kubeconfig write lost or replaced the held key")
	}
	if csr := getCSR(t, cli); csr == nil || !bytes.Equal(csr.Status.Certificate, signedPEM) {
		t.Fatal("the failed kubeconfig write discarded the signed CSR")
	}

	rec.failCreate = nil
	issuingPass(t, cli, keys, aliceUser()) // a re-read User, as in the next reconcile
	gotCert, _ := kubeconfigCredential(t, cli)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) {
		t.Error("the retry wrote a different key than the one held before the failure")
	}
	if !bytes.Equal(gotCert, signedPEM) {
		t.Error("the retry wrote a different certificate than the one signed before the failure")
	}
	if keys.Len() != 0 {
		t.Errorf("the store still holds %d keys after the successful retry, want none", keys.Len())
	}
}

// TestIssuance_StaleKubeconfigReadLeavesCredentialUntouched covers the pass
// that runs right after the kubeconfig was written but still reads "not
// found" from a cache that has not caught up. The key was dropped when the
// kubeconfig was written, so this pass cannot tell the stale read from a
// missing credential and starts a second issuance with a new key: the signed
// CSR is replaced by a pending request. That waste is accepted (the pending
// request is removed by the next reissue or by the cluster's CSR cleanup).
// What must hold is that the issued credential is not touched and that the
// first pass with a current read ends the second issuance and drops its key.
func TestIssuance_StaleKubeconfigReadLeavesCredentialUntouched(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()

	keyPEM, signedPEM := runIssuance(t, cli, keys, aliceUser())

	rec.staleGets = map[string]int{"alice-kubeconfig": 2} // the near-expiry check and the steady-state read
	if _, _, err := ensureCert(cli, keys, aliceUser()); err != nil {
		t.Fatalf("pass with a stale kubeconfig read: %v", err)
	}
	gotCert, _ := kubeconfigCredential(t, cli)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(gotCert, signedPEM) {
		t.Fatal("the stale pass changed the issued credential")
	}

	statusChanged, requeue, err := ensureCert(cli, keys, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("pass with a current read = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if keys.Len() != 0 {
		t.Errorf("the store still holds %d keys once the kubeconfig was read back, want none", keys.Len())
	}
	gotCert, _ = kubeconfigCredential(t, cli)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(gotCert, signedPEM) {
		t.Error("the credential changed after the stale read was corrected")
	}
}

// reissueUntilKubeconfig runs issuance passes, playing the signer whenever the
// operator has approved a request, until alice-kubeconfig exists. It returns
// the key and certificate of the new kubeconfig after checking they match.
func reissueUntilKubeconfig(t *testing.T, cli client.Client, keys *keystore.Store) (keyPEM, certPEM []byte) {
	t.Helper()
	for pass := 1; pass <= 8 && getSecret(t, cli, "alice-kubeconfig") == nil; pass++ {
		if _, _, err := ensureCert(cli, keys, aliceUser()); err != nil {
			t.Fatalf("reissue pass %d: %v", pass, err)
		}
		if csr := getCSR(t, cli); csr != nil && !needsApproval(csr) && len(csr.Status.Certificate) == 0 {
			signApprovedCSR(t, cli)
		}
	}
	certPEM, _ = kubeconfigCredential(t, cli)
	return matchedKubeconfigKey(t, cli), certPEM
}

// reissueEverything makes every certificate count as close to expiry, which
// is how a certificate that is already inside the reissue threshold when it
// is issued looks to the operator (a signer that caps the validity, or a
// large KUBEUSER_ROTATION_THRESHOLD).
const reissueEverything = "100000h"

// TestNearExpiryReissue_RightAfterIssuanceUsesNewKey is the regression guard
// for a reissue that reused the private key of the credential it replaced.
// The near-expiry path deletes the kubeconfig and the CSR and ends the pass.
// When that happened in the first pass after an issuance, the key of that
// issuance was still held in memory, and the reissue requested its new
// certificate for the same key: the kubeconfig was rewritten again and again
// with new certificates for one private key. A reissue must always rekey,
// also when the cleanup only got as far as deleting the kubeconfig.
func TestNearExpiryReissue_RightAfterIssuanceUsesNewKey(t *testing.T) {
	for _, failCSRDelete := range []bool{false, true} {
		name := "cleanup succeeds"
		if failCSRDelete {
			name = "cleanup fails after deleting the kubeconfig"
		}
		t.Run(name, func(t *testing.T) {
			rec := &callRecorder{}
			cli := newRecordingClient(t, rec)
			keys := keystore.New()
			firstKey, firstCert := runIssuance(t, cli, keys, aliceUser())

			t.Setenv("KUBEUSER_ROTATION_THRESHOLD", reissueEverything)
			if failCSRDelete {
				rec.failDelete = map[string]bool{"alice-csr": true}
			}
			_, requeue, err := ensureCert(cli, keys, manualRenewAlice())
			if failCSRDelete != (err != nil) || failCSRDelete == requeue {
				t.Fatalf("near-expiry pass = (requeue %v, err %v) with failing CSR delete = %v", requeue, err, failCSRDelete)
			}
			if getSecret(t, cli, "alice-kubeconfig") != nil {
				t.Fatal("the near-expiry pass left the kubeconfig in place")
			}
			rec.failDelete = nil
			t.Setenv("KUBEUSER_ROTATION_THRESHOLD", "")

			newKey, newCert := reissueUntilKubeconfig(t, cli, keys)
			if bytes.Equal(newKey, firstKey) {
				t.Fatal("the reissued kubeconfig holds the private key of the credential it replaced")
			}
			if bytes.Equal(newCert, firstCert) {
				t.Error("the reissued kubeconfig holds the certificate of the credential it replaced")
			}
		})
	}
}

// TestNearExpiryReissue_AfterAmbiguousWriteUsesNewKey guards the same rule
// when the operator does not know that its kubeconfig write went through (the
// request is reported as failed after the API server stored the object). The
// key then stays in memory for the retry. If the certificate is inside the
// reissue threshold, the next pass discards that kubeconfig, and it must
// discard the held key with it, before the cleanup runs: otherwise the
// reissue reuses the key, with or without a complete cleanup.
func TestNearExpiryReissue_AfterAmbiguousWriteUsesNewKey(t *testing.T) {
	for _, failCSRDelete := range []bool{false, true} {
		name := "cleanup succeeds"
		if failCSRDelete {
			name = "cleanup fails after deleting the kubeconfig"
		}
		t.Run(name, func(t *testing.T) {
			rec := &callRecorder{}
			cli := newRecordingClient(t, rec)
			keys := keystore.New()

			var firstKey []byte
			for pass := 1; pass <= 3; pass++ {
				firstKey, _ = requeuePass(t, cli, keys, aliceUser())
			}
			signApprovedCSR(t, cli)
			rec.lateCreateErr = map[string]error{"alice-kubeconfig": errors.New("injected timeout after the write")}
			if _, _, err := ensureCert(cli, keys, aliceUser()); err == nil {
				t.Fatal("the pass succeeded although the kubeconfig write was reported as failed")
			}
			rec.lateCreateErr = nil
			if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, firstKey) {
				t.Fatal("test setup: the kubeconfig write did not go through with the first key")
			}

			t.Setenv("KUBEUSER_ROTATION_THRESHOLD", reissueEverything)
			if failCSRDelete {
				rec.failDelete = map[string]bool{"alice-csr": true}
			}
			if _, _, err := ensureCert(cli, keys, manualRenewAlice()); failCSRDelete != (err != nil) {
				t.Fatalf("near-expiry pass err = %v with failing CSR delete = %v", err, failCSRDelete)
			}
			if getSecret(t, cli, "alice-kubeconfig") != nil {
				t.Fatal("the near-expiry pass left the kubeconfig in place")
			}
			rec.failDelete = nil
			t.Setenv("KUBEUSER_ROTATION_THRESHOLD", "")

			if newKey, _ := reissueUntilKubeconfig(t, cli, keys); bytes.Equal(newKey, firstKey) {
				t.Fatal("the reissued kubeconfig holds the private key of the credential it replaced")
			}
		})
	}
}

// TestIssuance_KubeconfigDeletedRightAfterIssuanceYieldsNewKey guards the
// documented behaviour of an out-of-band delete (it yields a new key) in the
// one window where a key could still be at hand: right after the issuing
// pass, before any other pass has run. The key must have left the store when
// the kubeconfig was written; a key that is still held would be reused, and
// with the CSR still in place the operator would hand back the very
// credential that was deleted.
func TestIssuance_KubeconfigDeletedRightAfterIssuanceYieldsNewKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	firstKey, firstCert := runIssuance(t, cli, keys, aliceUser())
	if keys.Len() != 0 {
		t.Fatalf("the store holds %d keys right after the kubeconfig was written, want none: the key is at rest now", keys.Len())
	}

	if err := cli.Delete(context.Background(), getSecret(t, cli, "alice-kubeconfig")); err != nil {
		t.Fatalf("delete the kubeconfig out of band: %v", err)
	}

	newKey, newCert := reissueUntilKubeconfig(t, cli, keys)
	if bytes.Equal(newKey, firstKey) || bytes.Equal(newCert, firstCert) {
		t.Fatal("after an out-of-band delete the operator handed back the deleted credential")
	}
}

// TestIssuance_FailedKubeconfigReadKeepsKey guards an issuance against an API
// error on the kubeconfig read: the pass must fail without dropping the key
// held for the request in flight, or every such error would cost a new key
// and a replaced CSR.
func TestIssuance_FailedKubeconfigReadKeepsKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()

	keyPEM, request := requeuePass(t, cli, keys, aliceUser())
	rec.getErr = errors.New("injected read failure")
	rec.staleGets = map[string]int{"alice-kubeconfig": 1}
	if _, _, err := ensureCert(cli, keys, aliceUser()); err == nil {
		t.Fatal("the pass succeeded although the kubeconfig could not be read")
	}
	if keys.Len() != 1 || !bytes.Equal(heldKey(t, keys), keyPEM) {
		t.Fatal("a failed kubeconfig read lost or replaced the held key")
	}
	if _, again := requeuePass(t, cli, keys, aliceUser()); !bytes.Equal(again, request) {
		t.Error("the pass after the failed read requested a certificate for a different key")
	}
}

// TestSteadyState_ForgetsIssuanceKeyAndSweepsReservedNames guards the pass
// that finds the kubeconfig in place. A key still held for that User (for
// example because the kubeconfig was written by another replica) must be
// dropped, otherwise a later reissue would resume with a stale key instead of
// a new one. Whatever sits at the two reserved names must be deleted with a
// precondition, without touching the credential or the in-flight key of
// another User.
func TestSteadyState_ForgetsIssuanceKeyAndSweepsReservedNames(t *testing.T) {
	cfgSecret, cfgKeyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	plantedPEM, _ := makeKeyPEM(t)
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret,
		plantedKeySecret("alice-issuance-temp", plantedPEM),
		keySecret("alice-rotation-temp", nil, map[string][]byte{"key.pem": plantedPEM}),
		keySecret("bob-issuance-temp", nil, map[string][]byte{"key.pem": plantedPEM}))
	keys := keystore.New()
	if _, _, err := keys.Acquire(testUserUID); err != nil {
		t.Fatalf("seed alice's entry: %v", err)
	}
	otherKey, _, err := keys.Acquire(otherUserUID)
	if err != nil {
		t.Fatalf("seed the other User's entry: %v", err)
	}

	statusChanged, requeue, err := ensureCert(cli, keys, aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("steady-state pass = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	for _, name := range []string{"alice-issuance-temp", "alice-rotation-temp"} {
		if getSecret(t, cli, name) != nil {
			t.Errorf("%s survived the steady-state pass", name)
		}
		if containsName(rec.blindDeletes, name) {
			t.Errorf("%s was deleted without a resourceVersion precondition", name)
		}
	}
	if getSecret(t, cli, "bob-issuance-temp") == nil {
		t.Error("bob-issuance-temp was deleted by alice's pass")
	}
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, cfgKeyPEM) {
		t.Error("the sweep changed the kubeconfig key")
	}
	if keys.Len() != 1 {
		t.Fatalf("the store holds %d keys, want 1: alice's dropped and the other User's kept", keys.Len())
	}
	if kept, fresh, err := keys.Acquire(otherUserUID); err != nil || fresh || !bytes.Equal(kept, otherKey) {
		t.Error("alice's steady-state pass dropped or replaced the key of another User")
	}
	if len(rec.creates) != 0 {
		t.Errorf("Create calls = %v, want none in steady state", rec.creates)
	}
}

// TestSteadyState_TerminatingPlantCostsNoDeleteAndNoRequeue guards against a
// cheap denial of service: a Secret planted at a reserved name with a
// finalizer never goes away. If the steady-state pass kept deleting it, or
// asked for a requeue because it is still there, every reconcile of that User
// would cost an API write and schedule the next one, forever.
func TestSteadyState_TerminatingPlantCostsNoDeleteAndNoRequeue(t *testing.T) {
	cfgSecret, cfgKeyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
	plantedPEM, _ := makeKeyPEM(t)
	pinned := plantedKeySecret("alice-issuance-temp", plantedPEM)
	pinned.Finalizers = []string{"attacker.example/hold"}
	terminating := metav1.NewTime(time.Now().Add(-time.Minute))
	pinned.DeletionTimestamp = &terminating
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, pinned)

	statusChanged, requeue, err := ensureCert(cli, keystore.New(), aliceUser())
	if err != nil || statusChanged || requeue {
		t.Fatalf("steady-state pass = (%v, %v, %v), want (false, false, nil)", statusChanged, requeue, err)
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none for a Secret that is already terminating", rec.deletes)
	}
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, cfgKeyPEM) {
		t.Error("the pinned Secret changed the kubeconfig key")
	}
}

// TestEnsureCertKubeconfig_FailedStaleKeyDeleteRequeues guards that a failed
// housekeeping delete on a User whose credential works is retried instead of
// being swallowed (the object would stay) or returned as an error (the User
// would be marked failed).
func TestEnsureCertKubeconfig_FailedStaleKeyDeleteRequeues(t *testing.T) {
	for _, name := range []string{"alice-issuance-temp", "alice-rotation-temp", "alice-key"} {
		t.Run(name, func(t *testing.T) {
			cfgSecret, keyPEM := issuedKubeconfig(t, time.Now().Add(365*24*time.Hour))
			stale := keySecret(name, userOwnerRef(testUserUID), map[string][]byte{"key.pem": keyPEM})
			rec := &callRecorder{failDelete: map[string]bool{name: true}}
			cli := newRecordingClient(t, rec, cfgSecret, stale)

			statusChanged, requeue, err := ensureCert(cli, keystore.New(), aliceUser())
			if err != nil || statusChanged || !requeue {
				t.Fatalf("pass with failing delete = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
			}
			if !containsName(rec.deletes, name) {
				t.Errorf("Delete calls = %v, want an attempt on %s", rec.deletes, name)
			}
		})
	}
}

// TestEnsureCertKubeconfig_NearExpiryRotationEndsPass guards the legacy
// rotation path: the expiring kubeconfig and its CSR are removed and the pass
// ends there. Continuing in the same pass would read the just-deleted
// kubeconfig from the cache as an issued credential, or start an issuance
// before the deletion is observed.
func TestEnsureCertKubeconfig_NearExpiryRotationEndsPass(t *testing.T) {
	cfgSecret, _ := expiringKubeconfig(t, testCertDuration, time.Hour)
	oldCSR := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "alice-csr"}}
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec, cfgSecret, oldCSR)
	keys := keystore.New()

	statusChanged, requeue, err := ensureCert(cli, keys, manualRenewAlice())
	if err != nil || statusChanged || !requeue {
		t.Fatalf("rotation pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Error("expiring kubeconfig was not deleted")
	}
	if getCSR(t, cli) != nil {
		t.Error("CSR of the expiring certificate was not deleted")
	}
	if keys.Len() != 0 || len(rec.creates) != 0 {
		t.Errorf("rotation pass started a new issuance: %d keys held, Create calls = %v", keys.Len(), rec.creates)
	}
}

// TestNearExpiry_PlantedPendingKeyIsNeverUsed is the regression guard for key
// planting on the near-expiry reissue. The expiry is public in status, so a
// forged Secret can be parked at alice-issuance-temp just before the pass
// that deletes the kubeconfig, and here it cannot even be deleted (every
// Delete of it fails). Older code was only safe if that delete succeeded
// before the kubeconfig went away; otherwise the next pass resumed from the
// planted key. Now the outcome of the delete must not matter: the reissue
// goes ahead, and the new CSR and kubeconfig carry a controller key.
func TestNearExpiry_PlantedPendingKeyIsNeverUsed(t *testing.T) {
	cfgSecret, oldKeyPEM := expiringKubeconfig(t, testCertDuration, time.Hour)
	plantedPEM, _ := makeKeyPEM(t)
	planted := map[string][]byte{"alice-issuance-temp": plantedPEM}
	rec := &callRecorder{failDelete: map[string]bool{"alice-issuance-temp": true}}
	cli := newRecordingClient(t, rec, cfgSecret,
		plantedKeySecret("alice-issuance-temp", plantedPEM),
		&certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "alice-csr"}})
	keys := keystore.New()
	user := manualRenewAlice()

	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err != nil || statusChanged || !requeue {
		t.Fatalf("rotation pass = (%v, %v, %v), want (false, true, nil)", statusChanged, requeue, err)
	}
	if getSecret(t, cli, "alice-kubeconfig") != nil {
		t.Fatal("the expiring kubeconfig was not deleted")
	}

	newKey, _ := runIssuance(t, cli, keys, user)

	assertNoPlantedKey(t, cli, planted)
	gotKey := matchedKubeconfigKey(t, cli)
	if !bytes.Equal(gotKey, newKey) || bytes.Equal(gotKey, oldKeyPEM) {
		t.Error("the reissued kubeconfig does not hold the key generated for the reissue")
	}
	if !containsName(rec.deletes, "alice-issuance-temp") {
		t.Errorf("Delete calls = %v, want an attempt on the planted Secret", rec.deletes)
	}
	if got := getSecret(t, cli, "alice-issuance-temp"); got == nil || !bytes.Equal(got.Data["key.pem"], plantedPEM) {
		t.Fatal("test setup: the planted Secret was expected to survive its failing deletes")
	}
}

// TestGetOrCreateCSR_ReplacesFinalizerPinnedCSR guards the deterministic CSR
// name against being held hostage. Someone with create on CSRs plants a
// request for their own key at alice-csr and pins it with a finalizer, or
// leaves it terminating behind a finalizer. A plain Delete only marks such an
// object as terminating, the controller's Create then fails with
// AlreadyExists on every pass and alice never gets a credential. The pinned
// object must be removed and the request at that name must be the
// controller's.
func TestGetOrCreateCSR_ReplacesFinalizerPinnedCSR(t *testing.T) {
	for _, alreadyTerminating := range []bool{false, true} {
		name := "pinned by a finalizer"
		if alreadyTerminating {
			name = "terminating behind a finalizer"
		}
		t.Run(name, func(t *testing.T) {
			attackerPEM, attackerKey := makeKeyPEM(t)
			pinned := foreignCSR(t, attackerKey)
			pinned.Finalizers = []string{"attacker.example/hold"}
			if alreadyTerminating {
				terminating := metav1.NewTime(time.Now().Add(-time.Minute))
				pinned.DeletionTimestamp = &terminating
			}
			rec := &callRecorder{}
			cli := newRecordingClient(t, rec, pinned)
			keys := keystore.New()
			user := aliceUser()
			planted := map[string][]byte{"alice-csr": attackerPEM}

			requeuePass(t, cli, keys, user) // checks that alice-csr carries the held key
			assertNoPlantedKey(t, cli, planted)
			csr := getCSR(t, cli)
			if len(csr.Finalizers) != 0 || !csr.DeletionTimestamp.IsZero() {
				t.Fatalf("alice-csr has finalizers %v and deletionTimestamp %v, want the controller's fresh request", csr.Finalizers, csr.DeletionTimestamp)
			}
			if !needsApproval(csr) {
				t.Fatal("the replacement CSR is already approved")
			}

			requeuePass(t, cli, keys, user)
			requeuePass(t, cli, keys, user)
			signApprovedCSR(t, cli)
			issuingPass(t, cli, keys, user)
			assertNoPlantedKey(t, cli, planted)
			matchedKubeconfigKey(t, cli)
		})
	}
}

// TestValidateOperatorCSR_RejectsTerminatingCSR guards the rule that a request
// on its way out is never approved or waited on, even when it is the
// controller's own in every other respect. A terminating CSR can disappear at
// any moment, and one kept alive by a foreign finalizer would otherwise be
// reused for as long as its creator likes.
func TestValidateOperatorCSR_RejectsTerminatingCSR(t *testing.T) {
	keyPEM, key := makeKeyPEM(t)
	csr := foreignCSR(t, key) // bound to the key under test, so only the timestamp differs
	if err := validateOperatorCSR(csr, "alice", certv1.KubeAPIServerClientSignerName, keyPEM); err != nil {
		t.Fatalf("test setup: the live CSR must be valid: %v", err)
	}
	terminating := metav1.NewTime(time.Now())
	csr.DeletionTimestamp = &terminating
	if err := validateOperatorCSR(csr, "alice", certv1.KubeAPIServerClientSignerName, keyPEM); err == nil {
		t.Fatal("a terminating CSR passed validation")
	}
	cli := newRecordingClient(t, &callRecorder{})
	if err := approveCSR(context.Background(), cli, csr, "alice-csr", "alice", keyPEM, certv1.KubeAPIServerClientSignerName); err == nil {
		t.Fatal("approveCSR approved a terminating CSR")
	}
}

// TestGetOrCreateCSR_AlreadyExistsIsAnErrorAndKeepsKey guards two decisions
// about a CSR that appears at alice-csr between the controller's read and its
// Create (name squatting, or a lagging cache). The pass must fail visibly
// instead of adopting an object it has not validated, and the failure must
// not cost the held key: otherwise every squat would also throw away the
// request in progress. The next pass must continue with the same key.
func TestGetOrCreateCSR_AlreadyExistsIsAnErrorAndKeepsKey(t *testing.T) {
	csrResource := schema.GroupResource{Group: certv1.GroupName, Resource: "certificatesigningrequests"}
	rec := &callRecorder{failCreate: map[string]error{"alice-csr": apierrors.NewAlreadyExists(csrResource, "alice-csr")}}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err == nil || statusChanged || requeue {
		t.Fatalf("pass with AlreadyExists on the CSR Create = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	if !apierrors.IsAlreadyExists(err) {
		t.Errorf("error = %v, want it to wrap the AlreadyExists of the Create", err)
	}
	if keys.Len() != 1 {
		t.Fatalf("the store holds %d keys after the failed Create, want 1", keys.Len())
	}
	keyPEM := heldKey(t, keys)
	if got := secretNames(t, cli); len(got) != 0 {
		t.Errorf("secrets after the failed pass = %v, want none", got)
	}

	rec.failCreate = nil
	if gotKey, _ := requeuePass(t, cli, keys, user); !bytes.Equal(gotKey, keyPEM) {
		t.Error("the pass after the failed Create used a different key")
	}
}

// TestEnsureCertKubeconfig_NilStoreIsAnError guards the wiring: a caller that
// passes no Store must get an error back, not a nil dereference that takes
// the controller down, and must not get an issuance started with a key that
// lives nowhere.
func TestEnsureCertKubeconfig_NilStoreIsAnError(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)

	statusChanged, requeue, reason, err := EnsureCertKubeconfig(context.Background(), cli, nil, aliceUser())
	if err == nil || statusChanged || requeue || reason != "" {
		t.Errorf("EnsureCertKubeconfig with a nil store = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	statusChanged, requeue, err = ensureCert(cli, nil, aliceUser())
	if err == nil || statusChanged || requeue {
		t.Errorf("EnsureCertKubeconfigWithDuration with a nil store = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	if len(rec.creates) != 0 {
		t.Errorf("Create calls = %v, want none without a store", rec.creates)
	}
}

// TestIssuance_EmptyUserUIDIsAnError guards the key of the store. An entry
// under the empty UID would be shared by every User object that reaches the
// issuance without one, so two of them would be issued certificates for the
// same private key. The pass must fail before anything is requested.
func TestIssuance_EmptyUserUIDIsAnError(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()
	user.UID = ""

	statusChanged, requeue, err := ensureCert(cli, keys, user)
	if err == nil || statusChanged || requeue {
		t.Fatalf("issuance for a User without a UID = (%v, %v, %v), want (false, false, error)", statusChanged, requeue, err)
	}
	if keys.Len() != 0 {
		t.Errorf("the store holds %d keys, want none for an empty UID", keys.Len())
	}
	if getCSR(t, cli) != nil || len(rec.creates) != 0 {
		t.Errorf("a CSR was requested for a User without a UID, Create calls = %v", rec.creates)
	}
}

// TestEnsureCertKubeconfig_RejectsCertificateOfAnotherKey guards the last
// check before the kubeconfig is written. A CSR read under the deterministic
// name can carry a certificate that was signed for a different key (a leftover
// of an earlier attempt served by a lagging cache). Writing it next to the
// held key would produce a kubeconfig that cannot authenticate while the
// User reports Active. The pass must fail, discard that CSR, keep the key, and
// the following passes must still converge.
func TestEnsureCertKubeconfig_RejectsCertificateOfAnotherKey(t *testing.T) {
	rec := &callRecorder{}
	cli := newRecordingClient(t, rec)
	keys := keystore.New()
	user := aliceUser()

	keyPEM, _ := requeuePass(t, cli, keys, user)
	requeuePass(t, cli, keys, user) // approves
	_, otherKey := makeKeyPEM(t)
	csr := getCSR(t, cli)
	csr.Status.Certificate = signClientCert(t, &otherKey.PublicKey, time.Now().Add(time.Hour))
	if err := cli.Status().Update(context.Background(), csr); err != nil {
		t.Fatalf("store foreign certificate: %v", err)
	}

	statusChanged, requeue, err := ensureCert(cli, keys, user)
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
	if keys.Len() != 1 || !bytes.Equal(heldKey(t, keys), keyPEM) {
		t.Error("the held key was lost or replaced by the rejection")
	}

	newKey, _ := runIssuance(t, cli, keys, user)
	if gotKey := matchedKubeconfigKey(t, cli); !bytes.Equal(gotKey, keyPEM) || !bytes.Equal(newKey, keyPEM) {
		t.Error("issuance after the rejection did not finish with the original key")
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

// TestNearExpiryReissue_ThresholdFromIssuedLifetime guards the reissue
// threshold of a certificate the signer capped below spec.auth.ttl. The
// threshold was a quarter of the spec TTL: with 2160h requested that is 540h,
// longer than a whole 500h certificate, so every new certificate was inside
// it and the kubeconfig was deleted and reissued on the next pass, forever.
// The threshold must be a quarter of the lifetime that was issued.
func TestNearExpiryReissue_ThresholdFromIssuedLifetime(t *testing.T) {
	const issued = 500 * time.Hour // testCertDuration (2160h) is requested
	tests := []struct {
		name        string
		left        time.Duration
		wantReissue bool
	}{
		{name: "fresh capped certificate", left: issued - time.Minute},
		{name: "capped certificate, 130h left", left: 130 * time.Hour},
		{name: "capped certificate, 120h left (under a quarter of 500h)", left: 120 * time.Hour, wantReissue: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfgSecret, _ := expiringKubeconfig(t, issued, tt.left)
			cli := newRecordingClient(t, &callRecorder{}, cfgSecret)

			_, requeue, reason, err := EnsureCertKubeconfigWithDuration(context.Background(), cli, keystore.New(), manualRenewAlice(), testCertDuration, "", "")
			if err != nil {
				t.Fatalf("EnsureCertKubeconfigWithDuration: %v", err)
			}
			deleted := getSecret(t, cli, "alice-kubeconfig") == nil
			if deleted != tt.wantReissue || (reason != "") != tt.wantReissue || requeue != tt.wantReissue {
				t.Fatalf("kubeconfig deleted = %v, reason = %q, requeue = %v, want reissue = %v: the reissue threshold must be a quarter of the issued %v, not of spec.auth.ttl %v", deleted, reason, requeue, tt.wantReissue, issued, testCertDuration)
			}
			if tt.wantReissue && !strings.Contains(reason, "reissue threshold of 125h0m0s") {
				t.Errorf("reason = %q, want the threshold of 125h0m0s (a quarter of %v)", reason, issued)
			}
		})
	}
}
