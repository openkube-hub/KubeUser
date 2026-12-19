package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestX509Provider_Ensure(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = authv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewX509Provider(client, nil, "", "", nil) // nil event recorder and metrics for tests, default signer

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-user",
		},
		Spec: authv1alpha1.UserSpec{
			Auth: &authv1alpha1.AuthSpec{
				Type: stringPtr("x509"),
				TTL:  "72h",
			},
		},
	}

	ctx := context.Background()

	// Test ensure - this will fail in unit tests due to missing cluster dependencies
	// but we can verify the validation logic works
	_, _, err := provider.Ensure(ctx, user)
	// We expect this to fail due to missing cluster resources in unit test
	if err != nil {
		t.Logf("X509 ensure failed as expected in unit test: %v", err)
	}

	// Test with invalid TTL
	user.Spec.Auth.TTL = "-1h"
	_, _, err = provider.Ensure(ctx, user)
	if err == nil {
		t.Error("Should fail with invalid duration")
	}
}

func TestX509Provider_Revoke(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = authv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewX509Provider(client, nil, "", "", nil) // nil event recorder and metrics for tests, default signer

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-user",
		},
		Spec: authv1alpha1.UserSpec{
			Auth: &authv1alpha1.AuthSpec{
				Type: stringPtr("x509"),
			},
		},
	}

	ctx := context.Background()

	// Test revoke - should not error (stub implementation)
	err := provider.Revoke(ctx, user)
	if err != nil {
		t.Errorf("X509 revoke should not error: %v", err)
	}
}

// missingKubeconfigUser is an issued User whose kubeconfig Secret is gone:
// status still carries the expiry and next renewal of the lost certificate.
func missingKubeconfigUser(renewBefore *metav1.Duration, remaining time.Duration) *authv1alpha1.User {
	autoRenew := true
	expiry := metav1.NewTime(time.Now().Add(remaining))
	nextRenewal := metav1.NewTime(expiry.Add(-remaining / 3))
	return &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "12345678-1234-1234-1234-123456789012"},
		Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
			Type:        stringPtr(AuthTypeX509),
			TTL:         "2160h",
			AutoRenew:   &autoRenew,
			RenewBefore: renewBefore,
		}},
		Status: authv1alpha1.UserStatus{ExpiryTime: &expiry, NextRenewalAt: &nextRenewal},
	}
}

// keyTestNamespace is the operator namespace of the key-handling tests.
const keyTestNamespace = "kubeuser"

// renewalCSRName is the rotation CSR of the User built by missingKubeconfigUser.
const renewalCSRName = "alice-renewal-12345678"

// createLog records, as "Kind/name", every object the code under test creates.
type createLog struct{ created []string }

func (l *createLog) count(prefix string) int {
	n := 0
	for _, entry := range l.created {
		if strings.HasPrefix(entry, prefix) {
			n++
		}
	}
	return n
}

// newKeyTestClient builds a fake client holding the operator namespace and
// objs. Every Create that goes through it is written to log.
func newKeyTestClient(t *testing.T, log *createLog, objs ...ctrlclient.Object) ctrlclient.Client {
	t.Helper()
	t.Setenv("KUBEUSER_NAMESPACE", keyTestNamespace)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{authv1alpha1.AddToScheme, corev1.AddToScheme, certv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}
	objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: keyTestNamespace}})
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
				switch obj.(type) {
				case *corev1.Secret:
					log.created = append(log.created, "Secret/"+obj.GetName())
				case *certv1.CertificateSigningRequest:
					log.created = append(log.created, "CSR/"+obj.GetName())
				}
				return c.Create(ctx, obj, opts...)
			},
		}).Build()
}

// issuedUserWithKubeconfig returns a User whose certificate was issued an hour
// ago with the desired TTL, and the kubeconfig Secret that holds it. With
// renewalDue the status says the renewal time has passed.
func issuedUserWithKubeconfig(t *testing.T, renewalDue bool) (*authv1alpha1.User, *corev1.Secret) {
	t.Helper()
	const ttl = 2160 * time.Hour
	issuedAt := time.Now().Add(-time.Hour)
	user := missingKubeconfigUser(nil, ttl-time.Hour)
	if renewalDue {
		due := metav1.NewTime(time.Now().Add(-time.Minute))
		user.Status.NextRenewalAt = &due
	}

	return user, kubeconfigWithCert(t, user.Name, issuedAt, issuedAt.Add(ttl))
}

// kubeconfigWithCert builds the <name>-kubeconfig Secret holding a real key
// and a client certificate valid from notBefore to notAfter.
func kubeconfigWithCert(t *testing.T, name string, notBefore, notAfter time.Time) *corev1.Secret {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}}, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	kubeconfig, err := certs.BuildCertKubeconfig("https://kubernetes.default.svc", []byte("ca"), certPEM, keyPEM, name)
	if err != nil {
		t.Fatalf("build kubeconfig: %v", err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-kubeconfig", Namespace: keyTestNamespace},
		Data:       map[string][]byte{"config": kubeconfig},
	}
}

// csrPublicKey returns the public key requested by the named CSR, or nil when
// no such CSR exists.
func csrPublicKey(t *testing.T, cli ctrlclient.Client, name string) []byte {
	t.Helper()
	var csr certv1.CertificateSigningRequest
	err := cli.Get(context.Background(), ctrlclient.ObjectKey{Name: name}, &csr)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get CSR %s: %v", name, err)
	}
	block, _ := pem.Decode(csr.Spec.Request)
	if block == nil {
		t.Fatalf("CSR %s carries no PEM request", name)
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse request of CSR %s: %v", name, err)
	}
	public, err := x509.MarshalPKIXPublicKey(request.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key of CSR %s: %v", name, err)
	}
	return public
}

// countRotationStarts drains the recorder and counts the RotationStarted
// events, each of which marks a rotation that began with a new key.
func countRotationStarts(recorder *record.FakeRecorder) int {
	n := 0
	for {
		select {
		case event := <-recorder.Events:
			if strings.Contains(event, " RotationStarted ") {
				n++
			}
		default:
			return n
		}
	}
}

// secretNames lists every Secret in the operator namespace.
func secretNames(t *testing.T, cli ctrlclient.Client) []string {
	t.Helper()
	var list corev1.SecretList
	if err := cli.List(context.Background(), &list, ctrlclient.InNamespace(keyTestNamespace)); err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	return names
}

// TestX509Provider_Ensure_MissingKubeconfigStartsReissue is the regression
// guard for the lockout after a kubeconfig Secret is deleted out of band (or
// by the near-expiry path). With status.expiryTime set and no Secret to read,
// the TTL check used to fall back to an estimate that divided by a Duration
// truncated to zero and panicked on every pass, so the reissue never ran until
// the old certificate was within four days of expiry. Each row is a status and
// spec combination that reached that fallback.
//
// It also guards issue #146 on this path: the reissue must request a
// certificate (the CSR exists and asks for a key this process holds) without
// writing the private key to a Secret. Before the fix the key was parked in
// <user>-issuance-temp, a name whose content anyone able to create Secrets in
// the namespace could supply instead.
func TestX509Provider_Ensure_MissingKubeconfigStartsReissue(t *testing.T) {
	tests := []struct {
		name        string
		renewBefore *metav1.Duration
		remaining   time.Duration
	}{
		{name: "default renewBefore, 80 days left", remaining: 80 * 24 * time.Hour},
		{name: "default renewBefore, 5 days left", remaining: 5 * 24 * time.Hour},
		{name: "default renewBefore, 2 days left", remaining: 48 * time.Hour},
		{name: "explicit renewBefore, 80 days left", renewBefore: &metav1.Duration{Duration: 24 * time.Hour}, remaining: 80 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			creates := &createLog{}
			cli := newKeyTestClient(t, creates)
			recorder := record.NewFakeRecorder(100)
			provider := NewX509Provider(cli, recorder, "", "", nil)
			user := missingKubeconfigUser(tt.renewBefore, tt.remaining)

			_, result, err := provider.Ensure(context.Background(), user)
			if err != nil {
				t.Fatalf("Ensure with a missing kubeconfig: %v", err)
			}
			if result == nil || !result.Requeue {
				t.Errorf("Ensure result = %+v, want an immediate requeue of the started issuance", result)
			}
			if csrPublicKey(t, cli, "alice-csr") == nil {
				t.Error("issuance did not start: no CSR alice-csr")
			}
			if len(creates.created) != 1 || creates.created[0] != "CSR/alice-csr" {
				t.Errorf("objects created = %v, want only CSR/alice-csr: the private key must not be written to a Secret", creates.created)
			}
			if names := secretNames(t, cli); len(names) != 0 {
				t.Errorf("secrets in the operator namespace = %v, want none before the certificate is issued", names)
			}
			if got := provider.issuanceKeys.Len(); got != 1 {
				t.Errorf("issuance keys held in memory = %d, want 1 (the key of the CSR)", got)
			}
			if csrPublicKey(t, cli, renewalCSRName) != nil || countRotationStarts(recorder) != 0 ||
				user.Status.Phase == authv1alpha1.PhaseRenewing {
				t.Errorf("a rotation was started for a kubeconfig that does not exist, phase = %q", user.Status.Phase)
			}
		})
	}
}

// ensureOK runs one Ensure pass and fails the test on an error.
func ensureOK(t *testing.T, provider Provider, user *authv1alpha1.User, pass string) {
	t.Helper()
	if _, _, err := provider.Ensure(context.Background(), user); err != nil {
		t.Fatalf("%s: Ensure: %v", pass, err)
	}
}

// TestX509Provider_ClosedGateAbandonsRotation guards the end of a rotation
// that nothing asks for any more (here: auto-renewal switched off after the
// rotation started). A rotation only makes progress while a gate is open, so
// without this the User would stay in Renewing with a key parked in memory.
// The pass that finds both gates closed must put the phase back, report the
// change so that it is persisted, and drop the key: when the gate opens again
// the rotation starts over, with a fresh RotationStarted event.
//
// One provider is used for all passes, because the keys live in it.
func TestX509Provider_ClosedGateAbandonsRotation(t *testing.T) {
	user, kubeconfig := issuedUserWithKubeconfig(t, true)
	creates := &createLog{}
	cli := newKeyTestClient(t, creates, kubeconfig)
	recorder := record.NewFakeRecorder(100)
	provider := NewX509Provider(cli, recorder, "", "", nil)
	setAutoRenew := func(on bool) { user.Spec.Auth.AutoRenew = &on }

	// Pass 1: renewal is due, the rotation starts and only acquires its key.
	ensureOK(t, provider, user, "pass 1")
	if got := countRotationStarts(recorder); got != 1 {
		t.Fatalf("pass 1: RotationStarted events = %d, want 1", got)
	}
	if user.Status.Phase != authv1alpha1.PhaseRenewing {
		t.Fatalf("pass 1: Phase = %q, want Renewing", user.Status.Phase)
	}

	// Pass 2: no gate is open any more.
	setAutoRenew(false)
	statusChanged, _, err := provider.Ensure(context.Background(), user)
	if err != nil {
		t.Fatalf("pass 2: Ensure: %v", err)
	}
	if !statusChanged || user.Status.Phase == authv1alpha1.PhaseRenewing || user.Status.RotationStep != "" {
		t.Fatalf("pass 2: statusChanged = %v, Phase = %q, RotationStep = %q, want a reported change out of Renewing with no rotation step",
			statusChanged, user.Status.Phase, user.Status.RotationStep)
	}
	if got := csrPublicKey(t, cli, renewalCSRName); got != nil {
		t.Fatalf("pass 2: a pass with closed gates created the rotation CSR")
	}

	// Pass 3: the gate opens again. The earlier key is gone, so this is a
	// new rotation and not a continuation.
	setAutoRenew(true)
	ensureOK(t, provider, user, "pass 3")
	if got := countRotationStarts(recorder); got != 1 {
		t.Fatalf("pass 3: RotationStarted events = %d, want 1: the abandoned rotation must start over", got)
	}
	if got := creates.count("Secret/"); got != 0 {
		t.Errorf("Secrets created = %v, want none: the rotation key stays in memory", creates.created)
	}

	// The credential in use is untouched until a flip.
	var current corev1.Secret
	if err := cli.Get(context.Background(), ctrlclient.ObjectKeyFromObject(kubeconfig), &current); err != nil {
		t.Fatalf("get kubeconfig: %v", err)
	}
	if !bytes.Equal(current.Data["config"], kubeconfig.Data["config"]) {
		t.Error("the kubeconfig changed although no certificate was issued")
	}
}

// TestX509Provider_StaleRenewingAfterRestartIsCleared guards a User that a
// previous process left in the Renewing phase although no rotation is due:
// the rotation completed and its last status write was lost, or its trigger
// went away while the controller was down. The new process holds no key and
// no gate is open, so nothing would ever move the User out of Renewing. The
// first pass must clear the stale state without touching the credential.
func TestX509Provider_StaleRenewingAfterRestartIsCleared(t *testing.T) {
	user, kubeconfig := issuedUserWithKubeconfig(t, false)
	user.Status.Phase = authv1alpha1.PhaseRenewing
	user.Status.RotationStep = authv1alpha1.RotationStepWaitingForApproval
	creates := &createLog{}
	cli := newKeyTestClient(t, creates, kubeconfig)
	recorder := record.NewFakeRecorder(100)
	provider := NewX509Provider(cli, recorder, "", "", nil) // a fresh process: no keys

	statusChanged, result, err := provider.Ensure(context.Background(), user)
	if err != nil || result != nil {
		t.Fatalf("Ensure = (result %+v, err %v), want a finished pass", result, err)
	}
	if !statusChanged || user.Status.Phase != authv1alpha1.PhaseActive || user.Status.RotationStep != "" {
		t.Errorf("statusChanged = %v, Phase = %q, RotationStep = %q, want a reported change to Active with no rotation step",
			statusChanged, user.Status.Phase, user.Status.RotationStep)
	}
	if got := countRotationStarts(recorder); got != 0 {
		t.Errorf("RotationStarted events = %d, want 0: no rotation is due", got)
	}
	if len(creates.created) != 0 {
		t.Errorf("objects created = %v, want none", creates.created)
	}
	var current corev1.Secret
	if err := cli.Get(context.Background(), ctrlclient.ObjectKeyFromObject(kubeconfig), &current); err != nil {
		t.Fatalf("get kubeconfig: %v", err)
	}
	if !bytes.Equal(current.Data["config"], kubeconfig.Data["config"]) {
		t.Error("clearing the stale rotation state changed the kubeconfig")
	}
}

// TestX509Provider_estimateTTLChange_FreshCertificate guards the estimate that
// remains for a kubeconfig that exists but cannot be parsed: a certificate with
// most of its life left must give a verdict, not a division by zero, and a
// desired TTL close to the remaining life must not force a rotation.
func TestX509Provider_estimateTTLChange_FreshCertificate(t *testing.T) {
	provider := NewX509Provider(fake.NewClientBuilder().Build(), nil, "", "", nil)
	remaining := 80 * 24 * time.Hour
	user := missingKubeconfigUser(nil, remaining)

	tests := []struct {
		name       string
		desiredTTL time.Duration
		want       bool
	}{
		{name: "desired TTL matches the estimate", desiredTTL: 81 * 24 * time.Hour, want: false},
		{name: "desired TTL far shorter", desiredTTL: 24 * time.Hour, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := provider.estimateTTLChange(context.Background(), user, tt.desiredTTL, user.Status.ExpiryTime.Time, remaining)
			if err != nil {
				t.Fatalf("estimateTTLChange: %v", err)
			}
			if got != tt.want {
				t.Errorf("estimateTTLChange() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestX509Provider_NearExpiryReissueOnlyWithoutAutoRenew guards which path
// renews a credential near expiry. The near-expiry reissue deletes the
// kubeconfig once a quarter of the TTL is left, and it used to do so for every
// User. A User with auto-renewal on and a renewBefore below a quarter of the
// TTL then lost its kubeconfig at 75% of its life and got a credential issued
// from scratch, before the rotation manager would renew it in place at the
// time renewBefore sets. With auto-renewal on, only an expired certificate may
// be reissued; otherwise the kubeconfig stays and the rotation manager decides.
//
// The certificate is real (720h, 76% through its life), no threshold override.
func TestX509Provider_NearExpiryReissueOnlyWithoutAutoRenew(t *testing.T) {
	const ttl = 720 * time.Hour
	hours := func(h int) *metav1.Duration { return &metav1.Duration{Duration: time.Duration(h) * time.Hour} }
	tests := []struct {
		name           string
		autoRenew      bool
		renewBefore    *metav1.Duration
		elapsed        time.Duration // of the certificate's life
		noStatus       bool          // expiryTime and nextRenewalAt lost
		wantKubeconfig bool
		wantRotation   bool
		wantReissue    string // substring of the CertificateReissued event; "" for none
	}{
		{name: "autoRenew, renewBefore 1h", autoRenew: true, renewBefore: hours(1), elapsed: ttl * 76 / 100, wantKubeconfig: true},
		{name: "autoRenew, renewBefore 170h (below ttl/4)", autoRenew: true, renewBefore: hours(170), elapsed: ttl * 76 / 100, wantKubeconfig: true},
		{name: "autoRenew, renewBefore 190h (above ttl/4)", autoRenew: true, renewBefore: hours(190), elapsed: ttl * 76 / 100, wantKubeconfig: true, wantRotation: true},
		{name: "autoRenew, default renewBefore", autoRenew: true, elapsed: ttl * 76 / 100, wantKubeconfig: true, wantRotation: true},
		{name: "autoRenew off, renewBefore 1h", renewBefore: hours(1), elapsed: ttl * 76 / 100, wantReissue: "within the reissue threshold"},
		{name: "autoRenew, expired certificate, status lost", autoRenew: true, renewBefore: hours(1), elapsed: ttl + time.Hour, noStatus: true, wantReissue: "certificate expired at"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notBefore := time.Now().Add(-tt.elapsed)
			notAfter := notBefore.Add(ttl)
			autoRenew := tt.autoRenew
			user := missingKubeconfigUser(tt.renewBefore, time.Until(notAfter))
			user.Spec.Auth.TTL = ttl.String()
			user.Spec.Auth.AutoRenew = &autoRenew
			switch {
			case tt.noStatus:
				user.Status = authv1alpha1.UserStatus{}
			case !autoRenew:
				user.Status.NextRenewalAt = nil
			case tt.renewBefore != nil:
				next := metav1.NewTime(notAfter.Add(-tt.renewBefore.Duration))
				user.Status.NextRenewalAt = &next
			default:
				next := metav1.NewTime(notAfter.Add(-ttl / 3))
				user.Status.NextRenewalAt = &next
			}
			cli := newKeyTestClient(t, &createLog{}, kubeconfigWithCert(t, user.Name, notBefore, notAfter))
			recorder := record.NewFakeRecorder(100)
			provider := NewX509Provider(cli, recorder, "", "", nil)

			if _, _, err := provider.Ensure(context.Background(), user); err != nil {
				t.Fatalf("Ensure: %v", err)
			}

			var rotations int
			var reissues []string
			for done := false; !done; {
				select {
				case event := <-recorder.Events:
					if strings.Contains(event, " RotationStarted ") {
						rotations++
					}
					if strings.Contains(event, " CertificateReissued ") {
						reissues = append(reissues, event)
					}
				default:
					done = true
				}
			}
			kubeconfigKept := slices.Contains(secretNames(t, cli), "alice-kubeconfig")
			if kubeconfigKept != tt.wantKubeconfig {
				t.Errorf("kubeconfig kept = %v, want %v: with auto-renewal on, a certificate that has not expired must be renewed in place by the rotation manager, never deleted and reissued", kubeconfigKept, tt.wantKubeconfig)
			}
			if (rotations == 1) != tt.wantRotation {
				t.Errorf("RotationStarted events = %d, want rotation = %v", rotations, tt.wantRotation)
			}
			switch {
			case tt.wantReissue == "" && len(reissues) != 0:
				t.Errorf("CertificateReissued events = %v, want none", reissues)
			case tt.wantReissue != "" && (len(reissues) != 1 || !strings.Contains(reissues[0], tt.wantReissue)):
				t.Errorf("CertificateReissued events = %v, want one containing %q: a deleted kubeconfig must not be visible only in the controller log", reissues, tt.wantReissue)
			}
		})
	}
}

// capSignApproved plays a signer that caps certificate lifetimes, like
// kube-controller-manager with --cluster-signing-duration: every approved CSR
// without a certificate gets one valid for its requested expirationSeconds,
// but never longer than maxTTL. notBefore is backdated 5 minutes, as there.
func capSignApproved(t *testing.T, cli ctrlclient.Client, caKey *rsa.PrivateKey, maxTTL time.Duration) {
	t.Helper()
	ctx := context.Background()
	var list certv1.CertificateSigningRequestList
	if err := cli.List(ctx, &list); err != nil {
		t.Fatalf("list CSRs: %v", err)
	}
	for i := range list.Items {
		csr := &list.Items[i]
		approved := false
		for _, cond := range csr.Status.Conditions {
			approved = approved || (cond.Type == certv1.CertificateApproved && cond.Status == corev1.ConditionTrue)
		}
		if !approved || len(csr.Status.Certificate) > 0 {
			continue
		}
		block, _ := pem.Decode(csr.Spec.Request)
		if block == nil {
			t.Fatalf("CSR %s request is not PEM", csr.Name)
		}
		req, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Fatalf("parse CSR %s: %v", csr.Name, err)
		}
		lifetime := maxTTL
		if csr.Spec.ExpirationSeconds != nil {
			lifetime = min(lifetime, time.Duration(*csr.Spec.ExpirationSeconds)*time.Second)
		}
		notBefore := time.Now().Add(-5 * time.Minute)
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "capping-signer"}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: notBefore, NotAfter: notBefore.Add(10 * 365 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      req.Subject,
			NotBefore:    notBefore,
			NotAfter:     notBefore.Add(lifetime),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, ca, req.PublicKey, caKey)
		if err != nil {
			t.Fatalf("sign CSR %s: %v", csr.Name, err)
		}
		csr.Status.Certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := cli.Status().Update(ctx, csr); err != nil {
			t.Fatalf("store certificate of CSR %s: %v", csr.Name, err)
		}
	}
}

// TestX509Provider_SignerCappedTTLConverges is the regression guard for a
// rotation loop. When the signer caps certificates below spec.auth.ttl
// (here 720h against the default 2160h), every certificate it issues looks
// like one with a different TTL, so the TTL-change gate used to open again
// after each rotation and the kubeconfig was rewritten about once a second.
// The certificate is converged once it was requested with the current TTL:
// the gate stays closed, the cap is reported with a Warning event, and the
// next renewal is scheduled from the lifetime that was issued.
//
// A kubeconfig written by an older release does not record what it was
// requested with, so it is rotated once, and then converges the same way.
//
// With auto-renewal off, the near-expiry reissue takes over renewal. Its
// threshold was a quarter of spec.auth.ttl (540h): a signer capping below
// that issued certificates that were inside the threshold from the start,
// and the kubeconfig was deleted and reissued on every pass.
func TestX509Provider_SignerCappedTTLConverges(t *testing.T) {
	const ttl = 2160 * time.Hour
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate signer key: %v", err)
	}
	rootCA := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
		Data: map[string]string{"ca.crt": "test-ca"}}

	tests := []struct {
		name          string
		signerMax     time.Duration
		manualRenew   bool // autoRenew: false
		olderRelease  bool // start from a capped kubeconfig with no requested TTL recorded
		wantRotations int
	}{
		{name: "first issuance", signerMax: 720 * time.Hour, wantRotations: 0},
		{name: "kubeconfig from an older release", signerMax: 720 * time.Hour, olderRelease: true, wantRotations: 1},
		{name: "autoRenew false, cap below a quarter of spec.auth.ttl", signerMax: 500 * time.Hour, manualRenew: true, wantRotations: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signerMax := tt.signerMax
			user := missingKubeconfigUser(nil, 0)
			user.Status = authv1alpha1.UserStatus{}
			if tt.manualRenew {
				autoRenew := false
				user.Spec.Auth.AutoRenew = &autoRenew
			}
			objs := []ctrlclient.Object{rootCA.DeepCopy()}
			if tt.olderRelease {
				notBefore := time.Now().Add(-time.Hour)
				objs = append(objs, kubeconfigWithCert(t, user.Name, notBefore, notBefore.Add(signerMax)))
				expiry := metav1.NewTime(notBefore.Add(signerMax))
				next := metav1.NewTime(expiry.Add(-signerMax / 3))
				user.Status = authv1alpha1.UserStatus{Phase: authv1alpha1.PhaseActive, ExpiryTime: &expiry, NextRenewalAt: &next}
			}
			cli := newKeyTestClient(t, &createLog{}, objs...)
			recorder := record.NewFakeRecorder(1000)
			provider := NewX509Provider(cli, recorder, "", "", nil)

			const passes = 40
			var lastWrite int
			var lastRV string
			for pass := 1; pass <= passes; pass++ {
				if _, _, err := provider.Ensure(context.Background(), user); err != nil {
					t.Fatalf("pass %d: Ensure: %v", pass, err)
				}
				capSignApproved(t, cli, caKey, signerMax)
				var secret corev1.Secret
				if err := cli.Get(context.Background(), ctrlclient.ObjectKey{Namespace: keyTestNamespace, Name: "alice-kubeconfig"}, &secret); err == nil && secret.ResourceVersion != lastRV {
					lastRV, lastWrite = secret.ResourceVersion, pass
				}
			}

			var rotations, capped, reissues int
			for done := false; !done; {
				select {
				case event := <-recorder.Events:
					if strings.Contains(event, " RotationStarted ") {
						rotations++
					}
					if strings.HasPrefix(event, "Warning CertificateTTLCapped ") {
						capped++
					}
					if strings.Contains(event, " CertificateReissued ") {
						reissues++
					}
				default:
					done = true
				}
			}
			if reissues != 0 {
				t.Fatalf("CertificateReissued events = %d in %d passes: the near-expiry reissue keeps deleting a certificate the signer capped below spec.auth.ttl", reissues, passes)
			}
			if rotations != tt.wantRotations || lastWrite > passes/2 {
				t.Fatalf("RotationStarted events = %d (want %d), last kubeconfig write in pass %d of %d: the TTL-change gate keeps rotating a certificate the signer caps below spec.auth.ttl", rotations, tt.wantRotations, lastWrite, passes)
			}
			if user.Status.Phase == authv1alpha1.PhaseRenewing {
				t.Errorf("phase = Renewing after %d passes, want the User settled", passes)
			}
			if capped == 0 {
				t.Error("no CertificateTTLCapped Warning event: the cap must be visible to the operator")
			}

			var secret corev1.Secret
			if err := cli.Get(context.Background(), ctrlclient.ObjectKey{Namespace: keyTestNamespace, Name: "alice-kubeconfig"}, &secret); err != nil {
				t.Fatalf("get kubeconfig: %v", err)
			}
			if got := secret.Annotations[authv1alpha1.RequestedTTLAnnotation]; got != ttl.String() {
				t.Errorf("%s = %q, want %q", authv1alpha1.RequestedTTLAnnotation, got, ttl.String())
			}
			if tt.manualRenew {
				return
			}
			if user.Status.ExpiryTime == nil || user.Status.NextRenewalAt == nil {
				t.Fatalf("status expiryTime/nextRenewalAt not set: %+v", user.Status)
			}
			buffer := user.Status.ExpiryTime.Sub(user.Status.NextRenewalAt.Time)
			if want := time.Duration(float64(signerMax) * 0.33); buffer < want-5*time.Minute || buffer > want+5*time.Minute {
				t.Errorf("nextRenewalAt is %v before expiry, want ~%v (33%% of the issued %v): renewal must follow the issued lifetime, not spec.auth.ttl", buffer, want, signerMax)
			}
		})
	}
}

// TestX509Provider_TTLGateComparesRequestedTTL guards the other side of the
// signer-cap rule: only a certificate requested with the TTL the spec asks
// for now is converged. When spec.auth.ttl changed since the request, the
// certificate must still be rotated, capped or not.
func TestX509Provider_TTLGateComparesRequestedTTL(t *testing.T) {
	tests := []struct {
		name         string
		specTTL      time.Duration
		issued       time.Duration
		requested    string // annotation value; "" for none
		wantRotation bool
		wantCapped   bool
	}{
		{name: "capped, requested with current spec", specTTL: 2160 * time.Hour, issued: 720 * time.Hour, requested: "2160h0m0s", wantCapped: true},
		{name: "capped, spec raised since the request", specTTL: 2160 * time.Hour, issued: 720 * time.Hour, requested: "720h0m0s", wantRotation: true},
		{name: "spec lowered since the request", specTTL: 100 * time.Hour, issued: 720 * time.Hour, requested: "720h0m0s", wantRotation: true},
		{name: "no requested TTL recorded (older release)", specTTL: 2160 * time.Hour, issued: 720 * time.Hour, wantRotation: true},
		{name: "unparsable annotation", specTTL: 2160 * time.Hour, issued: 720 * time.Hour, requested: "90d", wantRotation: true},
		{name: "issued as requested", specTTL: 720 * time.Hour, issued: 720 * time.Hour, requested: "720h0m0s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notBefore := time.Now().Add(-time.Hour)
			notAfter := notBefore.Add(tt.issued)
			user := missingKubeconfigUser(nil, time.Until(notAfter))
			user.Spec.Auth.TTL = tt.specTTL.String()
			secret := kubeconfigWithCert(t, user.Name, notBefore, notAfter)
			if tt.requested != "" {
				secret.Annotations = map[string]string{authv1alpha1.RequestedTTLAnnotation: tt.requested}
			}
			cli := newKeyTestClient(t, &createLog{}, secret)
			recorder := record.NewFakeRecorder(100)
			provider := NewX509Provider(cli, recorder, "", "", nil)

			if _, _, err := provider.Ensure(context.Background(), user); err != nil {
				t.Fatalf("Ensure: %v", err)
			}
			var rotations, capped int
			for done := false; !done; {
				select {
				case event := <-recorder.Events:
					if strings.Contains(event, " RotationStarted ") {
						rotations++
					}
					if strings.HasPrefix(event, "Warning CertificateTTLCapped ") {
						capped++
					}
				default:
					done = true
				}
			}
			if (rotations == 1) != tt.wantRotation {
				t.Errorf("RotationStarted events = %d, want rotation = %v", rotations, tt.wantRotation)
			}
			if (capped == 1) != tt.wantCapped {
				t.Errorf("CertificateTTLCapped events = %d, want capped = %v", capped, tt.wantCapped)
			}
		})
	}
}

// TestX509Provider_ClosedGateDropsKeyOfFailedRotation guards that closing the
// gates ends a rotation whose last pass failed. Such a rotation is left with
// Phase Error, which the status calculation turns back into Active before
// Ensure runs, so the phase no longer says a rotation is in flight. Before the
// fix only a Renewing phase made abandonStaleRotation act: the key stayed in
// memory, the stale rotationStep stayed in status, and when a gate opened
// again the rotation resumed on the request of the old key instead of
// starting over. A renewal backoff left by the failed attempt is cleared too.
func TestX509Provider_ClosedGateDropsKeyOfFailedRotation(t *testing.T) {
	for _, phase := range []authv1alpha1.UserPhase{authv1alpha1.PhaseError, authv1alpha1.PhaseActive} {
		t.Run(string(phase), func(t *testing.T) {
			user, kubeconfig := issuedUserWithKubeconfig(t, true)
			cli := newKeyTestClient(t, &createLog{}, kubeconfig)
			recorder := record.NewFakeRecorder(100)
			provider := NewX509Provider(cli, recorder, "", "", nil)
			setAutoRenew := func(on bool) { user.Spec.Auth.AutoRenew = &on }

			ensureOK(t, provider, user, "start pass")
			ensureOK(t, provider, user, "request pass")
			oldKey := csrPublicKey(t, cli, renewalCSRName)
			if oldKey == nil {
				t.Fatal("request pass created no rotation CSR")
			}
			countRotationStarts(recorder)

			// The attempt failed and the status calculation ran.
			user.Status.Phase = phase
			user.Status.RenewalBackoff = &authv1alpha1.RenewalBackoff{
				FailedAttempts: 1, NextAttemptAt: metav1.NewTime(time.Now().Add(time.Hour)), ObservedGeneration: user.Generation,
			}

			setAutoRenew(false)
			statusChanged, _, err := provider.Ensure(context.Background(), user)
			if err != nil {
				t.Fatalf("closed-gate pass: Ensure: %v", err)
			}
			if !statusChanged || user.Status.RotationStep != "" {
				t.Errorf("closed-gate pass: statusChanged = %v, RotationStep = %q, want the stale rotation step cleared and reported",
					statusChanged, user.Status.RotationStep)
			}
			if user.Status.RenewalBackoff != nil {
				t.Errorf("closed-gate pass: RenewalBackoff = %+v, want nil: a later rotation must not wait on a failure from the abandoned one", user.Status.RenewalBackoff)
			}

			setAutoRenew(true)
			ensureOK(t, provider, user, "reopened start pass")
			if got := countRotationStarts(recorder); got != 1 {
				t.Fatalf("reopened gate: RotationStarted events = %d, want 1: the rotation key outlived the closed gate and the old attempt was resumed", got)
			}
			ensureOK(t, provider, user, "reopened request pass")
			if newKey := csrPublicKey(t, cli, renewalCSRName); newKey == nil || bytes.Equal(newKey, oldKey) {
				t.Error("reopened gate: the rotation CSR does not request a certificate for a new key")
			}
		})
	}
}
