/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package renewal

// Tests for issue #146 on the rotation path: the private key of a rotation in
// progress lives in the memory of one RotationManager and nothing read from
// the API server is ever a key source. Every multi-pass test below drives all
// of its passes through ONE RotationManager, because that is where the key
// lives; a second manager on the same client models a restarted process.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Object names of flipUser() (alice, UID 12345678-...).
const (
	renewalCSRName   = "alice-renewal-12345678"
	kubeconfigName   = "alice-kubeconfig"
	shadowName       = "alice-rotation-temp"
	issuanceTempName = "alice-issuance-temp"
	oldKubeconfig    = "old-kubeconfig-still-valid"
)

// apiCall is one request for a Secret or a CSR seen by the fake API server.
type apiCall struct {
	verb string
	kind string
	name string
}

// callLog records every Secret and CSR request, reads included. before, when
// set, runs ahead of each request and can fail it or inspect what is written.
type callLog struct {
	calls  []apiCall
	before func(call apiCall, obj client.Object) error
}

func (l *callLog) observe(verb, name string, obj client.Object) error {
	call := apiCall{verb: verb, name: name}
	switch obj.(type) {
	case *corev1.Secret:
		call.kind = "Secret"
	case *certv1.CertificateSigningRequest:
		call.kind = "CSR"
	default:
		return nil
	}
	l.calls = append(l.calls, call)
	if l.before == nil {
		return nil
	}
	return l.before(call, obj)
}

// count returns how many recorded calls match; an empty field matches any value.
func (l *callLog) count(verb, kind, name string) int {
	n := 0
	for _, c := range l.calls {
		if (verb == "" || c.verb == verb) && (kind == "" || c.kind == kind) && (name == "" || c.name == name) {
			n++
		}
	}
	return n
}

// writes returns the recorded calls that are not reads.
func (l *callLog) writes(kind string) []apiCall {
	var out []apiCall
	for _, c := range l.calls {
		if c.verb != "get" && c.kind == kind {
			out = append(out, c)
		}
	}
	return out
}

func (l *callLog) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := l.observe("get", key.Name, obj); err != nil {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := l.observe("create", obj.GetName(), obj); err != nil {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := l.observe("update", obj.GetName(), obj); err != nil {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if err := l.observe("patch", obj.GetName(), obj); err != nil {
				return err
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if err := l.observe("delete", obj.GetName(), obj); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if err := l.observe(sub, obj.GetName(), obj); err != nil {
				return err
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	}
}

// newRotationTestManager builds the manager under test. Calling it a second
// time on the same client models a restarted process with an empty key store.
func newRotationTestManager(cli client.Client) *RotationManager {
	return NewRotationManager(cli, record.NewFakeRecorder(200), certv1.KubeAPIServerClientSignerName, "", nil)
}

// seedOldKubeconfig is the credential the User holds before the rotation.
func seedOldKubeconfig() *corev1.Secret {
	return kubeuserSecret(kubeconfigName, map[string][]byte{"config": []byte(oldKubeconfig)})
}

// plantedKeySecret builds what an attacker with create on Secrets in the
// operator namespace would put at a reserved name: a valid private key, the
// labels and the csr-name annotation the old code looked at and, when owned,
// a controller owner reference carrying the User's real UID.
func plantedKeySecret(name string, keyPEM []byte, owned bool) *corev1.Secret {
	user := flipUser()
	secret := kubeuserSecret(name, map[string][]byte{"key.pem": keyPEM})
	secret.Labels = map[string]string{
		authv1alpha1.UserLabel:     user.Name,
		authv1alpha1.RotationLabel: "true",
		authv1alpha1.ShadowLabel:   "true",
	}
	secret.Annotations = map[string]string{authv1alpha1.CSRNameAnnotation: "alice-csr"}
	if owned {
		isController := true
		secret.OwnerReferences = []metav1.OwnerReference{{
			APIVersion:         authv1alpha1.GroupVersion.String(),
			Kind:               "User",
			Name:               user.Name,
			UID:                user.UID,
			Controller:         &isController,
			BlockOwnerDeletion: &isController,
		}}
	}
	return secret
}

// renewalCSRFor builds a CSR at the renewal name that passes every metadata
// check of validateCSRForApproval and requests a certificate for key.
func renewalCSRFor(t *testing.T, key *rsa.PrivateKey) *certv1.CertificateSigningRequest {
	t.Helper()
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: renewalCSRName,
			Labels: map[string]string{
				authv1alpha1.UserLabel:     "alice",
				authv1alpha1.RenewalLabel:  "true",
				authv1alpha1.RotationLabel: "true",
			},
		},
		Spec: certv1.CertificateSigningRequestSpec{
			SignerName: certv1.KubeAPIServerClientSignerName,
			Usages:     []certv1.KeyUsage{certv1.UsageClientAuth},
			Request:    genCSRPEM(t, key, "alice", nil),
		},
	}
}

// rotatePass runs one reconcile pass of the rotation and fails the test on an error.
func rotatePass(t *testing.T, rm *RotationManager, user *authv1alpha1.User) *ctrl.Result {
	t.Helper()
	_, result, err := rm.RotateUserCertificate(context.Background(), user, time.Hour)
	if err != nil {
		t.Fatalf("RotateUserCertificate: %v", err)
	}
	return result
}

// getCSR returns the named CSR, or nil when it does not exist.
func getCSR(t *testing.T, cli client.Client, name string) *certv1.CertificateSigningRequest {
	t.Helper()
	csr := &certv1.CertificateSigningRequest{}
	err := cli.Get(context.Background(), client.ObjectKey{Name: name}, csr)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get CSR %s: %v", name, err)
	}
	return csr
}

// secretExists reports whether a Secret of that name is in the operator namespace.
func secretExists(t *testing.T, cli client.Client, name string) bool {
	t.Helper()
	err := cli.Get(context.Background(), client.ObjectKey{Name: name, Namespace: "kubeuser"}, &corev1.Secret{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("get secret %s: %v", name, err)
	}
	return err == nil
}

// requestPublicKey returns the public key a CSR asks a certificate for.
func requestPublicKey(t *testing.T, csr *certv1.CertificateSigningRequest) *rsa.PublicKey {
	t.Helper()
	if csr == nil {
		t.Fatal("CSR does not exist")
	}
	block, _ := pem.Decode(csr.Spec.Request)
	if block == nil {
		t.Fatalf("CSR %s request is not PEM", csr.Name)
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR %s: %v", csr.Name, err)
	}
	pub, ok := req.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("CSR %s has key type %T, want RSA", csr.Name, req.PublicKey)
	}
	return pub
}

// privateKeyPublicHalf parses a PKCS#1 private key PEM and returns its public key.
func privateKeyPublicHalf(t *testing.T, keyPEM []byte) *rsa.PublicKey {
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

// certificatePublicKey returns the public key a certificate PEM was issued for.
func certificatePublicKey(t *testing.T, certPEM []byte) *rsa.PublicKey {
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
		t.Fatalf("certificate has key type %T, want RSA", cert.PublicKey)
	}
	return pub
}

// testSignerKey is the throwaway CA key of the simulated cluster signer.
var testSignerKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// issueCertFor plays the cluster signer for one public key.
func issueCertFor(t *testing.T, pub *rsa.PublicKey, cn string) []byte {
	t.Helper()
	caKey, err := testSignerKey()
	if err != nil {
		t.Fatalf("generate signer key: %v", err)
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-signer"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func isApproved(csr *certv1.CertificateSigningRequest) bool {
	for _, cond := range csr.Status.Conditions {
		if cond.Type == certv1.CertificateApproved && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// signRenewalCSR plays the cluster signer on the renewal CSR: it insists that
// the operator approved it, then issues a certificate for the public key in
// the request, whatever that key is. It returns the certificate PEM.
func signRenewalCSR(t *testing.T, cli client.Client) []byte {
	t.Helper()
	csr := getCSR(t, cli, renewalCSRName)
	if csr == nil {
		t.Fatalf("%s does not exist", renewalCSRName)
	}
	if !isApproved(csr) {
		t.Fatalf("%s was not approved by the operator", renewalCSRName)
	}
	certPEM := issueCertFor(t, requestPublicKey(t, csr), "alice")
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
	return parseKubeconfigCredential(t, getKubeuserSecret(t, cli, kubeconfigName).Data["config"])
}

func parseKubeconfigCredential(t *testing.T, raw []byte) (certPEM, keyPEM []byte) {
	t.Helper()
	cfg, err := clientcmd.Load(raw)
	if err != nil {
		t.Fatalf("parse kubeconfig: %v", err)
	}
	if len(cfg.AuthInfos) != 1 {
		t.Fatalf("kubeconfig has %d users, want exactly 1", len(cfg.AuthInfos))
	}
	for _, authInfo := range cfg.AuthInfos {
		certPEM, keyPEM = authInfo.ClientCertificateData, authInfo.ClientKeyData
	}
	return certPEM, keyPEM
}

// assertOldKubeconfig fails when the pre-rotation credential was touched.
func assertOldKubeconfig(t *testing.T, cli client.Client, when string) {
	t.Helper()
	if got := getKubeuserSecret(t, cli, kubeconfigName).Data["config"]; !bytes.Equal(got, []byte(oldKubeconfig)) {
		t.Errorf("%s: the old kubeconfig changed before the flip, the user would lose a working credential; got %q", when, got)
	}
}

// startAndRequest runs the first two passes of a rotation: the start pass and
// the pass that creates and approves the CSR. It returns the public key of the
// request the operator made.
func startAndRequest(t *testing.T, rm *RotationManager, cli client.Client, user *authv1alpha1.User) *rsa.PublicKey {
	t.Helper()
	if result := rotatePass(t, rm, user); result == nil || !result.Requeue {
		t.Fatalf("start pass result = %+v, want an immediate requeue", result)
	}
	if result := rotatePass(t, rm, user); result == nil || result.RequeueAfter == 0 {
		t.Fatalf("request pass result = %+v, want a delayed requeue while the signer works", result)
	}
	return requestPublicKey(t, getCSR(t, cli, renewalCSRName))
}

// completeRotation drives a whole rotation through rm. It checks the invariant
// every rotation must end with: the kubeconfig holds the key the operator
// requested the certificate for, and that certificate.
func completeRotation(t *testing.T, rm *RotationManager, cli client.Client, user *authv1alpha1.User) {
	t.Helper()
	requested := startAndRequest(t, rm, cli, user)
	signedCert := signRenewalCSR(t, cli)
	if result := rotatePass(t, rm, user); result != nil {
		t.Fatalf("flip pass result = %+v, want none: the rotation should be complete", result)
	}
	assertRotatedTo(t, cli, requested, signedCert)
	if user.Status.Phase != authv1alpha1.PhaseActive || user.Status.RotationStep != "" {
		t.Errorf("after the rotation Phase = %q, RotationStep = %q, want Active and empty", user.Status.Phase, user.Status.RotationStep)
	}
}

// assertRotatedTo checks that the stored kubeconfig pairs signedCert with the
// private key whose public half is want.
func assertRotatedTo(t *testing.T, cli client.Client, want *rsa.PublicKey, signedCert []byte) {
	t.Helper()
	certPEM, keyPEM := kubeconfigCredential(t, cli)
	if !bytes.Equal(certPEM, signedCert) {
		t.Errorf("kubeconfig certificate is not the one the signer issued for this rotation")
	}
	if !privateKeyPublicHalf(t, keyPEM).Equal(want) {
		t.Errorf("kubeconfig private key is not the key the operator requested the certificate for")
	}
	if !certificatePublicKey(t, certPEM).Equal(privateKeyPublicHalf(t, keyPEM)) {
		t.Errorf("kubeconfig pairs a private key with a certificate of another key, the user is locked out")
	}
}

// TestRotation_IgnoresForgedShadowSecret is the reproduction of issue #146 on
// the rotation path. Before the fix a Secret at alice-rotation-temp with a
// Kind=User controller reference carrying the real UID passed the trust check,
// and the rotation then took both the private key and the CSR name from it:
// the attacker's key ended up in alice-kubeconfig and the operator approved
// whatever CSR the csr-name annotation pointed at. The forgery here is the
// strongest one an attacker with create on Secrets can build. The test fails
// if the planted key reaches the CSR or the kubeconfig, or if any CSR request
// targets the annotated name.
func TestRotation_IgnoresForgedShadowSecret(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	plantedPEM, plantedKey := genKeyPEM(t)
	// The request the annotation points at: the attacker's own, for alice.
	annotated := renewalCSRFor(t, plantedKey)
	annotated.Name = "alice-csr"

	log := &callLog{}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig(), plantedKeySecret(shadowName, plantedPEM, true), annotated)
	rm := newRotationTestManager(cli)
	user := flipUser()

	completeRotation(t, rm, cli, user)

	_, keyPEM := kubeconfigCredential(t, cli)
	if bytes.Equal(keyPEM, plantedPEM) || privateKeyPublicHalf(t, keyPEM).Equal(&plantedKey.PublicKey) {
		t.Fatal("alice-kubeconfig carries the planted private key: whoever planted the Secret can authenticate as alice")
	}
	if secretExists(t, cli, shadowName) {
		t.Errorf("planted %s still exists after the rotation, want it deleted", shadowName)
	}

	// The CSR name comes from the User, never from the annotation.
	if n := log.count("", "CSR", "alice-csr"); n != 0 {
		t.Errorf("%d CSR requests targeted the annotated name alice-csr, want none: %+v", n, log.calls)
	}
	for _, call := range log.calls {
		if call.kind == "CSR" && call.name != renewalCSRName {
			t.Errorf("CSR request %+v targets a name other than %s", call, renewalCSRName)
		}
	}
	if log.count("create", "CSR", renewalCSRName) != 1 {
		t.Errorf("CSR creates at %s = %d, want exactly 1", renewalCSRName, log.count("create", "CSR", renewalCSRName))
	}
	left := getCSR(t, cli, "alice-csr")
	if left == nil {
		t.Fatal("the CSR at the annotated name was deleted, want it untouched")
	}
	if isApproved(left) || len(left.Status.Certificate) != 0 {
		t.Error("the attacker's CSR at the annotated name was approved or signed")
	}
	if err := cli.Get(ctx, client.ObjectKey{Name: renewalCSRName}, &certv1.CertificateSigningRequest{}); !apierrors.IsNotFound(err) {
		t.Errorf("renewal CSR after a completed rotation: get err = %v, want NotFound", err)
	}
	if rm.keys.Len() != 0 {
		t.Errorf("rotation store holds %d keys after the flip, want 0", rm.keys.Len())
	}
}

// TestRotation_StartCreatesNoSecret pins the shape of the first pass: it only
// records that a rotation began. Before the fix this pass created
// alice-rotation-temp with the new private key in it, which is the object the
// whole of issue #146 is about. The test fails if the pass writes any Secret
// or creates a CSR, or stops returning the requeue that lets Phase=Renewing be
// persisted first.
func TestRotation_StartCreatesNoSecret(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	log := &callLog{}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	changed, result, err := rm.RotateUserCertificate(context.Background(), user, time.Hour)
	if err != nil {
		t.Fatalf("RotateUserCertificate: %v", err)
	}
	if !changed || result == nil || !result.Requeue {
		t.Errorf("start pass = (changed %v, result %+v), want (true, immediate requeue)", changed, result)
	}
	if user.Status.Phase != authv1alpha1.PhaseRenewing || user.Status.RotationStep != authv1alpha1.RotationStepCreatingCSR {
		t.Errorf("Phase = %q, RotationStep = %q, want Renewing and CreatingCSR", user.Status.Phase, user.Status.RotationStep)
	}
	if writes := log.writes("Secret"); len(writes) != 0 {
		t.Errorf("Secret writes in the start pass = %+v, want none: the new key must stay in memory", writes)
	}
	if writes := log.writes("CSR"); len(writes) != 0 {
		t.Errorf("CSR writes in the start pass = %+v, want none", writes)
	}
	secrets := &corev1.SecretList{}
	if err := cli.List(context.Background(), secrets, client.InNamespace("kubeuser")); err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	if len(secrets.Items) != 1 || secrets.Items[0].Name != kubeconfigName {
		t.Errorf("Secrets after the start pass = %d, want only %s", len(secrets.Items), kubeconfigName)
	}
	assertOldKubeconfig(t, cli, "after the start pass")
	if rm.keys.Len() != 1 {
		t.Errorf("rotation store holds %d keys after the start pass, want 1", rm.keys.Len())
	}
}

// TestRotation_RestartMidRotationStartsOver covers a crash or leader change
// between the request and the flip. The key of the first process is gone with
// it, so the second process must start over with its own key and must not
// pair that key with the certificate already issued for the lost one. The
// test fails if the old kubeconfig changes before the flip, if the stale CSR
// is reused, or if the rotation does not complete (acceptance criterion 3).
func TestRotation_RestartMidRotationStartsOver(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	user := flipUser()

	first := newRotationTestManager(cli)
	lostKey := startAndRequest(t, first, cli, user)
	// The signer answers the first process, which never gets to use it.
	lostCert := signRenewalCSR(t, cli)
	assertOldKubeconfig(t, cli, "before the restart")

	restarted := newRotationTestManager(cli)
	if result := rotatePass(t, restarted, user); result == nil || !result.Requeue {
		t.Fatalf("first pass after the restart = %+v, want a fresh start with an immediate requeue", result)
	}
	assertOldKubeconfig(t, cli, "after the restarted start pass")
	if stale := getCSR(t, cli, renewalCSRName); stale == nil || !requestPublicKey(t, stale).Equal(lostKey) {
		t.Errorf("the start pass after a restart touched the CSR, want it left for the next pass")
	}

	if result := rotatePass(t, restarted, user); result == nil || result.RequeueAfter == 0 {
		t.Fatalf("request pass after the restart = %+v, want a delayed requeue", result)
	}
	assertOldKubeconfig(t, cli, "after the restarted request pass")
	replaced := getCSR(t, cli, renewalCSRName)
	newKey := requestPublicKey(t, replaced)
	if newKey.Equal(lostKey) {
		t.Fatal("the CSR of the lost key was reused after the restart: nobody holds its private key any more")
	}
	if len(replaced.Status.Certificate) != 0 {
		t.Error("the replacement CSR carries the certificate issued for the lost key")
	}

	signedCert := signRenewalCSR(t, cli)
	if result := rotatePass(t, restarted, user); result != nil {
		t.Fatalf("flip pass after the restart = %+v, want the rotation complete", result)
	}
	assertRotatedTo(t, cli, newKey, signedCert)
	if certPEM, _ := kubeconfigCredential(t, cli); bytes.Equal(certPEM, lostCert) {
		t.Error("the kubeconfig carries the certificate of the lost key")
	}
	if restarted.keys.Len() != 0 {
		t.Errorf("rotation store holds %d keys after the flip, want 0", restarted.keys.Len())
	}
}

// TestRotation_PlantedShadowDoesNotBlockOrSteer replaces the old pair of trust
// check tests (unowned shadow refused, owned shadow resumed). There is no
// trust check any more: whatever sits at the reserved name is neither an
// input nor an obstacle. The test fails if a planted Secret, with or without
// an owner reference, makes a pass return an error (the old refusal, a denial
// of service), supplies the key, or survives. The finalizer case guards
// against a pinned object costing a Delete on every pass.
func TestRotation_PlantedShadowDoesNotBlockOrSteer(t *testing.T) {
	tests := []struct {
		name       string
		owned      bool
		finalizers []string
		wantGone   bool
	}{
		{name: "unowned", wantGone: true},
		{name: "owned by the User with the real UID", owned: true, wantGone: true},
		{name: "pinned by a finalizer", owned: true, finalizers: []string{"attacker.example/pin"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

			plantedPEM, plantedKey := genKeyPEM(t)
			planted := plantedKeySecret(shadowName, plantedPEM, tc.owned)
			planted.Finalizers = tc.finalizers

			log := &callLog{}
			cli := newFlipClient(t, log.funcs(), seedOldKubeconfig(), planted)
			rm := newRotationTestManager(cli)
			user := flipUser()

			// rotatePass fails the test on any error, so reaching the end
			// proves that no pass was refused.
			requested := startAndRequest(t, rm, cli, user)
			if requested.Equal(&plantedKey.PublicKey) {
				t.Fatal("the renewal CSR requests a certificate for the planted key")
			}
			signedCert := signRenewalCSR(t, cli)
			rotatePass(t, rm, user)
			assertRotatedTo(t, cli, requested, signedCert)

			if _, keyPEM := kubeconfigCredential(t, cli); bytes.Equal(keyPEM, plantedPEM) {
				t.Fatal("alice-kubeconfig carries the planted private key")
			}
			if got := secretExists(t, cli, shadowName); got == tc.wantGone {
				t.Errorf("planted %s exists = %v after the rotation, want gone = %v", shadowName, got, tc.wantGone)
			}
			if n := log.count("delete", "Secret", shadowName); n != 1 {
				t.Errorf("Delete requests on %s = %d, want exactly 1 over the whole rotation", shadowName, n)
			}
			if n := log.count("create", "Secret", ""); n != 0 {
				t.Errorf("Secret creates = %d, want none: nothing is ever created at a reserved name", n)
			}
		})
	}
}

// TestRotation_FlipFailureKeepsKeyAndCSR drives a rotation into a failing
// kubeconfig write. The key now exists only in memory, so the recovery story
// is "the store entry and the signed CSR are still there and the next pass
// replays the flip". It fails if a flip failure forgets the key or deletes
// the CSR (the retry would then pair a new key with nothing, or start over),
// or if the retry writes a different key than the one the certificate is for.
func TestRotation_FlipFailureKeepsKeyAndCSR(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	injected := errors.New("simulated etcd unavailable")
	failFlip := true
	log := &callLog{}
	log.before = func(call apiCall, _ client.Object) error {
		if failFlip && call.verb != "get" && call.name == kubeconfigName {
			return injected
		}
		return nil
	}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	requested := startAndRequest(t, rm, cli, user)
	signedCert := signRenewalCSR(t, cli)
	log.calls = nil

	// Pass 3: the flip fails.
	_, _, err := rm.RotateUserCertificate(context.Background(), user, time.Hour)
	if !errors.Is(err, injected) {
		t.Fatalf("RotateUserCertificate error = %v, want the injected flip failure", err)
	}
	assertOldKubeconfig(t, cli, "after a failed flip")
	if rm.keys.Len() != 1 {
		t.Fatalf("rotation store holds %d keys after a failed flip, want 1: the only copy of the new key was dropped", rm.keys.Len())
	}
	kept := getCSR(t, cli, renewalCSRName)
	if kept == nil {
		t.Fatalf("CSR %s is gone after a failed flip, the signed certificate cannot be replayed", renewalCSRName)
	}
	if !bytes.Equal(kept.Status.Certificate, signedCert) {
		t.Errorf("CSR lost its signed certificate after a failed flip")
	}
	if got, want := log.writes("Secret"), []apiCall{{verb: "update", kind: "Secret", name: kubeconfigName}}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("Secret writes during the failed pass = %+v, want only the failed %+v", got, want)
	}
	if writes := log.writes("CSR"); len(writes) != 0 {
		t.Errorf("CSR writes during the failed pass = %+v, want none", writes)
	}
	if user.Status.RotationStep != authv1alpha1.RotationStepPerformingAtomicFlip {
		t.Errorf("RotationStep = %q after a failed flip, want %q", user.Status.RotationStep, authv1alpha1.RotationStepPerformingAtomicFlip)
	}

	// Pass 4: the API server is back; the same key and certificate are replayed.
	failFlip = false
	if result := rotatePass(t, rm, user); result != nil {
		t.Fatalf("retry pass result = %+v, want the rotation complete", result)
	}
	assertRotatedTo(t, cli, requested, signedCert)
	if rm.keys.Len() != 0 {
		t.Errorf("rotation store holds %d keys after the replayed flip, want 0", rm.keys.Len())
	}
	if getCSR(t, cli, renewalCSRName) != nil {
		t.Errorf("CSR %s still exists after a completed rotation", renewalCSRName)
	}
	for _, name := range []string{shadowName, issuanceTempName, "alice-key"} {
		if secretExists(t, cli, name) {
			t.Errorf("%s exists after a completed rotation, want no key Secret at all", name)
		}
	}
}

// TestRotation_RejectsCertificateOfAnotherKey guards the flip against pairing
// the in-memory key with a certificate issued for a different key (a stale
// CSR status read from a lagging cache, or a signer answering a request that
// was swapped). The flip must not happen, the key must stay for the retry and
// the CSR that carried the foreign certificate must go. The test then proves
// that the retry requests a certificate for the SAME key and completes; a
// regression that dropped the key here would silently rotate to another one,
// and one that flipped anyway would lock the user out.
func TestRotation_RejectsCertificateOfAnotherKey(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	log := &callLog{}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	requested := startAndRequest(t, rm, cli, user)
	_, otherKey := genKeyPEM(t)
	csr := getCSR(t, cli, renewalCSRName)
	csr.Status.Certificate = issueCertFor(t, &otherKey.PublicKey, "alice")
	if err := cli.Status().Update(ctx, csr); err != nil {
		t.Fatalf("store the foreign certificate: %v", err)
	}
	log.calls = nil

	_, _, err := rm.RotateUserCertificate(ctx, user, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "does not match operator-held private key") {
		t.Fatalf("RotateUserCertificate error = %v, want the key mismatch", err)
	}
	assertOldKubeconfig(t, cli, "after the rejected certificate")
	if writes := log.writes("Secret"); len(writes) != 0 {
		t.Errorf("Secret writes during the rejected pass = %+v, want none", writes)
	}
	if rm.keys.Len() != 1 {
		t.Fatalf("rotation store holds %d keys after the rejection, want 1", rm.keys.Len())
	}
	if getCSR(t, cli, renewalCSRName) != nil {
		t.Errorf("CSR %s still exists after the rejection, want it deleted so the next pass requests a new certificate", renewalCSRName)
	}

	// The retry asks again for the key it still holds.
	if result := rotatePass(t, rm, user); result == nil || result.RequeueAfter == 0 {
		t.Fatalf("retry request pass = %+v, want a delayed requeue", result)
	}
	if !requestPublicKey(t, getCSR(t, cli, renewalCSRName)).Equal(requested) {
		t.Fatal("the retry requested a certificate for a different key than the one held before the rejection")
	}
	signedCert := signRenewalCSR(t, cli)
	if result := rotatePass(t, rm, user); result != nil {
		t.Fatalf("retry flip pass = %+v, want the rotation complete", result)
	}
	assertRotatedTo(t, cli, requested, signedCert)
}

// TestRotation_FlipForgetsKey pins step 9 of the rotation ordering: once the
// kubeconfig is written it is the only home of the new key. The test fails if
// a copy stays in the store after the flip, including when the status
// computation that follows the flip fails; a key left behind would be reused
// by the next rotation, which would then not rotate the key at all.
func TestRotation_FlipForgetsKey(t *testing.T) {
	tests := []struct {
		name string
		// breakStatus makes updateUserStatusAfterRotation fail after the flip.
		breakStatus bool
	}{
		{name: "rotation completes"},
		{name: "status update after the flip fails", breakStatus: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

			cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
			rm := newRotationTestManager(cli)
			user := flipUser()

			requested := startAndRequest(t, rm, cli, user)
			signedCert := signRenewalCSR(t, cli)
			if rm.keys.Len() != 1 {
				t.Fatalf("rotation store holds %d keys before the flip, want 1", rm.keys.Len())
			}
			if tc.breakStatus {
				user.Spec.Auth = nil
			}

			_, _, err := rm.RotateUserCertificate(context.Background(), user, time.Hour)
			if (err != nil) != tc.breakStatus {
				t.Fatalf("RotateUserCertificate error = %v, want an error = %v", err, tc.breakStatus)
			}
			assertRotatedTo(t, cli, requested, signedCert)
			if rm.keys.Len() != 0 {
				t.Errorf("rotation store holds %d keys after the flip, want 0", rm.keys.Len())
			}
		})
	}
}

// TestRotation_NextRotationUsesNewKey complements TestRotation_FlipForgetsKey
// with the outcome it protects: two consecutive rotations through one manager
// end with two different private keys. It fails if a finished rotation leaves
// its key behind and the next one resumes from it (no forward secrecy).
func TestRotation_NextRotationUsesNewKey(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	completeRotation(t, rm, cli, user)
	_, firstKey := kubeconfigCredential(t, cli)
	completeRotation(t, rm, cli, user)
	_, secondKey := kubeconfigCredential(t, cli)

	if bytes.Equal(firstKey, secondKey) {
		t.Fatal("the second rotation wrote the private key of the first one")
	}
}

// TestEnsureCSRApproved_ApprovesValidatedObject guards the approval against a
// swap between validation and the approval write. Before the fix the CSR was
// read again by name after it had been validated and whatever came back was
// approved, so a request for a foreign key put at the deterministic name in
// that window was approved by the operator. The test swaps the stored CSR
// after ensureCSRExists returned the validated object and fails if the foreign
// request ends up approved, or if the CSR is read again before the approval
// write.
func TestEnsureCSRApproved_ApprovesValidatedObject(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	log := &callLog{}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	keyPEM, fresh, err := rm.keys.Acquire(user.UID)
	if err != nil || !fresh {
		t.Fatalf("Acquire = (fresh %v, err %v), want a fresh key", fresh, err)
	}
	validated, err := rm.ensureCSRExists(ctx, user, renewalCSRName, user.Name, keyPEM, time.Hour)
	if err != nil {
		t.Fatalf("ensureCSRExists: %v", err)
	}

	_, foreignKey := genKeyPEM(t)
	swapRenewalCSR(ctx, t, cli, renewalCSRFor(t, foreignKey))
	log.calls = nil

	approved, cert, err := rm.ensureCSRApprovedAndGetCert(ctx, validated, user.Name, keyPEM)
	if approved || len(cert) != 0 {
		t.Errorf("ensureCSRApprovedAndGetCert reported approved = %v with %d certificate bytes after a swap", approved, len(cert))
	}
	if !apierrors.IsConflict(err) {
		t.Errorf("error = %v, want the conflict of approving an object that is no longer stored", err)
	}
	if n := log.count("get", "CSR", ""); n != 0 {
		t.Errorf("the CSR was read %d times between validation and approval, want 0: a second read can return a request that was never validated", n)
	}
	if n := log.count("approval", "CSR", ""); n != 1 {
		t.Errorf("approval writes = %d, want exactly 1 (for the validated object)", n)
	}

	stored := getCSR(t, cli, renewalCSRName)
	if !requestPublicKey(t, stored).Equal(&foreignKey.PublicKey) {
		t.Fatal("test setup: the stored CSR is not the swapped-in foreign request")
	}
	if isApproved(stored) {
		t.Fatal("the operator approved a CSR for a foreign key: the signer would issue alice's certificate to whoever swapped the request")
	}

	// The next pass validates again, replaces the foreign request and
	// approves its own.
	if result := rotatePass(t, rm, user); result == nil || result.RequeueAfter == 0 {
		t.Fatalf("recovery pass = %+v, want a delayed requeue", result)
	}
	recovered := getCSR(t, cli, renewalCSRName)
	if !requestPublicKey(t, recovered).Equal(privateKeyPublicHalf(t, keyPEM)) {
		t.Error("after the recovery pass the CSR at the renewal name is not the operator's own request")
	}
	if !isApproved(recovered) {
		t.Error("after the recovery pass the operator's own CSR is not approved")
	}
}

// TestEnsureCSRApproved_RefusesForeignRequest guards the validation inside the
// approval step itself. ensureCSRExists already validates what it returns, so
// every other test would still pass if the check before the approval write
// were removed; this one hands the approval step a request for a foreign key
// directly (and one for another user) and fails if an approval is written.
// Without the check, any future caller that passes an unvalidated object
// would have the operator approve a certificate for a key it does not hold.
func TestEnsureCSRApproved_RefusesForeignRequest(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	ownKeyPEM, ownKey := genKeyPEM(t)
	_, foreignKey := genKeyPEM(t)
	otherUser := renewalCSRFor(t, ownKey)
	otherUser.Spec.Request = genCSRPEM(t, ownKey, "bob", nil)

	tests := []struct {
		name string
		csr  *certv1.CertificateSigningRequest
	}{
		{name: "request for a foreign key", csr: renewalCSRFor(t, foreignKey)},
		{name: "request for another user", csr: otherUser},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := &callLog{}
			cli := newFlipClient(t, log.funcs(), tt.csr)
			rm := newRotationTestManager(cli)
			stored := getCSR(t, cli, renewalCSRName)
			log.calls = nil

			approved, cert, err := rm.ensureCSRApprovedAndGetCert(ctx, stored, "alice", ownKeyPEM)
			if err == nil || approved || len(cert) != 0 {
				t.Fatalf("ensureCSRApprovedAndGetCert = (approved %v, %d cert bytes, err %v), want a validation error", approved, len(cert), err)
			}
			if n := log.count("approval", "CSR", ""); n != 0 {
				t.Errorf("approval writes = %d, want 0", n)
			}
			if isApproved(getCSR(t, cli, renewalCSRName)) {
				t.Fatal("the operator approved a request it must refuse")
			}
		})
	}
}

// TestRotation_FailedHousekeepingDoesNotStopRotation guards the rule that the
// sweep of the reserved Secret names is housekeeping only. If a failed read
// or delete there aborted the pass, anyone able to create a Secret the
// operator cannot delete (or an API hiccup on that one object) would block
// the User's renewal, and the outcome of the sweep would have become an input
// of the rotation.
func TestRotation_FailedHousekeepingDoesNotStopRotation(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	plantedPEM, _ := genKeyPEM(t)
	for _, failVerb := range []string{"get", "delete"} {
		t.Run("failing "+failVerb, func(t *testing.T) {
			log := &callLog{}
			log.before = func(call apiCall, _ client.Object) error {
				if call.kind == "Secret" && call.verb == failVerb && (call.name == shadowName || call.name == issuanceTempName) {
					return errors.New("injected failure on a reserved name")
				}
				return nil
			}
			cli := newFlipClient(t, log.funcs(), seedOldKubeconfig(),
				plantedKeySecret(shadowName, plantedPEM, true), plantedKeySecret(issuanceTempName, plantedPEM, true))
			rm := newRotationTestManager(cli)
			user := flipUser()

			completeRotation(t, rm, cli, user)
			if _, keyPEM := kubeconfigCredential(t, cli); bytes.Equal(keyPEM, plantedPEM) {
				t.Fatal("the rotated kubeconfig holds the planted key")
			}
		})
	}
}

// TestRotation_HeldKeyForcesRenewingPhase guards the status of a rotation that
// is under way when the stored phase says otherwise (a status write was lost,
// or something reset the phase). The key in memory is what makes the rotation
// real, so the pass must put the phase back to Renewing, report the change so
// that it is persisted, and say so in one RotationResumed event. Without it a
// User would show Active for the whole rotation.
func TestRotation_HeldKeyForcesRenewingPhase(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	recorder := record.NewFakeRecorder(200)
	rm := NewRotationManager(cli, recorder, certv1.KubeAPIServerClientSignerName, "", nil)
	user := flipUser()

	rotatePass(t, rm, user)
	user.Status.Phase = authv1alpha1.PhaseActive

	changed, _, err := rm.RotateUserCertificate(context.Background(), user, time.Hour)
	if err != nil {
		t.Fatalf("RotateUserCertificate: %v", err)
	}
	if !changed || user.Status.Phase != authv1alpha1.PhaseRenewing {
		t.Errorf("changed = %v, Phase = %q, want a reported change to Renewing", changed, user.Status.Phase)
	}
	resumed := 0
	for len(recorder.Events) > 0 {
		if strings.Contains(<-recorder.Events, "RotationResumed") {
			resumed++
		}
	}
	if resumed != 1 {
		t.Errorf("RotationResumed events = %d, want 1", resumed)
	}
}

// TestRotation_CSRFailureKeepsKey guards the retry after the CSR could not be
// created or replaced. The key must stay in the store: a pass that dropped it
// on failure would generate a new key on every retry, and a CSR API that keeps
// failing would turn into an endless stream of fresh keys and requests.
func TestRotation_CSRFailureKeepsKey(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	failCreate := true
	log := &callLog{}
	log.before = func(call apiCall, _ client.Object) error {
		if failCreate && call.kind == "CSR" && call.verb == "create" {
			return errors.New("injected CSR create failure")
		}
		return nil
	}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	rotatePass(t, rm, user)
	heldPEM, fresh, err := rm.keys.Acquire(user.UID)
	if err != nil || fresh {
		t.Fatalf("Acquire after the start pass = (fresh %v, err %v), want the held key", fresh, err)
	}
	if _, _, err := rm.RotateUserCertificate(context.Background(), user, time.Hour); err == nil {
		t.Fatal("RotateUserCertificate succeeded although the CSR could not be created")
	}
	if rm.keys.Len() != 1 {
		t.Fatalf("rotation store holds %d keys after a failed CSR create, want 1", rm.keys.Len())
	}

	failCreate = false
	rotatePass(t, rm, user)
	if !requestPublicKey(t, getCSR(t, cli, renewalCSRName)).Equal(privateKeyPublicHalf(t, heldPEM)) {
		t.Error("the retry requested a certificate for a different key")
	}
}

// swapRenewalCSR replaces the stored renewal CSR with another object of the
// same name, as a principal with delete and create on CSRs could. The extra
// Update only exists because the fake numbers resourceVersions per object
// from 1, so a recreated object would reuse the version of the one it
// replaced; a real API server never hands out the same resourceVersion twice.
func swapRenewalCSR(ctx context.Context, t *testing.T, c client.Client, replacement *certv1.CertificateSigningRequest) {
	t.Helper()
	old := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: renewalCSRName}}
	if err := c.Delete(ctx, old); err != nil {
		t.Fatalf("swap: delete the validated CSR: %v", err)
	}
	if err := c.Create(ctx, replacement); err != nil {
		t.Fatalf("swap: create the foreign CSR: %v", err)
	}
	replacement.Annotations = map[string]string{"example.com/bump": "resource-version"}
	if err := c.Update(ctx, replacement); err != nil {
		t.Fatalf("swap: bump the foreign CSR: %v", err)
	}
}

// TestEnsureCSRExists_ReplacesFinalizerPinnedCSR covers a CSR that cannot be
// reused and is held at the deterministic renewal name by a finalizer. Before
// the fix the plain Delete only marked such an object as terminating and the
// following Create returned AlreadyExists on every pass, so one CSR with a
// finalizer blocked the User's renewal for good. A terminating CSR bound to
// the right key is included because approving an object that is about to
// disappear would stall the rotation the same way. The test fails unless the
// stored CSR ends up being a live request for the operator's key.
func TestEnsureCSRExists_ReplacesFinalizerPinnedCSR(t *testing.T) {
	operatorKeyPEM, operatorKey := genKeyPEM(t)
	_, attackerKey := genKeyPEM(t)
	deleted := metav1.NewTime(time.Now().Add(-time.Minute))

	tests := []struct {
		name        string
		key         *rsa.PrivateKey
		terminating bool
	}{
		{name: "foreign key pinned by a finalizer", key: attackerKey},
		{name: "foreign key, already terminating", key: attackerKey, terminating: true},
		{name: "operator key, already terminating", key: operatorKey, terminating: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
			ctx := context.Background()

			pinned := renewalCSRFor(t, tc.key)
			pinned.Finalizers = []string{"attacker.example/pin"}
			if tc.terminating {
				pinned.DeletionTimestamp = &deleted
			}
			log := &callLog{}
			cli := newFlipClient(t, log.funcs(), pinned)
			rm := newRotationTestManager(cli)

			if _, err := rm.ensureCSRExists(ctx, flipUser(), renewalCSRName, "alice", operatorKeyPEM, time.Hour); err != nil {
				t.Fatalf("ensureCSRExists: %v (a pinned CSR at the renewal name blocks the rotation)", err)
			}

			stored := getCSR(t, cli, renewalCSRName)
			if !requestPublicKey(t, stored).Equal(&operatorKey.PublicKey) {
				t.Fatal("the CSR at the renewal name does not request a certificate for the operator's key")
			}
			if !stored.DeletionTimestamp.IsZero() || len(stored.Finalizers) != 0 {
				t.Errorf("the stored CSR is the pinned object (deletionTimestamp %v, finalizers %v), want a new one", stored.DeletionTimestamp, stored.Finalizers)
			}
			if log.count("create", "CSR", renewalCSRName) != 1 {
				t.Errorf("CSR creates = %d, want 1", log.count("create", "CSR", renewalCSRName))
			}
		})
	}
}

// TestGenerateUniqueCSRName_ShortUIDDoesNotPanic guards the CSR name
// derivation, which runs on every pass now, against a UID shorter than the
// 8-character prefix. Before the fix userUID[:8] panicked with a slice-bounds
// error and took the whole reconcile worker with it.
func TestGenerateUniqueCSRName_ShortUIDDoesNotPanic(t *testing.T) {
	rm := NewRotationManager(nil, nil, "", "", nil)
	tests := map[string]string{
		"abc":       "alice-renewal-abc",
		"":          "alice-renewal-",
		"1234567":   "alice-renewal-1234567",
		"12345678":  "alice-renewal-12345678",
		"123456789": "alice-renewal-12345678",
	}
	for uid, want := range tests {
		if got := rm.generateUniqueCSRName("alice", uid); got != want {
			t.Errorf("generateUniqueCSRName(alice, %q) = %q, want %q", uid, got, want)
		}
	}
}

// TestRotation_ShortUIDCompletes runs a whole rotation for a User whose UID
// has 3 characters. It fails if any pass panics on the short UID or derives a
// CSR name that differs between passes, which would strand the request.
func TestRotation_ShortUIDCompletes(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()
	user.UID = "abc"

	rotatePass(t, rm, user)
	rotatePass(t, rm, user)
	csr := getCSR(t, cli, "alice-renewal-abc")
	if csr == nil || !isApproved(csr) {
		t.Fatalf("after two passes the CSR alice-renewal-abc is missing or not approved: %+v", csr)
	}
	csr.Status.Certificate = issueCertFor(t, requestPublicKey(t, csr), "alice")
	if err := cli.Status().Update(ctx, csr); err != nil {
		t.Fatalf("store signed certificate: %v", err)
	}
	if result := rotatePass(t, rm, user); result != nil {
		t.Fatalf("flip pass result = %+v, want the rotation complete", result)
	}
	assertRotatedTo(t, cli, requestPublicKey(t, csr), csr.Status.Certificate)
}

// TestRotationManager_ForgetKey covers the hook the finalizer path calls when
// a User is deleted mid-rotation. It fails if the key of a deleted User stays
// in memory (the next RotateUserCertificate for that UID would resume instead
// of starting fresh), or if forgetting one User drops the key of another.
func TestRotationManager_ForgetKey(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	abandoned := startAndRequest(t, rm, cli, user)

	rm.ForgetKey("some-other-uid")
	if rm.keys.Len() != 1 {
		t.Fatalf("ForgetKey of another UID left %d keys, want 1", rm.keys.Len())
	}
	rm.ForgetKey(user.UID)
	if rm.keys.Len() != 0 {
		t.Fatalf("ForgetKey left %d keys, want 0", rm.keys.Len())
	}

	// The next call starts a rotation from scratch: a start pass, then a
	// request for a new key.
	if result := rotatePass(t, rm, user); result == nil || !result.Requeue {
		t.Fatalf("pass after ForgetKey = %+v, want a fresh start with an immediate requeue", result)
	}
	if user.Status.RotationStep != authv1alpha1.RotationStepCreatingCSR {
		t.Errorf("RotationStep after ForgetKey = %q, want %q", user.Status.RotationStep, authv1alpha1.RotationStepCreatingCSR)
	}
	rotatePass(t, rm, user)
	if requestPublicKey(t, getCSR(t, cli, renewalCSRName)).Equal(abandoned) {
		t.Fatal("the rotation after ForgetKey requested a certificate for the forgotten key")
	}
	assertOldKubeconfig(t, cli, "after ForgetKey and a restarted rotation")
}

// TestRotation_PlantedKeysNeverReachCSROrKubeconfig is the mechanical proof
// of the issue #146 invariant on the rotation path. Both reserved names hold
// forged Secrets with valid private keys, planted before the rotation and
// again before every later pass, and those are the only keys that exist
// before the rotation starts. The test inspects every CSR and every
// kubeconfig the operator writes, at the moment it is written, and fails if
// any of them carries one of the planted keys. A regression that reads a key
// from any object at either name, at any point of the flow, trips it.
func TestRotation_PlantedKeysNeverReachCSROrKubeconfig(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	ctx := context.Background()

	shadowPEM, shadowKey := genKeyPEM(t)
	pendingPEM, pendingKey := genKeyPEM(t)
	isPlanted := func(pub *rsa.PublicKey) bool {
		return pub.Equal(&shadowKey.PublicKey) || pub.Equal(&pendingKey.PublicKey)
	}

	csrWrites, kubeconfigWrites := 0, 0
	log := &callLog{}
	log.before = func(call apiCall, obj client.Object) error {
		if call.verb != "create" && call.verb != "update" {
			return nil
		}
		switch written := obj.(type) {
		case *certv1.CertificateSigningRequest:
			csrWrites++
			if isPlanted(requestPublicKey(t, written)) {
				t.Errorf("%s of CSR %s requests a certificate for a planted key", call.verb, call.name)
			}
		case *corev1.Secret:
			if call.name != kubeconfigName {
				return nil
			}
			kubeconfigWrites++
			_, keyPEM := parseKubeconfigCredential(t, written.Data["config"])
			if isPlanted(privateKeyPublicHalf(t, keyPEM)) {
				t.Errorf("%s of %s carries a planted private key", call.verb, call.name)
			}
		}
		return nil
	}
	cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()

	plant := func() {
		t.Helper()
		for _, forged := range []*corev1.Secret{
			plantedKeySecret(shadowName, shadowPEM, true),
			plantedKeySecret(issuanceTempName, pendingPEM, true),
		} {
			if err := cli.Create(ctx, forged); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatalf("plant %s: %v", forged.Name, err)
			}
		}
	}

	plant()
	if result := rotatePass(t, rm, user); result == nil || !result.Requeue {
		t.Fatalf("start pass result = %+v, want an immediate requeue", result)
	}
	plant()
	rotatePass(t, rm, user)
	plant()
	requested := requestPublicKey(t, getCSR(t, cli, renewalCSRName))
	signedCert := signRenewalCSR(t, cli)
	plant()
	if result := rotatePass(t, rm, user); result != nil {
		t.Fatalf("flip pass result = %+v, want the rotation complete", result)
	}

	if csrWrites == 0 || kubeconfigWrites == 0 {
		t.Fatalf("observed %d CSR writes and %d kubeconfig writes, the guard inspected nothing", csrWrites, kubeconfigWrites)
	}
	if isPlanted(requested) {
		t.Error("the renewal CSR requested a certificate for a planted key")
	}
	assertRotatedTo(t, cli, requested, signedCert)
	for _, name := range []string{shadowName, issuanceTempName} {
		if secretExists(t, cli, name) {
			t.Errorf("planted %s survived the pass that followed it", name)
		}
	}
}

// finishCSR sets a terminal condition on the stored renewal CSR, as a denying
// admin or a failing signer would.
func finishCSR(t *testing.T, cli client.Client, finish func(*certv1.CertificateSigningRequest)) {
	t.Helper()
	csr := getCSR(t, cli, renewalCSRName)
	if csr == nil {
		t.Fatalf("%s does not exist", renewalCSRName)
	}
	finish(csr)
	if err := cli.Status().Update(context.Background(), csr); err != nil {
		t.Fatalf("finish CSR: %v", err)
	}
}

func denyCSR(csr *certv1.CertificateSigningRequest) {
	csr.Status.Conditions = []certv1.CertificateSigningRequestCondition{{
		Type: certv1.CertificateDenied, Status: corev1.ConditionTrue, Reason: "AdminDenied", Message: "not allowed",
	}}
}

// TestRotation_FinishedCSRStartsOver guards that a renewal CSR the cluster
// denied, or one its signer marked Failed, ends the rotation attempt. Before
// the fix the key stayed in memory, the request still matched it and was
// reused, and every pass failed on the same request until the key aged out
// after keystore.MaxKeyAge (24h); a Failed request even waited for a
// certificate that would never come. The test fails if the attempt keeps its
// key or its request, if a new request is made before the backoff ends, or if
// the next rotation asks for a certificate for the old key.
func TestRotation_FinishedCSRStartsOver(t *testing.T) {
	cases := []struct {
		name   string
		finish func(csr *certv1.CertificateSigningRequest)
	}{
		{name: "denied before approval", finish: denyCSR},
		{
			name: "failed by the signer after approval",
			finish: func(csr *certv1.CertificateSigningRequest) {
				csr.Status.Conditions = append(csr.Status.Conditions, certv1.CertificateSigningRequestCondition{
					Type: certv1.CertificateFailed, Status: corev1.ConditionTrue, Reason: "SignerError", Message: "signing failed",
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
			log := &callLog{}
			cli := newFlipClient(t, log.funcs(), seedOldKubeconfig())
			rm := newRotationTestManager(cli)
			user := flipUser()

			first := startAndRequest(t, rm, cli, user)
			finishCSR(t, cli, tc.finish)

			if _, _, err := rm.RotateUserCertificate(context.Background(), user, time.Hour); err == nil {
				t.Error("a pass over a finished CSR reported no error, the failure would not be visible in status")
			}
			if rm.keys.Len() != 0 {
				t.Errorf("rotation store holds %d keys after the CSR finished, want 0: the next pass would resume a request that can never be signed", rm.keys.Len())
			}
			if getCSR(t, cli, renewalCSRName) != nil {
				t.Errorf("%s still exists after it finished, the next pass would reuse it", renewalCSRName)
			}
			if user.Status.RotationStep != "" {
				t.Errorf("RotationStep = %q after the attempt ended, want empty", user.Status.RotationStep)
			}
			backoff := user.Status.RenewalBackoff
			if backoff == nil || backoff.FailedAttempts != 1 {
				t.Fatalf("RenewalBackoff = %+v after the first finished CSR, want 1 failed attempt", backoff)
			}

			// Passes during the backoff make no key and no request.
			creates := log.count("create", "CSR", renewalCSRName)
			result := rotatePass(t, rm, user)
			if result == nil || result.RequeueAfter <= 0 || result.RequeueAfter > renewalBackoffBase {
				t.Errorf("pass during the backoff result = %+v, want a requeue when the backoff ends", result)
			}
			if rm.keys.Len() != 0 || log.count("create", "CSR", renewalCSRName) != creates {
				t.Fatal("a pass during the backoff started a new attempt: a request that is denied every time would turn into a stream of keys and CSRs")
			}
			if user.Status.Phase != authv1alpha1.PhaseError {
				t.Errorf("Phase during the backoff = %q, want Error", user.Status.Phase)
			}

			// The backoff ends.
			backoff.NextAttemptAt = metav1.NewTime(time.Now().Add(-time.Second))
			second := startAndRequest(t, rm, cli, user)
			if second.Equal(first) {
				t.Fatal("the rotation after a finished CSR requested a certificate for the old key, want a new key")
			}
			signedCert := signRenewalCSR(t, cli)
			if result := rotatePass(t, rm, user); result != nil {
				t.Fatalf("flip pass result = %+v, want none: the rotation should be complete", result)
			}
			assertRotatedTo(t, cli, second, signedCert)
			if user.Status.RenewalBackoff != nil {
				t.Errorf("RenewalBackoff = %+v after a completed rotation, want nil", user.Status.RenewalBackoff)
			}
		})
	}
}

// TestRotation_RenewalBackoffGrows guards that the wait after consecutive
// denied requests grows and is capped, so a request that is denied every time
// settles at one attempt per renewalBackoffMax.
func TestRotation_RenewalBackoffGrows(t *testing.T) {
	// NextAttemptAt is stored at second precision.
	now := time.Now().Truncate(time.Second)
	var backoff *authv1alpha1.RenewalBackoff
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		backoff = nextRenewalBackoff(backoff, 3, now)
		if backoff.FailedAttempts != int32(i+1) {
			t.Fatalf("failure %d: FailedAttempts = %d", i+1, backoff.FailedAttempts)
		}
		if got := backoff.NextAttemptAt.Sub(now).Round(time.Second); got != want {
			t.Errorf("failure %d: wait = %v, want %v", i+1, got, want)
		}
	}
	if fresh := nextRenewalBackoff(backoff, 4, now); fresh.FailedAttempts != 1 || fresh.ObservedGeneration != 4 {
		t.Errorf("after a spec change the backoff = %+v, want a count that starts again at 1", fresh)
	}
}

// TestRotation_SpecChangeEndsRenewalBackoff guards that an operator can end
// the wait by changing the User, for example after fixing the policy that
// denied the request.
func TestRotation_SpecChangeEndsRenewalBackoff(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	cli := newFlipClient(t, interceptor.Funcs{}, seedOldKubeconfig())
	rm := newRotationTestManager(cli)
	user := flipUser()
	user.Generation = 2
	user.Status.RenewalBackoff = &authv1alpha1.RenewalBackoff{
		FailedAttempts:     5,
		NextAttemptAt:      metav1.NewTime(time.Now().Add(time.Hour)),
		ObservedGeneration: 1,
	}

	if result := rotatePass(t, rm, user); result == nil || !result.Requeue {
		t.Fatalf("result = %+v, want a rotation that starts right away: the spec changed since the last failure", result)
	}
	if user.Status.RenewalBackoff != nil {
		t.Errorf("RenewalBackoff = %+v after a spec change, want nil", user.Status.RenewalBackoff)
	}
}
