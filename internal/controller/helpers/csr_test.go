/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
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

	certv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func testRSAKeyPEM(t *testing.T) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), key
}

// testCertPEM self-signs a certificate over pub with signer.
func testCertPEM(t *testing.T, pub any, signer any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestVerifyCertificateMatchesKey pins the check that stands between an
// issued certificate and the kubeconfig. A false accept writes a credential
// that cannot authenticate; a false reject blocks every issuance.
func TestVerifyCertificateMatchesKey(t *testing.T) {
	keyPEM, key := testRSAKeyPEM(t)
	_, otherKey := testRSAKeyPEM(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	matching := testCertPEM(t, &key.PublicKey, key)
	foreign := testCertPEM(t, &otherKey.PublicKey, otherKey)

	tests := []struct {
		name    string
		cert    []byte
		key     []byte
		wantErr string
	}{
		{name: "certificate of the key", cert: matching, key: keyPEM},
		{name: "leaf first in a chain", cert: append(append([]byte{}, matching...), foreign...), key: keyPEM},
		{name: "certificate of another key", cert: foreign, key: keyPEM, wantErr: "does not match operator-held private key"},
		{name: "foreign leaf before the matching one", cert: append(append([]byte{}, foreign...), matching...), key: keyPEM, wantErr: "does not match operator-held private key"},
		{name: "non RSA certificate", cert: testCertPEM(t, &ecKey.PublicKey, ecKey), key: keyPEM, wantErr: "unexpected certificate public key type"},
		{name: "empty certificate", cert: nil, key: keyPEM, wantErr: "invalid certificate PEM"},
		{name: "PEM of another type", cert: keyPEM, key: keyPEM, wantErr: "invalid certificate PEM"},
		{name: "corrupt certificate body", cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), key: keyPEM, wantErr: "parse certificate"},
		{name: "empty key", cert: matching, key: nil, wantErr: "invalid private key PEM"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyCertificateMatchesKey(tt.cert, tt.key)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("VerifyCertificateMatchesKey() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("VerifyCertificateMatchesKey() = %v, want an error mentioning %q", err, tt.wantErr)
			}
		})
	}
}

func csrTestClient(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := certv1.AddToScheme(scheme); err != nil {
		t.Fatalf("certv1 scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
}

func csrWithCertificate(certPEM []byte) *certv1.CertificateSigningRequest {
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-csr", UID: "stored-uid"},
		Status:     certv1.CertificateSigningRequestStatus{Certificate: certPEM},
	}
}

// TestDiscardCSRUnlessCertificateMatchesKey guards the three outcomes: a
// matching certificate leaves the CSR alone, a foreign one deletes the CSR and
// fails the pass, and a failed delete is reported together with the mismatch
// instead of being mistaken for success.
func TestDiscardCSRUnlessCertificateMatchesKey(t *testing.T) {
	ctx := context.Background()
	keyPEM, key := testRSAKeyPEM(t)
	_, otherKey := testRSAKeyPEM(t)
	matching := testCertPEM(t, &key.PublicKey, key)
	foreign := testCertPEM(t, &otherKey.PublicKey, otherKey)
	exists := func(t *testing.T, cli client.Client) bool {
		t.Helper()
		err := cli.Get(ctx, client.ObjectKey{Name: "alice-csr"}, &certv1.CertificateSigningRequest{})
		if err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("get CSR: %v", err)
		}
		return err == nil
	}

	t.Run("matching certificate keeps the CSR", func(t *testing.T) {
		csr := csrWithCertificate(matching)
		cli := csrTestClient(t, interceptor.Funcs{}, csr)
		if err := DiscardCSRUnlessCertificateMatchesKey(ctx, cli, csr, keyPEM); err != nil {
			t.Fatalf("got %v, want nil", err)
		}
		if !exists(t, cli) {
			t.Error("CSR with a matching certificate was deleted")
		}
	})

	t.Run("foreign certificate deletes the CSR", func(t *testing.T) {
		csr := csrWithCertificate(foreign)
		cli := csrTestClient(t, interceptor.Funcs{}, csr)
		err := DiscardCSRUnlessCertificateMatchesKey(ctx, cli, csr, keyPEM)
		if err == nil || !strings.Contains(err.Error(), "does not match operator-held private key") {
			t.Fatalf("got %v, want the key mismatch", err)
		}
		if exists(t, cli) {
			t.Error("CSR carrying a foreign certificate was left in place, the next pass would read it again")
		}
	})

	t.Run("already deleted CSR still reports the mismatch", func(t *testing.T) {
		cli := csrTestClient(t, interceptor.Funcs{})
		err := DiscardCSRUnlessCertificateMatchesKey(ctx, cli, csrWithCertificate(foreign), keyPEM)
		if err == nil || !strings.Contains(err.Error(), "does not match operator-held private key") {
			t.Fatalf("got %v, want the key mismatch", err)
		}
	})

	t.Run("failed delete is surfaced with the mismatch", func(t *testing.T) {
		injected := errors.New("injected delete failure")
		csr := csrWithCertificate(foreign)
		cli := csrTestClient(t, interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error { return injected },
		}, csr)
		err := DiscardCSRUnlessCertificateMatchesKey(ctx, cli, csr, keyPEM)
		if !errors.Is(err, injected) || !strings.Contains(err.Error(), "does not match operator-held private key") {
			t.Fatalf("got %v, want the delete failure and the key mismatch", err)
		}
	})
}
