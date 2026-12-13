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
	"reflect"
	"strings"
	"testing"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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

// csrCalls records the order of the writes DeleteCSRExact sends and the UID
// precondition of its Delete, which the fake client does not enforce.
type csrCalls struct {
	calls     []string
	deleteUID *types.UID

	failPatch  error
	failDelete error
}

func (r *csrCalls) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		Patch: func(ctx context.Context, cli client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			r.calls = append(r.calls, "patch")
			if r.failPatch != nil {
				return r.failPatch
			}
			return cli.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			r.calls = append(r.calls, "delete")
			applied := client.DeleteOptions{}
			applied.ApplyOptions(opts)
			if applied.Preconditions != nil {
				r.deleteUID = applied.Preconditions.UID
			}
			if r.failDelete != nil {
				return r.failDelete
			}
			return cli.Delete(ctx, obj, opts...)
		},
	}
}

// plantedCSR is a CSR at the operator's deterministic name as another
// principal would leave it.
func plantedCSR(finalizers ...string) *certv1.CertificateSigningRequest {
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-csr", UID: "stored-uid", Finalizers: finalizers},
	}
}

// readCSR returns the stored alice-csr, or nil when it is gone.
func readCSR(t *testing.T, cli client.Client) *certv1.CertificateSigningRequest {
	t.Helper()
	var csr certv1.CertificateSigningRequest
	err := cli.Get(context.Background(), client.ObjectKey{Name: "alice-csr"}, &csr)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get CSR: %v", err)
	}
	return &csr
}

// TestDeleteCSRExact_FreesTheName guards the replacement of a CSR that does
// not belong to the held key. The name must become free in this pass: a plain
// Delete of a CSR pinned by a finalizer only marks it terminating, the
// operator's Create then fails with AlreadyExists forever and whoever planted
// the request decides how long issuance is blocked. The delete must also name
// the UID that was read, so that a request created in the meantime is not
// removed unseen.
func TestDeleteCSRExact_FreesTheName(t *testing.T) {
	ctx := context.Background()

	t.Run("plain delete", func(t *testing.T) {
		rec := &csrCalls{}
		cli := csrTestClient(t, rec.funcs(), plantedCSR())
		if err := DeleteCSRExact(ctx, cli, readCSR(t, cli)); err != nil {
			t.Fatalf("DeleteCSRExact: %v", err)
		}
		if readCSR(t, cli) != nil {
			t.Error("the CSR still exists")
		}
		if want := []string{"delete"}; !reflect.DeepEqual(rec.calls, want) {
			t.Errorf("calls = %v, want %v (no patch for a CSR without finalizers)", rec.calls, want)
		}
		if rec.deleteUID == nil || *rec.deleteUID != "stored-uid" {
			t.Errorf("Delete carried UID precondition %v, want stored-uid", rec.deleteUID)
		}
	})

	t.Run("strips finalizers then deletes", func(t *testing.T) {
		rec := &csrCalls{}
		cli := csrTestClient(t, rec.funcs(), plantedCSR("example.com/hold", "example.com/second"))
		if err := DeleteCSRExact(ctx, cli, readCSR(t, cli)); err != nil {
			t.Fatalf("DeleteCSRExact: %v", err)
		}
		if left := readCSR(t, cli); left != nil {
			t.Errorf("the CSR still holds the name (finalizers %v, deletionTimestamp %v)", left.Finalizers, left.DeletionTimestamp)
		}
		if want := []string{"patch", "delete"}; !reflect.DeepEqual(rec.calls, want) {
			t.Errorf("calls = %v, want %v", rec.calls, want)
		}
		if rec.deleteUID == nil || *rec.deleteUID != "stored-uid" {
			t.Errorf("Delete carried UID precondition %v, want stored-uid", rec.deleteUID)
		}
	})

	t.Run("no UID observed sends no UID precondition", func(t *testing.T) {
		rec := &csrCalls{}
		noUID := plantedCSR()
		noUID.UID = ""
		cli := csrTestClient(t, rec.funcs(), noUID)
		if err := DeleteCSRExact(ctx, cli, readCSR(t, cli)); err != nil {
			t.Fatalf("DeleteCSRExact: %v", err)
		}
		if rec.deleteUID != nil {
			t.Errorf("UID precondition = %q, want none: an empty UID never matches", *rec.deleteUID)
		}
		if readCSR(t, cli) != nil {
			t.Error("the CSR still exists")
		}
	})
}

// TestDeleteCSRExact_GoneOrReplacedCountsAsDone guards the benign races. A CSR
// that vanished, or that was replaced by another object (the UID precondition
// answers Conflict), is no longer the object the caller wanted removed. If
// these were errors, the pass would fail although the next step (Create)
// reports the real state, and an attacker who keeps replacing the request
// could hide behind an error that names the wrong cause.
func TestDeleteCSRExact_GoneOrReplacedCountsAsDone(t *testing.T) {
	ctx := context.Background()
	gone := apierrors.NewNotFound(certv1.Resource("certificatesigningrequests"), "alice-csr")
	replaced := apierrors.NewConflict(certv1.Resource("certificatesigningrequests"), "alice-csr",
		errors.New("the UID in the precondition does not match the UID in record"))

	tests := []struct {
		name       string
		rec        *csrCalls
		finalizers []string
		stored     bool
		wantCalls  []string
		wantLeft   bool
	}{
		{name: "never existed", rec: &csrCalls{}, wantCalls: []string{"delete"}},
		{name: "NotFound on delete", rec: &csrCalls{failDelete: gone}, stored: true, wantCalls: []string{"delete"}, wantLeft: true},
		{name: "UID conflict on delete", rec: &csrCalls{failDelete: replaced}, stored: true, wantCalls: []string{"delete"}, wantLeft: true},
		{
			name: "gone before the finalizer patch", rec: &csrCalls{},
			finalizers: []string{"example.com/hold"}, wantCalls: []string{"patch"},
		},
		{
			name: "UID conflict after the finalizer patch", rec: &csrCalls{failDelete: replaced},
			finalizers: []string{"example.com/hold"}, stored: true, wantCalls: []string{"patch", "delete"}, wantLeft: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs []client.Object
			if tt.stored {
				objs = append(objs, plantedCSR(tt.finalizers...))
			}
			cli := csrTestClient(t, tt.rec.funcs(), objs...)
			// What the caller read a moment ago, for the cases where it is
			// gone by now.
			target := plantedCSR(tt.finalizers...)
			target.ResourceVersion = "5"
			if tt.stored {
				target = readCSR(t, cli)
			}

			if err := DeleteCSRExact(ctx, cli, target); err != nil {
				t.Errorf("got %v, want nil", err)
			}
			if !reflect.DeepEqual(tt.rec.calls, tt.wantCalls) {
				t.Errorf("calls = %v, want %v", tt.rec.calls, tt.wantCalls)
			}
			if left := readCSR(t, cli) != nil; left != tt.wantLeft {
				t.Errorf("CSR present = %v, want %v", left, tt.wantLeft)
			}
		})
	}
}

// TestDeleteCSRExact_PatchFailureIsReturnedAndNothingIsDeleted guards the
// ordering. If the finalizers cannot be removed, a Delete would only mark the
// CSR terminating: the name stays taken, and the caller, told that the CSR is
// gone, would go on to a Create that cannot succeed. The failure has to reach
// the caller and the object has to stay as it was. The stale case also pins
// the optimistic lock of the patch: finalizers of a CSR that changed after it
// was read are not removed on an old observation.
func TestDeleteCSRExact_PatchFailureIsReturnedAndNothingIsDeleted(t *testing.T) {
	ctx := context.Background()
	injected := errors.New("injected patch failure")

	t.Run("patch error", func(t *testing.T) {
		rec := &csrCalls{failPatch: injected}
		cli := csrTestClient(t, rec.funcs(), plantedCSR("example.com/hold"))
		err := DeleteCSRExact(ctx, cli, readCSR(t, cli))
		if !errors.Is(err, injected) {
			t.Fatalf("got %v, want the patch failure", err)
		}
		assertCSRUntouched(t, cli, rec)
	})

	t.Run("CSR changed after the read", func(t *testing.T) {
		rec := &csrCalls{}
		cli := csrTestClient(t, rec.funcs(), plantedCSR("example.com/hold"))
		stale := readCSR(t, cli)
		current := readCSR(t, cli)
		current.Labels = map[string]string{"changed": "after-the-read"}
		if err := cli.Update(ctx, current); err != nil {
			t.Fatalf("concurrent change: %v", err)
		}

		err := DeleteCSRExact(ctx, cli, stale)
		if !apierrors.IsConflict(err) {
			t.Fatalf("got %v, want the resourceVersion conflict of the finalizer patch", err)
		}
		assertCSRUntouched(t, cli, rec)
	})
}

func assertCSRUntouched(t *testing.T, cli client.Client, rec *csrCalls) {
	t.Helper()
	if want := []string{"patch"}; !reflect.DeepEqual(rec.calls, want) {
		t.Errorf("calls = %v, want %v: no Delete after a failed finalizer patch", rec.calls, want)
	}
	left := readCSR(t, cli)
	if left == nil {
		t.Fatal("the CSR was deleted although the finalizer patch failed")
	}
	if !left.DeletionTimestamp.IsZero() {
		t.Error("the CSR was marked terminating although the finalizer patch failed")
	}
	if want := []string{"example.com/hold"}; !reflect.DeepEqual(left.Finalizers, want) {
		t.Errorf("finalizers = %v, want %v", left.Finalizers, want)
	}
}

// TestDeleteCSRExact_OtherDeleteErrorsAreReturned guards against a caller
// that believes the name is free when the delete was refused (RBAC, API
// outage). It would create its request on top of a foreign one and report
// AlreadyExists instead of the real cause.
func TestDeleteCSRExact_OtherDeleteErrorsAreReturned(t *testing.T) {
	ctx := context.Background()
	forbidden := apierrors.NewForbidden(certv1.Resource("certificatesigningrequests"), "alice-csr", errors.New("no delete permission"))

	for _, failure := range []error{errors.New("injected delete failure"), forbidden} {
		rec := &csrCalls{failDelete: failure}
		cli := csrTestClient(t, rec.funcs(), plantedCSR())
		if err := DeleteCSRExact(ctx, cli, readCSR(t, cli)); !errors.Is(err, failure) {
			t.Errorf("got %v, want %v", err, failure)
		}
		if readCSR(t, cli) == nil {
			t.Errorf("the CSR is gone although the delete failed with %v", failure)
		}
	}
}
