/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
	"github.com/openkube-hub/KubeUser/internal/controller/renewal"
)

// TestSyncStatusFields_RenewsOnIssuedLifetime guards the renewal time of a
// certificate the signer capped below spec.auth.ttl. syncStatusFields runs on
// every reconcile and used to recompute nextRenewalAt from spec.auth.ttl:
// with the default 2160h and a 720h certificate, 33% of 2160h is 712.8h, so
// renewal was due about 7h after issuance and the credential was rotated
// every few hours. Renewal must follow the lifetime that was issued; the spec
// is the fallback only when there is no certificate to read.
func TestSyncStatusFields_RenewsOnIssuedLifetime(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	const specTTL = 2160 * time.Hour
	const issued = 720 * time.Hour
	notBefore := time.Now().Add(-time.Hour)
	notAfter := notBefore.Add(issued)

	tests := []struct {
		name       string
		kubeconfig bool
		wantBuffer time.Duration
	}{
		{name: "certificate capped by the signer", kubeconfig: true, wantBuffer: time.Duration(float64(issued) * renewal.DefaultRenewalPercentage)},
		{name: "no kubeconfig to read", wantBuffer: time.Duration(float64(specTTL) * renewal.DefaultRenewalPercentage)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{authv1alpha1.AddToScheme, corev1.AddToScheme} {
				if err := add(scheme); err != nil {
					t.Fatalf("scheme: %v", err)
				}
			}
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tt.kubeconfig {
				builder = builder.WithObjects(cappedKubeconfig(t, "alice", notBefore, notAfter))
			}
			r := &UserReconciler{Client: builder.Build(), RenewalCalculator: renewal.NewRenewalCalculator()}

			authType := "x509"
			autoRenew := true
			expiry := metav1.NewTime(notAfter)
			user := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec:       authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{Type: &authType, TTL: specTTL.String(), AutoRenew: &autoRenew}},
				Status:     authv1alpha1.UserStatus{ExpiryTime: &expiry},
			}

			r.syncStatusFields(context.Background(), user)

			if user.Status.NextRenewalAt == nil {
				t.Fatal("nextRenewalAt not set")
			}
			if got := notAfter.Sub(user.Status.NextRenewalAt.Time); got < tt.wantBuffer-time.Minute || got > tt.wantBuffer+time.Minute {
				t.Errorf("nextRenewalAt is %v before expiry, want ~%v: renewal must follow the lifetime the signer issued, not spec.auth.ttl", got, tt.wantBuffer)
			}
		})
	}
}

// cappedKubeconfig builds <name>-kubeconfig holding a self-signed client
// certificate valid from notBefore to notAfter.
func cappedKubeconfig(t *testing.T, name string, notBefore, notAfter time.Time) *corev1.Secret {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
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
		ObjectMeta: metav1.ObjectMeta{Name: name + "-kubeconfig", Namespace: "kubeuser"},
		Data:       map[string][]byte{"config": kubeconfig},
	}
}
