/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// VerifyCSRMatchesKey confirms that csrPEM was generated from keyPEM by
// comparing the RSA public keys. This is the anti-impersonation check: any
// pre-existing CSR under the operator's deterministic name whose public key
// does not match the operator's stored private key must be discarded before
// approval — otherwise an attacker with `create` on CSRs could pre-plant a
// request under our name and receive a signed cert bound to their own key.
func VerifyCSRMatchesKey(csrPEM, keyPEM []byte) error {
	csrBlock, _ := pem.Decode(csrPEM)
	if csrBlock == nil || csrBlock.Type != "CERTIFICATE REQUEST" {
		return errors.New("invalid CSR PEM")
	}
	csrReq, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CSR: %w", err)
	}
	csrPub, ok := csrReq.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("unexpected CSR public key type %T (want *rsa.PublicKey)", csrReq.PublicKey)
	}

	key, err := parseRSAPrivateKeyPEM(keyPEM)
	if err != nil {
		return err
	}
	if !csrPub.Equal(&key.PublicKey) {
		return errors.New("CSR public key does not match operator-held private key")
	}
	return nil
}

// VerifyCertificateMatchesKey returns nil iff the leaf certificate in certPEM
// (the first PEM block, as the CSR API returns it) carries the public key of
// the RSA private key in keyPEM. It is the last check before a certificate and
// a key are written into one kubeconfig: a CSR object read under the
// operator's deterministic name can be a leftover of an earlier attempt, signed
// for a key the operator no longer holds, and a kubeconfig built from that
// pair cannot authenticate while the User reports Active.
func VerifyCertificateMatchesKey(certPEM, keyPEM []byte) error {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	certPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("unexpected certificate public key type %T (want *rsa.PublicKey)", cert.PublicKey)
	}

	key, err := parseRSAPrivateKeyPEM(keyPEM)
	if err != nil {
		return err
	}
	if !certPub.Equal(&key.PublicKey) {
		return errors.New("certificate public key does not match operator-held private key")
	}
	return nil
}

// DiscardCSRUnlessCertificateMatchesKey checks the certificate issued for csr
// against the held private key. On a mismatch the CSR is deleted, so the next
// pass creates a fresh request for the held key, and an error is returned; the
// caller must not write the certificate anywhere.
func DiscardCSRUnlessCertificateMatchesKey(ctx context.Context, c client.Client, csr *certv1.CertificateSigningRequest, keyPEM []byte) error {
	mismatch := VerifyCertificateMatchesKey(csr.Status.Certificate, keyPEM)
	if mismatch == nil {
		return nil
	}
	if err := DeleteCSRExact(ctx, c, csr); err != nil {
		return fmt.Errorf("issued certificate of CSR %s rejected (%v) and the CSR could not be deleted: %w", csr.Name, mismatch, err)
	}
	return fmt.Errorf("issued certificate of CSR %s rejected, deleted the CSR so the next pass requests a new one: %w", csr.Name, mismatch)
}

// DeleteCSRExact removes the CSR that was read so that the operator can create
// its own request under the same deterministic name. Finalizers are stripped
// first: the name has to become free, and a request pinned by a finalizer
// would otherwise hold it for as long as its creator likes. The delete names
// the UID that was read. An object that is already gone, or that the delete
// finds replaced by another one, counts as removed; the caller's Create then
// reports the newcomer. A failed finalizer patch (including a conflict with a
// concurrent change) is returned, nothing is deleted, and the next pass reads
// the object again. The caller's object is not modified.
func DeleteCSRExact(ctx context.Context, c client.Client, csr *certv1.CertificateSigningRequest) error {
	if len(csr.Finalizers) > 0 {
		unpinned := csr.DeepCopy()
		unpinned.Finalizers = nil
		patch := client.MergeFromWithOptions(csr, client.MergeFromWithOptimisticLock{})
		if err := c.Patch(ctx, unpinned, patch); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("remove finalizers of CSR %s: %w", csr.Name, err)
		}
	}
	var opts []client.DeleteOption
	if uid := csr.UID; uid != "" {
		opts = append(opts, client.Preconditions{UID: &uid})
	}
	target := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: csr.Name}}
	err := c.Delete(ctx, target, opts...)
	if err == nil || apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

func parseRSAPrivateKeyPEM(keyPEM []byte) (*rsa.PrivateKey, error) {
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid private key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return key, nil
}

// RequestedTTL returns the certificate lifetime csr asked its signer for
// (spec.expirationSeconds), or 0 when it did not ask for one.
func RequestedTTL(csr *certv1.CertificateSigningRequest) time.Duration {
	if csr == nil || csr.Spec.ExpirationSeconds == nil {
		return 0
	}
	return time.Duration(*csr.Spec.ExpirationSeconds) * time.Second
}

// SetRequestedTTL records on a kubeconfig Secret the lifetime its
// certificate was requested with. A zero ttl records nothing.
func SetRequestedTTL(secret *corev1.Secret, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	secret.Annotations[authv1alpha1.RequestedTTLAnnotation] = ttl.String()
}

// GetRequestedTTL returns the lifetime recorded by SetRequestedTTL, or 0 when
// the Secret carries none (written by an older release) or it does not parse.
func GetRequestedTTL(secret *corev1.Secret) time.Duration {
	ttl, err := time.ParseDuration(secret.Annotations[authv1alpha1.RequestedTTLAnnotation])
	if err != nil || ttl <= 0 {
		return 0
	}
	return ttl
}
