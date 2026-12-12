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

	certv1 "k8s.io/api/certificates/v1"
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
// caller must not write the certificate anywhere. The delete names the UID
// that was read, so a CSR recreated under the same name in the meantime is
// left alone.
func DiscardCSRUnlessCertificateMatchesKey(ctx context.Context, c client.Client, csr *certv1.CertificateSigningRequest, keyPEM []byte) error {
	mismatch := VerifyCertificateMatchesKey(csr.Status.Certificate, keyPEM)
	if mismatch == nil {
		return nil
	}
	var opts []client.DeleteOption
	if uid := csr.UID; uid != "" {
		opts = append(opts, client.Preconditions{UID: &uid})
	}
	if err := client.IgnoreNotFound(c.Delete(ctx, csr, opts...)); err != nil {
		return fmt.Errorf("issued certificate of CSR %s rejected (%v) and the CSR could not be deleted: %w", csr.Name, mismatch, err)
	}
	return fmt.Errorf("issued certificate of CSR %s rejected, deleted the CSR so the next pass requests a new one: %w", csr.Name, mismatch)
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
