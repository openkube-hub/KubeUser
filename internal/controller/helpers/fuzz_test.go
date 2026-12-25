/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
)

// Native Go fuzz targets for the input-handling code in this package. The
// seed corpora below run as ordinary tests under `go test`; to fuzz one:
//
//	go test -run='^$' -fuzz='^FuzzValidateEmail$' -fuzztime=60s ./internal/controller/helpers

// isDNS1123Label is an independent restatement of the DNS-1123 label rule
// (^[a-z0-9]([-a-z0-9]*[a-z0-9])?$, at most 63 characters), so the fuzz
// properties do not just re-run the validator under test.
func isDNS1123Label(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && (c != '-' || i == 0 || i == len(s)-1) {
			return false
		}
	}
	return true
}

var dnsLabelSeeds = []string{
	"",
	"default",
	"cluster",
	"team-a",
	"a",
	"0",
	"prod-eu-1",
	strings.Repeat("a", 63),
	strings.Repeat("a", 64),
	"-leading",
	"trailing-",
	"Upper",
	"under_score",
	"dot.ted",
	"colon:name",
	"space name",
	"ünïcödé",
	"a\x00b",
	"a\nb",
}

// FuzzValidateKubeconfigClusterName: anything accepted is a DNS-1123 label,
// and the empty string is always rejected.
func FuzzValidateKubeconfigClusterName(f *testing.F) {
	for _, s := range dnsLabelSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		err := ValidateKubeconfigClusterName(name)
		if err == nil && !isDNS1123Label(name) {
			t.Fatalf("ValidateKubeconfigClusterName(%q) accepted a name that is not a DNS-1123 label", name)
		}
		if err != nil && isDNS1123Label(name) {
			t.Fatalf("ValidateKubeconfigClusterName(%q) rejected a valid DNS-1123 label: %v", name, err)
		}
		if (err == nil) != (ValidateKubeconfigClusterName(name) == nil) {
			t.Fatalf("ValidateKubeconfigClusterName(%q) is not deterministic", name)
		}
	})
}

// FuzzValidateDefaultNamespace: the empty string (meaning "default") and
// DNS-1123 labels are accepted, everything else is rejected.
func FuzzValidateDefaultNamespace(f *testing.F) {
	for _, s := range dnsLabelSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ns string) {
		err := ValidateDefaultNamespace(ns)
		want := ns == "" || isDNS1123Label(ns)
		if (err == nil) != want {
			t.Fatalf("ValidateDefaultNamespace(%q) = %v, want accepted=%v", ns, err, want)
		}
		if (err == nil) != (ValidateDefaultNamespace(ns) == nil) {
			t.Fatalf("ValidateDefaultNamespace(%q) is not deterministic", ns)
		}
	})
}

// FuzzValidateEmail: anything accepted is a single plain ASCII address within
// the RFC 5321 length limits, and the error never echoes the address.
func FuzzValidateEmail(f *testing.F) {
	for _, s := range []string{
		"user@example.com",
		"first.last+tag@sub.example.co",
		"a_b-c@x.io",
		"x@y.z1",
		strings.Repeat("l", 64) + "@example.com",
		strings.Repeat("l", 65) + "@example.com",
		"user@" + strings.Repeat("d", 63) + ".com",
		"user@" + strings.Repeat("a.", 124) + "com",
		"",
		"@",
		"user@",
		"@example.com",
		"user@@example.com",
		"a@b@example.com",
		"user@example",
		".user@example.com",
		"user.@example.com",
		"us..er@example.com",
		"user@-example.com",
		"user@example.c",
		"user@example.com\n",
		"user name@example.com",
		"\"quoted\"@example.com",
		"usér@example.com",
		"user@exämple.com",
		"user@example.com\r\nBcc: victim@example.com",
		"user@[127.0.0.1]",
	} {
		f.Add(s)
	}
	invalid := "not an address"
	emailErr := ValidateEmail(&invalid)
	if emailErr == nil {
		f.Fatal("ValidateEmail accepted a string without @")
	}
	f.Fuzz(func(t *testing.T, email string) {
		err := ValidateEmail(&email)
		if (err == nil) != (ValidateEmail(&email) == nil) {
			t.Fatalf("ValidateEmail(%q) is not deterministic", email)
		}
		if err != nil {
			// The error must not depend on (and so cannot leak) the address.
			if err.Error() != emailErr.Error() {
				t.Fatalf("ValidateEmail(%q) error depends on the input: %v", email, err)
			}
			return
		}
		if len(email) > EmailMaxLength {
			t.Fatalf("ValidateEmail accepted a %d-char address, limit is %d", len(email), EmailMaxLength)
		}
		if strings.Count(email, "@") != 1 {
			t.Fatalf("ValidateEmail(%q) accepted an address without exactly one @", email)
		}
		local, domain, _ := strings.Cut(email, "@")
		if local == "" || len(local) > EmailLocalPartMaxLength {
			t.Fatalf("ValidateEmail(%q) accepted a local part of %d chars", email, len(local))
		}
		if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
			t.Fatalf("ValidateEmail(%q) accepted a domain that is not a dotted name", email)
		}
		for _, label := range strings.Split(domain, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				t.Fatalf("ValidateEmail(%q) accepted an invalid domain label %q", email, label)
			}
		}
		for i := 0; i < len(email); i++ {
			c := email[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("@._+-", c) >= 0
			if !ok {
				t.Fatalf("ValidateEmail(%q) accepted byte %q, which is not plain ASCII address text", email, c)
			}
		}
	})
}

// fuzzKeyPEMs returns two distinct RSA keys in PKCS#1 PEM form. 1024-bit keys
// keep seeding fast; the size is irrelevant to the parsing paths under test.
func fuzzKeyPEMs(f *testing.F) (heldPEM []byte, held *rsa.PrivateKey, otherPEM []byte, other *rsa.PrivateKey) {
	f.Helper()
	gen := func() ([]byte, *rsa.PrivateKey) {
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			f.Fatalf("generate RSA key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), k
	}
	heldPEM, held = gen()
	otherPEM, other = gen()
	return heldPEM, held, otherPEM, other
}

func fuzzCSRPEM(f *testing.F, signer any) []byte {
	f.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}}, signer)
	if err != nil {
		f.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func fuzzECKey(f *testing.F) *ecdsa.PrivateKey {
	f.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("generate EC key: %v", err)
	}
	return k
}

// FuzzVerifyCSRMatchesKey feeds arbitrary bytes as the CSR and key PEM. It
// must never panic, and it may only succeed when the CSR really is a request
// signed for the RSA key held in keyPEM (the anti-impersonation property).
func FuzzVerifyCSRMatchesKey(f *testing.F) {
	heldPEM, held, otherPEM, other := fuzzKeyPEMs(f)
	ownCSR := fuzzCSRPEM(f, held)
	foreignCSR := fuzzCSRPEM(f, other)
	ecCSR := fuzzCSRPEM(f, fuzzECKey(f))

	f.Add(ownCSR, heldPEM)
	f.Add(foreignCSR, heldPEM)
	f.Add(ownCSR, otherPEM)
	f.Add(ecCSR, heldPEM)
	f.Add(heldPEM, ownCSR)
	f.Add([]byte{}, []byte{})
	f.Add([]byte("-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----\n"), heldPEM)
	f.Add([]byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
		[]byte("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"))
	f.Add(ownCSR[:len(ownCSR)/2], heldPEM[:len(heldPEM)/2])

	f.Fuzz(func(t *testing.T, csrPEM, keyPEM []byte) {
		err := VerifyCSRMatchesKey(csrPEM, keyPEM)
		if (err == nil) != (VerifyCSRMatchesKey(csrPEM, keyPEM) == nil) {
			t.Fatal("VerifyCSRMatchesKey is not deterministic")
		}
		if err != nil {
			return
		}
		// Accepted: re-derive both public keys independently and compare.
		csrBlock, _ := pem.Decode(csrPEM)
		req, perr := x509.ParseCertificateRequest(csrBlock.Bytes)
		if perr != nil {
			t.Fatalf("accepted a CSR that does not parse: %v", perr)
		}
		keyBlock, _ := pem.Decode(keyPEM)
		key, perr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if perr != nil {
			t.Fatalf("accepted a key that does not parse: %v", perr)
		}
		pub, ok := req.PublicKey.(*rsa.PublicKey)
		if !ok || !pub.Equal(&key.PublicKey) {
			t.Fatal("accepted a CSR whose public key is not the held key's")
		}
	})
}

// FuzzVerifyCertificateMatchesKey feeds arbitrary bytes as the certificate
// and key PEM. It must never panic, and it may only succeed when the leaf
// certificate carries the public key of the RSA key held in keyPEM.
func FuzzVerifyCertificateMatchesKey(f *testing.F) {
	heldPEM, held, otherPEM, other := fuzzKeyPEMs(f)
	selfSigned := func(pub, signer any) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "alice"}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
		if err != nil {
			f.Fatalf("create certificate: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ownCert := selfSigned(&held.PublicKey, other)
	foreignCert := selfSigned(&other.PublicKey, other)
	ec := fuzzECKey(f)
	ecCert := selfSigned(&ec.PublicKey, ec)

	f.Add(ownCert, heldPEM)
	f.Add(foreignCert, heldPEM)
	f.Add(ownCert, otherPEM)
	f.Add(ecCert, heldPEM)
	f.Add(append(append([]byte{}, ownCert...), foreignCert...), heldPEM)
	f.Add(heldPEM, ownCert)
	f.Add([]byte{}, []byte{})
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), heldPEM)
	f.Add(ownCert[:len(ownCert)/2], heldPEM[:len(heldPEM)/2])

	f.Fuzz(func(t *testing.T, certPEM, keyPEM []byte) {
		err := VerifyCertificateMatchesKey(certPEM, keyPEM)
		if (err == nil) != (VerifyCertificateMatchesKey(certPEM, keyPEM) == nil) {
			t.Fatal("VerifyCertificateMatchesKey is not deterministic")
		}
		if err != nil {
			return
		}
		certBlock, _ := pem.Decode(certPEM)
		cert, perr := x509.ParseCertificate(certBlock.Bytes)
		if perr != nil {
			t.Fatalf("accepted a certificate that does not parse: %v", perr)
		}
		keyBlock, _ := pem.Decode(keyPEM)
		key, perr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if perr != nil {
			t.Fatalf("accepted a key that does not parse: %v", perr)
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || !pub.Equal(&key.PublicKey) {
			t.Fatal("accepted a certificate whose public key is not the held key's")
		}
	})
}
