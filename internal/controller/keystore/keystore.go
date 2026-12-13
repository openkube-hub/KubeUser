/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

// Package keystore holds the private keys of credentials that are being
// issued or rotated, in the memory of the controller process and nowhere else.
//
// Security invariant: the private key written into <user>-kubeconfig is always
// a value returned by Store.Acquire, and Acquire only returns bytes produced
// by rsa.GenerateKey in this process. The Store has no method that accepts
// key bytes, and no object read from the API server is ever a source of key
// material. A principal who can create objects in the operator namespace
// therefore has nothing through which to supply a key (issue #146).
//
// The price is that an in-flight key does not survive the process: after a
// restart or a leader change an unfinished issuance or rotation starts over
// with a new key. The previous kubeconfig, if any, stays valid until the new
// one is written.
package keystore

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// MaxKeyAge bounds how long an in-flight key is kept, measured from the
// moment it was generated (using it does not extend it). A request the signer
// has not answered within this time is abandoned and the next attempt starts
// with a new key. An expired key is never returned; it is removed from memory
// by the next Acquire on the Store.
const MaxKeyAge = 24 * time.Hour

const rsaKeyBits = 2048

type entry struct {
	keyPEM    []byte
	createdAt time.Time
}

// Store maps a User UID to the key of its in-flight request. It is safe for
// concurrent use. The zero value is not usable; call New.
type Store struct {
	mu      sync.Mutex
	entries map[types.UID]entry
	now     func() time.Time
}

// New returns an empty Store.
func New() *Store {
	return &Store{entries: make(map[types.UID]entry), now: time.Now}
}

// Acquire returns the key held for uid. When none is held (or the held one is
// older than MaxKeyAge) it generates a 2048-bit RSA key, PKCS#1 PEM encoded,
// keeps it and reports fresh=true. The returned slice is the caller's own
// copy.
func (s *Store) Acquire(uid types.UID) (keyPEM []byte, fresh bool, err error) {
	if uid == "" {
		return nil, false, errors.New("keystore: refusing to hold a key for an empty UID")
	}
	if held, ok := s.lookup(uid); ok {
		return held, false, nil
	}

	// Generate outside the lock: it takes tens of milliseconds and other
	// Users must not wait for it.
	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, false, fmt.Errorf("keystore: generate RSA key: %w", err)
	}
	generated := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	s.mu.Lock()
	defer s.mu.Unlock()
	// Another caller may have stored a key for this UID in the meantime.
	// Keep theirs so that every caller sees one key per UID.
	if held, ok := s.entries[uid]; ok {
		return bytes.Clone(held.keyPEM), false, nil
	}
	s.entries[uid] = entry{keyPEM: generated, createdAt: s.now()}
	return bytes.Clone(generated), true, nil
}

// lookup drops expired entries and returns a copy of the key held for uid.
func (s *Store) lookup(uid types.UID) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().Add(-MaxKeyAge)
	for id, e := range s.entries {
		if e.createdAt.Before(cutoff) {
			delete(s.entries, id)
		}
	}
	held, ok := s.entries[uid]
	if !ok {
		return nil, false
	}
	return bytes.Clone(held.keyPEM), true
}

// Forget drops the key held for uid, if any.
func (s *Store) Forget(uid types.UID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, uid)
}

// Len reports how many keys are held.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
