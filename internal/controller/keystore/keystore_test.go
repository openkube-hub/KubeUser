/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package keystore

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

const (
	aliceUID types.UID = "11111111-aaaa-4aaa-8aaa-111111111111"
	bobUID   types.UID = "22222222-bbbb-4bbb-8bbb-222222222222"
	carolUID types.UID = "33333333-cccc-4ccc-8ccc-333333333333"
)

// testClock is a hand-driven clock for the unexported now field.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newClockedStore returns a Store whose age checks follow the returned clock.
func newClockedStore() (*Store, *testClock) {
	clock := &testClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := New()
	s.now = clock.now
	return s, clock
}

func mustAcquire(t *testing.T, s *Store, uid types.UID) (keyPEM []byte, fresh bool) {
	t.Helper()
	keyPEM, fresh, err := s.Acquire(uid)
	if err != nil {
		t.Fatalf("Acquire(%q): %v", uid, err)
	}
	return keyPEM, fresh
}

// TestAcquire_GeneratesOnceAndReturnsSameKey guards the property every
// multi-pass issuance and rotation depends on: the pass that creates the CSR
// and the pass that writes the kubeconfig see one key. If the second call
// generated again, the certificate would never match the held key and no
// credential could be issued. It also pins the key format the CSR and
// kubeconfig code parses (PKCS#1, 2048-bit RSA).
func TestAcquire_GeneratesOnceAndReturnsSameKey(t *testing.T) {
	s := New()

	first, fresh := mustAcquire(t, s, aliceUID)
	if !fresh {
		t.Error("first Acquire reported fresh=false, the caller would look for a CSR that was never created")
	}
	block, rest := pem.Decode(first)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatalf("Acquire returned %q, want one RSA PRIVATE KEY PEM block", first)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("trailing data after the key block: %q", rest)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("key is not PKCS#1: %v", err)
	}
	if got := key.N.BitLen(); got != 2048 {
		t.Errorf("key size = %d bits, want 2048", got)
	}
	if err := key.Validate(); err != nil {
		t.Errorf("generated key does not validate: %v", err)
	}

	second, fresh := mustAcquire(t, s, aliceUID)
	if fresh {
		t.Error("second Acquire reported fresh=true, the caller would discard the request of the first pass")
	}
	if !bytes.Equal(first, second) {
		t.Error("second Acquire returned another key, the passes of one issuance would not share a key")
	}
	if got := s.Len(); got != 1 {
		t.Errorf("Len = %d, want 1", got)
	}

	other, fresh := mustAcquire(t, s, bobUID)
	if !fresh || bytes.Equal(first, other) {
		t.Error("a second UID must get its own fresh key, two users would otherwise share a private key")
	}
}

// TestAcquire_EmptyUIDIsError guards against every User without a UID (an
// object that was never persisted, or a caller bug) collapsing onto one map
// slot and therefore onto one shared private key.
func TestAcquire_EmptyUIDIsError(t *testing.T) {
	s := New()
	keyPEM, fresh, err := s.Acquire("")
	if err == nil {
		t.Error("Acquire(\"\") returned no error")
	}
	if keyPEM != nil || fresh {
		t.Errorf("Acquire(\"\") = (%d bytes, fresh=%v), want no key", len(keyPEM), fresh)
	}
	if got := s.Len(); got != 0 {
		t.Errorf("Len = %d after a refused Acquire, want 0", got)
	}
}

// TestAcquire_ReturnsPrivateCopy guards the stored key against a caller that
// modifies the slice it was handed (for example by appending to it or wiping
// it after use). Without the copy the next pass would read a corrupted key and
// the issuance could never complete, or two callers would race on one buffer.
func TestAcquire_ReturnsPrivateCopy(t *testing.T) {
	s := New()

	first, _ := mustAcquire(t, s, aliceUID)
	want := bytes.Clone(first)
	for i := range first {
		first[i] = 'X'
	}

	second, fresh := mustAcquire(t, s, aliceUID)
	if fresh {
		t.Fatal("second Acquire reported fresh=true")
	}
	if !bytes.Equal(second, want) {
		t.Error("mutating the slice of the generating Acquire changed the stored key")
	}
	for i := range second {
		second[i] = 'Y'
	}

	third, _ := mustAcquire(t, s, aliceUID)
	if !bytes.Equal(third, want) {
		t.Error("mutating the slice of a later Acquire changed the stored key")
	}
}

// TestStoresDoNotShareKeys guards the two-store layout (one for issuance, one
// for rotation) and the restart model: a second Store must generate its own
// key for the same UID, and forgetting in one must not drop the other's key.
// With shared state, finishing an issuance would discard the key of a rotation
// in progress.
func TestStoresDoNotShareKeys(t *testing.T) {
	issuance, rotation := New(), New()

	issuanceKey, fresh := mustAcquire(t, issuance, aliceUID)
	if !fresh {
		t.Fatal("first Acquire on the issuance store reported fresh=false")
	}
	rotationKey, fresh := mustAcquire(t, rotation, aliceUID)
	if !fresh {
		t.Error("a second Store returned fresh=false for a UID only the first one holds")
	}
	if bytes.Equal(issuanceKey, rotationKey) {
		t.Error("two Stores returned the same key for one UID")
	}

	issuance.Forget(aliceUID)
	if got := rotation.Len(); got != 1 {
		t.Errorf("rotation store Len = %d after Forget on the issuance store, want 1", got)
	}
	again, fresh := mustAcquire(t, rotation, aliceUID)
	if fresh || !bytes.Equal(again, rotationKey) {
		t.Error("Forget on one Store dropped or replaced the key held by the other")
	}
}

// TestForget guards the end of a flow: once the kubeconfig is written (or the
// User is deleted) the key must leave memory, and the next issuance for that
// UID must start with a new key instead of reusing the one already handed out.
func TestForget(t *testing.T) {
	s := New()
	aliceKey, _ := mustAcquire(t, s, aliceUID)
	bobKey, _ := mustAcquire(t, s, bobUID)

	s.Forget(aliceUID)
	if got := s.Len(); got != 1 {
		t.Fatalf("Len = %d after Forget, want 1", got)
	}
	stillBob, fresh := mustAcquire(t, s, bobUID)
	if fresh || !bytes.Equal(stillBob, bobKey) {
		t.Error("Forget of one UID dropped or replaced the key of another")
	}

	renewed, fresh := mustAcquire(t, s, aliceUID)
	if !fresh {
		t.Error("Acquire after Forget reported fresh=false")
	}
	if bytes.Equal(renewed, aliceKey) {
		t.Error("Acquire after Forget returned the forgotten key")
	}

	// Forgetting what is not held must be a no-op: the steady-state pass
	// calls Forget on every reconcile.
	s.Forget(carolUID)
	s.Forget("")
	if got := s.Len(); got != 2 {
		t.Errorf("Len = %d after forgetting unknown UIDs, want 2", got)
	}
}

// TestAcquire_ExpiredEntryIsReplaced guards MaxKeyAge: a key whose request the
// signer never answered must not be pinned in memory forever, and the caller
// must learn through fresh=true that the old request is void. It also pins
// that a key inside the window is kept, so a slow signer does not make every
// pass start over.
func TestAcquire_ExpiredEntryIsReplaced(t *testing.T) {
	s, clock := newClockedStore()
	original, _ := mustAcquire(t, s, aliceUID)

	clock.advance(MaxKeyAge)
	kept, fresh := mustAcquire(t, s, aliceUID)
	if fresh || !bytes.Equal(kept, original) {
		t.Fatal("a key exactly MaxKeyAge old was replaced, want it kept until it is older")
	}

	clock.advance(time.Second)
	replaced, fresh := mustAcquire(t, s, aliceUID)
	if !fresh {
		t.Error("Acquire past MaxKeyAge reported fresh=false, the caller would keep waiting on the abandoned request")
	}
	if bytes.Equal(replaced, original) {
		t.Error("Acquire past MaxKeyAge returned the expired key")
	}
	if got := s.Len(); got != 1 {
		t.Errorf("Len = %d, want 1", got)
	}

	// The replacement has its own age: it is not expired just because the
	// entry it replaced was.
	clock.advance(MaxKeyAge)
	again, fresh := mustAcquire(t, s, aliceUID)
	if fresh || !bytes.Equal(again, replaced) {
		t.Error("the replacement key did not get a creation time of its own")
	}
}

// TestAcquire_SweepsExpired guards against a slow leak: keys of Users whose
// flow was interrupted and never resumed (so nobody calls Forget for them)
// must be dropped when any other User acquires, otherwise the store grows for
// the lifetime of the process.
func TestAcquire_SweepsExpired(t *testing.T) {
	s, clock := newClockedStore()
	mustAcquire(t, s, aliceUID)
	clock.advance(MaxKeyAge / 2)
	bobKey, _ := mustAcquire(t, s, bobUID)

	// alice is now past MaxKeyAge, bob is not.
	clock.advance(MaxKeyAge/2 + time.Minute)
	if _, fresh := mustAcquire(t, s, carolUID); !fresh {
		t.Fatal("Acquire for a new UID reported fresh=false")
	}
	if got := s.Len(); got != 2 {
		t.Errorf("Len = %d, want 2 (expired alice swept, bob and carol held)", got)
	}
	stillBob, fresh := mustAcquire(t, s, bobUID)
	if fresh || !bytes.Equal(stillBob, bobKey) {
		t.Error("the sweep dropped a key that was still inside MaxKeyAge")
	}

	// An Acquire that finds its own key still sweeps the others.
	clock.advance(MaxKeyAge/2 + time.Minute)
	if _, fresh := mustAcquire(t, s, carolUID); fresh {
		t.Fatal("carol's key expired too early")
	}
	if got := s.Len(); got != 1 {
		t.Errorf("Len = %d, want 1 (expired bob swept by a non-generating Acquire)", got)
	}
}

// TestAcquire_ConcurrentCallersShareOneKey guards the re-check under the lock
// in Acquire: generation runs outside the lock, so two reconciles of one User
// can both generate. All of them must leave with the same key and exactly one
// with fresh=true, otherwise one caller would build a CSR for a key the store
// does not hold. Run with -race.
func TestAcquire_ConcurrentCallersShareOneKey(t *testing.T) {
	const callers = 8
	s := New()

	keys := make([][]byte, callers)
	freshFlags := make([]bool, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			keys[i], freshFlags[i], errs[i] = s.Acquire(aliceUID)
		}()
	}
	close(start)
	wg.Wait()

	freshCount := 0
	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if freshFlags[i] {
			freshCount++
		}
		if !bytes.Equal(keys[i], keys[0]) {
			t.Errorf("caller %d got another key than caller 0", i)
		}
	}
	if freshCount != 1 {
		t.Errorf("%d callers saw fresh=true, want exactly 1", freshCount)
	}
	if got := s.Len(); got != 1 {
		t.Errorf("Len = %d, want 1", got)
	}
	held, fresh := mustAcquire(t, s, aliceUID)
	if fresh || !bytes.Equal(held, keys[0]) {
		t.Error("the store holds another key than the one the concurrent callers received")
	}
}

// TestConcurrentAcquireForgetLen guards the locking of every method: the
// reconciler runs Users in parallel and the deletion path calls Forget while
// another worker may be in Acquire. A missing lock shows up here as a data
// race under -race or as a concurrent map write panic.
func TestConcurrentAcquireForgetLen(t *testing.T) {
	s, clock := newClockedStore()
	uids := []types.UID{aliceUID, bobUID, carolUID}

	var wg sync.WaitGroup
	for worker := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 4 {
				uid := uids[(worker+round)%len(uids)]
				keyPEM, _, err := s.Acquire(uid)
				if err != nil {
					t.Errorf("Acquire(%q): %v", uid, err)
					return
				}
				if block, _ := pem.Decode(keyPEM); block == nil {
					t.Errorf("Acquire(%q) returned no PEM block", uid)
				}
				// Writing to the returned copy must not race with readers.
				keyPEM[0] = 0
				if worker%2 == 0 {
					s.Forget(uid)
				}
				if worker == 5 {
					clock.advance(MaxKeyAge / 3)
				}
				if n := s.Len(); n < 0 || n > len(uids) {
					t.Errorf("Len = %d, want between 0 and %d", n, len(uids))
				}
			}
		}()
	}
	wg.Wait()
}

// TestStoreHasNoKeyInjectionAPI guards the security invariant of issue #146:
// the only way a key enters a Store is rsa.GenerateKey inside Acquire. If
// someone adds an exported method (a setter, an import, a restore) or an
// exported field, key bytes from outside the process could reach a kubeconfig
// again and the trust decision this package removed would be back. Extending
// the API must be a deliberate act that also changes this test.
func TestStoreHasNoKeyInjectionAPI(t *testing.T) {
	storeType := reflect.TypeOf(&Store{})

	var got []string
	for i := range storeType.NumMethod() {
		got = append(got, storeType.Method(i).Name)
	}
	sort.Strings(got)
	if want := []string{"Acquire", "Forget", "Len"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("exported methods of *Store = %v, want exactly %v", got, want)
	}

	uidType := reflect.TypeOf(types.UID(""))
	for _, name := range []string{"Acquire", "Forget"} {
		method, _ := storeType.MethodByName(name)
		// In(0) is the receiver.
		if method.Type.NumIn() != 2 || method.Type.In(1) != uidType || method.Type.IsVariadic() {
			t.Errorf("%s has signature %v, want a single types.UID parameter and no way to pass key bytes", name, method.Type)
		}
	}
	if lenMethod, _ := storeType.MethodByName("Len"); lenMethod.Type.NumIn() != 1 {
		t.Errorf("Len has signature %v, want no parameters", lenMethod.Type)
	}
	if got := reflect.TypeOf(New).NumIn(); got != 0 {
		t.Errorf("New takes %d parameters, want 0: a constructor must not accept initial keys", got)
	}

	structType := storeType.Elem()
	for i := range structType.NumField() {
		if field := structType.Field(i); field.IsExported() {
			t.Errorf("Store has exported field %s, the entries could be written from outside the package", field.Name)
		}
	}
}

// TestPackageExportsNothingThatAcceptsKeys extends the guard above to the
// whole package: reflection only sees the methods of Store, so an exported
// package-level function such as a Restore or a NewWithKeys would pass it.
// The exported surface is read from the source and must be exactly the known
// set; adding to it is a deliberate act that also changes this test.
func TestPackageExportsNothingThatAcceptsKeys(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "keystore.go", nil, 0)
	if err != nil {
		t.Fatalf("parse keystore.go: %v", err)
	}
	var got []string
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() {
				got = append(got, "func "+d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				got = append(got, exportedSpecNames(spec)...)
			}
		}
	}
	sort.Strings(got)
	want := []string{"func New", "type Store", "value MaxKeyAge"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exported package-level identifiers = %v, want exactly %v", got, want)
	}
}

func exportedSpecNames(spec ast.Spec) []string {
	var names []string
	switch s := spec.(type) {
	case *ast.TypeSpec:
		if s.Name.IsExported() {
			names = append(names, "type "+s.Name.Name)
		}
	case *ast.ValueSpec:
		for _, name := range s.Names {
			if name.IsExported() {
				names = append(names, "value "+name.Name)
			}
		}
	}
	return names
}

// TestMaxKeyAgeMatchesTheDocumentedLimit pins the value the CHANGELOG and
// docs/certificate-management.md state to operators (24 hours). Change the
// documents together with the constant.
func TestMaxKeyAgeMatchesTheDocumentedLimit(t *testing.T) {
	if MaxKeyAge != 24*time.Hour {
		t.Fatalf("MaxKeyAge = %v, the documentation says 24h", MaxKeyAge)
	}
}
