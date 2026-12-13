/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	aliceIssuanceSecret = "alice-issuance-temp"
	aliceRotationSecret = "alice-rotation-temp"
	// fixtureResourceVersion is what reservedSecret stores and therefore what
	// a read observes.
	fixtureResourceVersion = "7"
)

// secretCalls records what RemoveRetiredKeySecrets sends to the API server.
// The fake client does not enforce UID preconditions, so the options of every
// Delete are kept for inspection.
type secretCalls struct {
	gets    []string
	deletes map[string]client.DeleteOptions
	writes  []string

	failGet    map[string]error
	failDelete map[string]error
	// afterGet runs once after the first successful Get of the named Secret
	// and models a change between the read and the delete.
	afterGet map[string]func(cli client.WithWatch)
}

func (r *secretCalls) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		Get: func(ctx context.Context, cli client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			r.gets = append(r.gets, key.Name)
			if err := r.failGet[key.Name]; err != nil {
				return err
			}
			if err := cli.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if hook := r.afterGet[key.Name]; hook != nil {
				delete(r.afterGet, key.Name)
				hook(cli)
			}
			return nil
		},
		Delete: func(ctx context.Context, cli client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if r.deletes == nil {
				r.deletes = map[string]client.DeleteOptions{}
			}
			applied := client.DeleteOptions{}
			applied.ApplyOptions(opts)
			r.deletes[obj.GetName()] = applied
			if err := r.failDelete[obj.GetName()]; err != nil {
				return err
			}
			return cli.Delete(ctx, obj, opts...)
		},
		Update: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.UpdateOption) error {
			r.writes = append(r.writes, "update "+obj.GetName())
			return errors.New("unexpected Update")
		},
		Patch: func(_ context.Context, _ client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption) error {
			r.writes = append(r.writes, "patch "+obj.GetName())
			return errors.New("unexpected Patch")
		},
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			r.writes = append(r.writes, "create "+obj.GetName())
			return errors.New("unexpected Create")
		},
	}
}

func (r *secretCalls) deletedNames() []string {
	names := make([]string, 0, len(r.deletes))
	for name := range r.deletes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func secretTestClient(t *testing.T, rec *secretCalls, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1 scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithInterceptorFuncs(rec.funcs()).Build()
}

// reservedSecret is a bare Secret at a reserved name: no data, no labels, no
// owner reference.
func reservedSecret(name string, uid types.UID) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:            name,
		Namespace:       GetKubeUserNamespace(),
		UID:             uid,
		ResourceVersion: fixtureResourceVersion,
	}}
}

// storedSecret reads a Secret for verification; nil means it is gone. Clear
// an injected Get failure before calling it.
func storedSecret(t *testing.T, cli client.Client, name string) *corev1.Secret {
	t.Helper()
	var secret corev1.Secret
	err := cli.Get(context.Background(), types.NamespacedName{Name: name, Namespace: GetKubeUserNamespace()}, &secret)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("get secret %s: %v", name, err)
	}
	return &secret
}

// assertExactDelete checks that the Delete of name was bound to the object
// that was read: the resourceVersion of the fixture and wantUID.
func assertExactDelete(t *testing.T, rec *secretCalls, name string, wantUID types.UID) {
	t.Helper()
	opts, ok := rec.deletes[name]
	if !ok {
		t.Errorf("no Delete was sent for %s", name)
		return
	}
	pre := opts.Preconditions
	if pre == nil || pre.ResourceVersion == nil || *pre.ResourceVersion != fixtureResourceVersion {
		t.Errorf("Delete of %s carried preconditions %+v, want resourceVersion %q", name, pre, fixtureResourceVersion)
		return
	}
	if pre.UID == nil || *pre.UID != wantUID {
		t.Errorf("Delete of %s carried UID precondition %v, want %q", name, pre.UID, wantUID)
	}
}

// TestRemoveRetiredKeySecrets_DeletesBothNamesWithPreconditions guards the
// sweep of the two reserved names. Whatever sits there must go, and the delete
// must name the resourceVersion and UID that were read: an unconditional
// delete could remove an object created after the read, and a sweep that
// skipped one name would leave a leftover key of an older release (or a
// planted object) in the namespace forever.
func TestRemoveRetiredKeySecrets_DeletesBothNamesWithPreconditions(t *testing.T) {
	rec := &secretCalls{}
	bystander := reservedSecret("alice-kubeconfig", "uid-kubeconfig")
	otherUser := reservedSecret("bob-rotation-temp", "uid-bob")
	cli := secretTestClient(t, rec,
		reservedSecret(aliceIssuanceSecret, "uid-issuance"),
		reservedSecret(aliceRotationSecret, "uid-rotation"),
		bystander, otherUser)

	if err := RemoveRetiredKeySecrets(context.Background(), cli, "alice"); err != nil {
		t.Fatalf("RemoveRetiredKeySecrets: %v", err)
	}

	assertExactDelete(t, rec, aliceIssuanceSecret, "uid-issuance")
	assertExactDelete(t, rec, aliceRotationSecret, "uid-rotation")
	if got, want := rec.deletedNames(), []string{aliceIssuanceSecret, aliceRotationSecret}; !reflect.DeepEqual(got, want) {
		t.Errorf("Delete calls = %v, want exactly %v", got, want)
	}
	for _, name := range []string{aliceIssuanceSecret, aliceRotationSecret} {
		if storedSecret(t, cli, name) != nil {
			t.Errorf("%s still exists after the sweep", name)
		}
	}
	for _, name := range []string{"alice-kubeconfig", "bob-rotation-temp"} {
		if storedSecret(t, cli, name) == nil {
			t.Errorf("%s was deleted, the sweep must touch only the two reserved names of its User", name)
		}
	}
	if len(rec.writes) != 0 {
		t.Errorf("unexpected writes %v, the sweep only deletes", rec.writes)
	}
}

// TestRemoveRetiredKeySecrets_IgnoresContent guards the rule that nothing
// found at a reserved name is judged by what it carries. Before issue #146 a
// controller owner reference and a valid key made such a Secret a trusted key
// source; a sweep that spared "well-formed" objects, or that dereferenced
// Data, labels or owner references, would bring that decision back or crash
// on a bare object.
func TestRemoveRetiredKeySecrets_IgnoresContent(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	isController := true
	forgedOwner := []metav1.OwnerReference{{
		APIVersion: "auth.openkube.io/v1alpha1",
		Kind:       "User",
		Name:       "alice",
		UID:        "alice-uid",
		Controller: &isController,
	}}

	tests := []struct {
		name   string
		mutate func(s *corev1.Secret)
	}{
		{name: "nil data, no labels, no owner", mutate: func(*corev1.Secret) {}},
		{name: "empty data map", mutate: func(s *corev1.Secret) { s.Data = map[string][]byte{} }},
		{name: "forged controller reference with a valid key", mutate: func(s *corev1.Secret) {
			s.OwnerReferences = forgedOwner
			s.Labels = map[string]string{"auth.openkube.io/user": "alice"}
			s.Annotations = map[string]string{"auth.openkube.io/csr-name": "alice-csr"}
			s.Data = map[string][]byte{"key.pem": keyPEM}
		}},
		{name: "foreign owner and unrelated type", mutate: func(s *corev1.Secret) {
			s.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "cm-uid"}}
			s.Type = corev1.SecretTypeTLS
			s.Data = map[string][]byte{"tls.crt": []byte("x"), "tls.key": []byte("not a key")}
		}},
		{name: "immutable with several data keys and foreign labels", mutate: func(s *corev1.Secret) {
			immutable := true
			s.Immutable = &immutable
			s.Labels = map[string]string{"app.kubernetes.io/managed-by": "someone-else"}
			s.Data = map[string][]byte{"key.pem": []byte("a"), "other": []byte("b"), "config": []byte("c")}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuance := reservedSecret(aliceIssuanceSecret, "uid-issuance")
			rotation := reservedSecret(aliceRotationSecret, "uid-rotation")
			tt.mutate(issuance)
			tt.mutate(rotation)
			rec := &secretCalls{}
			cli := secretTestClient(t, rec, issuance, rotation)

			if err := RemoveRetiredKeySecrets(context.Background(), cli, "alice"); err != nil {
				t.Fatalf("RemoveRetiredKeySecrets: %v", err)
			}
			for _, name := range []string{aliceIssuanceSecret, aliceRotationSecret} {
				if storedSecret(t, cli, name) != nil {
					t.Errorf("%s survived the sweep", name)
				}
			}
			assertExactDelete(t, rec, aliceIssuanceSecret, "uid-issuance")
			assertExactDelete(t, rec, aliceRotationSecret, "uid-rotation")
		})
	}
}

// TestRemoveRetiredKeySecrets_SkipsTerminatingSecret guards against a planted
// Secret that carries a finalizer. Deleting it again changes nothing, so a
// sweep that kept trying would send one Delete per reconcile for as long as
// the planter likes, and one that returned an error would hold the User in
// Error. The controller also must not strip finalizers from Secrets it does
// not own. The other reserved name is still swept.
func TestRemoveRetiredKeySecrets_SkipsTerminatingSecret(t *testing.T) {
	deletedAt := metav1.Now()
	pinned := reservedSecret(aliceIssuanceSecret, "uid-issuance")
	pinned.DeletionTimestamp = &deletedAt
	pinned.Finalizers = []string{"example.com/hold"}
	rec := &secretCalls{}
	cli := secretTestClient(t, rec, pinned, reservedSecret(aliceRotationSecret, "uid-rotation"))

	if err := RemoveRetiredKeySecrets(context.Background(), cli, "alice"); err != nil {
		t.Fatalf("RemoveRetiredKeySecrets returned %v for a terminating secret, want nil", err)
	}
	if _, sent := rec.deletes[aliceIssuanceSecret]; sent {
		t.Error("a Delete was sent for a secret that is already terminating")
	}
	if len(rec.writes) != 0 {
		t.Errorf("unexpected writes %v, finalizers of a foreign secret must not be touched", rec.writes)
	}
	left := storedSecret(t, cli, aliceIssuanceSecret)
	if left == nil {
		t.Fatal("the terminating secret disappeared")
	}
	if !reflect.DeepEqual(left.Finalizers, []string{"example.com/hold"}) {
		t.Errorf("finalizers = %v, want them untouched", left.Finalizers)
	}
	if storedSecret(t, cli, aliceRotationSecret) != nil {
		t.Error("the other reserved name was not swept after the terminating one was skipped")
	}
}

// TestRemoveRetiredKeySecrets_ChangedAfterReadSurvives guards the "delete what
// was read" contract inside the sweep: a Secret that changes between the Get
// and the Delete is another object as far as the decision goes, and it must
// survive this pass. The failure is reported so the caller retries with a
// fresh read. Without the resourceVersion precondition the newer object would
// be deleted on a stale observation.
func TestRemoveRetiredKeySecrets_ChangedAfterReadSurvives(t *testing.T) {
	rec := &secretCalls{afterGet: map[string]func(client.WithWatch){
		aliceIssuanceSecret: func(cli client.WithWatch) {
			var current corev1.Secret
			key := types.NamespacedName{Name: aliceIssuanceSecret, Namespace: GetKubeUserNamespace()}
			if err := cli.Get(context.Background(), key, &current); err != nil {
				t.Errorf("read before concurrent change: %v", err)
				return
			}
			current.Data = map[string][]byte{"changed": []byte("after the read")}
			if err := cli.Update(context.Background(), &current); err != nil {
				t.Errorf("concurrent change: %v", err)
			}
		},
	}}
	cli := secretTestClient(t, rec,
		reservedSecret(aliceIssuanceSecret, "uid-issuance"),
		reservedSecret(aliceRotationSecret, "uid-rotation"))

	err := RemoveRetiredKeySecrets(context.Background(), cli, "alice")
	if !apierrors.IsConflict(err) {
		t.Errorf("got %v, want the precondition conflict of the stale delete", err)
	}
	assertExactDelete(t, rec, aliceIssuanceSecret, "uid-issuance")
	left := storedSecret(t, cli, aliceIssuanceSecret)
	if left == nil {
		t.Fatal("a secret that changed after the read was deleted")
	}
	if string(left.Data["changed"]) != "after the read" {
		t.Errorf("surviving secret has data %v, want the concurrent change", left.Data)
	}
	if storedSecret(t, cli, aliceRotationSecret) != nil {
		t.Error("a conflict on one reserved name stopped the sweep of the other")
	}
}

// TestRemoveRetiredKeySecrets_AbsentNamesSendNoDelete guards the common case:
// the sweep runs on every issuing and steady-state pass, and with nothing at
// the reserved names it must cost two reads and no write. A Delete sent
// blindly would be an API write per User per reconcile.
func TestRemoveRetiredKeySecrets_AbsentNamesSendNoDelete(t *testing.T) {
	rec := &secretCalls{}
	cli := secretTestClient(t, rec, reservedSecret("alice-kubeconfig", "uid-kubeconfig"))

	if err := RemoveRetiredKeySecrets(context.Background(), cli, "alice"); err != nil {
		t.Fatalf("RemoveRetiredKeySecrets: %v", err)
	}
	if len(rec.deletes) != 0 || len(rec.writes) != 0 {
		t.Errorf("deletes = %v, writes = %v, want no request besides the reads", rec.deletedNames(), rec.writes)
	}
	if want := []string{aliceIssuanceSecret, aliceRotationSecret}; !reflect.DeepEqual(rec.gets, want) {
		t.Errorf("Get calls = %v, want %v", rec.gets, want)
	}
}

// TestRemoveRetiredKeySecrets_ReturnsFailures guards error reporting. A Get
// or Delete failure that was swallowed would let a leftover key Secret stay
// while the caller believes the names are clear. A failure on one name must
// also not stop the sweep of the other, or one stuck object would shield the
// second.
func TestRemoveRetiredKeySecrets_ReturnsFailures(t *testing.T) {
	injected := errors.New("injected API failure")

	tests := []struct {
		name          string
		rec           *secretCalls
		wantSurviving string
		wantDeleted   string
	}{
		{
			name:          "Get failure on the issuance name",
			rec:           &secretCalls{failGet: map[string]error{aliceIssuanceSecret: injected}},
			wantSurviving: aliceIssuanceSecret,
			wantDeleted:   aliceRotationSecret,
		},
		{
			name:          "Get failure on the rotation name",
			rec:           &secretCalls{failGet: map[string]error{aliceRotationSecret: injected}},
			wantSurviving: aliceRotationSecret,
			wantDeleted:   aliceIssuanceSecret,
		},
		{
			name:          "Delete failure on the issuance name",
			rec:           &secretCalls{failDelete: map[string]error{aliceIssuanceSecret: injected}},
			wantSurviving: aliceIssuanceSecret,
			wantDeleted:   aliceRotationSecret,
		},
		{
			name:          "Delete failure on the rotation name",
			rec:           &secretCalls{failDelete: map[string]error{aliceRotationSecret: injected}},
			wantSurviving: aliceRotationSecret,
			wantDeleted:   aliceIssuanceSecret,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := secretTestClient(t, tt.rec,
				reservedSecret(aliceIssuanceSecret, "uid-issuance"),
				reservedSecret(aliceRotationSecret, "uid-rotation"))

			err := RemoveRetiredKeySecrets(context.Background(), cli, "alice")
			if !errors.Is(err, injected) {
				t.Errorf("got %v, want the injected failure", err)
			}
			tt.rec.failGet = nil
			if storedSecret(t, cli, tt.wantSurviving) == nil {
				t.Errorf("%s is gone although its request failed", tt.wantSurviving)
			}
			if storedSecret(t, cli, tt.wantDeleted) != nil {
				t.Errorf("%s was not swept after the failure on the other name", tt.wantDeleted)
			}
		})
	}

	t.Run("both failures are reported", func(t *testing.T) {
		getErr := errors.New("injected get failure")
		rec := &secretCalls{
			failGet:    map[string]error{aliceIssuanceSecret: getErr},
			failDelete: map[string]error{aliceRotationSecret: injected},
		}
		cli := secretTestClient(t, rec,
			reservedSecret(aliceIssuanceSecret, "uid-issuance"),
			reservedSecret(aliceRotationSecret, "uid-rotation"))

		err := RemoveRetiredKeySecrets(context.Background(), cli, "alice")
		if !errors.Is(err, getErr) || !errors.Is(err, injected) {
			t.Errorf("got %v, want both the get and the delete failure", err)
		}
	})
}

// TestRemoveRetiredKeySecrets_GoneBeforeDeleteIsNotAnError guards the benign
// race in which somebody else removes the Secret between the read and the
// delete. The goal (name is vacant) is reached, so reporting NotFound would
// put a healthy User into Error for one pass.
func TestRemoveRetiredKeySecrets_GoneBeforeDeleteIsNotAnError(t *testing.T) {
	rec := &secretCalls{afterGet: map[string]func(client.WithWatch){
		aliceRotationSecret: func(cli client.WithWatch) {
			if err := cli.Delete(context.Background(), reservedSecret(aliceRotationSecret, "")); err != nil {
				t.Errorf("concurrent delete: %v", err)
			}
		},
	}}
	cli := secretTestClient(t, rec, reservedSecret(aliceRotationSecret, "uid-rotation"))

	if err := RemoveRetiredKeySecrets(context.Background(), cli, "alice"); err != nil {
		t.Errorf("got %v, want nil when the secret vanished before the delete", err)
	}
	if storedSecret(t, cli, aliceRotationSecret) != nil {
		t.Error("the secret still exists")
	}
}

// TestRetiredKeySecretNames guards the two reserved names themselves. They
// are what older releases wrote and what the finalizer and the sweep delete;
// a typo here would leave real leftover keys of an upgrade in place while all
// other tests (which build names through this function) still pass.
func TestRetiredKeySecretNames(t *testing.T) {
	got := RetiredKeySecretNames("alice")
	if want := []string{"alice-issuance-temp", "alice-rotation-temp"}; !reflect.DeepEqual(got, want) {
		t.Errorf("RetiredKeySecretNames = %v, want %v", got, want)
	}
}

// TestDeleteExactSecret_RefusesEmptyResourceVersion guards the "delete what
// was read" contract: without a resourceVersion the request carries no
// precondition and would delete whatever Secret holds that name by then.
func TestDeleteExactSecret_RefusesEmptyResourceVersion(t *testing.T) {
	rec := &secretCalls{}
	cli := secretTestClient(t, rec, reservedSecret(aliceIssuanceSecret, "uid-issuance"))

	unobserved := reservedSecret(aliceIssuanceSecret, "uid-issuance")
	unobserved.ResourceVersion = ""
	if err := DeleteExactSecret(context.Background(), cli, unobserved); err == nil {
		t.Error("DeleteExactSecret accepted an object without a resourceVersion")
	}
	if len(rec.deletes) != 0 {
		t.Errorf("Delete calls = %v, want none without an observed resourceVersion", rec.deletedNames())
	}
	if storedSecret(t, cli, aliceIssuanceSecret) == nil {
		t.Error("the secret was deleted without a precondition")
	}
}

// TestDeleteExactSecret_StaleResourceVersionDoesNotDelete guards the race the
// precondition exists for: a Secret replaced after it was read must survive a
// delete that was decided on the old content.
func TestDeleteExactSecret_StaleResourceVersionDoesNotDelete(t *testing.T) {
	rec := &secretCalls{}
	cli := secretTestClient(t, rec, reservedSecret(aliceIssuanceSecret, "uid-issuance"))

	stale := storedSecret(t, cli, aliceIssuanceSecret)
	stale.ResourceVersion = "1"
	if err := DeleteExactSecret(context.Background(), cli, stale); err == nil {
		t.Error("DeleteExactSecret reported success for a stale resourceVersion")
	}
	if storedSecret(t, cli, aliceIssuanceSecret) == nil {
		t.Error("a secret newer than the one that was read was deleted")
	}
}

// TestDeleteExactSecret_Preconditions guards what the request carries: always
// the observed resourceVersion, the UID when one was observed, and no UID
// precondition (instead of an empty one, which the API server would reject or
// never match) for an object read without a UID. A Secret that is already
// gone counts as deleted.
func TestDeleteExactSecret_Preconditions(t *testing.T) {
	t.Run("resourceVersion and UID", func(t *testing.T) {
		rec := &secretCalls{}
		cli := secretTestClient(t, rec, reservedSecret(aliceIssuanceSecret, "uid-issuance"))
		if err := DeleteExactSecret(context.Background(), cli, storedSecret(t, cli, aliceIssuanceSecret)); err != nil {
			t.Fatalf("DeleteExactSecret: %v", err)
		}
		assertExactDelete(t, rec, aliceIssuanceSecret, "uid-issuance")
		if storedSecret(t, cli, aliceIssuanceSecret) != nil {
			t.Error("the secret was not deleted")
		}
	})

	t.Run("no UID observed", func(t *testing.T) {
		rec := &secretCalls{}
		cli := secretTestClient(t, rec, reservedSecret(aliceIssuanceSecret, ""))
		if err := DeleteExactSecret(context.Background(), cli, storedSecret(t, cli, aliceIssuanceSecret)); err != nil {
			t.Fatalf("DeleteExactSecret: %v", err)
		}
		pre := rec.deletes[aliceIssuanceSecret].Preconditions
		if pre == nil || pre.ResourceVersion == nil || *pre.ResourceVersion != fixtureResourceVersion {
			t.Fatalf("preconditions = %+v, want resourceVersion %s", pre, fixtureResourceVersion)
		}
		if pre.UID != nil {
			t.Errorf("UID precondition = %q, want none for an object without a UID", *pre.UID)
		}
	})

	t.Run("already gone", func(t *testing.T) {
		rec := &secretCalls{}
		cli := secretTestClient(t, rec)
		if err := DeleteExactSecret(context.Background(), cli, reservedSecret(aliceIssuanceSecret, "uid-issuance")); err != nil {
			t.Errorf("got %v, want nil for a secret that is already gone", err)
		}
	})
}
