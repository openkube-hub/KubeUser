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
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func readyCondition(t *testing.T, user *authv1alpha1.User) metav1.Condition {
	t.Helper()
	for _, c := range user.Status.Conditions {
		if c.Type == string(authv1alpha1.PhaseReady) {
			return c
		}
	}
	t.Fatalf("no %s condition in %+v", authv1alpha1.PhaseReady, user.Status.Conditions)
	return metav1.Condition{}
}

func TestCalculateActiveStatus(t *testing.T) {
	role := func(ns string) authv1alpha1.RoleSpec {
		return authv1alpha1.RoleSpec{Namespace: ns, ExistingRole: "view"}
	}
	nsClusterRole := func(ns string) authv1alpha1.RoleSpec {
		return authv1alpha1.RoleSpec{Namespace: ns, ExistingClusterRole: "edit"}
	}
	clusterRole := authv1alpha1.ClusterRoleSpec{ExistingClusterRole: "cluster-admin"}

	tests := []struct {
		name         string
		roles        []authv1alpha1.RoleSpec
		clusterRoles []authv1alpha1.ClusterRoleSpec
		want         string
	}{
		{
			name: "no bindings",
			want: "No role bindings configured",
		},
		{
			name:  "roles only",
			roles: []authv1alpha1.RoleSpec{role("a"), role("b")},
			want:  "Active with 2 namespace-scoped Role(s)",
		},
		{
			name:  "namespaced cluster roles only",
			roles: []authv1alpha1.RoleSpec{nsClusterRole("a")},
			want:  "Active with 1 ClusterRole(s) bound to namespace(s)",
		},
		{
			name:         "cluster-wide roles only",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{clusterRole},
			want:         "Active with 1 cluster-wide ClusterRole(s)",
		},
		{
			name:  "two kinds",
			roles: []authv1alpha1.RoleSpec{role("a"), nsClusterRole("b")},
			want:  "Active with 1 namespace-scoped Role(s) and 1 ClusterRole(s) bound to namespace(s)",
		},
		{
			name:         "all three kinds",
			roles:        []authv1alpha1.RoleSpec{role("a"), nsClusterRole("b")},
			clusterRoles: []authv1alpha1.ClusterRoleSpec{clusterRole},
			want: "Active with 1 namespace-scoped Role(s), 1 ClusterRole(s) bound to namespace(s), " +
				"and 1 cluster-wide ClusterRole(s)",
		},
		{
			// An entry naming neither kind is not counted as a binding.
			name:  "entry without a role reference",
			roles: []authv1alpha1.RoleSpec{{Namespace: "a"}},
			want:  "No role bindings configured",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &authv1alpha1.User{Spec: authv1alpha1.UserSpec{Roles: tt.roles, ClusterRoles: tt.clusterRoles}}
			if got := calculateActiveStatus(user); got != tt.want {
				t.Fatalf("calculateActiveStatus() = %q, want %q", got, tt.want)
			}

			SetActiveStatus(user)
			if user.Status.Phase != authv1alpha1.PhaseActive || user.Status.Message != tt.want {
				t.Fatalf("SetActiveStatus() set phase %q message %q, want %q %q",
					user.Status.Phase, user.Status.Message, authv1alpha1.PhaseActive, tt.want)
			}
		})
	}
}

func TestUpdateUserStatus(t *testing.T) {
	ctx := context.Background()

	t.Run("renewing phase is left alone", func(t *testing.T) {
		user := &authv1alpha1.User{Status: authv1alpha1.UserStatus{
			Phase:   authv1alpha1.PhaseRenewing,
			Message: "rotating",
		}}
		changed, err := UpdateUserStatus(ctx, nil, user)
		if err != nil || changed {
			t.Fatalf("UpdateUserStatus() = %v, %v; want false, nil", changed, err)
		}
		if user.Status.Phase != authv1alpha1.PhaseRenewing || user.Status.Message != "rotating" ||
			len(user.Status.Conditions) != 0 {
			t.Fatalf("status changed during rotation: %+v", user.Status)
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		past := metav1.NewTime(time.Now().Add(-time.Hour))
		user := &authv1alpha1.User{Status: authv1alpha1.UserStatus{
			Phase:      authv1alpha1.PhaseActive,
			ExpiryTime: &past,
		}}
		changed, err := UpdateUserStatus(ctx, nil, user)
		if err != nil || !changed {
			t.Fatalf("UpdateUserStatus() = %v, %v; want true, nil", changed, err)
		}
		if user.Status.Phase != authv1alpha1.PhaseExpired || user.Status.Message != "User certificate has expired" {
			t.Fatalf("got phase %q message %q", user.Status.Phase, user.Status.Message)
		}
		cond := readyCondition(t, user)
		if cond.Status != metav1.ConditionFalse || cond.Reason != "CertificateExpired" {
			t.Fatalf("Ready condition = %+v, want False/CertificateExpired", cond)
		}
	})

	t.Run("valid certificate becomes active, then is stable", func(t *testing.T) {
		future := metav1.NewTime(time.Now().Add(time.Hour))
		user := &authv1alpha1.User{
			Spec: authv1alpha1.UserSpec{ClusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}}},
			Status: authv1alpha1.UserStatus{
				Phase:      authv1alpha1.PhasePending,
				ExpiryTime: &future,
			},
		}
		changed, err := UpdateUserStatus(ctx, nil, user)
		if err != nil || !changed {
			t.Fatalf("first UpdateUserStatus() = %v, %v; want true, nil", changed, err)
		}
		if user.Status.Phase != authv1alpha1.PhaseActive {
			t.Fatalf("phase = %q, want Active", user.Status.Phase)
		}
		cond := readyCondition(t, user)
		if cond.Status != metav1.ConditionTrue || cond.Reason != "UserProvisioned" || cond.Message != user.Status.Message {
			t.Fatalf("Ready condition = %+v", cond)
		}

		changed, err = UpdateUserStatus(ctx, nil, user)
		if err != nil || changed {
			t.Fatalf("second UpdateUserStatus() = %v, %v; want false, nil", changed, err)
		}
		if len(user.Status.Conditions) != 1 {
			t.Fatalf("conditions duplicated: %+v", user.Status.Conditions)
		}
	})

	t.Run("existing stale condition is updated in place", func(t *testing.T) {
		old := metav1.NewTime(time.Now().Add(-24 * time.Hour))
		user := &authv1alpha1.User{Status: authv1alpha1.UserStatus{
			Phase:   authv1alpha1.PhaseActive,
			Message: "No role bindings configured",
			Conditions: []metav1.Condition{{
				Type:               string(authv1alpha1.PhaseReady),
				Status:             metav1.ConditionFalse,
				Reason:             "CertificateExpired",
				Message:            "old",
				LastTransitionTime: old,
			}},
		}}
		changed, err := UpdateUserStatus(ctx, nil, user)
		if err != nil || !changed {
			t.Fatalf("UpdateUserStatus() = %v, %v; want true, nil", changed, err)
		}
		if len(user.Status.Conditions) != 1 {
			t.Fatalf("want the condition replaced in place, got %+v", user.Status.Conditions)
		}
		cond := user.Status.Conditions[0]
		if cond.Status != metav1.ConditionTrue || cond.Reason != "UserProvisioned" ||
			cond.Message != "No role bindings configured" || !cond.LastTransitionTime.After(old.Time) {
			t.Fatalf("condition not updated: %+v", cond)
		}
	})
}

func TestUpdateStatusConditionReasons(t *testing.T) {
	tests := []struct {
		phase      authv1alpha1.UserPhase
		wantStatus metav1.ConditionStatus
		wantReason string
	}{
		{authv1alpha1.PhaseActive, metav1.ConditionTrue, "UserProvisioned"},
		{authv1alpha1.PhaseError, metav1.ConditionFalse, "ProvisioningFailed"},
		{authv1alpha1.PhaseExpired, metav1.ConditionFalse, "CertificateExpired"},
		{authv1alpha1.PhasePending, metav1.ConditionFalse, "Provisioning"},
	}
	for _, tt := range tests {
		t.Run(string(tt.phase), func(t *testing.T) {
			user := &authv1alpha1.User{}
			if !updateStatusCondition(user, tt.phase, "msg") {
				t.Fatal("adding a condition must report a change")
			}
			cond := readyCondition(t, user)
			if cond.Status != tt.wantStatus || cond.Reason != tt.wantReason || cond.Message != "msg" {
				t.Fatalf("condition = %+v, want %s/%s", cond, tt.wantStatus, tt.wantReason)
			}
			if updateStatusCondition(user, tt.phase, "msg") {
				t.Fatal("an identical condition must not report a change")
			}
		})
	}
}

func TestRoleBindingMatches(t *testing.T) {
	subject := rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"}
	roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "view"}
	base := func() *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{RoleRef: roleRef, Subjects: []rbacv1.Subject{subject}}
	}

	tests := []struct {
		name   string
		mutate func(*rbacv1.RoleBinding)
		want   bool
	}{
		{name: "identical", mutate: func(*rbacv1.RoleBinding) {}, want: true},
		{name: "different role", mutate: func(b *rbacv1.RoleBinding) { b.RoleRef.Name = "edit" }, want: false},
		{name: "no subjects", mutate: func(b *rbacv1.RoleBinding) { b.Subjects = nil }, want: false},
		{name: "extra subject", mutate: func(b *rbacv1.RoleBinding) {
			b.Subjects = append(b.Subjects, rbacv1.Subject{Kind: rbacv1.UserKind, Name: "mallory"})
		}, want: false},
		{name: "different subject name", mutate: func(b *rbacv1.RoleBinding) { b.Subjects[0].Name = "bob" }, want: false},
		{name: "different subject kind", mutate: func(b *rbacv1.RoleBinding) { b.Subjects[0].Kind = rbacv1.GroupKind }, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			existing := base()
			tt.mutate(existing)
			if got := RoleBindingMatches(existing, base()); got != tt.want {
				t.Fatalf("RoleBindingMatches() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestClusterRoleBindingMatches(t *testing.T) {
	subject := rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"}
	roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}
	base := func() *rbacv1.ClusterRoleBinding {
		return &rbacv1.ClusterRoleBinding{RoleRef: roleRef, Subjects: []rbacv1.Subject{subject}}
	}

	tests := []struct {
		name   string
		mutate func(*rbacv1.ClusterRoleBinding)
		want   bool
	}{
		{name: "identical", mutate: func(*rbacv1.ClusterRoleBinding) {}, want: true},
		{name: "different role", mutate: func(b *rbacv1.ClusterRoleBinding) { b.RoleRef.Name = "admin" }, want: false},
		{name: "no subjects", mutate: func(b *rbacv1.ClusterRoleBinding) { b.Subjects = nil }, want: false},
		{name: "different subject name", mutate: func(b *rbacv1.ClusterRoleBinding) { b.Subjects[0].Name = "bob" }, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			existing := base()
			tt.mutate(existing)
			if got := ClusterRoleBindingMatches(existing, base()); got != tt.want {
				t.Fatalf("ClusterRoleBindingMatches() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSliceHelpers(t *testing.T) {
	if Min(1, 2) != 1 || Min(5, 3) != 3 || Min(4, 4) != 4 {
		t.Fatal("Min returned the wrong value")
	}
	if !ContainsString([]string{"a", "b"}, "b") || ContainsString([]string{"a"}, "c") || ContainsString(nil, "a") {
		t.Fatal("ContainsString returned the wrong value")
	}
	if got := RemoveString([]string{"a", "b", "a", "c"}, "a"); !reflect.DeepEqual(got, []string{"b", "c"}) {
		t.Fatalf("RemoveString() = %v, want [b c]", got)
	}
	if got := RemoveString([]string{"a"}, "a"); got != nil {
		t.Fatalf("RemoveString() of the only element = %v, want nil", got)
	}
}

func TestCreateOrUpdate(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	key := types.NamespacedName{Name: "cfg", Namespace: "kubeuser"}
	newCM := func(v string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
			Data:       map[string]string{"k": v},
		}
	}

	t.Run("creates then updates", func(t *testing.T) {
		cli := fake.NewClientBuilder().WithScheme(scheme).Build()
		if err := CreateOrUpdate(ctx, cli, newCM("one")); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := CreateOrUpdate(ctx, cli, newCM("two")); err != nil {
			t.Fatalf("update: %v", err)
		}
		got := &corev1.ConfigMap{}
		if err := cli.Get(ctx, key, got); err != nil {
			t.Fatal(err)
		}
		if got.Data["k"] != "two" {
			t.Fatalf("data = %v, want the updated value", got.Data)
		}
	})

	t.Run("read error is returned and nothing is written", func(t *testing.T) {
		boom := errors.New("apiserver unavailable")
		var writes int
		cli := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return boom
			},
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				writes++
				return nil
			},
			Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
				writes++
				return nil
			},
		}).Build()
		if err := CreateOrUpdate(ctx, cli, newCM("one")); !errors.Is(err, boom) {
			t.Fatalf("CreateOrUpdate() error = %v, want %v", err, boom)
		}
		if writes != 0 {
			t.Fatalf("%d writes after a failed read, want 0", writes)
		}
	})
}
