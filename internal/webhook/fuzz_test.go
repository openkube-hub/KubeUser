/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package webhook

import (
	"context"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// FuzzValidateUser builds a User from fuzzed spec fields and runs it through
// the admission entry points against a fixed set of existing Roles and
// ClusterRoles. Properties: no panic; the verdict is deterministic; create and
// update agree on the same object; and anything admitted honours the spec
// contract (x509 type, TTL within bounds, valid namespace and email, no
// reserved identity prefix).
//
//	go test -run='^$' -fuzz='^FuzzValidateUser$' -fuzztime=60s ./internal/webhook
func FuzzValidateUser(f *testing.F) {
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, authv1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			f.Fatalf("scheme: %v", err)
		}
	}
	w := &UserWebhook{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "dev"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "view"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "system:basic-user"}},
	).Build()}

	type seed struct {
		name, authType, ttl               string
		autoRenew                         bool
		renewBefore                       int64
		roleNS, role, roleCR, clusterRole string
		defaultNS, email                  string
		hasEmail                          bool
	}
	for _, sd := range []seed{
		{"alice", "x509", "", true, 0, "dev", "reader", "", "view", "", "", false},
		{"alice", "x509", "720h", true, int64(24 * time.Hour), "dev", "", "view", "", "team-a", "alice@example.com", true},
		{"bob", "x509", "24h", false, 0, "", "", "", "system:basic-user", "default", "", false},
		{"system:admin", "x509", "", true, 0, "", "", "", "", "", "", false},
		{"alice", "oidc", "", true, 0, "", "", "", "", "", "", false},
		{"alice", "", "", true, 0, "", "", "", "", "", "", false},
		{"alice", "saml", "", true, 0, "", "", "", "", "", "", false},
		{"alice", "x509", "1h", true, 0, "", "", "", "", "", "", false},
		{"alice", "x509", "9000h", true, 0, "", "", "", "", "", "", false},
		{"alice", "x509", "-24h", true, 0, "", "", "", "", "", "", false},
		{"alice", "x509", "forever", true, 0, "", "", "", "", "", "", false},
		{"alice", "x509", "48h", true, int64(47 * time.Hour), "", "", "", "", "", "", false},
		{"alice", "x509", "48h", true, -1, "", "", "", "", "", "", false},
		{"alice", "x509", "", true, 0, "dev", "reader", "view", "", "", "", false},
		{"alice", "x509", "", true, 0, "dev", "", "", "", "", "", false},
		{"alice", "x509", "", true, 0, "prod", "reader", "", "", "", "", false},
		{"alice", "x509", "", true, 0, "", "", "", "missing", "", "", false},
		{"alice", "x509", "", true, 0, "", "", "", "", "Bad_NS", "", false},
		{"alice", "x509", "", true, 0, "", "", "", "", "", "not-an-email", true},
		{"alice", "x509", "", true, 0, "", "", "", "", "", "", true},
	} {
		f.Add(sd.name, sd.authType, sd.ttl, sd.autoRenew, sd.renewBefore,
			sd.roleNS, sd.role, sd.roleCR, sd.clusterRole, sd.defaultNS, sd.email, sd.hasEmail)
	}

	f.Fuzz(func(t *testing.T, name, authType, ttl string, autoRenew bool, renewBefore int64,
		roleNS, role, roleCR, clusterRole, defaultNS, email string, hasEmail bool) {
		build := func() *authv1alpha1.User {
			u := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: authv1alpha1.UserSpec{
					DefaultNamespace: defaultNS,
					Auth: &authv1alpha1.AuthSpec{
						Type:      &authType,
						TTL:       ttl,
						AutoRenew: &autoRenew,
					},
				},
			}
			if renewBefore != 0 {
				u.Spec.Auth.RenewBefore = &metav1.Duration{Duration: time.Duration(renewBefore)}
			}
			if role != "" || roleCR != "" || roleNS != "" {
				u.Spec.Roles = []authv1alpha1.RoleSpec{{Namespace: roleNS, ExistingRole: role, ExistingClusterRole: roleCR}}
			}
			if clusterRole != "" {
				u.Spec.ClusterRoles = []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: clusterRole}}
			}
			if hasEmail {
				e := email
				u.Spec.Email = &e
			}
			return u
		}

		ctx := context.Background()
		_, errCreate := w.ValidateCreate(ctx, build())
		_, errAgain := w.ValidateCreate(ctx, build())
		_, errUpdate := w.ValidateUpdate(ctx, build(), build())

		if errString(errCreate) != errString(errAgain) {
			t.Fatalf("ValidateCreate is not deterministic: %v vs %v", errCreate, errAgain)
		}
		if errString(errCreate) != errString(errUpdate) {
			t.Fatalf("ValidateCreate and ValidateUpdate disagree: %v vs %v", errCreate, errUpdate)
		}
		if errCreate != nil {
			return
		}

		// Admitted: the object must honour the spec contract.
		u := build()
		if strings.HasPrefix(u.Name, auth.ReservedIdentityPrefix) {
			t.Fatalf("admitted reserved identity %q", u.Name)
		}
		if authType != auth.AuthTypeX509 {
			t.Fatalf("admitted auth type %q", authType)
		}
		if ttl != "" {
			d, err := time.ParseDuration(ttl)
			if err != nil || d < 24*time.Hour || d > 365*24*time.Hour {
				t.Fatalf("admitted TTL %q outside [24h, 8760h]", ttl)
			}
		}
		if helpers.ValidateDefaultNamespace(defaultNS) != nil {
			t.Fatalf("admitted defaultNamespace %q", defaultNS)
		}
		if helpers.ValidateEmail(u.Spec.Email) != nil {
			t.Fatalf("admitted email %q", email)
		}
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
