package webhook

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func webhookScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, authv1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}
	return s
}

func newWebhook(t *testing.T, seed ...client.Object) *UserWebhook {
	t.Helper()
	return &UserWebhook{
		Client: fake.NewClientBuilder().
			WithScheme(webhookScheme(t)).
			WithObjects(seed...).
			Build(),
	}
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
func dur(d time.Duration) *metav1.Duration {
	return &metav1.Duration{Duration: d}
}

// TestValidateRoles covers the webhook's spec.roles contract: mutual-exclusion,
// existence of referenced Role/ClusterRole objects, and duplicate rejection via
// the shared RoleSpec.BindingKey identity. The webhook is the primary
// enforcement layer for this contract (the controller is only a backstop that
// catches Users which bypassed admission), so a regression here would silently
// admit conflicting spec.roles entries.
func TestValidateRoles(t *testing.T) {
	seed := []client.Object{
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "dev"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "dev"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "prod"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "dev"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "shared"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "view"}},
	}

	tests := []struct {
		name         string
		roles        []authv1alpha1.RoleSpec
		wantErr      bool
		wantErrMatch string
	}{
		{
			name: "distinct roles across namespaces",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "a"},
				{Namespace: "dev", ExistingRole: "b"},
				{Namespace: "prod", ExistingRole: "a"},
			},
			wantErr: false,
		},
		{
			name: "distinct Role and ClusterRole references",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "a"},
				{Namespace: "dev", ExistingClusterRole: "view"},
			},
			wantErr: false,
		},
		{
			name: "exact duplicate existingRole rejected",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "a"},
				{Namespace: "dev", ExistingRole: "a"},
			},
			wantErr:      true,
			wantErrMatch: "duplicate role binding",
		},
		{
			name: "exact duplicate existingClusterRole rejected",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingClusterRole: "view"},
				{Namespace: "dev", ExistingClusterRole: "view"},
			},
			wantErr:      true,
			wantErrMatch: "duplicate role binding",
		},
		{
			// Issue #93: the RoleRef kind is part of the binding identity and
			// of the generated object name, so these two grants are distinct
			// and both are representable. PR #91's blanket rejection is gone.
			name: "Role and ClusterRole with same namespace:name admitted (case B)",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "shared"},
				{Namespace: "dev", ExistingClusterRole: "shared"},
			},
			wantErr: false,
		},
		{
			name: "duplicate detected regardless of order",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "a"},
				{Namespace: "dev", ExistingRole: "b"},
				{Namespace: "dev", ExistingRole: "a"},
			},
			wantErr:      true,
			wantErrMatch: "duplicate role binding",
		},
		{
			name: "both existingRole and existingClusterRole set is rejected",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "a", ExistingClusterRole: "view"},
			},
			wantErr:      true,
			wantErrMatch: "cannot specify both",
		},
		{
			name: "neither existingRole nor existingClusterRole set is rejected",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev"},
			},
			wantErr:      true,
			wantErrMatch: "either existingRole or existingClusterRole",
		},
		{
			name: "referenced Role does not exist",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingRole: "missing"},
			},
			wantErr:      true,
			wantErrMatch: "role 'missing' not found in namespace 'dev'",
		},
		{
			name: "referenced ClusterRole (via RoleSpec) does not exist",
			roles: []authv1alpha1.RoleSpec{
				{Namespace: "dev", ExistingClusterRole: "missing"},
			},
			wantErr:      true,
			wantErrMatch: "clusterrole 'missing' not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWebhook(t, seed...)
			err := w.validateRoles(context.Background(), tt.roles)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateRoles() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.wantErrMatch) {
				t.Fatalf("validateRoles() err = %q, want substring %q", err, tt.wantErrMatch)
			}
		})
	}
}

// TestValidateRoles_BindingKeyContract pins the webhook ↔ controller agreement
// on duplicate identity. Both layers dedup on the same RoleSpec.BindingKey
// (namespace + RoleRef kind + effective role name) and the controller derives
// the generated object name from that same identity, so drift here means the
// webhook admits a spec the controller then rejects — parking the User in
// phase=Error. This test breaks CI before that regression can ship.
func TestValidateRoles_BindingKeyContract(t *testing.T) {
	role := authv1alpha1.RoleSpec{Namespace: "dev", ExistingRole: "shared"}
	clusterRole := authv1alpha1.RoleSpec{Namespace: "dev", ExistingClusterRole: "shared"}

	// Issue #93: the kind is part of the identity, so a case-B pair is two
	// grants, not a duplicate.
	if role.BindingKey() == clusterRole.BindingKey() {
		t.Fatalf("BindingKey collapses Role and ClusterRole onto %q — case B becomes unrepresentable again (issue #93)",
			role.BindingKey())
	}
	if role.BindingKey() != (authv1alpha1.RoleSpec{Namespace: "dev", ExistingRole: "shared"}).BindingKey() {
		t.Fatal("BindingKey is not stable for identical entries — duplicate detection would stop working")
	}

	w := newWebhook(t,
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "dev"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "shared"}},
	)
	if err := w.validateRoles(context.Background(), []authv1alpha1.RoleSpec{role, clusterRole}); err != nil {
		t.Fatalf("case-B pair rejected by the webhook: %v — the controller admits it, so admission must too (issue #93)", err)
	}

	// The shared identity still has to catch a genuine duplicate.
	err := w.validateRoles(context.Background(), []authv1alpha1.RoleSpec{role, role})
	if err == nil {
		t.Fatalf("expected duplicate rejection for repeated BindingKey %q, got nil", role.BindingKey())
	}
	if !strings.Contains(err.Error(), "duplicate role binding") {
		t.Fatalf("expected duplicate-binding error, got %v", err)
	}
}

// TestValidateClusterRoles asserts existence checks fire and no duplicate
// detection is performed at the webhook layer: spec.clusterRoles is a
// listType=map keyed on existingClusterRole, so the apiserver rejects
// duplicates natively at admission. Duplicating the check here would either
// diverge from the apiserver's identity semantics or accept objects that
// somehow slipped past the apiserver's map validation.
func TestValidateClusterRoles(t *testing.T) {
	seed := []client.Object{
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "view"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit"}},
	}

	tests := []struct {
		name         string
		clusterRoles []authv1alpha1.ClusterRoleSpec
		wantErr      bool
		wantErrMatch string
	}{
		{
			name:         "distinct clusterRoles pass",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}, {ExistingClusterRole: "edit"}},
			wantErr:      false,
		},
		{
			name:         "empty list is a no-op",
			clusterRoles: nil,
			wantErr:      false,
		},
		{
			name:         "missing ClusterRole rejected",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "missing"}},
			wantErr:      true,
			wantErrMatch: "clusterrole 'missing' not found",
		},
		{
			name:         "duplicates are NOT flagged by the webhook (delegated to apiserver listType=map)",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}, {ExistingClusterRole: "view"}},
			wantErr:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWebhook(t, seed...)
			err := w.validateClusterRoles(context.Background(), tt.clusterRoles)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateClusterRoles() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.wantErrMatch) {
				t.Fatalf("validateClusterRoles() err = %q, want substring %q", err, tt.wantErrMatch)
			}
		})
	}
}

// TestValidateAuthSpec locks the webhook's auth-spec contract: spec.auth.type
// is mandatory, OIDC is rejected until implemented, renewBefore must stay
// under 90% of TTL, and the 15-minute cert-life safety floor is enforced.
// Together these guards prevent Users that would trigger Thundering-Herd
// renewal loops or land in a permanently-erroring reconcile.
func TestValidateAuthSpec(t *testing.T) {
	// Allow small TTLs so the safety-floor case can be exercised without
	// hitting the 24h production minimum in auth.ValidateAuthSpec first.
	original, hadOriginal := os.LookupEnv("KUBEUSER_MIN_DURATION")
	if err := os.Setenv("KUBEUSER_MIN_DURATION", "5m"); err != nil {
		t.Fatalf("set KUBEUSER_MIN_DURATION: %v", err)
	}
	t.Cleanup(func() {
		if hadOriginal {
			_ = os.Setenv("KUBEUSER_MIN_DURATION", original)
		} else {
			_ = os.Unsetenv("KUBEUSER_MIN_DURATION")
		}
	})

	tests := []struct {
		name         string
		user         *authv1alpha1.User
		wantErr      bool
		wantErrMatch string
	}{
		{
			name: "spec.auth nil rejected",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec:       authv1alpha1.UserSpec{Auth: nil},
			},
			wantErr:      true,
			wantErrMatch: "auth section is mandatory",
		},
		{
			name: "spec.auth.type nil rejected",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type: nil,
					TTL:  "24h",
				}},
			},
			wantErr:      true,
			wantErrMatch: "spec.auth.type is mandatory",
		},
		{
			name: "spec.auth.type empty string rejected",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type: strPtr(""),
					TTL:  "24h",
				}},
			},
			wantErr:      true,
			wantErrMatch: "spec.auth.type is mandatory",
		},
		{
			name: "OIDC rejected until implemented",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type: strPtr("oidc"),
				}},
			},
			wantErr:      true,
			wantErrMatch: "OIDC authentication is not yet implemented",
		},
		{
			name: "valid x509 with default renewal accepted",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type: strPtr("x509"),
					TTL:  "720h",
				}},
			},
			wantErr: false,
		},
		{
			name: "renewBefore > 90% of TTL rejected",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type:        strPtr("x509"),
					TTL:         "24h",
					AutoRenew:   boolPtr(true),
					RenewBefore: dur(23 * time.Hour),
				}},
			},
			wantErr:      true,
			wantErrMatch: "exceeds 90% of TTL",
		},
		{
			name: "renewBefore = 90% of TTL accepted (boundary)",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type:        strPtr("x509"),
					TTL:         "100h",
					AutoRenew:   boolPtr(true),
					RenewBefore: dur(90 * time.Hour),
				}},
			},
			wantErr: false,
		},
		{
			// TTL=60m, renewBefore=54m (exactly 90% of TTL, so the 90% cap
			// passes) leaves only 6m of certificate life — trips the 15m
			// safety floor. This case is only reachable when
			// KUBEUSER_MIN_DURATION lowers the min-TTL floor below 150m,
			// because otherwise the 90% cap always fires first.
			name: "renewBefore leaves <15m of cert life triggers safety floor",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type:        strPtr("x509"),
					TTL:         "60m",
					AutoRenew:   boolPtr(true),
					RenewBefore: dur(54 * time.Minute),
				}},
			},
			wantErr:      true,
			wantErrMatch: "less than 15 minutes of certificate life",
		},
		{
			name: "negative renewBefore rejected",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type:        strPtr("x509"),
					TTL:         "24h",
					AutoRenew:   boolPtr(true),
					RenewBefore: dur(-1 * time.Second),
				}},
			},
			wantErr:      true,
			wantErrMatch: "renewBefore must be positive",
		},
		{
			name: "renewBefore ignored when autoRenew=false",
			user: &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
					Type:        strPtr("x509"),
					TTL:         "24h",
					AutoRenew:   boolPtr(false),
					RenewBefore: dur(23 * time.Hour), // would fail 90% if auto-renew were on
				}},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWebhook(t)
			err := w.validateAuthSpec(tt.user)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateAuthSpec() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.wantErrMatch) {
				t.Fatalf("validateAuthSpec() err = %q, want substring %q", err, tt.wantErrMatch)
			}
		})
	}
}

// TestValidateDefaultNamespace covers the webhook's spec.defaultNamespace
// contract on both create and update: DNS-1123 labels are accepted, anything
// else is rejected, and the namespace is not required to exist.
func TestValidateDefaultNamespace(t *testing.T) {
	tests := []struct {
		name      string
		namespace string
		wantErr   bool
	}{
		{name: "unset accepted", namespace: ""},
		{name: "valid label accepted (namespace need not exist)", namespace: "team-payments"},
		{name: "max length accepted", namespace: strings.Repeat("a", 63)},
		{name: "uppercase and underscore rejected", namespace: "Team_Foo", wantErr: true},
		{name: "64 chars rejected", namespace: strings.Repeat("a", 64), wantErr: true},
		{name: "leading dash rejected", namespace: "-team", wantErr: true},
		{name: "dot rejected", namespace: "team.payments", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWebhook(t)
			user := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{
					Auth:             &authv1alpha1.AuthSpec{Type: strPtr("x509"), TTL: "24h"},
					DefaultNamespace: tt.namespace,
				},
			}

			_, createErr := w.ValidateCreate(context.Background(), user)
			_, updateErr := w.ValidateUpdate(context.Background(), user.DeepCopy(), user)
			for op, err := range map[string]error{"create": createErr, "update": updateErr} {
				if tt.wantErr {
					if err == nil || !strings.Contains(err.Error(), "spec.defaultNamespace") {
						t.Errorf("%s: want spec.defaultNamespace error for %q, got %v", op, tt.namespace, err)
					}
				} else if err != nil {
					t.Errorf("%s: unexpected error for %q: %v", op, tt.namespace, err)
				}
			}
		})
	}
}

// TestValidateEmail covers the webhook's spec.email contract on both create
// and update: the field is optional, a plain address is accepted, and anything
// that could smuggle a second recipient, a header or a path into later mail
// and link handling is rejected with a message that names the field.
func TestValidateEmail(t *testing.T) {
	longLocal := strings.Repeat("a", 64)
	tests := []struct {
		name    string
		email   *string
		wantErr bool
	}{
		{name: "omitted accepted", email: nil},
		{name: "plain address accepted", email: strPtr("alice@example.com")},
		{name: "plus tag, dots and subdomain accepted", email: strPtr("alice.smith+k8s@mail.corp.example.com")},
		{name: "mixed case accepted", email: strPtr("Alice_1@Example.COM")},
		{name: "punycode domain accepted", email: strPtr("alice@xn--bcher-kva.example")},
		{name: "64 character local part accepted", email: strPtr(longLocal + "@example.com")},
		{name: "empty string rejected", email: strPtr(""), wantErr: true},
		{name: "no at sign rejected", email: strPtr("alice.example.com"), wantErr: true},
		{name: "two at signs rejected", email: strPtr("alice@bob@example.com"), wantErr: true},
		{name: "single label domain rejected", email: strPtr("alice@localhost"), wantErr: true},
		{name: "ip address domain rejected", email: strPtr("alice@10.0.0.1"), wantErr: true},
		{name: "ip literal rejected", email: strPtr("alice@[10.0.0.1]"), wantErr: true},
		{name: "display name rejected", email: strPtr("Alice <alice@example.com>"), wantErr: true},
		{name: "second recipient rejected", email: strPtr("alice@example.com,mallory@example.com"), wantErr: true},
		{name: "header injection rejected", email: strPtr("alice@example.com\r\nBcc: mallory@example.com"), wantErr: true},
		{name: "trailing newline rejected", email: strPtr("alice@example.com\n"), wantErr: true},
		{name: "space rejected", email: strPtr("alice smith@example.com"), wantErr: true},
		{name: "leading dash rejected", email: strPtr("-oQ/tmp@example.com"), wantErr: true},
		{name: "leading dot rejected", email: strPtr(".alice@example.com"), wantErr: true},
		{name: "consecutive dots rejected", email: strPtr("alice..smith@example.com"), wantErr: true},
		{name: "percent routing rejected", email: strPtr("alice%example.org@example.com"), wantErr: true},
		{name: "quoted local part rejected", email: strPtr(`"alice smith"@example.com`), wantErr: true},
		{name: "path characters rejected", email: strPtr("a/../b@example.com"), wantErr: true},
		{name: "template braces rejected", email: strPtr("{{.Token}}@example.com"), wantErr: true},
		{name: "non-ASCII rejected", email: strPtr("älice@example.com"), wantErr: true},
		{name: "domain label with leading dash rejected", email: strPtr("alice@-example.com"), wantErr: true},
		{name: "one letter top level label rejected", email: strPtr("alice@example.c"), wantErr: true},
		{name: "65 character local part rejected", email: strPtr(longLocal + "a@example.com"), wantErr: true},
		{name: "longer than 254 characters rejected",
			email: strPtr("a@" + strings.Repeat(strings.Repeat("b", 60)+".", 5) + "example.com"), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWebhook(t)
			user := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "alice"},
				Spec: authv1alpha1.UserSpec{
					Auth:  &authv1alpha1.AuthSpec{Type: strPtr("x509"), TTL: "24h"},
					Email: tt.email,
				},
			}

			_, createErr := w.ValidateCreate(context.Background(), user)
			_, updateErr := w.ValidateUpdate(context.Background(), user.DeepCopy(), user)
			for op, err := range map[string]error{"create": createErr, "update": updateErr} {
				if !tt.wantErr {
					if err != nil {
						t.Errorf("%s: unexpected error: %v", op, err)
					}
					continue
				}
				if err == nil || !strings.Contains(err.Error(), "spec.email") {
					t.Fatalf("%s: want spec.email error, got %v", op, err)
				}
				// The address is personal data and the message may end up in
				// logs or status, so it must never be echoed.
				if *tt.email != "" && strings.Contains(err.Error(), *tt.email) {
					t.Errorf("%s: error echoes the address: %v", op, err)
				}
			}
		})
	}
}

// TestValidateEmail_MalformedDoesNotBlockDeletion guards the escape hatch for
// an object whose stored address no longer passes (for example because the
// rule changed after it was stored): the finalizer-removal update of a User
// being deleted must still be admitted.
func TestValidateEmail_MalformedDoesNotBlockDeletion(t *testing.T) {
	w := newWebhook(t)
	now := metav1.Now()
	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", DeletionTimestamp: &now, Finalizers: []string{"x"}},
		Spec: authv1alpha1.UserSpec{
			Auth:  &authv1alpha1.AuthSpec{Type: strPtr("x509"), TTL: "24h"},
			Email: strPtr("not an address"),
		},
	}
	if _, err := w.ValidateUpdate(context.Background(), user.DeepCopy(), user); err != nil {
		t.Fatalf("update of a User being deleted was rejected: %v", err)
	}
}
