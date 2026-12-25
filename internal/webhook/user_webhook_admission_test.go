package webhook

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// validUser returns a User that passes every admission check against a
// webhook seeded by admissionSeed.
func validUser() *authv1alpha1.User {
	return &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: authv1alpha1.UserSpec{
			Roles:        []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}},
			ClusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}},
			Auth: &authv1alpha1.AuthSpec{
				Type: strPtr(auth.AuthTypeX509),
				TTL:  "720h",
			},
		},
	}
}

func admissionSeed() []client.Object {
	return []client.Object{
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "dev"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "view"}},
	}
}

func TestDefault(t *testing.T) {
	ctx := context.Background()
	w := &UserWebhook{}

	t.Run("nil auth is left for validation to reject", func(t *testing.T) {
		user := &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice"}}
		if err := w.Default(ctx, user); err != nil {
			t.Fatalf("Default() = %v", err)
		}
		if user.Spec.Auth != nil {
			t.Fatalf("Default() created spec.auth: %+v", user.Spec.Auth)
		}
	})

	t.Run("missing ttl and autoRenew are filled from the environment", func(t *testing.T) {
		t.Setenv("KUBEUSER_DEFAULT_TTL", "1440h")
		t.Setenv("KUBEUSER_DEFAULT_AUTORENEW", "false")
		user := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "alice"},
			Spec:       authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{Type: strPtr(auth.AuthTypeX509)}},
		}
		if err := w.Default(ctx, user); err != nil {
			t.Fatalf("Default() = %v", err)
		}
		if user.Spec.Auth.TTL != "1440h" {
			t.Fatalf("TTL = %q, want 1440h", user.Spec.Auth.TTL)
		}
		if user.Spec.Auth.AutoRenew == nil || *user.Spec.Auth.AutoRenew {
			t.Fatalf("AutoRenew = %v, want false", user.Spec.Auth.AutoRenew)
		}
	})

	t.Run("built-in defaults apply without environment overrides", func(t *testing.T) {
		t.Setenv("KUBEUSER_DEFAULT_TTL", "")
		t.Setenv("KUBEUSER_DEFAULT_AUTORENEW", "")
		user := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "alice"},
			Spec:       authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{Type: strPtr(auth.AuthTypeX509)}},
		}
		if err := w.Default(ctx, user); err != nil {
			t.Fatalf("Default() = %v", err)
		}
		if user.Spec.Auth.TTL != auth.DefaultTTL {
			t.Fatalf("TTL = %q, want %q", user.Spec.Auth.TTL, auth.DefaultTTL)
		}
		if user.Spec.Auth.AutoRenew == nil || !*user.Spec.Auth.AutoRenew {
			t.Fatalf("AutoRenew = %v, want true", user.Spec.Auth.AutoRenew)
		}
	})

	t.Run("explicit values are kept", func(t *testing.T) {
		t.Setenv("KUBEUSER_DEFAULT_TTL", "1440h")
		t.Setenv("KUBEUSER_DEFAULT_AUTORENEW", "true")
		user := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "alice"},
			Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
				Type:      strPtr(auth.AuthTypeX509),
				TTL:       "48h",
				AutoRenew: boolPtr(false),
			}},
		}
		if err := w.Default(ctx, user); err != nil {
			t.Fatalf("Default() = %v", err)
		}
		if user.Spec.Auth.TTL != "48h" || *user.Spec.Auth.AutoRenew {
			t.Fatalf("explicit values overwritten: ttl=%q autoRenew=%v", user.Spec.Auth.TTL, *user.Spec.Auth.AutoRenew)
		}
	})

	t.Run("nil type gets no defaults", func(t *testing.T) {
		user := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "alice"},
			Spec:       authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{}},
		}
		if err := w.Default(ctx, user); err != nil {
			t.Fatalf("Default() = %v", err)
		}
		if user.Spec.Auth.TTL != "" || user.Spec.Auth.AutoRenew != nil {
			t.Fatalf("defaults applied to a spec without a type: %+v", user.Spec.Auth)
		}
	})
}

// TestValidateCreateAndUpdate runs the same admission cases through both
// entry points, so a check missing from one of them shows up as a failure.
func TestValidateCreateAndUpdate(t *testing.T) {
	tests := []struct {
		name         string
		mutate       func(*authv1alpha1.User)
		wantErrMatch string
	}{
		{name: "valid user admitted", mutate: func(*authv1alpha1.User) {}},
		{
			name:         "reserved identity prefix rejected",
			mutate:       func(u *authv1alpha1.User) { u.Name = auth.ReservedIdentityPrefix + "admin" },
			wantErrMatch: "reserved",
		},
		{
			name: "missing Role rejected",
			mutate: func(u *authv1alpha1.User) {
				u.Spec.Roles = []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "missing"}}
			},
			wantErrMatch: "role 'missing' not found in namespace 'dev'",
		},
		{
			name: "missing ClusterRole rejected",
			mutate: func(u *authv1alpha1.User) {
				u.Spec.ClusterRoles = []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "missing"}}
			},
			wantErrMatch: "clusterrole 'missing' not found",
		},
		{
			name:         "missing auth rejected",
			mutate:       func(u *authv1alpha1.User) { u.Spec.Auth = nil },
			wantErrMatch: "auth section is mandatory",
		},
		{
			name:         "invalid auth spec rejected",
			mutate:       func(u *authv1alpha1.User) { u.Spec.Auth.Type = strPtr("kerberos") },
			wantErrMatch: "invalid auth specification",
		},
		{
			name:         "invalid default namespace rejected",
			mutate:       func(u *authv1alpha1.User) { u.Spec.DefaultNamespace = "Not_A_Label" },
			wantErrMatch: "spec.defaultNamespace",
		},
		{
			name:         "invalid email rejected",
			mutate:       func(u *authv1alpha1.User) { u.Spec.Email = strPtr("not-an-address") },
			wantErrMatch: "spec.email",
		},
	}

	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := func(op string, err error) {
				t.Helper()
				if tt.wantErrMatch == "" {
					if err != nil {
						t.Fatalf("%s: unexpected error %v", op, err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tt.wantErrMatch) {
					t.Fatalf("%s: error = %v, want one containing %q", op, err, tt.wantErrMatch)
				}
			}

			w := newWebhook(t, admissionSeed()...)
			user := validUser()
			tt.mutate(user)

			warnings, err := w.ValidateCreate(ctx, user)
			if len(warnings) != 0 {
				t.Fatalf("ValidateCreate warnings = %v", warnings)
			}
			check("ValidateCreate", err)

			warnings, err = w.ValidateUpdate(ctx, validUser(), user)
			if len(warnings) != 0 {
				t.Fatalf("ValidateUpdate warnings = %v", warnings)
			}
			check("ValidateUpdate", err)
		})
	}
}

func TestValidateUpdateSkipsUserBeingDeleted(t *testing.T) {
	// No Roles or ClusterRoles exist, and the spec is invalid in several
	// ways: a User with a deletion timestamp must still be admitted so its
	// finalizer can be removed.
	w := newWebhook(t)
	user := validUser()
	now := metav1.NewTime(time.Now())
	user.DeletionTimestamp = &now
	user.Spec.Auth = nil
	user.Spec.Email = strPtr("not-an-address")

	if _, err := w.ValidateUpdate(context.Background(), validUser(), user); err != nil {
		t.Fatalf("ValidateUpdate() on a deleting User = %v, want nil", err)
	}
}

func TestValidateDelete(t *testing.T) {
	warnings, err := (&UserWebhook{}).ValidateDelete(context.Background(), validUser())
	if err != nil || warnings != nil {
		t.Fatalf("ValidateDelete() = %v, %v; want nil, nil", warnings, err)
	}
}

// TestValidateRoleLookupErrors checks that an API error other than NotFound
// is reported as a lookup failure (and wraps the cause) rather than as a
// missing role.
func TestValidateRoleLookupErrors(t *testing.T) {
	boom := errors.New("etcd timeout")
	failing := &UserWebhook{Client: fake.NewClientBuilder().
		WithScheme(webhookScheme(t)).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return boom
			},
		}).Build()}
	ctx := context.Background()

	tests := []struct {
		name         string
		run          func() error
		wantErrMatch string
	}{
		{
			name: "Role in spec.roles",
			run: func() error {
				return failing.validateRoles(ctx, []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}})
			},
			wantErrMatch: "failed to validate role 'reader' in namespace 'dev'",
		},
		{
			name: "ClusterRole in spec.roles",
			run: func() error {
				return failing.validateRoles(ctx, []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingClusterRole: "view"}})
			},
			wantErrMatch: "failed to validate clusterrole 'view'",
		},
		{
			name: "ClusterRole in spec.clusterRoles",
			run: func() error {
				return failing.validateClusterRoles(ctx, []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}})
			},
			wantErrMatch: "failed to validate clusterrole 'view'",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			if err == nil || !strings.Contains(err.Error(), tt.wantErrMatch) {
				t.Fatalf("error = %v, want one containing %q", err, tt.wantErrMatch)
			}
			if !errors.Is(err, boom) {
				t.Fatalf("error %v does not wrap the API error", err)
			}
		})
	}
}

func TestValidateAuthSpecDefaultTTLRenewBefore(t *testing.T) {
	// With no TTL in the spec the env default is used for the 90% check.
	t.Setenv("KUBEUSER_DEFAULT_TTL", "100h")
	user := validUser()
	user.Spec.Auth.TTL = ""
	user.Spec.Auth.AutoRenew = boolPtr(true)
	user.Spec.Auth.RenewBefore = dur(95 * time.Hour)

	err := (&UserWebhook{}).validateAuthSpec(user)
	if err == nil || !strings.Contains(err.Error(), "exceeds 90% of TTL") {
		t.Fatalf("validateAuthSpec() = %v, want the 90%% rejection against the default TTL", err)
	}
}
