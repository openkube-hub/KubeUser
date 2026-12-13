package cleanup

import (
	"context"
	"errors"
	"strings"
	"testing"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, certv1.AddToScheme, rbacv1.AddToScheme, authv1alpha1.AddToScheme,
	} {
		if err := add(s); err != nil {
			t.Fatalf("scheme: %v", err)
		}
	}
	return s
}

// Regression test for issue #53: rotation artifacts must be deleted by the
// finalizer, not left to garbage collection.
func TestCleanupUserResources_DeletesRotationArtifacts(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	user := &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "uid-123"}}
	shadow := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "alice-rotation-temp", Namespace: "kubeuser",
		Labels: map[string]string{"auth.openkube.io/user": "alice"},
	}}
	renewalCSR := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{
		Name:   "alice-renewal-uid12345",
		Labels: map[string]string{"auth.openkube.io/user": "alice"},
	}}
	// Resource for a different user must survive: it proves the selector is correct.
	otherShadow := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "bob-rotation-temp", Namespace: "kubeuser",
		Labels: map[string]string{"auth.openkube.io/user": "bob"},
	}}

	aliceKey := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-key", Namespace: "kubeuser"}}
	aliceKubeconfig := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-kubeconfig", Namespace: "kubeuser"}}
	bobKey := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bob-key", Namespace: "kubeuser"}}

	cli := fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(user, shadow, renewalCSR, otherShadow, aliceKey, aliceKubeconfig, bobKey).
		Build()

	if err := CleanupUserResources(context.Background(), cli, user); err != nil {
		t.Fatalf("CleanupUserResources returned unexpected error: %v", err)
	}

	mustNotFound := func(name string, obj client.Object) {
		t.Helper()
		err := cli.Get(context.Background(), client.ObjectKeyFromObject(obj), obj)
		if !apierrors.IsNotFound(err) {
			t.Errorf("%s: expected NotFound, got %v", name, err)
		}
	}
	mustExist := func(name string, obj client.Object) {
		t.Helper()
		if err := cli.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Errorf("%s: expected to still exist, got %v", name, err)
		}
	}

	mustNotFound("shadow secret", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-rotation-temp", Namespace: "kubeuser"}})
	mustNotFound("renewal csr", &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "alice-renewal-uid12345"}})
	mustNotFound("alice-key", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-key", Namespace: "kubeuser"}})
	mustNotFound("alice-kubeconfig", &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-kubeconfig", Namespace: "kubeuser"}})
	mustExist("bob-key (different user, must survive)",
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bob-key", Namespace: "kubeuser"}})
	mustExist("bob's shadow secret (different user, must survive)",
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "bob-rotation-temp", Namespace: "kubeuser"}})
}

// Issue #146: <user>-issuance-temp and <user>-rotation-temp are reserved names.
// The operator no longer writes them, so whatever sits there when a User is
// deleted is a leftover of an older release (which may hold a private key) or
// an object somebody else planted, and neither need carry the user label. The
// unlabelled rows prove the finalizer deletes both by name: the label-selector
// pass lists from the cache and cannot reach them, so without the by-name
// entries (the rotation one was missing before the fix) the Secret would
// outlive its User and wait for the next User of that name. bob's Secrets
// must survive, or the by-name list is wrong.
func TestCleanupUserResources_DeletesReservedKeySecretsByName(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
	userLabel := map[string]string{"auth.openkube.io/user": "alice"}

	tests := []struct {
		name   string
		suffix string
		labels map[string]string
	}{
		{name: "issuance, labelled", suffix: "-issuance-temp", labels: userLabel},
		{name: "issuance, unlabelled", suffix: "-issuance-temp"},
		{name: "rotation, labelled", suffix: "-rotation-temp", labels: userLabel},
		{name: "rotation, unlabelled", suffix: "-rotation-temp"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			user := &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "uid-123"}}
			aliceSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "alice" + tc.suffix, Namespace: "kubeuser", Labels: tc.labels},
				Data:       map[string][]byte{"key.pem": []byte("not-read")},
			}
			bobSecret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "bob" + tc.suffix, Namespace: "kubeuser"},
				Data:       map[string][]byte{"key.pem": []byte("bob")},
			}

			cli := fake.NewClientBuilder().
				WithScheme(newScheme(t)).
				WithObjects(user, aliceSecret, bobSecret).
				Build()

			if err := CleanupUserResources(context.Background(), cli, user); err != nil {
				t.Fatalf("CleanupUserResources returned unexpected error: %v", err)
			}

			err := cli.Get(context.Background(), client.ObjectKeyFromObject(aliceSecret), &corev1.Secret{})
			if !apierrors.IsNotFound(err) {
				t.Errorf("%s: expected NotFound, got %v: a Secret at a reserved key name would outlive its User", aliceSecret.Name, err)
			}
			if err := cli.Get(context.Background(), client.ObjectKeyFromObject(bobSecret), &corev1.Secret{}); err != nil {
				t.Errorf("%s (different user, must survive): %v", bobSecret.Name, err)
			}
		})
	}
}

// Regression test for issue #54: partial cleanup failures must surface as an
// error so the caller can retain the finalizer and requeue. Silently swallowing
// errors here previously caused permanent resource leaks: the finalizer would
// be stripped even when Secrets, CSRs, or RoleBindings failed to delete.
func TestCleanupUserResources_PropagatesDeletionErrors(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	user := &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "uid-123"}}

	injected := errors.New("simulated API failure")

	tests := []struct {
		name         string
		objects      []client.Object
		funcs        interceptor.Funcs
		wantContains string
	}{
		{
			name: "fixed secret delete fails",
			objects: []client.Object{
				user,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-key", Namespace: "kubeuser"}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if s, ok := obj.(*corev1.Secret); ok && s.Name == "alice-key" {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete Secret kubeuser/alice-key",
		},
		{
			// A Secret at a reserved key name that cannot be deleted must
			// hold the finalizer, otherwise the User disappears and the
			// Secret (possibly a private key of an older release) stays.
			name: "reserved issuance key secret delete fails",
			objects: []client.Object{
				user,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-issuance-temp", Namespace: "kubeuser"}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if s, ok := obj.(*corev1.Secret); ok && s.Name == "alice-issuance-temp" {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete Secret kubeuser/alice-issuance-temp",
		},
		{
			// Issue #146: the same for the reserved rotation name. The
			// Secret is unlabelled, so only the by-name delete can fail.
			name: "reserved rotation key secret delete fails",
			objects: []client.Object{
				user,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-rotation-temp", Namespace: "kubeuser"}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if s, ok := obj.(*corev1.Secret); ok && s.Name == "alice-rotation-temp" {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete Secret kubeuser/alice-rotation-temp",
		},
		{
			name: "labelled secret list fails",
			objects: []client.Object{
				user,
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
					Name: "alice-rotation-temp", Namespace: "kubeuser",
					Labels: map[string]string{"auth.openkube.io/user": "alice"},
				}},
			},
			funcs: interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, ok := list.(*corev1.SecretList); ok {
						return injected
					}
					return c.List(ctx, list, opts...)
				},
			},
			wantContains: "list labelled Secrets",
		},
		{
			name: "csr delete fails",
			objects: []client.Object{
				user,
				&certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{
					Name:   "alice-renewal-uid12345",
					Labels: map[string]string{"auth.openkube.io/user": "alice"},
				}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*certv1.CertificateSigningRequest); ok {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete CSR alice-renewal-uid12345",
		},
		{
			name: "rolebinding delete fails",
			objects: []client.Object{
				user,
				&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
					Name: "alice-rb", Namespace: "team-a",
					Labels: map[string]string{"auth.openkube.io/user": "alice"},
				}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*rbacv1.RoleBinding); ok {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete RoleBinding team-a/alice-rb",
		},
		{
			name: "clusterrolebinding delete fails",
			objects: []client.Object{
				user,
				&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
					Name:   "alice-crb",
					Labels: map[string]string{"auth.openkube.io/user": "alice"},
				}},
			},
			funcs: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok {
						return injected
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			wantContains: "delete ClusterRoleBinding alice-crb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cli := fake.NewClientBuilder().
				WithScheme(newScheme(t)).
				WithObjects(tc.objects...).
				WithInterceptorFuncs(tc.funcs).
				Build()

			err := CleanupUserResources(context.Background(), cli, user)
			if err == nil {
				t.Fatalf("issue #54 regression: expected error from CleanupUserResources when %q, got nil: finalizer would be stripped and resources leaked", tc.name)
			}
			if !errors.Is(err, injected) {
				t.Errorf("expected error chain to wrap the injected failure via %%w, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantContains) {
				t.Errorf("expected error to name the failing resource (%q), got %q", tc.wantContains, err.Error())
			}
		})
	}
}

// Aggregation test: multiple simultaneous failures must all surface, so
// operators see the full blast radius of a cleanup that could not complete.
func TestCleanupUserResources_AggregatesMultipleErrors(t *testing.T) {
	t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")

	user := &authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "uid-123"}}
	objects := []client.Object{
		user,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-key", Namespace: "kubeuser"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-issuance-temp", Namespace: "kubeuser"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-rotation-temp", Namespace: "kubeuser"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-kubeconfig", Namespace: "kubeuser"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
			Name:   "alice-crb",
			Labels: map[string]string{"auth.openkube.io/user": "alice"},
		}},
	}

	failAll := errors.New("api down")
	cli := fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(objects...).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				return failAll
			},
		}).
		Build()

	err := CleanupUserResources(context.Background(), cli, user)
	if err == nil {
		t.Fatal("expected aggregated error, got nil")
	}
	msg := err.Error()
	// Every entry of the by-name list is attempted even after an earlier one
	// fails: a loop that stops at alice-key would leave the reserved key
	// names and the kubeconfig behind without reporting them.
	for _, want := range []string{"alice-key", "alice-issuance-temp", "alice-rotation-temp", "alice-kubeconfig", "alice-crb"} {
		if !strings.Contains(msg, want) {
			t.Errorf("aggregated error should name %q, got %q", want, msg)
		}
	}
}
