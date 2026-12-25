package rbac

import (
	"context"
	"errors"
	"strings"
	"testing"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var errAPI = errors.New("apiserver unavailable")

// failOn returns interceptor funcs that fail one verb for objects of the
// same Go type as kind, and pass everything else through.
func failOn(verb string, kind any, err error) interceptor.Funcs {
	same := func(obj any) bool {
		switch kind.(type) {
		case *rbacv1.Role:
			_, ok := obj.(*rbacv1.Role)
			return ok
		case *rbacv1.ClusterRole:
			_, ok := obj.(*rbacv1.ClusterRole)
			return ok
		case *rbacv1.RoleBinding:
			_, ok := obj.(*rbacv1.RoleBinding)
			return ok
		case *rbacv1.ClusterRoleBinding:
			_, ok := obj.(*rbacv1.ClusterRoleBinding)
			return ok
		case *rbacv1.RoleBindingList:
			_, ok := obj.(*rbacv1.RoleBindingList)
			return ok
		case *rbacv1.ClusterRoleBindingList:
			_, ok := obj.(*rbacv1.ClusterRoleBindingList)
			return ok
		}
		return false
	}
	return interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if verb == "get" && same(obj) {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if verb == "list" && same(list) {
				return err
			}
			return c.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if verb == "create" && same(obj) {
				return err
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if verb == "update" && same(obj) {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if verb == "delete" && same(obj) {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	}
}

func rbacSeed() []client.Object {
	return []client.Object{
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "dev"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "writer", Namespace: "dev"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "view"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit"}},
	}
}

// ownedRoleBinding is a Role binding as the controller would have created it
// for alice, with the subject and RoleRef overridable.
func ownedRoleBinding(roleName, subject string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      roleBindingName("alice", "dev", "Role", roleName),
			Namespace: "dev",
			Labels:    map[string]string{authv1alpha1.UserLabel: "alice"},
		},
		Subjects: []rbacv1.Subject{{Kind: "User", Name: subject}},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: roleName},
	}
}

// staleRoleRefBinding sits under the generated name of alice's dev/reader
// Role binding but points at a different Role, as after a RoleRef edit.
func staleRoleRefBinding() *rbacv1.RoleBinding {
	rb := ownedRoleBinding("writer", "alice")
	rb.Name = roleBindingName("alice", "dev", "Role", "reader")
	return rb
}

func ownedClusterRoleBinding(roleName, subject string) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   clusterRoleBindingName("alice", roleName),
			Labels: map[string]string{authv1alpha1.UserLabel: "alice"},
		},
		Subjects: []rbacv1.Subject{{Kind: "User", Name: subject}},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: roleName},
	}
}

func TestReconcileRoleBindings_InvalidSpec(t *testing.T) {
	tests := []struct {
		name    string
		roles   []authv1alpha1.RoleSpec
		wantErr string
	}{
		{
			name:    "neither role kind set",
			roles:   []authv1alpha1.RoleSpec{{Namespace: "dev"}},
			wantErr: "either existingRole or existingClusterRole must be specified for namespace dev",
		},
		{
			name:    "both role kinds set",
			roles:   []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader", ExistingClusterRole: "view"}},
			wantErr: "cannot specify both existingRole and existingClusterRole for namespace dev",
		},
		{
			name:    "missing Role",
			roles:   []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "missing"}},
			wantErr: "role missing not found in namespace dev",
		},
		{
			name:    "missing ClusterRole",
			roles:   []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingClusterRole: "missing"}},
			wantErr: "clusterrole missing not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).WithObjects(rbacSeed()...).Build()
			err := ReconcileRoleBindings(context.Background(), cli, nil, testUser(tt.roles, nil))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			var rbs rbacv1.RoleBindingList
			if err := cli.List(context.Background(), &rbs); err != nil {
				t.Fatal(err)
			}
			if len(rbs.Items) != 0 {
				t.Fatalf("%d RoleBindings created for an invalid spec", len(rbs.Items))
			}
		})
	}
}

func TestReconcileRoleBindings_APIErrors(t *testing.T) {
	roleEntry := []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}}
	clusterRoleEntry := []authv1alpha1.RoleSpec{{Namespace: "dev", ExistingClusterRole: "view"}}

	tests := []struct {
		name     string
		roles    []authv1alpha1.RoleSpec
		existing []client.Object
		funcs    interceptor.Funcs
		wantErr  string
	}{
		{
			name:    "list fails",
			roles:   roleEntry,
			funcs:   failOn("list", &rbacv1.RoleBindingList{}, errAPI),
			wantErr: "failed to list existing RoleBindings",
		},
		{
			name:    "Role lookup fails",
			roles:   roleEntry,
			funcs:   failOn("get", &rbacv1.Role{}, errAPI),
			wantErr: "failed to get role reader in namespace dev",
		},
		{
			name:    "ClusterRole lookup fails",
			roles:   clusterRoleEntry,
			funcs:   failOn("get", &rbacv1.ClusterRole{}, errAPI),
			wantErr: "failed to get clusterrole view",
		},
		{
			name:    "create fails",
			roles:   roleEntry,
			funcs:   failOn("create", &rbacv1.RoleBinding{}, errAPI),
			wantErr: "failed to create RoleBinding",
		},
		{
			name:     "update of a drifted subject fails",
			roles:    roleEntry,
			existing: []client.Object{ownedRoleBinding("reader", "mallory")},
			funcs:    failOn("update", &rbacv1.RoleBinding{}, errAPI),
			wantErr:  "failed to update RoleBinding",
		},
		{
			name:     "delete for a RoleRef change fails",
			roles:    roleEntry,
			existing: []client.Object{staleRoleRefBinding()},
			funcs:    failOn("delete", &rbacv1.RoleBinding{}, errAPI),
			wantErr:  "failed to delete RoleBinding",
		},
		{
			name:     "delete of an outdated binding fails",
			roles:    nil,
			existing: []client.Object{ownedRoleBinding("reader", "alice")},
			funcs:    failOn("delete", &rbacv1.RoleBinding{}, errAPI),
			wantErr:  "failed to delete outdated RoleBinding",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed := append(rbacSeed(), tt.existing...)
			cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
				WithObjects(seed...).WithInterceptorFuncs(tt.funcs).Build()
			err := ReconcileRoleBindings(context.Background(), cli, nil, testUser(tt.roles, nil))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			if !errors.Is(err, errAPI) {
				t.Fatalf("err %v does not wrap the API error", err)
			}
		})
	}
}

// TestReconcileRoleBindings_RoleRefChangeDeleteAndCreate covers the
// delete-then-create path for an immutable RoleRef: a delete that finds the
// binding already gone is fine, and a failing create is reported.
func TestReconcileRoleBindings_RoleRefChangeDeleteAndCreate(t *testing.T) {
	stale := staleRoleRefBinding()
	desiredName := stale.Name

	t.Run("binding already gone on delete", func(t *testing.T) {
		ctx := context.Background()
		// The binding disappears concurrently: the delete removes it but
		// reports NotFound, as when someone else deleted it first.
		funcs := interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := c.Delete(ctx, obj, opts...); err != nil {
					return err
				}
				return apierrors.NewNotFound(rbacv1.Resource("rolebindings"), obj.GetName())
			},
		}
		cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
			WithObjects(append(rbacSeed(), stale.DeepCopy())...).WithInterceptorFuncs(funcs).Build()
		err := ReconcileRoleBindings(ctx, cli, nil,
			testUser([]authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}}, nil))
		if err != nil {
			t.Fatalf("NotFound on delete must not fail the reconcile: %v", err)
		}
		got := &rbacv1.RoleBinding{}
		if err := cli.Get(ctx, types.NamespacedName{Name: desiredName, Namespace: "dev"}, got); err != nil {
			t.Fatal(err)
		}
		if got.RoleRef.Name != "reader" {
			t.Fatalf("RoleRef = %+v, want the recreated binding for reader", got.RoleRef)
		}
	})

	t.Run("create after delete fails", func(t *testing.T) {
		cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
			WithObjects(append(rbacSeed(), stale.DeepCopy())...).
			WithInterceptorFuncs(failOn("create", &rbacv1.RoleBinding{}, errAPI)).Build()
		err := ReconcileRoleBindings(context.Background(), cli, nil,
			testUser([]authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}}, nil))
		if err == nil || !strings.Contains(err.Error(), "failed to create RoleBinding") || !errors.Is(err, errAPI) {
			t.Fatalf("err = %v, want the wrapped create failure", err)
		}
	})
}

func TestReconcileRoleBindings_RepairsSubjectAndDropsOutdated(t *testing.T) {
	ctx := context.Background()
	drifted := ownedRoleBinding("reader", "mallory")
	outdated := ownedRoleBinding("writer", "alice")
	cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
		WithObjects(append(rbacSeed(), drifted, outdated)...).Build()

	user := testUser([]authv1alpha1.RoleSpec{{Namespace: "dev", ExistingRole: "reader"}}, nil)
	if err := ReconcileRoleBindings(ctx, cli, nil, user); err != nil {
		t.Fatalf("ReconcileRoleBindings() = %v", err)
	}

	got := &rbacv1.RoleBinding{}
	if err := cli.Get(ctx, types.NamespacedName{Name: drifted.Name, Namespace: "dev"}, got); err != nil {
		t.Fatal(err)
	}
	if len(got.Subjects) != 1 || got.Subjects[0].Name != "alice" {
		t.Fatalf("subject not repaired: %+v", got.Subjects)
	}
	err := cli.Get(ctx, types.NamespacedName{Name: outdated.Name, Namespace: "dev"}, &rbacv1.RoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("outdated RoleBinding still present (err=%v)", err)
	}
}

func TestReconcileClusterRoleBindings_Errors(t *testing.T) {
	tests := []struct {
		name         string
		clusterRoles []authv1alpha1.ClusterRoleSpec
		existing     []client.Object
		funcs        interceptor.Funcs
		wantErr      string
		wantWrapped  bool
	}{
		{
			name:         "missing ClusterRole",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "missing"}},
			wantErr:      "clusterrole missing not found",
		},
		{
			name:         "list fails",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}},
			funcs:        failOn("list", &rbacv1.ClusterRoleBindingList{}, errAPI),
			wantErr:      "failed to list existing ClusterRoleBindings",
			wantWrapped:  true,
		},
		{
			name:         "ClusterRole lookup fails",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}},
			funcs:        failOn("get", &rbacv1.ClusterRole{}, errAPI),
			wantErr:      "failed to get clusterrole view",
			wantWrapped:  true,
		},
		{
			name:         "create fails",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}},
			funcs:        failOn("create", &rbacv1.ClusterRoleBinding{}, errAPI),
			wantErr:      "failed to create ClusterRoleBinding",
			wantWrapped:  true,
		},
		{
			name:         "update of a drifted subject fails",
			clusterRoles: []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}},
			existing:     []client.Object{ownedClusterRoleBinding("view", "mallory")},
			funcs:        failOn("update", &rbacv1.ClusterRoleBinding{}, errAPI),
			wantErr:      "failed to update ClusterRoleBinding",
			wantWrapped:  true,
		},
		{
			name:        "delete of an outdated binding fails",
			existing:    []client.Object{ownedClusterRoleBinding("edit", "alice")},
			funcs:       failOn("delete", &rbacv1.ClusterRoleBinding{}, errAPI),
			wantErr:     "failed to delete outdated ClusterRoleBinding",
			wantWrapped: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
				WithObjects(append(rbacSeed(), tt.existing...)...).WithInterceptorFuncs(tt.funcs).Build()
			err := ReconcileClusterRoleBindings(context.Background(), cli, testUser(nil, tt.clusterRoles))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			if tt.wantWrapped && !errors.Is(err, errAPI) {
				t.Fatalf("err %v does not wrap the API error", err)
			}
		})
	}
}

func TestReconcileClusterRoleBindings_RepairsSubjectAndDropsOutdated(t *testing.T) {
	ctx := context.Background()
	drifted := ownedClusterRoleBinding("view", "mallory")
	outdated := ownedClusterRoleBinding("edit", "alice")
	cli := fake.NewClientBuilder().WithScheme(bindingsScheme(t)).
		WithObjects(append(rbacSeed(), drifted, outdated)...).Build()

	user := testUser(nil, []authv1alpha1.ClusterRoleSpec{{ExistingClusterRole: "view"}})
	if err := ReconcileClusterRoleBindings(ctx, cli, user); err != nil {
		t.Fatalf("ReconcileClusterRoleBindings() = %v", err)
	}

	got := &rbacv1.ClusterRoleBinding{}
	if err := cli.Get(ctx, types.NamespacedName{Name: drifted.Name}, got); err != nil {
		t.Fatal(err)
	}
	if len(got.Subjects) != 1 || got.Subjects[0].Name != "alice" {
		t.Fatalf("subject not repaired: %+v", got.Subjects)
	}
	err := cli.Get(ctx, types.NamespacedName{Name: outdated.Name}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("outdated ClusterRoleBinding still present (err=%v)", err)
	}
}
