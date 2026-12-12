/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
)

// Regression tests for issue #71: the controller caps status.renewalHistory
// at 10 entries, but the CRD schema had no matching bound, so a direct write
// to the status subresource could grow the User object without limit.
var _ = Describe("User status schema (issue #71)", func() {
	ctx := context.Background()

	history := func(n int) []authv1alpha1.RenewalAttempt {
		h := make([]authv1alpha1.RenewalAttempt, n)
		for i := range h {
			h[i] = authv1alpha1.RenewalAttempt{
				Timestamp: metav1.Now(),
				Message:   fmt.Sprintf("attempt-%d", i),
			}
		}
		return h
	}

	It("bounds status.renewalHistory at 10 entries", func() {
		key := types.NamespacedName{Name: "issue71-renewal-history"}
		u := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name},
			Spec: authv1alpha1.UserSpec{
				Auth: &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
			},
		}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		By("accepting a history at the cap")
		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		u.Status.RenewalHistory = history(10)
		Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())

		By("rejecting a history over the cap")
		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		u.Status.RenewalHistory = history(11)
		err := k8sClient.Status().Update(ctx, u)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(),
			"status.renewalHistory with 11 entries must be rejected by the CRD schema (maxItems=10), got: %v", err)
	})
})

// Regression tests for issue #70: mutual exclusion of existingRole and
// existingClusterRole was enforced only by the webhook and the controller, so
// with the webhook unavailable (failurePolicy=Ignore, or bypassed) an invalid
// User could be persisted and every reconcile of its RBAC would fail. The CRD
// now enforces it at admission via a CEL rule.
var _ = Describe("User spec schema: roles[] exclusivity (issue #70)", func() {
	ctx := context.Background()

	userWithRole := func(name string, role authv1alpha1.RoleSpec) *authv1alpha1.User {
		return &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authv1alpha1.UserSpec{
				Auth:  &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
				Roles: []authv1alpha1.RoleSpec{role},
			},
		}
	}

	DescribeTable("admission of a single roles[] entry",
		func(name string, role authv1alpha1.RoleSpec, wantValid bool) {
			u := userWithRole(name, role)
			err := k8sClient.Create(ctx, u)
			if err == nil {
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
			}
			if wantValid {
				Expect(err).NotTo(HaveOccurred())
				return
			}
			Expect(apierrors.IsInvalid(err)).To(BeTrue(),
				"roles[] entry %+v must be rejected by the CRD's exactly-one-of rule, got: %v", role, err)
			Expect(err.Error()).To(ContainSubstring("exactly one of existingRole or existingClusterRole must be set"))
		},
		Entry("existingRole only", "issue70-role-only",
			authv1alpha1.RoleSpec{Namespace: "default", ExistingRole: "view"}, true),
		Entry("existingClusterRole only", "issue70-clusterrole-only",
			authv1alpha1.RoleSpec{Namespace: "default", ExistingClusterRole: "view"}, true),
		Entry("both set", "issue70-both",
			authv1alpha1.RoleSpec{Namespace: "default", ExistingRole: "view", ExistingClusterRole: "view"}, false),
		Entry("neither set", "issue70-neither",
			authv1alpha1.RoleSpec{Namespace: "default"}, false),
	)

	// Go's omitempty never sends "", but kubectl apply of `existingRole: ""`
	// does. The webhook and controller treat "" as unset, so the CRD must too.
	It("treats an explicit empty string as unset", func() {
		create := func(name, roleFields string) error {
			var spec map[string]any
			Expect(json.Unmarshal([]byte(`{"auth":{"type":"x509","ttl":"24h"},"roles":[{"namespace":"default",`+roleFields+`}]}`),
				&spec)).To(Succeed())
			u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
			u.SetGroupVersionKind(authv1alpha1.GroupVersion.WithKind("User"))
			u.SetName(name)
			err := k8sClient.Create(ctx, u)
			if err == nil {
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
			}
			return err
		}

		Expect(create("issue70-empty-plus-cluster", `"existingRole":"","existingClusterRole":"view"`)).To(Succeed(),
			`existingRole: "" alongside existingClusterRole must be accepted`)

		err := create("issue70-empty-both", `"existingRole":"","existingClusterRole":""`)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(),
			`two explicit empty strings must be rejected as "neither set", got: %v`, err)
	})
})

// Regression tests for issue #61: status.expiryTime moved from a plain string
// to *metav1.Time without a CRD version bump. That is only safe if both wire
// directions are unchanged: objects persisted by the string-typed controller
// must decode into the typed field, and the typed field must serialize to the
// exact RFC3339 form that kubectl jsonpath, docs and scripts already read.
var _ = Describe("User status schema: expiryTime wire format (issue #61)", func() {
	ctx := context.Background()

	It("round-trips between the legacy string form and *metav1.Time", func() {
		key := types.NamespacedName{Name: "issue61-expirytime"}
		u := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name},
			Spec: authv1alpha1.UserSpec{
				Auth: &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
			},
		}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		const legacy = "2027-01-02T03:04:05Z"

		By("writing status.expiryTime as the string the old controller produced")
		raw := &unstructured.Unstructured{}
		raw.SetGroupVersionKind(authv1alpha1.GroupVersion.WithKind("User"))
		Expect(k8sClient.Get(ctx, key, raw)).To(Succeed())
		Expect(unstructured.SetNestedField(raw.Object, legacy, "status", "expiryTime")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, raw)).To(Succeed())

		By("reading it back through the typed client")
		var typed authv1alpha1.User
		Expect(k8sClient.Get(ctx, key, &typed)).To(Succeed())
		Expect(typed.Status.ExpiryTime).NotTo(BeNil(), "legacy string expiryTime must decode into *metav1.Time")
		Expect(typed.Status.ExpiryTime.UTC().Format(time.RFC3339)).To(Equal(legacy))

		By("writing through the typed client and reading the raw string back")
		next := metav1.NewTime(typed.Status.ExpiryTime.Add(time.Hour))
		typed.Status.ExpiryTime = &next
		Expect(k8sClient.Status().Update(ctx, &typed)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, raw)).To(Succeed())
		got, _, err := unstructured.NestedString(raw.Object, "status", "expiryTime")
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(Equal("2027-01-02T04:04:05Z"),
			"typed expiryTime must serialize to the same RFC3339 string the string-typed field stored")
	})
})

// Regression tests for issue #62: status.phase and status.rotationStep are
// now CRD enums. Every value the controller writes must be in the enum, or
// a User holding it has every later Status().Update() rejected and wedges.
var _ = Describe("User status schema: phase and rotationStep enums (issue #62)", func() {
	ctx := context.Background()

	It("accepts every phase and rotation step the controller writes, rejects others", func() {
		key := types.NamespacedName{Name: "issue62-status-enums"}
		u := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name},
			Spec: authv1alpha1.UserSpec{
				Auth: &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
			},
		}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		for _, phase := range []authv1alpha1.UserPhase{
			authv1alpha1.PhasePending,
			authv1alpha1.PhaseActive,
			authv1alpha1.PhaseReady,
			authv1alpha1.PhaseRenewing,
			authv1alpha1.PhaseExpired,
			authv1alpha1.PhaseError,
		} {
			Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
			u.Status.Phase = phase
			Expect(k8sClient.Status().Update(ctx, u)).To(Succeed(),
				"status.phase %q is written by the controller and must be in the CRD enum", phase)
		}

		for _, step := range []authv1alpha1.RotationStep{
			authv1alpha1.RotationStepGeneratingKey,
			authv1alpha1.RotationStepCreatingCSR,
			authv1alpha1.RotationStepWaitingForApproval,
			authv1alpha1.RotationStepPerformingAtomicFlip,
			authv1alpha1.RotationStepFinalizing,
		} {
			Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
			u.Status.RotationStep = step
			Expect(k8sClient.Status().Update(ctx, u)).To(Succeed(),
				"status.rotationStep %q is written by the controller and must be in the CRD enum", step)
		}

		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		u.Status.Phase = "Bogus"
		err := k8sClient.Status().Update(ctx, u)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(), "unknown status.phase must be rejected by the CRD enum, got: %v", err)

		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		u.Status.RotationStep = "Bogus"
		err = k8sClient.Status().Update(ctx, u)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(), "unknown status.rotationStep must be rejected by the CRD enum, got: %v", err)
	})
})

// Regression tests for issue #89: spec.defaultNamespace becomes the generated
// kubeconfig's context namespace, so the CRD schema must hold it to a
// DNS-1123 label even when the validating webhook is bypassed.
var _ = Describe("User spec schema: defaultNamespace (issue #89)", func() {
	ctx := context.Background()

	newUser := func(name, namespace string) *authv1alpha1.User {
		return &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authv1alpha1.UserSpec{
				Auth:             &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
				DefaultNamespace: namespace,
			},
		}
	}

	It("accepts a DNS-1123 label, including one for a namespace that does not exist", func() {
		u := newUser("issue89-valid", "team-payments")
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
	})

	DescribeTable("rejects values that are not DNS-1123 labels",
		func(name, namespace string) {
			err := k8sClient.Create(ctx, newUser(name, namespace))
			Expect(apierrors.IsInvalid(err)).To(BeTrue(),
				"spec.defaultNamespace %q must be rejected by the CRD schema, got: %v", namespace, err)
		},
		Entry("uppercase and underscore", "issue89-invalid-chars", "Team_Foo"),
		Entry("longer than 63 characters", "issue89-too-long", strings.Repeat("a", 64)),
	)
})

// Regression tests for issue #102: spec.email and the bootstrap status fields.
// The CRD schema is the only check left when the validating webhook is
// bypassed, so it must agree with helpers.ValidateEmail on every input.
var _ = Describe("User schema: email and bootstrap status (issue #102)", func() {
	ctx := context.Background()

	newUser := func(name string, email *string) *authv1alpha1.User {
		return &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authv1alpha1.UserSpec{
				Auth:  &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
				Email: email,
			},
		}
	}

	It("stores a valid email and still accepts a User without one", func() {
		with := newUser("issue102-with-email", &[]string{"alice.smith+k8s@mail.example.com"}[0])
		Expect(k8sClient.Create(ctx, with)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, with) })

		var got authv1alpha1.User
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: with.Name}, &got)).To(Succeed())
		Expect(got.Spec.Email).To(HaveValue(Equal("alice.smith+k8s@mail.example.com")),
			"spec.email must survive a round trip, not be pruned")

		without := newUser("issue102-no-email", nil)
		Expect(k8sClient.Create(ctx, without)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, without) })
	})

	It("gives the same verdict as helpers.ValidateEmail on every input", func() {
		longLocal := strings.Repeat("a", 64)
		for i, email := range []string{
			"alice@example.com",
			"Alice_1@Example.COM",
			longLocal + "@example.com",
			"alice@xn--bcher-kva.example",
			"",
			"alice.example.com",
			"alice@localhost",
			"alice@10.0.0.1",
			"Alice <alice@example.com>",
			"alice@example.com,mallory@example.com",
			"alice@example.com\r\nBcc: mallory@example.com",
			"alice@example.com\n",
			"-oQ/tmp@example.com",
			"alice..smith@example.com",
			"alice%example.org@example.com",
			"{{.Token}}@example.com",
			"älice@example.com",
			longLocal + "a@example.com",
			"a@" + strings.Repeat(strings.Repeat("b", 60)+".", 5) + "example.com",
		} {
			u := newUser(fmt.Sprintf("issue102-agree-%d", i), &email)
			err := k8sClient.Create(ctx, u)
			if err == nil {
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })
			}
			if helpers.ValidateEmail(&email) == nil {
				Expect(err).NotTo(HaveOccurred(), "the webhook accepts %q, so must the CRD schema", email)
			} else {
				Expect(apierrors.IsInvalid(err)).To(BeTrue(),
					"the webhook rejects %q, so must the CRD schema, got: %v", email, err)
			}
		}
	})

	It("accepts every bootstrap phase, rejects others, and stores the token expiry", func() {
		key := types.NamespacedName{Name: "issue102-bootstrap-status"}
		u := newUser(key.Name, nil)
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, u) })

		expiry := metav1.NewTime(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
		for _, phase := range []authv1alpha1.BootstrapPhase{
			authv1alpha1.BootstrapPhaseNotConfigured,
			authv1alpha1.BootstrapPhasePending,
			authv1alpha1.BootstrapPhaseSent,
			authv1alpha1.BootstrapPhaseConsumed,
		} {
			Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
			u.Status.BootstrapPhase = phase
			u.Status.BootstrapTokenExpiresAt = &expiry
			Expect(k8sClient.Status().Update(ctx, u)).To(Succeed(),
				"status.bootstrapPhase %q must be in the CRD enum", phase)
		}

		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		Expect(u.Status.BootstrapPhase).To(Equal(authv1alpha1.BootstrapPhaseConsumed))
		Expect(u.Status.BootstrapTokenExpiresAt).NotTo(BeNil(), "status.bootstrapTokenExpiresAt must not be pruned")
		Expect(u.Status.BootstrapTokenExpiresAt.Time.Equal(expiry.Time)).To(BeTrue())

		// Clearing both fields must work: an existing User has neither, and
		// the user controller writes status without them.
		u.Status.BootstrapPhase = ""
		u.Status.BootstrapTokenExpiresAt = nil
		Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())

		Expect(k8sClient.Get(ctx, key, u)).To(Succeed())
		Expect(u.Status.BootstrapPhase).To(BeEmpty())
		Expect(u.Status.BootstrapTokenExpiresAt).To(BeNil())
		u.Status.BootstrapPhase = "Bogus"
		err := k8sClient.Status().Update(ctx, u)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(),
			"unknown status.bootstrapPhase must be rejected by the CRD enum, got: %v", err)
	})
})
