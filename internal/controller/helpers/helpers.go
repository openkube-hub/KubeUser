/*
Copyright 2026.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package helpers

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	DefaultKubeconfigClusterName = "cluster"
	DefaultKubeconfigNamespace   = "default"
)

// GetKubeconfigNamespace returns the context namespace for the user's
// generated kubeconfig, falling back to "default" when spec.defaultNamespace is unset.
func GetKubeconfigNamespace(user *authv1alpha1.User) string {
	if user.Spec.DefaultNamespace == "" {
		return DefaultKubeconfigNamespace
	}
	return user.Spec.DefaultNamespace
}

// GetAutoRenew returns the autoRenew value with default of true if not specified
func GetAutoRenew(user *authv1alpha1.User) bool {
	if user.Spec.Auth == nil {
		return true // Default to true
	}
	if user.Spec.Auth.AutoRenew == nil {
		return true // Default to true
	}
	return *user.Spec.Auth.AutoRenew
}

// GetKubeUserNamespace returns the namespace where all KubeUser resources should be created
func GetKubeUserNamespace() string {
	namespace := os.Getenv("KUBEUSER_NAMESPACE")
	if namespace == "" {
		namespace = "kubeuser" // fallback to default
	}
	return namespace
}

// GetKubeconfigClusterName returns the cluster name used in generated kubeconfigs.
func GetKubeconfigClusterName() string {
	clusterName := os.Getenv("KUBEUSER_CLUSTER_NAME")
	if clusterName == "" {
		return DefaultKubeconfigClusterName
	}
	return clusterName
}

// ValidateKubeconfigClusterName enforces the DNS-1123 label rule
// (^[a-z0-9]([-a-z0-9]*[a-z0-9])?$, at most 63 characters) so that generated
// kubeconfig cluster and context names are safe for downstream tooling
// (kubectl, kubectx, GitOps flows) that assume DNS-safe identifiers.
func ValidateKubeconfigClusterName(clusterName string) error {
	if clusterName == "" {
		return fmt.Errorf("cluster name must not be empty")
	}
	if errs := validation.IsDNS1123Label(clusterName); len(errs) > 0 {
		return fmt.Errorf("cluster name %q is not a valid DNS-1123 label: %s", clusterName, strings.Join(errs, "; "))
	}
	return nil
}

// ValidateDefaultNamespace enforces the DNS-1123 label rule on
// spec.defaultNamespace. An empty value is valid and means "default".
func ValidateDefaultNamespace(namespace string) error {
	if namespace == "" {
		return nil
	}
	if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
		return fmt.Errorf("spec.defaultNamespace %q is not a valid DNS-1123 label: %s", namespace, strings.Join(errs, "; "))
	}
	return nil
}

const (
	// EmailMaxLength is the RFC 5321 limit on a forward path. It mirrors the
	// MaxLength marker on UserSpec.Email.
	EmailMaxLength = 254
	// EmailLocalPartMaxLength is the RFC 5321 limit on the part before the @.
	EmailLocalPartMaxLength = 64
	// EmailPattern is the only address grammar spec.email accepts. It must
	// stay identical to the expression in the CEL rule on UserSpec.Email, so
	// that the CRD schema and the webhook cannot disagree;
	// TestEmailPatternMatchesCRDs fails when they drift.
	EmailPattern = `^[A-Za-z0-9_][A-Za-z0-9_+-]*([.][A-Za-z0-9_+-]+)*@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?[.])+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])$`
)

var emailRegexp = regexp.MustCompile(EmailPattern)

// ValidateEmail enforces the spec.email contract: nil is valid and means no
// address, anything else must be a single plain ASCII address. The grammar is
// deliberately narrower than RFC 5322 because the value ends up in mail
// headers and links; it can be widened later without invalidating stored
// objects, but not narrowed.
//
// The error never contains the address, so callers may put it in status, events
// or logs without leaking personal data. Code that sends mail must call this
// again before use: a stored value can predate a rule change.
func ValidateEmail(email *string) error {
	if email == nil {
		return nil
	}
	v := *email
	if len(v) > EmailMaxLength || strings.IndexByte(v, '@') > EmailLocalPartMaxLength || !emailRegexp.MatchString(v) {
		return fmt.Errorf("spec.email is not a valid email address: expected a single plain ASCII address such as "+
			"user@example.com, at most %d characters with at most %d before the @",
			EmailMaxLength, EmailLocalPartMaxLength)
	}
	return nil
}

func CreateOrUpdate(ctx context.Context, r client.Client, obj client.Object) error {
	key := types.NamespacedName{Name: obj.GetName(), Namespace: obj.GetNamespace()}
	existing := obj.DeepCopyObject().(client.Object)
	err := r.Get(ctx, key, existing)
	if apierrors.IsNotFound(err) {
		return r.Create(ctx, obj)
	} else if err != nil {
		return err
	}
	obj.SetResourceVersion(existing.GetResourceVersion())
	return r.Update(ctx, obj)
}

// UpdateUserStatus calculates and updates the user status fields in memory based on current state.
// Returns true if any status field was modified, false if the status was already correct.
// This is a pure in-memory mutator that performs no API writes.
func UpdateUserStatus(ctx context.Context, r client.Client, user *authv1alpha1.User) (bool, error) {
	logger := logf.FromContext(ctx)
	logger.Info("Calculating user status", "name", user.Name, "currentPhase", user.Status.Phase)

	// CRITICAL: Protect the Renewing state from being overwritten
	// When a user is in the Renewing phase, the rotation state machine owns the status
	// and RBAC reconciliation must not interfere with it
	if user.Status.Phase == authv1alpha1.PhaseRenewing {
		logger.Info("User is in Renewing phase, skipping status update to preserve rotation state")
		return false, nil
	}

	// Track if any changes were made
	changed := false

	// Calculate new phase and message
	var newPhase authv1alpha1.UserPhase
	var newMessage string

	// Check if user certificate has expired (only if ExpiryTime is set)
	if user.Status.ExpiryTime != nil {
		if time.Now().After(user.Status.ExpiryTime.Time) {
			newPhase = authv1alpha1.PhaseExpired
			newMessage = "User certificate has expired"
			logger.Info("User certificate has expired", "expiry", user.Status.ExpiryTime)
		} else {
			// Certificate is still valid, calculate active status message
			// We hardcode PhaseActive to satisfy 'unparam' linter
			newPhase = authv1alpha1.PhaseActive
			newMessage = calculateActiveStatus(user)
		}
	} else {
		// No expiry time set yet, set user as active
		newPhase = authv1alpha1.PhaseActive
		newMessage = calculateActiveStatus(user)
	}

	// Semantic comparison: only update if values actually changed
	// Capture old values before assignment for accurate logging
	oldPhase := user.Status.Phase
	oldMessage := user.Status.Message

	if oldPhase != newPhase {
		user.Status.Phase = newPhase
		changed = true
		logger.Info("Phase changed", "oldPhase", oldPhase, "newPhase", newPhase)
	}

	if oldMessage != newMessage {
		user.Status.Message = newMessage
		changed = true
		logger.Info("Message changed", "oldMessage", oldMessage, "newMessage", newMessage)
	}

	// Calculate condition updates
	conditionChanged := updateStatusCondition(user, newPhase, newMessage)
	if conditionChanged {
		changed = true
	}

	if changed {
		logger.Info("Status fields updated in memory", "phase", user.Status.Phase, "message", user.Status.Message)
	} else {
		logger.Info("Status fields unchanged", "phase", user.Status.Phase)
	}

	return changed, nil
}

// calculateActiveStatus determines the descriptive message for an active user based on role assignments.
// The 'phase' return was removed to satisfy 'unparam' linting as it was always "Active".
func calculateActiveStatus(user *authv1alpha1.User) string {
	// Count different types of bindings
	var namespacedRoles, namespacedClusterRoles int
	for _, role := range user.Spec.Roles {
		if role.ExistingRole != "" {
			namespacedRoles++
		} else if role.ExistingClusterRole != "" {
			namespacedClusterRoles++
		}
	}
	clusterWideRoles := len(user.Spec.ClusterRoles)
	totalBindings := namespacedRoles + namespacedClusterRoles + clusterWideRoles

	if totalBindings == 0 {
		return "No role bindings configured"
	}

	// Build detailed message parts
	var parts []string
	if namespacedRoles > 0 {
		parts = append(parts, fmt.Sprintf("%d namespace-scoped Role(s)", namespacedRoles))
	}
	if namespacedClusterRoles > 0 {
		parts = append(parts, fmt.Sprintf("%d ClusterRole(s) bound to namespace(s)", namespacedClusterRoles))
	}
	if clusterWideRoles > 0 {
		parts = append(parts, fmt.Sprintf("%d cluster-wide ClusterRole(s)", clusterWideRoles))
	}

	// Join parts into a human-readable sentence
	switch len(parts) {
	case 1:
		return fmt.Sprintf("%s with %s", authv1alpha1.PhaseActive, parts[0])
	case 2:
		return fmt.Sprintf("%s with %s and %s", authv1alpha1.PhaseActive, parts[0], parts[1])
	case 3:
		return fmt.Sprintf("%s with %s, %s, and %s", authv1alpha1.PhaseActive, parts[0], parts[1], parts[2])
	default:
		return string(authv1alpha1.PhaseActive)
	}
}

// updateStatusCondition updates the status condition based on the current phase and message.
// Returns true if the condition was changed.
func updateStatusCondition(user *authv1alpha1.User, phase authv1alpha1.UserPhase, message string) bool {
	now := metav1.NewTime(time.Now())
	conditionType := string(authv1alpha1.PhaseReady)
	conditionStatus := metav1.ConditionTrue
	conditionReason := "UserProvisioned"
	conditionMessage := message

	switch phase {
	case authv1alpha1.PhaseError:
		conditionStatus = metav1.ConditionFalse
		conditionReason = "ProvisioningFailed"
	case authv1alpha1.PhaseExpired:
		conditionStatus = metav1.ConditionFalse
		conditionReason = "CertificateExpired"
	case authv1alpha1.PhasePending:
		conditionStatus = metav1.ConditionFalse
		conditionReason = "Provisioning"
	}

	// Find existing condition
	for i, condition := range user.Status.Conditions {
		if condition.Type == conditionType {
			// Check if condition needs updating
			if condition.Status != conditionStatus ||
				condition.Reason != conditionReason ||
				condition.Message != conditionMessage {

				user.Status.Conditions[i].Status = conditionStatus
				user.Status.Conditions[i].Reason = conditionReason
				user.Status.Conditions[i].Message = conditionMessage
				user.Status.Conditions[i].LastTransitionTime = now
				return true
			}
			return false // Condition unchanged
		}
	}

	// Condition not found, add new one
	newCondition := metav1.Condition{
		Type:               conditionType,
		Status:             conditionStatus,
		Reason:             conditionReason,
		Message:            conditionMessage,
		LastTransitionTime: now,
	}
	user.Status.Conditions = append(user.Status.Conditions, newCondition)
	return true
}

// SetActiveStatus sets the user status to active based on role assignments.
// This function is kept for backward compatibility but now uses the pure
// calculateActiveStatus helper which returns only the message string.
func SetActiveStatus(user *authv1alpha1.User) {
	// FIX: Receive only the single message string returned by the helper
	message := calculateActiveStatus(user)

	// Explicitly set the phase to PhaseActive to satisfy linting requirements
	user.Status.Phase = authv1alpha1.PhaseActive
	user.Status.Message = message
}

// RoleBindingMatches checks if two RoleBindings are functionally equivalent
func RoleBindingMatches(existing, desired *rbacv1.RoleBinding) bool {
	// Check if RoleRef matches
	if existing.RoleRef != desired.RoleRef {
		return false
	}

	// Check if subjects match (we expect exactly one subject)
	if len(existing.Subjects) != 1 || len(desired.Subjects) != 1 {
		return false
	}

	return existing.Subjects[0].Kind == desired.Subjects[0].Kind &&
		existing.Subjects[0].Name == desired.Subjects[0].Name
}

// ClusterRoleBindingMatches checks if two ClusterRoleBindings are functionally equivalent
func ClusterRoleBindingMatches(existing, desired *rbacv1.ClusterRoleBinding) bool {
	// Check if RoleRef matches
	if existing.RoleRef != desired.RoleRef {
		return false
	}

	// Check if subjects match (we expect exactly one subject)
	if len(existing.Subjects) != 1 || len(desired.Subjects) != 1 {
		return false
	}

	return existing.Subjects[0].Kind == desired.Subjects[0].Kind &&
		existing.Subjects[0].Name == desired.Subjects[0].Name
}

func Min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func ContainsString(slice []string, s string) bool {
	for _, item := range slice {
		if item == s {
			return true
		}
	}
	return false
}

func RemoveString(slice []string, s string) []string {
	var result []string
	for _, item := range slice {
		if item != s {
			result = append(result, item)
		}
	}
	return result
}

// IsOwnedByUser reports whether obj carries an OwnerReference whose Kind is
// "User" and whose UID matches the given User. Used as a trust check on
// resources with deterministic names (shadow Secret, pending-key Secret) so a resource
// planted by someone other than the operator is not silently resumed from.
func IsOwnedByUser(obj metav1.Object, user *authv1alpha1.User) bool {
	if obj == nil || user == nil {
		return false
	}
	for _, ref := range obj.GetOwnerReferences() {
		if ref.Kind == "User" && ref.UID == user.UID {
			return true
		}
	}
	return false
}

// IsControlledByUser reports whether the controller owner reference of obj
// names exactly this User: API group and version, kind, name and UID. It is
// stricter than IsOwnedByUser on purpose. The controller only watches Secrets
// through their controller owner reference, so an object that passes this
// check always wakes the reconciler when it appears, while one that merely
// lists the User among its owners could sit unnoticed until the next timer.
// Like IsOwnedByUser it is a provenance check, not authentication: a party
// that can create the object can also write this reference.
func IsControlledByUser(obj metav1.Object, user *authv1alpha1.User) bool {
	if obj == nil || user == nil {
		return false
	}
	ref := metav1.GetControllerOf(obj)
	return ref != nil &&
		ref.APIVersion == authv1alpha1.GroupVersion.String() &&
		ref.Kind == "User" &&
		ref.Name == user.Name &&
		ref.UID == user.UID
}

// SemanticTimePtrMatch compares two *metav1.Time pointers safely, handling nil cases.
// Returns true if both pointers are semantically equal (both nil or both point to equal times).
func SemanticTimePtrMatch(a, b *metav1.Time) bool {
	// Both nil - they match
	if a == nil && b == nil {
		return true
	}

	// One nil, one not - they don't match
	if a == nil || b == nil {
		return false
	}

	// Both non-nil - compare the time values
	return a.Time.Equal(b.Time)
}
