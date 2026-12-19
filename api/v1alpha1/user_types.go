package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

//
// Spec types
//

// RoleSpec defines namespace-scoped access by binding to an existing Role or ClusterRole.
// Exactly one of existingRole or existingClusterRole must be set; an empty
// string counts as unset, matching the webhook and controller checks.
// +kubebuilder:validation:XValidation:rule="(has(self.existingRole) && size(self.existingRole) > 0) != (has(self.existingClusterRole) && size(self.existingClusterRole) > 0)",message="exactly one of existingRole or existingClusterRole must be set"
type RoleSpec struct {
	// Namespace where the RoleBinding will be created
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Namespace string `json:"namespace"`

	// ExistingRole is the name of the Role inside that namespace
	// Mutually exclusive with ExistingClusterRole
	// +optional
	// +kubebuilder:validation:MaxLength=253
	ExistingRole string `json:"existingRole,omitempty"`

	// ExistingClusterRole is the name of a ClusterRole to bind with a RoleBinding in the namespace
	// Mutually exclusive with ExistingRole
	// +optional
	// +kubebuilder:validation:MaxLength=253
	ExistingClusterRole string `json:"existingClusterRole,omitempty"`
}

// ClusterRoleSpec defines cluster-wide access by binding to an existing ClusterRole
type ClusterRoleSpec struct {
	// ExistingClusterRole is the name of the ClusterRole to bind
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	ExistingClusterRole string `json:"existingClusterRole"`
}

// AuthSpec defines authentication configuration for the user
type AuthSpec struct {
	// Type specifies the authentication method (MANDATORY)
	// +kubebuilder:validation:Enum=x509;oidc
	// +kubebuilder:validation:Required
	Type *string `json:"type"`

	// TTL specifies credential time-to-live (lifetime)
	// For x509: certificate validity period (default: 2160h = 90 days)
	// For oidc: ignored (placeholder for future implementation)
	// +optional
	// +kubebuilder:validation:Pattern=^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$
	TTL string `json:"ttl,omitempty"`

	// AutoRenew enables automatic certificate renewal (default: true)
	// +optional
	AutoRenew *bool `json:"autoRenew,omitempty"`

	// RenewBefore specifies when to renew before expiry
	// Overrides the default 33% rule. Must be less than TTL.
	// Examples: "5m", "168h", "720h" (Go duration; no "d" unit)
	// +optional
	RenewBefore *metav1.Duration `json:"renewBefore,omitempty"`
}

// UserSpec defines the desired state of User
type UserSpec struct {
	// Auth defines authentication configuration (MANDATORY)
	// +kubebuilder:validation:Required
	Auth *AuthSpec `json:"auth"`

	// DefaultNamespace sets the namespace of the generated kubeconfig context.
	// If unset, "default" is used. The namespace is not required to exist.
	// +optional
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	DefaultNamespace string `json:"defaultNamespace,omitempty"`

	// Email is the address the self-service bootstrap link is sent to.
	// Optional: when omitted, no bootstrap email is sent. To clear it, remove
	// the field; an empty string is rejected.
	//
	// Only a single plain ASCII address is accepted, such as user@example.com:
	// a local part of letters, digits, "_", "+", "-" and single dots that
	// starts with a letter, digit or "_", and a domain of at least two labels
	// whose last label starts with a letter and has at least two characters.
	// Display names, quotes, whitespace, IP literals and non-ASCII characters
	// are rejected. Write internationalized domains in their punycode (xn--)
	// form.
	//
	// The address is personal data, stored in plain text and readable by
	// anyone who can read User objects. Once the bootstrap flow ships, whoever
	// can create or update a User decides where that user's credential link is
	// sent, so grant write access to Users as carefully as access to the
	// credentials themselves.
	// +optional
	// +kubebuilder:validation:MaxLength=254
	// +kubebuilder:validation:XValidation:rule="self.matches('^[A-Za-z0-9_][A-Za-z0-9_+-]*([.][A-Za-z0-9_+-]+)*@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?[.])+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])$') && self.indexOf('@') <= 64",message="must be a single plain ASCII email address such as user@example.com, with at most 64 characters before the @"
	Email *string `json:"email,omitempty"`

	// Roles is a list of namespace-scoped Role bindings. Uniqueness per
	// (namespace, kind, role) is enforced by the webhook and controller via
	// RoleSpec.BindingKey — a composite key can't be a CRD listMapKey, so it
	// lives in code. MaxItems is a deliberate object-size/DoS bound.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	Roles []RoleSpec `json:"roles,omitempty"`

	// ClusterRoles is a list of cluster-wide ClusterRole bindings. listType=map
	// makes the apiserver enforce uniqueness of existingClusterRole natively
	// (rejected at admission, cannot be bypassed) and enables per-entry
	// server-side apply. MaxItems is a deliberate object-size/DoS bound.
	// +optional
	// +listType=map
	// +listMapKey=existingClusterRole
	// +kubebuilder:validation:MaxItems=100
	ClusterRoles []ClusterRoleSpec `json:"clusterRoles,omitempty"`
}

//
// Status types
//

// UserPhase is the high-level lifecycle phase of a User.
// The enum must list every value the controller has ever written: an
// existing object holding a value missing from it would have every
// subsequent status update rejected.
// +kubebuilder:validation:Enum=Pending;Active;Ready;Renewing;Expired;Error
type UserPhase string

const (
	PhasePending  UserPhase = "Pending"
	PhaseActive   UserPhase = "Active"
	PhaseReady    UserPhase = "Ready"
	PhaseRenewing UserPhase = "Renewing"
	PhaseExpired  UserPhase = "Expired"
	PhaseError    UserPhase = "Error"
)

// RotationStep is the current step of an in-progress certificate rotation.
// The enum must list every value the controller has ever written, for the
// same reason as UserPhase.
// +kubebuilder:validation:Enum=GeneratingKey;CreatingCSR;WaitingForApproval;PerformingAtomicFlip;Finalizing
type RotationStep string

const (
	RotationStepGeneratingKey        RotationStep = "GeneratingKey"
	RotationStepCreatingCSR          RotationStep = "CreatingCSR"
	RotationStepWaitingForApproval   RotationStep = "WaitingForApproval"
	RotationStepPerformingAtomicFlip RotationStep = "PerformingAtomicFlip"
	RotationStepFinalizing           RotationStep = "Finalizing"
)

// BootstrapPhase is the state of the self-service kubeconfig bootstrap flow.
// The enum must list every value any controller version has ever written, for
// the same reason as UserPhase: ship a new value in the CRD before shipping a
// controller that writes it. To clear the field, omit it; an explicit empty
// string is not a member of the enum and is rejected.
// +kubebuilder:validation:Enum=NotConfigured;Pending;Sent;Consumed
type BootstrapPhase string

const (
	BootstrapPhaseNotConfigured BootstrapPhase = "NotConfigured"
	BootstrapPhasePending       BootstrapPhase = "Pending"
	BootstrapPhaseSent          BootstrapPhase = "Sent"
	BootstrapPhaseConsumed      BootstrapPhase = "Consumed"
)

// UserStatus defines the observed state of User
type UserStatus struct {
	// ExpiryTime is the certificate's NotAfter time.
	// Serialized as an RFC3339 string, the same wire format as before it was typed.
	// +optional
	ExpiryTime *metav1.Time `json:"expiryTime,omitempty"`

	// NextRenewalAt is when the certificate will be automatically renewed
	// This consolidates the previous RenewalTime and NextRenewalTime fields
	// +optional
	NextRenewalAt *metav1.Time `json:"nextRenewalAt,omitempty"`

	// Phase is a simple high-level status (Pending, Active, Expired, Error, Renewing)
	// +optional
	Phase UserPhase `json:"phase,omitempty"`

	// RotationStep provides granular visibility into certificate rotation progress
	// Values: GeneratingKey, CreatingCSR, WaitingForApproval, PerformingAtomicFlip, Finalizing
	// +optional
	RotationStep RotationStep `json:"rotationStep,omitempty"`

	// Message provides details about the current status
	// +optional
	Message string `json:"message,omitempty"`

	// Conditions follow Kubernetes conventions for detailed status
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// RenewalHistory tracks recent renewal attempts for observability.
	// MaxItems mirrors the cap the controller enforces when recording attempts.
	// +optional
	// +kubebuilder:validation:MaxItems=10
	RenewalHistory []RenewalAttempt `json:"renewalHistory,omitempty"`

	// RenewalBackoff is set while certificate rotation waits after renewal
	// requests that were denied or failed. No new request is made before
	// NextAttemptAt. Cleared by a completed rotation, when no rotation is due
	// any more, or by a change to the spec.
	// +optional
	RenewalBackoff *RenewalBackoff `json:"renewalBackoff,omitempty"`

	// BootstrapPhase is the state of the self-service kubeconfig bootstrap
	// flow. Empty until the bootstrap controller sets it.
	// +optional
	BootstrapPhase BootstrapPhase `json:"bootstrapPhase,omitempty"`

	// BootstrapTokenExpiresAt is when the current bootstrap token stops being
	// redeemable. Metadata only: the token itself is never stored in status.
	// +optional
	BootstrapTokenExpiresAt *metav1.Time `json:"bootstrapTokenExpiresAt,omitempty"`
}

// RenewalAttempt tracks a single renewal attempt
type RenewalAttempt struct {
	// Timestamp when the renewal was attempted
	Timestamp metav1.Time `json:"timestamp"`

	// Success indicates if the renewal was successful
	Success bool `json:"success"`

	// Message provides details about the renewal attempt
	// +optional
	Message string `json:"message,omitempty"`

	// CSRName is the name of the CSR created for this renewal
	// +optional
	CSRName string `json:"csrName,omitempty"`
}

// RenewalBackoff records consecutive renewal requests that were denied or
// failed, and when the next one may be made.
type RenewalBackoff struct {
	// FailedAttempts counts consecutive renewal requests that were denied or failed.
	// +kubebuilder:validation:Minimum=1
	FailedAttempts int32 `json:"failedAttempts"`

	// NextAttemptAt is the earliest time a new renewal request is made.
	NextAttemptAt metav1.Time `json:"nextAttemptAt"`

	// ObservedGeneration is the User generation the last failure was seen at.
	// A spec change ends the wait.
	ObservedGeneration int64 `json:"observedGeneration"`
}

//
// CRD definitions
//

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Phase",type="string",JSONPath=".status.phase",description="Current phase of the user"
// +kubebuilder:printcolumn:name="AutoRenew",type="boolean",JSONPath=".spec.auth.autoRenew",description="Auto-renewal enabled"
// +kubebuilder:printcolumn:name="Expiry",type="string",JSONPath=".status.expiryTime",description="Certificate expiry time"
// +kubebuilder:printcolumn:name="NextRenewal",type="string",JSONPath=".status.nextRenewalAt",description="Next renewal time"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp",description="Time since the user was created"
// +kubebuilder:printcolumn:name="Bootstrap",type="string",JSONPath=".status.bootstrapPhase",description="Self-service bootstrap phase",priority=1
// +kubebuilder:printcolumn:name="Message",type="string",JSONPath=".status.message",description="Status message",priority=1

// User is the Schema for the users API
type User struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UserSpec   `json:"spec"`
	Status UserStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UserList contains a list of User
type UserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []User `json:"items"`
}

func init() {
	SchemeBuilder.Register(&User{}, &UserList{})
}
