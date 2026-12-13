package auth

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Helper function to create string pointers for test cases
func stringPtr(s string) *string {
	return &s
}

func TestValidateUserIdentity(t *testing.T) {
	tests := []struct {
		name     string
		userName string
		wantErr  bool
	}{
		{
			name:     "plain username is accepted",
			userName: "alice",
			wantErr:  false,
		},
		{
			name:     "dotted/hyphenated RFC 1123 name is accepted",
			userName: "team-a.svc-01",
			wantErr:  false,
		},
		{
			name:     "empty name is accepted (other validators cover empty)",
			userName: "",
			wantErr:  false,
		},
		{
			name:     "system:masters is rejected (issue #66)",
			userName: "system:masters",
			wantErr:  true,
		},
		{
			name:     "system:kube-controller-manager is rejected",
			userName: "system:kube-controller-manager",
			wantErr:  true,
		},
		{
			name:     "system:serviceaccount:kube-system:default is rejected",
			userName: "system:serviceaccount:kube-system:default",
			wantErr:  true,
		},
		{
			name:     "bare 'system:' prefix is rejected",
			userName: "system:",
			wantErr:  true,
		},
		{
			name:     "'system:' substring not at start is accepted",
			userName: "not-a-system:masters",
			wantErr:  false,
		},
		{
			name:     "prefix check is case-sensitive (matches Kubernetes)",
			userName: "System:Masters",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &authv1alpha1.User{
				ObjectMeta: metav1.ObjectMeta{Name: tt.userName},
			}
			err := ValidateUserIdentity(user)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateUserIdentity(%q) error = %v, wantErr %v", tt.userName, err, tt.wantErr)
			}
		})
	}
}

func TestValidateAuthSpec(t *testing.T) {
	// Save and restore environment variable
	originalMinDuration := os.Getenv("KUBEUSER_MIN_DURATION")
	defer func() {
		if originalMinDuration != "" {
			if err := os.Setenv("KUBEUSER_MIN_DURATION", originalMinDuration); err != nil {
				t.Logf("Failed to restore environment variable: %v", err)
			}
		} else {
			if err := os.Unsetenv("KUBEUSER_MIN_DURATION"); err != nil {
				t.Logf("Failed to unset environment variable: %v", err)
			}
		}
	}()

	// Unset environment variable to test default behavior
	if err := os.Unsetenv("KUBEUSER_MIN_DURATION"); err != nil {
		t.Fatalf("Failed to unset environment variable: %v", err)
	}
	tests := []struct {
		name    string
		user    *authv1alpha1.User
		wantErr bool
	}{
		{
			name: "valid x509 auth - production safe TTL",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "720h", // 30 days - production safe
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing auth type - mandatory identity enforcement",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						TTL: "720h",
						// Type is nil - should fail with mandatory identity
					},
				},
			},
			wantErr: true,
		},
		{
			name: "valid oidc auth",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeOIDC),
						TTL:  "24h", // ignored for OIDC
					},
				},
			},
			wantErr: false,
		},
		{
			name: "invalid auth type",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr("invalid"),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "negative duration",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "-1h",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "duration too short - production hardening enforces 24h minimum",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "12h", // Less than 24 hours (production minimum)
					},
				},
			},
			wantErr: true,
		},
		{
			name: "duration too long",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "8761h", // More than 1 year (365*24 + 1)
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAuthSpec(tt.user)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAuthSpec() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGetAuthDuration(t *testing.T) {
	tests := []struct {
		name     string
		user     *authv1alpha1.User
		expected time.Duration
	}{
		{
			name: "custom duration - production safe",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						TTL: "720h", // 30 days
					},
				},
			},
			expected: 720 * time.Hour,
		},
		{
			name: "default duration",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{},
				},
			},
			expected: 90 * 24 * time.Hour, // 3 months
		},
		{
			name: "invalid duration falls back to default",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						TTL: "invalid",
					},
				},
			},
			expected: 90 * 24 * time.Hour, // 3 months
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetAuthDuration(tt.user)
			if result != tt.expected {
				t.Errorf("GetAuthDuration() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestManager(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = authv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	manager := NewManager(client, nil, "", "", nil) // nil event recorder and metrics for tests, default signer

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-user",
		},
		Spec: authv1alpha1.UserSpec{
			Auth: &authv1alpha1.AuthSpec{
				Type: stringPtr(AuthTypeX509),
				TTL:  "720h", // 30 days - production safe
			},
		},
	}

	ctx := context.Background()

	// Test x509 provider (should work but may fail due to missing dependencies)
	_, _, err := manager.Ensure(ctx, user)
	// We expect this to fail in unit tests due to missing cluster dependencies
	// In integration tests, this would be properly tested
	if err == nil {
		t.Log("X509 ensure succeeded (unexpected in unit test)")
	} else {
		t.Logf("X509 ensure failed as expected in unit test: %v", err)
	}

	// Test OIDC provider (should fail with not implemented)
	user.Spec.Auth.Type = stringPtr(AuthTypeOIDC)
	_, _, err = manager.Ensure(ctx, user)
	if err == nil {
		t.Error("OIDC ensure should fail with not implemented error")
	}
	if err != nil && err.Error() != "OIDC authentication is not yet implemented (stub only)" {
		t.Errorf("Expected OIDC not implemented error, got: %v", err)
	}

	// Test invalid auth type
	user.Spec.Auth.Type = stringPtr("invalid")
	_, err = manager.getProvider(user)
	if err == nil {
		t.Error("Should fail with unsupported auth type")
	}

	// Test missing auth type - mandatory identity enforcement (nil pointer)
	user.Spec.Auth.Type = nil
	_, err = manager.getProvider(user)
	if err == nil {
		t.Error("Should fail with mandatory auth type error")
	}
	if err != nil && err.Error() != "authentication type is mandatory: spec.auth.type must be specified" {
		t.Errorf("Expected mandatory auth type error, got: %v", err)
	}
}
func TestGetMinimumDuration(t *testing.T) {
	tests := []struct {
		name     string
		envValue string
		expected time.Duration
	}{
		{
			name:     "default minimum (no env var) - production hardened to 24h",
			envValue: "",
			expected: 24 * time.Hour,
		},
		{
			name:     "custom minimum via env var for testing",
			envValue: "5m",
			expected: 5 * time.Minute,
		},
		{
			name:     "invalid env var falls back to production default (24h)",
			envValue: "invalid",
			expected: 24 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set environment variable
			if tt.envValue != "" {
				if err := os.Setenv("KUBEUSER_MIN_DURATION", tt.envValue); err != nil {
					t.Fatalf("Failed to set environment variable: %v", err)
				}
			} else {
				if err := os.Unsetenv("KUBEUSER_MIN_DURATION"); err != nil {
					t.Fatalf("Failed to unset environment variable: %v", err)
				}
			}
			defer func() {
				if err := os.Unsetenv("KUBEUSER_MIN_DURATION"); err != nil {
					t.Logf("Failed to cleanup environment variable: %v", err)
				}
			}()

			result := getMinimumDuration()
			if result != tt.expected {
				t.Errorf("getMinimumDuration() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestValidateAuthSpecWithCustomMinimum(t *testing.T) {
	// Test with 5-minute minimum
	if err := os.Setenv("KUBEUSER_MIN_DURATION", "5m"); err != nil {
		t.Fatalf("Failed to set environment variable: %v", err)
	}
	defer func() {
		if err := os.Unsetenv("KUBEUSER_MIN_DURATION"); err != nil {
			t.Logf("Failed to cleanup environment variable: %v", err)
		}
	}()

	tests := []struct {
		name    string
		user    *authv1alpha1.User
		wantErr bool
	}{
		{
			name: "5 minutes should be valid with custom minimum",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "5m",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "1 minute should be invalid even with custom minimum",
			user: &authv1alpha1.User{
				Spec: authv1alpha1.UserSpec{
					Auth: &authv1alpha1.AuthSpec{
						Type: stringPtr(AuthTypeX509),
						TTL:  "1m",
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAuthSpec(tt.user)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAuthSpec() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestManager_ForgetKeys guards the deletion path of issue #146: a private
// key generated for a User must not stay in the memory of the controller after
// the User is gone, and a User recreated under the same UID-independent names
// must never be served a key of its predecessor. ForgetKeys has to reach both
// stores. The outcome is observed from outside: after ForgetKeys the next pass
// requests a certificate for a different key (issuance) or starts the rotation
// over (rotation). One Manager is used per case, because the keys live in it.
func TestManager_ForgetKeys(t *testing.T) {
	t.Run("issuance key", func(t *testing.T) {
		creates := &createLog{}
		cli := newKeyTestClient(t, creates)
		manager := NewManager(cli, record.NewFakeRecorder(100), "", "", nil)
		user := missingKubeconfigUser(nil, 80*24*time.Hour)

		ensureOK(t, manager.x509, user, "pass 1")
		before := csrPublicKey(t, cli, "alice-csr")
		if before == nil || manager.x509Keys.issuanceKeys.Len() != 1 {
			t.Fatalf("pass 1: issuance did not start (CSR present = %v, keys held = %d)", before != nil, manager.x509Keys.issuanceKeys.Len())
		}

		manager.ForgetKeys("some-other-uid")
		if got := manager.x509Keys.issuanceKeys.Len(); got != 1 {
			t.Fatalf("ForgetKeys of another UID left %d issuance keys, want 1", got)
		}

		manager.ForgetKeys(user.UID)
		if got := manager.x509Keys.issuanceKeys.Len(); got != 0 {
			t.Fatalf("issuance keys held after ForgetKeys = %d, want 0", got)
		}

		ensureOK(t, manager.x509, user, "pass 2")
		after := csrPublicKey(t, cli, "alice-csr")
		if after == nil {
			t.Fatal("pass 2: no CSR alice-csr after the key was forgotten")
		}
		if bytes.Equal(before, after) {
			t.Error("the CSR still asks for the forgotten key: ForgetKeys did not clear the issuance store")
		}
		if got := creates.count("Secret/"); got != 0 {
			t.Errorf("Secrets created = %v, want none", creates.created)
		}
	})

	t.Run("rotation key", func(t *testing.T) {
		user, kubeconfig := issuedUserWithKubeconfig(t, true)
		creates := &createLog{}
		cli := newKeyTestClient(t, creates, kubeconfig)
		recorder := record.NewFakeRecorder(100)
		manager := NewManager(cli, recorder, "", "", nil)

		ensureOK(t, manager.x509, user, "pass 1")
		if got := countRotationStarts(recorder); got != 1 {
			t.Fatalf("pass 1: RotationStarted events = %d, want 1", got)
		}

		manager.ForgetKeys(user.UID)

		// With the key gone this pass is a first pass again. Had the key
		// survived, it would have created the rotation CSR for it instead.
		ensureOK(t, manager.x509, user, "pass 2")
		if got := countRotationStarts(recorder); got != 1 {
			t.Errorf("pass 2: RotationStarted events = %d, want 1: ForgetKeys did not clear the rotation store", got)
		}
		if len(creates.created) != 0 {
			t.Errorf("pass 2: objects created = %v, want none: a request was made for a key that should be gone", creates.created)
		}
	})

	// handleDeletion calls ForgetKeys on whatever Manager the reconciler has;
	// a reconciler built without one (as several tests do) must not panic.
	t.Run("nil and zero Manager", func(t *testing.T) {
		var missing *Manager
		missing.ForgetKeys("any-uid")
		(&Manager{}).ForgetKeys("any-uid")
	})
}
