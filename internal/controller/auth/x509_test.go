package auth

import (
	"context"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestX509Provider_Ensure(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = authv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewX509Provider(client, nil, "", "", nil) // nil event recorder and metrics for tests, default signer

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-user",
		},
		Spec: authv1alpha1.UserSpec{
			Auth: &authv1alpha1.AuthSpec{
				Type: stringPtr("x509"),
				TTL:  "72h",
			},
		},
	}

	ctx := context.Background()

	// Test ensure - this will fail in unit tests due to missing cluster dependencies
	// but we can verify the validation logic works
	_, _, err := provider.Ensure(ctx, user)
	// We expect this to fail due to missing cluster resources in unit test
	if err != nil {
		t.Logf("X509 ensure failed as expected in unit test: %v", err)
	}

	// Test with invalid TTL
	user.Spec.Auth.TTL = "-1h"
	_, _, err = provider.Ensure(ctx, user)
	if err == nil {
		t.Error("Should fail with invalid duration")
	}
}

func TestX509Provider_Revoke(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = authv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewX509Provider(client, nil, "", "", nil) // nil event recorder and metrics for tests, default signer

	user := &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-user",
		},
		Spec: authv1alpha1.UserSpec{
			Auth: &authv1alpha1.AuthSpec{
				Type: stringPtr("x509"),
			},
		},
	}

	ctx := context.Background()

	// Test revoke - should not error (stub implementation)
	err := provider.Revoke(ctx, user)
	if err != nil {
		t.Errorf("X509 revoke should not error: %v", err)
	}
}

// missingKubeconfigUser is an issued User whose kubeconfig Secret is gone:
// status still carries the expiry and next renewal of the lost certificate.
func missingKubeconfigUser(renewBefore *metav1.Duration, remaining time.Duration) *authv1alpha1.User {
	autoRenew := true
	expiry := metav1.NewTime(time.Now().Add(remaining))
	nextRenewal := metav1.NewTime(expiry.Add(-remaining / 3))
	return &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", UID: "12345678-1234-1234-1234-123456789012"},
		Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
			Type:        stringPtr(AuthTypeX509),
			TTL:         "2160h",
			AutoRenew:   &autoRenew,
			RenewBefore: renewBefore,
		}},
		Status: authv1alpha1.UserStatus{ExpiryTime: &expiry, NextRenewalAt: &nextRenewal},
	}
}

// TestX509Provider_Ensure_MissingKubeconfigStartsReissue is the regression
// guard for the lockout after a kubeconfig Secret is deleted out of band (or
// by the near-expiry path). With status.expiryTime set and no Secret to read,
// the TTL check used to fall back to an estimate that divided by a Duration
// truncated to zero and panicked on every pass, so the reissue never ran until
// the old certificate was within four days of expiry. Each row is a status and
// spec combination that reached that fallback.
func TestX509Provider_Ensure_MissingKubeconfigStartsReissue(t *testing.T) {
	tests := []struct {
		name        string
		renewBefore *metav1.Duration
		remaining   time.Duration
	}{
		{name: "default renewBefore, 80 days left", remaining: 80 * 24 * time.Hour},
		{name: "default renewBefore, 5 days left", remaining: 5 * 24 * time.Hour},
		{name: "default renewBefore, 2 days left", remaining: 48 * time.Hour},
		{name: "explicit renewBefore, 80 days left", renewBefore: &metav1.Duration{Duration: 24 * time.Hour}, remaining: 80 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("KUBEUSER_NAMESPACE", "kubeuser")
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{authv1alpha1.AddToScheme, corev1.AddToScheme, certv1.AddToScheme} {
				if err := add(scheme); err != nil {
					t.Fatalf("scheme: %v", err)
				}
			}
			cli := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kubeuser"}}).
				Build()
			provider := NewX509Provider(cli, record.NewFakeRecorder(100), "", "", nil)

			_, result, err := provider.Ensure(context.Background(), missingKubeconfigUser(tt.renewBefore, tt.remaining))
			if err != nil {
				t.Fatalf("Ensure with a missing kubeconfig: %v", err)
			}
			if result == nil || !result.Requeue {
				t.Errorf("Ensure result = %+v, want an immediate requeue of the started issuance", result)
			}
			pending := &corev1.Secret{}
			if err := cli.Get(context.Background(), ctrlclient.ObjectKey{Name: "alice-issuance-temp", Namespace: "kubeuser"}, pending); err != nil {
				t.Errorf("issuance did not start, no pending key: %v", err)
			}
			if err := cli.Get(context.Background(), ctrlclient.ObjectKey{Name: "alice-rotation-temp", Namespace: "kubeuser"}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
				t.Errorf("a rotation was started for a kubeconfig that does not exist, shadow get err = %v", err)
			}
		})
	}
}

// TestX509Provider_estimateTTLChange_FreshCertificate guards the estimate that
// remains for a kubeconfig that exists but cannot be parsed: a certificate with
// most of its life left must give a verdict, not a division by zero, and a
// desired TTL close to the remaining life must not force a rotation.
func TestX509Provider_estimateTTLChange_FreshCertificate(t *testing.T) {
	provider := NewX509Provider(fake.NewClientBuilder().Build(), nil, "", "", nil)
	remaining := 80 * 24 * time.Hour
	user := missingKubeconfigUser(nil, remaining)

	tests := []struct {
		name       string
		desiredTTL time.Duration
		want       bool
	}{
		{name: "desired TTL matches the estimate", desiredTTL: 81 * 24 * time.Hour, want: false},
		{name: "desired TTL far shorter", desiredTTL: 24 * time.Hour, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := provider.estimateTTLChange(context.Background(), user, tt.desiredTTL, user.Status.ExpiryTime.Time, remaining)
			if err != nil {
				t.Fatalf("estimateTTLChange: %v", err)
			}
			if got != tt.want {
				t.Errorf("estimateTTLChange() = %v, want %v", got, tt.want)
			}
		})
	}
}
