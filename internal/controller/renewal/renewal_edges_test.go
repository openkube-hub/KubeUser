package renewal

import (
	"strings"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func renewalUser(autoRenew bool, ttl string, renewBefore time.Duration) *authv1alpha1.User {
	u := &authv1alpha1.User{Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
		AutoRenew: boolPtr(autoRenew),
		TTL:       ttl,
	}}}
	if renewBefore != 0 {
		u.Spec.Auth.RenewBefore = &metav1.Duration{Duration: renewBefore}
	}
	return u
}

// TestCalculatorRejectsInvalidInput checks that every public entry point
// reports bad input instead of computing a renewal time from it.
func TestCalculatorRejectsInvalidInput(t *testing.T) {
	rc := NewRenewalCalculator()
	expiry := time.Now().Add(48 * time.Hour)
	valid := renewalUser(true, "", 0)
	noAuth := &authv1alpha1.User{}

	tests := []struct {
		name     string
		user     *authv1alpha1.User
		expiry   time.Time
		duration time.Duration
		wantErr  string
	}{
		{name: "zero duration", user: valid, expiry: expiry, duration: 0, wantErr: "invalid duration or expiry"},
		{name: "negative duration", user: valid, expiry: expiry, duration: -time.Hour, wantErr: "invalid duration or expiry"},
		{name: "zero expiry", user: valid, expiry: time.Time{}, duration: 48 * time.Hour, wantErr: "invalid duration or expiry"},
		{name: "nil auth", user: noAuth, expiry: expiry, duration: 48 * time.Hour, wantErr: "authentication section is mandatory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := func(op string, err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("%s error = %v, want one containing %q", op, err, tt.wantErr)
				}
			}
			_, err := rc.CalculateRenewalTime(tt.user, tt.expiry, tt.duration)
			check("CalculateRenewalTime", err)
			_, err = rc.CalculateRenewalTimeWithJitter(tt.user, tt.expiry, tt.duration)
			check("CalculateRenewalTimeWithJitter", err)

			renew, err := rc.ShouldRenewNow(tt.user, tt.expiry, tt.duration)
			check("ShouldRenewNow", err)
			if renew {
				t.Fatal("ShouldRenewNow() = true on error")
			}

			requeue, err := rc.GetRequeueAfter(tt.user, tt.expiry, tt.duration)
			check("GetRequeueAfter", err)
			if requeue != 0 {
				t.Fatalf("GetRequeueAfter() = %v on error, want 0", requeue)
			}

			status := tt.user.DeepCopy()
			check("UpdateUserRenewalStatus", rc.UpdateUserRenewalStatus(status, tt.expiry, tt.duration))
			if status.Status.ExpiryTime != nil || status.Status.NextRenewalAt != nil {
				t.Fatalf("status written on error: %+v", status.Status)
			}
		})
	}
}

func TestCalculateRenewalTime_RenewBeforeLongerThanTTLIsHalved(t *testing.T) {
	rc := NewRenewalCalculator()
	duration := 48 * time.Hour
	expiry := time.Now().Add(duration)
	// renewBefore >= TTL would renew immediately forever; the calculator
	// caps it at half the certificate life.
	user := renewalUser(true, "48h", 72*time.Hour)

	got, err := rc.CalculateRenewalTime(user, expiry, duration)
	if err != nil {
		t.Fatal(err)
	}
	if want := expiry.Add(-24 * time.Hour); !got.Equal(want) {
		t.Fatalf("renewal time = %v, want %v (half the TTL before expiry)", got, want)
	}
}

func TestGetRequeueAfter_Bounds(t *testing.T) {
	rc := NewRenewalCalculator()

	t.Run("capped at 24h", func(t *testing.T) {
		duration := 365 * 24 * time.Hour
		got, err := rc.GetRequeueAfter(renewalUser(true, "", 0), time.Now().Add(duration), duration)
		if err != nil {
			t.Fatal(err)
		}
		if got != 24*time.Hour {
			t.Fatalf("GetRequeueAfter() = %v, want 24h cap", got)
		}
	})

	t.Run("never shorter than a minute unless due", func(t *testing.T) {
		// Renewal is due 10s from now (expiry minus the 15m floor), and the
		// jitter window is +-45s (5% of 15m), so the result is either due
		// now (0) or raised to the 1m minimum.
		duration := 24 * time.Hour
		expiry := time.Now().Add(MinimumRenewalBuffer + 10*time.Second)
		for range 50 {
			got, err := rc.GetRequeueAfter(renewalUser(true, "", 0), expiry, duration)
			if err != nil {
				t.Fatal(err)
			}
			if got != 0 && got != time.Minute {
				t.Fatalf("GetRequeueAfter() = %v, want 0 or the 1m minimum", got)
			}
		}
	})

	t.Run("within bounds is returned as is", func(t *testing.T) {
		// 24h certificate: renewal at 33% before expiry, about 16h from
		// now, +-5% of the 8h buffer.
		duration := 24 * time.Hour
		got, err := rc.GetRequeueAfter(renewalUser(true, "", 0), time.Now().Add(duration), duration)
		if err != nil {
			t.Fatal(err)
		}
		if got < 15*time.Hour || got > 17*time.Hour {
			t.Fatalf("GetRequeueAfter() = %v, want about 16h", got)
		}
	})
}

func TestUpdateUserRenewalStatus_AutoRenewDisabledClearsNextRenewal(t *testing.T) {
	rc := NewRenewalCalculator()
	duration := 48 * time.Hour
	expiry := time.Now().Add(duration)
	stale := metav1.NewTime(time.Now())
	user := renewalUser(false, "48h", 0)
	user.Status.NextRenewalAt = &stale

	if err := rc.UpdateUserRenewalStatus(user, expiry, duration); err != nil {
		t.Fatal(err)
	}
	if user.Status.NextRenewalAt != nil {
		t.Fatalf("NextRenewalAt = %v, want nil with autoRenew=false", user.Status.NextRenewalAt)
	}
	if user.Status.ExpiryTime == nil || !user.Status.ExpiryTime.Time.Equal(expiry.Truncate(time.Second)) {
		t.Fatalf("ExpiryTime = %v, want %v", user.Status.ExpiryTime, expiry.Truncate(time.Second))
	}
}

func TestValidateRenewalConfig_Edges(t *testing.T) {
	tests := []struct {
		name    string
		user    *authv1alpha1.User
		wantErr string
	}{
		{name: "nil auth", user: &authv1alpha1.User{}, wantErr: "authentication section is mandatory"},
		{name: "autoRenew disabled skips checks", user: renewalUser(false, "not-a-duration", -time.Hour)},
		{name: "invalid TTL", user: renewalUser(true, "ninety days", 0), wantErr: "invalid TTL format"},
		{name: "default TTL accepts 30 days renewBefore", user: renewalUser(true, "", 30*24*time.Hour)},
		{name: "default TTL rejects 85 days renewBefore", user: renewalUser(true, "", 85*24*time.Hour), wantErr: "exceeds 90% of TTL"},
		{name: "negative renewBefore", user: renewalUser(true, "48h", -time.Hour), wantErr: "renewBefore must be positive"},
		{name: "renewBefore past the 15m floor", user: renewalUser(true, "1h", 50*time.Minute), wantErr: "leaves less than 15m0s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRenewalConfig(tt.user)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRenewalConfig() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ValidateRenewalConfig() = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
