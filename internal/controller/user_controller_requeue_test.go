/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	"github.com/openkube-hub/KubeUser/internal/controller/metrics"
	"github.com/openkube-hub/KubeUser/internal/controller/renewal"
	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func requeueUser(phase authv1alpha1.UserPhase, autoRenew bool) *authv1alpha1.User {
	return &authv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: authv1alpha1.UserSpec{Auth: &authv1alpha1.AuthSpec{
			Type:      ptr(auth.AuthTypeX509),
			TTL:       "48h",
			AutoRenew: ptr(autoRenew),
		}},
		Status: authv1alpha1.UserStatus{Phase: phase},
	}
}

func timeIn(d time.Duration) *metav1.Time {
	t := metav1.NewTime(time.Now().Add(d))
	return &t
}

func TestCalculateRequeue(t *testing.T) {
	r := &UserReconciler{RenewalCalculator: renewal.NewRenewalCalculator()}
	ctx := context.Background()

	tests := []struct {
		name        string
		user        func() *authv1alpha1.User
		wantResult  time.Duration
		wantRequeue bool
	}{
		{
			name:       "error phase is terminal",
			user:       func() *authv1alpha1.User { return requeueUser(authv1alpha1.PhaseError, true) },
			wantResult: 0,
		},
		{
			name:       "expired phase is terminal",
			user:       func() *authv1alpha1.User { return requeueUser(authv1alpha1.PhaseExpired, true) },
			wantResult: 0,
		},
		{
			name: "nil auth uses the default interval",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, true)
				u.Spec.Auth = nil
				return u
			},
			wantResult: 30 * time.Minute,
		},
		{
			name: "auto-renew with no certificate information uses the default interval",
			user: func() *authv1alpha1.User {
				return requeueUser(authv1alpha1.PhaseActive, true)
			},
			wantResult: 30 * time.Minute,
		},
		{
			name: "auto-renew with an overdue renewal requeues now",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, true)
				u.Status.NextRenewalAt = timeIn(-time.Minute)
				return u
			},
			wantResult: 0,
		},
		{
			name: "auto-renew with a bad expiry falls back to the default interval",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, true)
				// A zero expiry makes the renewal calculator fail.
				u.Status.ExpiryTime = &metav1.Time{}
				return u
			},
			wantResult: 30 * time.Minute,
		},
		{
			name: "no auto-renew and already expired requeues immediately",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, false)
				u.Status.ExpiryTime = timeIn(-time.Minute)
				return u
			},
			wantRequeue: true,
		},
		{
			name: "no auto-renew and expiring within a day checks hourly",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, false)
				u.Status.ExpiryTime = timeIn(3 * time.Hour)
				return u
			},
			wantResult: time.Hour,
		},
		{
			name: "no auto-renew and far from expiry uses the default interval",
			user: func() *authv1alpha1.User {
				u := requeueUser(authv1alpha1.PhaseActive, false)
				u.Status.ExpiryTime = timeIn(30 * 24 * time.Hour)
				return u
			},
			wantResult: 30 * time.Minute,
		},
		{
			name:       "pending phase uses the default interval",
			user:       func() *authv1alpha1.User { return requeueUser(authv1alpha1.PhasePending, true) },
			wantResult: 30 * time.Minute,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := r.calculateRequeue(ctx, tt.user())
			if res.RequeueAfter != tt.wantResult || res.Requeue != tt.wantRequeue { //nolint:staticcheck // Requeue is what the code under test sets
				t.Fatalf("calculateRequeue() = %+v, want RequeueAfter=%v Requeue=%v",
					res, tt.wantResult, tt.wantRequeue)
			}
		})
	}
}

func TestCalculateSmartRequeue(t *testing.T) {
	r := &UserReconciler{RenewalCalculator: renewal.NewRenewalCalculator()}
	ctx := context.Background()

	t.Run("nil auth", func(t *testing.T) {
		u := requeueUser(authv1alpha1.PhaseActive, true)
		u.Spec.Auth = nil
		got, err := r.calculateSmartRequeue(ctx, u)
		if err != nil || got != 30*time.Minute {
			t.Fatalf("calculateSmartRequeue() = %v, %v; want 30m, nil", got, err)
		}
	})

	t.Run("NextRenewalAt in the future adds up to 5m of jitter", func(t *testing.T) {
		u := requeueUser(authv1alpha1.PhaseActive, true)
		u.Status.NextRenewalAt = timeIn(2 * time.Hour)
		got, err := r.calculateSmartRequeue(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		if got < 2*time.Hour-time.Second || got > 2*time.Hour+5*time.Minute {
			t.Fatalf("calculateSmartRequeue() = %v, want 2h plus up to 5m", got)
		}
	})

	t.Run("NextRenewalAt far away is capped at 24h", func(t *testing.T) {
		u := requeueUser(authv1alpha1.PhaseActive, true)
		u.Status.NextRenewalAt = timeIn(30 * 24 * time.Hour)
		got, err := r.calculateSmartRequeue(ctx, u)
		if err != nil || got != 24*time.Hour {
			t.Fatalf("calculateSmartRequeue() = %v, %v; want 24h, nil", got, err)
		}
	})

	t.Run("expiry fallback", func(t *testing.T) {
		u := requeueUser(authv1alpha1.PhaseActive, true)
		u.Status.ExpiryTime = timeIn(48 * time.Hour)
		got, err := r.calculateSmartRequeue(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		// 48h certificate: renewal at 33% before expiry, about 32h out,
		// so the 24h cap applies.
		if got != 24*time.Hour {
			t.Fatalf("calculateSmartRequeue() = %v, want 24h", got)
		}
	})

	t.Run("expiry fallback error is wrapped", func(t *testing.T) {
		u := requeueUser(authv1alpha1.PhaseActive, true)
		u.Status.ExpiryTime = &metav1.Time{}
		if _, err := r.calculateSmartRequeue(ctx, u); err == nil {
			t.Fatal("calculateSmartRequeue() = nil error for a zero expiry")
		}
	})
}

// gaugeValue reads the current value of a single gauge series by gathering
// it through a throwaway registry.
func gaugeValue(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	if err := reg.Register(g); err != nil {
		t.Fatalf("register gauge: %v", err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather gauge: %v", err)
	}
	if len(families) != 1 || len(families[0].GetMetric()) != 1 {
		t.Fatalf("gathered %d families, want one series", len(families))
	}
	return families[0].GetMetric()[0].GetGauge().GetValue()
}

func metricsScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := authv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUpdateAggregateMetrics(t *testing.T) {
	users := []client.Object{
		&authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "a"},
			Status:     authv1alpha1.UserStatus{Phase: authv1alpha1.PhaseActive, ExpiryTime: timeIn(2 * time.Hour)},
		},
		&authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "b"},
			Status:     authv1alpha1.UserStatus{Phase: authv1alpha1.PhaseActive, ExpiryTime: timeIn(3 * 24 * time.Hour)},
		},
		&authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: "c"},
			Status:     authv1alpha1.UserStatus{Phase: authv1alpha1.PhaseExpired, ExpiryTime: timeIn(-time.Hour)},
		},
		&authv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "d"}},
	}
	cli := fake.NewClientBuilder().WithScheme(metricsScheme(t)).
		WithObjects(users...).WithStatusSubresource(&authv1alpha1.User{}).Build()
	r := &UserReconciler{Client: cli, Metrics: metrics.NewRecorder()}

	// A stale series from an earlier pass must be dropped.
	r.Metrics.SetUserCount("cluster", "Renewing", 7)

	r.updateAggregateMetrics()

	gauges := map[string]float64{
		"Active":   gaugeValue(t, metrics.UsersTotal.WithLabelValues("cluster", "Active")),
		"Expired":  gaugeValue(t, metrics.UsersTotal.WithLabelValues("cluster", "Expired")),
		"unknown":  gaugeValue(t, metrics.UsersTotal.WithLabelValues("cluster", "unknown")),
		"Renewing": gaugeValue(t, metrics.UsersTotal.WithLabelValues("cluster", "Renewing")),
	}
	want := map[string]float64{"Active": 2, "Expired": 1, "unknown": 1, "Renewing": 0}
	for phase, w := range want {
		if gauges[phase] != w {
			t.Errorf("kubeuser users gauge for phase %s = %v, want %v", phase, gauges[phase], w)
		}
	}
	if got := gaugeValue(t, metrics.CertsExpiringWithin24h.WithLabelValues("cluster")); got != 1 {
		t.Errorf("expiring within 24h = %v, want 1", got)
	}
	if got := gaugeValue(t, metrics.CertsExpiringWithin7d.WithLabelValues("cluster")); got != 2 {
		t.Errorf("expiring within 7d = %v, want 2", got)
	}
}

func TestUpdateAggregateMetricsKeepsGaugesWhenListFails(t *testing.T) {
	cli := fake.NewClientBuilder().WithScheme(metricsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("apiserver unavailable")
		},
	}).Build()
	r := &UserReconciler{Client: cli, Metrics: metrics.NewRecorder()}
	r.Metrics.SetUserCount("cluster", "Active", 5)

	r.updateAggregateMetrics()

	if got := gaugeValue(t, metrics.UsersTotal.WithLabelValues("cluster", "Active")); got != 5 {
		t.Fatalf("gauge = %v after a failed list, want the previous value 5", got)
	}
}
