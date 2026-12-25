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

package validation

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/go-logr/logr"
)

const serviceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// skipIfInCluster skips tests that need the out-of-cluster path when the test
// binary itself runs in a pod.
func skipIfInCluster(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(serviceAccountToken); err == nil {
		t.Skip("service account token present; cannot simulate running outside a cluster")
	}
}

// requireLocalhostResolution skips when the resolver does not map *.localhost
// to loopback (RFC 6761), which the success-path tests rely on.
func requireLocalhostResolution(t *testing.T, domain string) {
	t.Helper()
	if _, err := (&net.Resolver{}).LookupHost(context.Background(), "kubernetes.default.svc."+domain); err != nil {
		t.Skipf("resolver does not resolve *.%s: %v", domain, err)
	}
}

func TestIsRunningInCluster(t *testing.T) {
	skipIfInCluster(t)

	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if isRunningInCluster() {
		t.Fatal("isRunningInCluster() = true without a token or KUBERNETES_SERVICE_HOST")
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	if !isRunningInCluster() {
		t.Fatal("isRunningInCluster() = false with KUBERNETES_SERVICE_HOST set")
	}
}

func TestValidateClusterDomainSkipsOutsideCluster(t *testing.T) {
	skipIfInCluster(t)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	// A domain that cannot resolve proves no lookup happens.
	t.Setenv("CLUSTER_DOMAIN", "invalid")

	if err := ValidateClusterDomain(logr.Discard()); err != nil {
		t.Fatalf("ValidateClusterDomain() outside a cluster = %v, want nil", err)
	}
}

func TestValidateClusterDomainInCluster(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_API_SERVER", "")

	t.Run("resolvable domain", func(t *testing.T) {
		requireLocalhostResolution(t, "localhost")
		t.Setenv("CLUSTER_DOMAIN", "localhost")
		if err := ValidateClusterDomain(logr.Discard()); err != nil {
			t.Fatalf("ValidateClusterDomain() = %v, want nil", err)
		}
	})

	t.Run("unresolvable domain names the variable and the FQDN", func(t *testing.T) {
		// .invalid is reserved by RFC 6761 and never resolves.
		t.Setenv("CLUSTER_DOMAIN", "invalid")
		err := ValidateClusterDomain(logr.Discard())
		if err == nil {
			t.Fatal("ValidateClusterDomain() = nil for an unresolvable domain")
		}
		for _, want := range []string{"kubernetes.default.svc.invalid", "CLUSTER_DOMAIN", "(invalid)"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
	})
}

func TestValidateDNSResolution(t *testing.T) {
	requireLocalhostResolution(t, "localhost")
	if err := validateDNSResolution(logr.Discard(), "localhost"); err != nil {
		t.Fatalf("validateDNSResolution(localhost) = %v, want nil", err)
	}
	if err := validateDNSResolution(logr.Discard(), "invalid"); err == nil {
		t.Fatal("validateDNSResolution(invalid) = nil, want an error")
	}
}
