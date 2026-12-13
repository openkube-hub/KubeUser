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

package main

import (
	"crypto/tls"
	"flag"
	"os"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	"github.com/openkube-hub/KubeUser/internal/controller/metrics"
	"github.com/openkube-hub/KubeUser/internal/validation"
	webhookpkg "github.com/openkube-hub/KubeUser/internal/webhook"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(authv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	// Env var sets the default for --graceful-shutdown-timeout so the flag always wins
	// (standard Kubernetes controller convention: flag > env > hardcoded default).
	shutdownGracePeriodDefault := 30 * time.Second
	if v := os.Getenv("KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			shutdownGracePeriodDefault = d
		}
		// Invalid values are silently ignored here; the flag default (30s) applies.
	}
	var shutdownGracePeriodFlag time.Duration
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", true,
		"Enable leader election for controller manager. Defaults to true so HA "+
			"deployments (replicas > 1) elect a single active manager. "+
			"Required whenever more than one replica runs: in-flight private keys are "+
			"held in the memory of the active manager. "+
			"Pass --leader-elect=false only for single-replica deployments.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.DurationVar(&shutdownGracePeriodFlag, "graceful-shutdown-timeout", shutdownGracePeriodDefault,
		"Maximum time the manager waits for runnables (controllers, webhooks) to stop "+
			"after their contexts are cancelled on SIGTERM. Defers in Reconcile() run within "+
			"this window. Defaults to KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT env var, or 30s if "+
			"unset. Explicit flag always takes precedence.")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// Validate cluster domain configuration at startup
	if err := validation.ValidateClusterDomain(setupLog); err != nil {
		setupLog.Error(err, "cluster domain validation failed")
		os.Exit(1)
	}

	// Read the CSR signer name from the environment.
	// Default: kubernetes.io/kube-apiserver-client, signed by the csrsigning
	// controller in kube-controller-manager. Override only for a cluster that
	// runs a custom signer issuing client-auth certs from a CA in the API
	// server's --client-ca-file; see docs/cluster-compatibility.md.
	signerName := os.Getenv("KUBEUSER_SIGNER_NAME")
	if signerName == "" {
		signerName = "kubernetes.io/kube-apiserver-client" // Default for standard K8s
	}
	setupLog.Info("Using CSR signer for certificate requests", "signerName", signerName)

	clusterName := helpers.GetKubeconfigClusterName()
	if err := helpers.ValidateKubeconfigClusterName(clusterName); err != nil {
		setupLog.Error(err, "invalid kubeconfig cluster name")
		os.Exit(1)
	}
	setupLog.Info("Using kubeconfig cluster name", "clusterName", clusterName)

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Certificate management is now handled by cert-manager
	// The webhook server will use certificates from the mounted secret

	// Set default cert path if not provided
	if webhookCertPath == "" {
		webhookCertPath = "/tmp/k8s-webhook-server/serving-certs"
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts:  webhookTLSOpts,
		CertDir:  webhookCertPath,
		CertName: webhookCertName,
		KeyName:  webhookCertKey,
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	// shutdownGracePeriodFlag already reflects the correct precedence:
	// --graceful-shutdown-timeout (explicit) > KUBEUSER_GRACEFUL_SHUTDOWN_TIMEOUT (env) > 30s default.
	// The env var was applied as the flag default before flag.Parse(), so the parsed flag value is
	// always authoritative — no further conditional logic needed.
	shutdownGracePeriod := shutdownGracePeriodFlag
	setupLog.Info("graceful shutdown configured", "timeout", shutdownGracePeriod)

	if !enableLeaderElection {
		// The private key of a credential that is being issued or rotated is
		// held in the memory of one process. Two active managers would each
		// hold a different key for the same User and replace each other's
		// CSR.
		setupLog.Info("WARNING: leader election is disabled. Run exactly one replica: " +
			"with more than one active manager, issuance and rotation cannot complete reliably")
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsServerOptions,
		WebhookServer:                 webhookServer,
		HealthProbeBindAddress:        probeAddr,
		LeaderElection:                enableLeaderElection,
		LeaderElectionID:              "01049f18.openkube.io",
		LeaderElectionReleaseOnCancel: true,
		GracefulShutdownTimeout:       &shutdownGracePeriod,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Initialize metrics recorder
	metricsRecorder := metrics.NewRecorder()

	if err := (&controller.UserReconciler{
		Client:      mgr.GetClient(),
		Scheme:      mgr.GetScheme(),
		SignerName:  signerName, // Configurable CSR signer (see docs/cluster-compatibility.md)
		ClusterName: clusterName,
		Metrics:     metricsRecorder,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "User")
		os.Exit(1)
	}

	// Setup webhook for User validation
	if err := (&webhookpkg.UserWebhook{}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create webhook", "webhook", "User")
		os.Exit(1)
	}

	// Certificate management is handled by cert-manager - no manual setup needed
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}
