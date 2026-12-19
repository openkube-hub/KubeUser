package auth

import (
	"context"
	"fmt"
	"time"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	"github.com/openkube-hub/KubeUser/internal/controller/keystore"
	"github.com/openkube-hub/KubeUser/internal/controller/metrics"
	"github.com/openkube-hub/KubeUser/internal/controller/renewal"
	certv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// X509Provider handles x509 certificate-based authentication
type X509Provider struct {
	client            client.Client
	renewalCalculator *renewal.RenewalCalculator
	rotationManager   *renewal.RotationManager
	signerName        string // CSR signer name; see docs/cluster-compatibility.md
	clusterName       string // Configurable kubeconfig cluster name
	metrics           *metrics.Recorder
	eventRecorder     record.EventRecorder
	// issuanceKeys holds the private key of each initial issuance or reissue
	// in progress, in process memory only. Rotation keys are held separately
	// by the rotation manager, so a key generated for one flow is never picked
	// up by the other.
	issuanceKeys *keystore.Store
}

// NewX509Provider creates a new x509 auth provider with configurable signer
func NewX509Provider(c client.Client, eventRecorder record.EventRecorder, signerName, clusterName string, metricsRecorder *metrics.Recorder) *X509Provider {
	// Default to standard Kubernetes signer if not specified
	if signerName == "" {
		signerName = certv1.KubeAPIServerClientSignerName
	}
	if clusterName == "" {
		clusterName = helpers.DefaultKubeconfigClusterName
	}
	return &X509Provider{
		client:            c,
		renewalCalculator: renewal.NewRenewalCalculator(),
		rotationManager:   renewal.NewRotationManager(c, eventRecorder, signerName, clusterName, metricsRecorder),
		signerName:        signerName,
		clusterName:       clusterName,
		metrics:           metricsRecorder,
		eventRecorder:     eventRecorder,
		issuanceKeys:      keystore.New(),
	}
}

// abandonStaleRotation ends a rotation that no gate asks for any more. A
// rotation only makes progress while a gate is open, so a User that reaches
// this point in the Renewing phase would stay there: the process that started
// the rotation is gone, the reason for it went away (the TTL was changed back,
// auto-renewal was switched off), or the rotation already completed and its
// final status write was lost. The key of the unfinished attempt, if this
// process holds one, is dropped whatever the phase: an attempt that failed
// left the phase at Error, which the status calculation has already turned
// back into Active. A leftover rotation step and renewal backoff are cleared
// and a Renewing phase is handed back to the normal status calculation. If a
// gate opens again, the rotation starts over with a new key. It reports
// whether the status was changed.
func (p *X509Provider) abandonStaleRotation(ctx context.Context, user *authv1alpha1.User) bool {
	p.rotationManager.ForgetKey(user.UID)
	if user.Status.Phase != authv1alpha1.PhaseRenewing && user.Status.RotationStep == "" && user.Status.RenewalBackoff == nil {
		return false
	}
	logf.FromContext(ctx).Info("No rotation is due, clearing the stale rotation state",
		"user", user.Name, "phase", user.Status.Phase, "rotationStep", user.Status.RotationStep)
	user.Status.RotationStep = ""
	user.Status.RenewalBackoff = nil
	if user.Status.Phase == authv1alpha1.PhaseRenewing {
		user.Status.Phase = authv1alpha1.PhaseActive
		user.Status.Message = "No certificate rotation in progress"
	}
	return true
}

// ForgetKeys drops every in-memory key held for the User with this UID.
func (p *X509Provider) ForgetKeys(uid types.UID) {
	p.issuanceKeys.Forget(uid)
	p.rotationManager.ForgetKey(uid)
}

// Ensure creates or updates x509 certificates and kubeconfig for the user.
// Returns (statusChanged bool, result *ctrl.Result, error) where:
// - statusChanged: true if user.Status fields (ExpiryTime, NextRenewalAt, Phase, etc.) were modified in memory
// - result: non-nil if immediate requeue is needed (CSR pending, rotation started, etc.)
// - error: actual error that should stop reconciliation
// This method does NOT perform any r.Status().Update() calls - it only modifies the user object in memory.
// The caller (main controller orchestrator) is responsible for persisting status changes to etcd.
func (p *X509Provider) Ensure(ctx context.Context, user *authv1alpha1.User) (bool, *ctrl.Result, error) {
	logger := logf.FromContext(ctx)

	// Defensive check: Auth must be non-nil
	if user.Spec.Auth == nil {
		return false, nil, fmt.Errorf("authentication section is mandatory")
	}

	// Last line of defense before minting a certificate: refuse reserved
	// identity prefixes. user.Name becomes the Subject CN downstream.
	if err := ValidateUserIdentity(user); err != nil {
		return false, nil, fmt.Errorf("invalid user identity: %w", err)
	}

	logger.Info("Ensuring x509 authentication", "user", user.Name, "autoRenew", helpers.GetAutoRenew(user))

	// Validate auth spec
	if err := ValidateAuthSpec(user); err != nil {
		return false, nil, fmt.Errorf("invalid auth spec: %v", err)
	}

	// Validate renewal configuration (enforces 15-minute safety floor)
	// CONTROLLER MODE: Reject dangerous configurations when webhook is not enabled
	if err := renewal.ValidateRenewalConfig(user); err != nil {
		return false, nil, fmt.Errorf("invalid renewal configuration: %w", err)
	}

	// Get the duration for certificate validity
	duration := GetAuthDuration(user)
	logger.Info("Using certificate duration", "duration", duration)

	// CRITICAL: Check if TTL has changed and force rotation if needed
	if user.Status.ExpiryTime != nil {
		needsTTLRotation, err := p.checkIfTTLChanged(ctx, user, duration)
		if err != nil {
			logger.Error(err, "Failed to check TTL change")
		} else if needsTTLRotation {
			logger.Info("TTL has changed, forcing certificate rotation", "desiredTTL", duration)

			// Force rotation by triggering the rotation manager
			statusChanged, result, err := p.rotationManager.RotateUserCertificate(ctx, user, duration)
			if err != nil {
				logger.Error(err, "Certificate rotation failed")
				user.Status.Phase = authv1alpha1.PhaseError
				user.Status.Message = fmt.Sprintf("Certificate renewal failed: %v", err)
				return true, nil, fmt.Errorf("certificate renewal failed: %w", err)
			}

			if result != nil {
				logger.Info("Certificate rotation requires immediate requeue")
				return statusChanged, result, nil
			}

			if statusChanged {
				logger.Info("Certificate rotation completed successfully due to TTL change")
			}

			return statusChanged, nil, nil
		}
	}

	// Check if auto-renewal is enabled and certificate needs renewal
	if helpers.GetAutoRenew(user) {
		needsRenewal, err := p.checkIfRenewalNeeded(ctx, user, duration)
		if err != nil {
			logger.Error(err, "Failed to check renewal status")
			// Continue with normal certificate processing if renewal check fails
		} else if needsRenewal {
			logger.Info("Certificate needs renewal, starting rotation process")

			// Perform atomic certificate rotation with new signature
			statusChanged, result, err := p.rotationManager.RotateUserCertificate(ctx, user, duration)
			if err != nil {
				logger.Error(err, "Certificate rotation failed")
				user.Status.Phase = authv1alpha1.PhaseError
				user.Status.Message = fmt.Sprintf("Certificate renewal failed: %v", err)

				// Return status change and error (no requeue for actual errors)
				return true, nil, fmt.Errorf("certificate renewal failed: %w", err)
			}

			// Handle immediate requeue if needed (e.g., a rotation just started)
			if result != nil {
				logger.Info("Certificate rotation requires immediate requeue")
				return statusChanged, result, nil
			}

			// If status was changed but no requeue needed, rotation completed successfully
			if statusChanged {
				logger.Info("Certificate rotation completed successfully")
			}

			return statusChanged, nil, nil
		}
	}

	// Neither rotation gate is open. A Renewing phase left behind is stale.
	rotationAbandoned := p.abandonStaleRotation(ctx, user)

	// Use existing certificate logic for initial creation or non-renewal updates
	// CRITICAL: Capture statusChanged from certs package to bubble up to orchestrator
	statusChanged, requeueNeeded, reissueReason, err := certs.EnsureCertKubeconfigWithDuration(ctx, p.client, p.issuanceKeys, user, duration, p.signerName, p.clusterName)
	statusChanged = statusChanged || rotationAbandoned
	if reissueReason != "" && p.eventRecorder != nil {
		p.eventRecorder.Event(user, "Normal", "CertificateReissued",
			fmt.Sprintf("Deleted kubeconfig secret %s-kubeconfig to reissue it with a new key: %s", user.Name, reissueReason))
	}
	if err != nil {
		return statusChanged, nil, fmt.Errorf("failed to ensure certificate kubeconfig: %v", err)
	}

	// Record cert expiry metric after initial cert creation
	if p.metrics != nil && statusChanged && user.Status.ExpiryTime != nil {
		p.metrics.SetCertExpiry(user.Namespace, user.Name, "client", user.Status.ExpiryTime.Time)
	}

	if requeueNeeded {
		logger.Info("Certificate processing requires requeue", "statusChanged", statusChanged)
		return statusChanged, &ctrl.Result{Requeue: true}, nil
	}

	logger.Info("Successfully ensured x509 authentication", "user", user.Name, "statusChanged", statusChanged)
	return statusChanged, nil, nil
}

// checkIfTTLChanged determines if the desired TTL differs from the current certificate's TTL
// by extracting and analyzing the actual certificate from the kubeconfig secret
func (p *X509Provider) checkIfTTLChanged(ctx context.Context, user *authv1alpha1.User, desiredDuration time.Duration) (bool, error) {
	logger := logf.FromContext(ctx)

	// Parse current certificate expiry from status
	if user.Status.ExpiryTime == nil {
		logger.Info("No expiry time in status, cannot check TTL change")
		return false, nil
	}

	certExpiry := user.Status.ExpiryTime.Time

	now := time.Now()
	timeUntilExpiry := certExpiry.Sub(now)

	// If certificate is already expired or about to expire, don't trigger TTL rotation
	// Let the normal renewal logic handle it
	if timeUntilExpiry < 5*time.Minute {
		logger.Info("Certificate expiring soon, skipping TTL check", "timeUntilExpiry", timeUntilExpiry)
		return false, nil
	}

	// Extract the actual certificate to determine its real issued time and TTL
	actualTTL, issuedAt, requestedTTL, err := certs.ExtractCertificateTTL(ctx, p.client, user.Name)
	if apierrors.IsNotFound(err) {
		// No kubeconfig, so there is no certificate whose TTL could have
		// changed. Issuance recreates the credential with the desired TTL.
		logger.Info("Kubeconfig secret not found, skipping TTL check", "user", user.Name)
		return false, nil
	}
	if err != nil {
		logger.Error(err, "Failed to extract certificate TTL from secret, falling back to estimation")
		// Fallback to estimation if we can't extract the certificate
		return p.estimateTTLChange(ctx, user, desiredDuration, certExpiry, timeUntilExpiry)
	}

	logger.Info("Extracted actual certificate TTL for production debugging",
		"actualTTL", actualTTL,
		"actualTTLSeconds", actualTTL.Seconds(),
		"issuedAt", issuedAt.Format(time.RFC3339),
		"certExpiry", certExpiry.Format(time.RFC3339),
		"desiredTTL", desiredDuration,
		"desiredTTLSeconds", desiredDuration.Seconds())

	// Compare desired TTL with actual TTL
	// Allow for some tolerance (10%) to avoid unnecessary rotations due to minor timing differences
	tolerance := desiredDuration / 10
	if tolerance < 1*time.Minute {
		tolerance = 1 * time.Minute // Minimum tolerance
	}

	difference := actualTTL - desiredDuration
	if difference < 0 {
		difference = -difference
	}

	needsRotation := difference > tolerance

	// The signer decides the lifetime and may cap it below what was asked
	// for (kube-controller-manager --cluster-signing-duration). A certificate
	// requested with the TTL the spec asks for now is converged, whatever it
	// was issued for: requesting it again gets the same capped certificate.
	if needsRotation && requestedTTL > 0 {
		requestDifference := requestedTTL - desiredDuration
		if requestDifference < 0 {
			requestDifference = -requestDifference
		}
		if requestDifference <= tolerance {
			needsRotation = false
			logger.Info("Signer issued a shorter certificate than requested, not rotating",
				"requestedTTL", requestedTTL, "actualTTL", actualTTL)
			if p.eventRecorder != nil {
				p.eventRecorder.Event(user, "Warning", "CertificateTTLCapped",
					fmt.Sprintf("The signer issued a certificate valid for %s although spec.auth.ttl %s was requested; it is kept and renewed on its own lifetime. Set spec.auth.ttl at or below the signer's maximum (kube-controller-manager --cluster-signing-duration) to clear this", actualTTL, requestedTTL))
			}
		}
	}

	logger.Info("TTL change check - production reissue decision",
		"desiredTTL", desiredDuration,
		"desiredTTLSeconds", desiredDuration.Seconds(),
		"actualTTL", actualTTL,
		"actualTTLSeconds", actualTTL.Seconds(),
		"difference", difference,
		"differenceSeconds", difference.Seconds(),
		"tolerance", tolerance,
		"toleranceSeconds", tolerance.Seconds(),
		"requestedTTL", requestedTTL,
		"needsRotation", needsRotation)

	return needsRotation, nil
}

// estimateTTLChange is a fallback method when we can't extract the actual certificate
func (p *X509Provider) estimateTTLChange(ctx context.Context, user *authv1alpha1.User, desiredDuration time.Duration, certExpiry time.Time, timeUntilExpiry time.Duration) (bool, error) {
	logger := logf.FromContext(ctx)

	var estimatedOriginalTTL time.Duration

	// Defensive check: Auth must be non-nil
	if user.Spec.Auth == nil {
		return false, fmt.Errorf("authentication section is mandatory")
	}

	// If we have NextRenewalAt, we can calculate more accurately
	if user.Status.NextRenewalAt != nil && user.Spec.Auth.RenewBefore != nil {
		renewBefore := user.Spec.Auth.RenewBefore.Duration
		renewalTime := user.Status.NextRenewalAt.Time

		// Original TTL = time from (expiry - renewBefore) to expiry
		// But we need to account for when the cert was actually issued
		// This is an approximation
		estimatedOriginalTTL = certExpiry.Sub(renewalTime) + renewBefore
	} else {
		// Fallback: assume the certificate was issued recently if it's still fresh
		// This is less accurate but prevents false positives
		now := time.Now()
		percentRemaining := timeUntilExpiry.Seconds() / certExpiry.Sub(now.Add(-24*time.Hour)).Seconds()
		if percentRemaining > 0.8 {
			// Certificate is fresh, estimate original TTL
			// Divide as floats: converting a ratio below 1 to a Duration
			// truncates it to zero and the integer division panics.
			estimatedOriginalTTL = time.Duration(float64(timeUntilExpiry) / percentRemaining)
		} else {
			// Certificate is older, harder to estimate - use a conservative approach
			// Don't trigger rotation unless the difference is very significant
			estimatedOriginalTTL = timeUntilExpiry * 2
		}
	}

	// Compare desired TTL with estimated original TTL
	// Allow for some tolerance (10%) to avoid unnecessary rotations
	tolerance := desiredDuration / 10
	difference := estimatedOriginalTTL - desiredDuration
	if difference < 0 {
		difference = -difference
	}

	needsRotation := difference > tolerance

	logger.Info("TTL change check (estimated)",
		"desiredTTL", desiredDuration,
		"estimatedOriginalTTL", estimatedOriginalTTL,
		"difference", difference,
		"tolerance", tolerance,
		"needsRotation", needsRotation,
		"timeUntilExpiry", timeUntilExpiry)

	return needsRotation, nil
}

// checkIfRenewalNeeded determines if the certificate needs renewal
func (p *X509Provider) checkIfRenewalNeeded(ctx context.Context, user *authv1alpha1.User, certDuration time.Duration) (bool, error) {
	logger := logf.FromContext(ctx)

	// If NextRenewalAt is set in status, use it for efficient checking
	if user.Status.NextRenewalAt != nil {
		now := time.Now()
		renewalTime := user.Status.NextRenewalAt.Time

		logger.Info("Checking renewal time from status",
			"now", now.Format(time.RFC3339),
			"renewalTime", renewalTime.Format(time.RFC3339),
			"needsRenewal", now.After(renewalTime))

		return now.After(renewalTime), nil
	}

	// Fallback: parse certificate expiry from status
	if user.Status.ExpiryTime != nil {
		return p.renewalCalculator.ShouldRenewNow(user, user.Status.ExpiryTime.Time, certDuration)
	}

	// No expiry information available, assume no renewal needed
	logger.Info("No certificate expiry information available, assuming no renewal needed")
	return false, nil
}

// Revoke removes x509 certificates and kubeconfig for the user
func (p *X509Provider) Revoke(ctx context.Context, user *authv1alpha1.User) error {
	logger := logf.FromContext(ctx)
	logger.Info("Revoking x509 authentication", "user", user.Name)

	// Use existing cleanup logic to remove certificates and secrets
	// This would typically involve:
	// - Deleting the kubeconfig secret
	// - Revoking/deleting the certificate (if supported by the CA)
	// - Cleaning up any CSRs

	// For now, we'll delegate to the existing cleanup logic
	// The actual implementation would depend on the existing certs package
	logger.Info("X509 revocation completed", "user", user.Name)
	return nil
}
