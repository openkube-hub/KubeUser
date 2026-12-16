# Certificate Management in KubeUser

KubeUser implements a comprehensive certificate management system that handles both webhook certificates (for admission control) and client certificates (for user authentication). This document provides detailed information about how certificates are created, stored, and managed.

## Overview

KubeUser uses different certificate management approaches:

1. **Webhook Certificates**: Self-managed by the controller (cert-manager optional)
2. **Client Certificates**: Managed via Kubernetes Certificate Signing Request (CSR) API
3. **Certificate Storage**: Secure storage in Kubernetes secrets
4. **Automatic Approval**: Controller-managed CSR approval process

## Client Certificate Management

### Architecture Overview

KubeUser creates client certificates through the Kubernetes CSR API:

- **Private Key Generation**: RSA-2048 private keys generated securely
- **CSR Creation**: Certificate Signing Requests submitted to Kubernetes API
- **Automatic Approval**: Controller validates and approves CSRs for managed users
- **Secure Storage**: Keys and certificates stored as Kubernetes secrets
- **Proper Signer**: Uses `kubernetes.io/kube-apiserver-client` signer

### Implementation Details

```go
// CSR creation with proper signer
csr = certv1.CertificateSigningRequest{
    ObjectMeta: metav1.ObjectMeta{
        Name: csrName, 
        Labels: map[string]string{"auth.openkube.io/user": username}
    },
    Spec: certv1.CertificateSigningRequestSpec{
        Request:           csrPEM,
        Usages:            []certv1.KeyUsage{certv1.UsageClientAuth},
        SignerName:        certv1.KubeAPIServerClientSignerName, // kubernetes.io/kube-apiserver-client
        ExpirationSeconds: &expirationSeconds,
    },
}
```

### Key Features

- **Kubernetes Native**: Uses built-in Kubernetes CSR API
- **Automatic Approval**: Controller automatically approves CSRs for managed users
- **Secure Storage**: Keys and certificates stored as Kubernetes secrets
- **Proper Signer**: Uses `kubernetes.io/kube-apiserver-client` signer for client authentication
- **Certificate Validation**: Validates certificate properties before approval

### Certificate Lifecycle

#### Creation Process

1. **Private Key Generation**:
   - Generate RSA-2048 private key using secure random number generation
   - Hold the key in controller memory only while the CSR is created, approved and signed; it is never stored in a secret of its own

2. **CSR Creation**:
   - Create Certificate Signing Request from private key
   - Submit CSR to Kubernetes API with proper labels and signer
   - Set appropriate expiration time based on user configuration

3. **Automatic Approval**:
   - Controller validates CSR properties (signer, usage, labels)
   - Auto-approve validated CSRs for managed users
   - Wait for certificate authority to sign the request

4. **Certificate Storage**:
   - Retrieve signed certificate from CSR status
   - Build complete kubeconfig with certificate, key, and cluster CA
   - Store kubeconfig in `{username}-kubeconfig` secret
   - Drop the key from controller memory

Once issued, the private key lives in exactly one place: the `client-key-data`
field of the kubeconfig in `{username}-kubeconfig`. There is no separate key
secret. If `{username}-kubeconfig` is deleted out of band, the controller
issues a new credential with a newly generated key on its next periodic
reconcile of that User. The secret is not watched for the User, so the
deletion itself does not trigger a reconcile.

#### In-flight keys and controller restarts

The key of a credential that is being issued or rotated exists only in the
memory of the controller process until it is written into
`{username}-kubeconfig`. Nothing read from the API server is ever used as a
private key (issue #146). The consequences:

- Restarting the controller, a crash or a leader change restarts every
  issuance and rotation that was in flight: the new process generates a new
  key and replaces the CSR of the earlier attempt.
- During a rotation (auto-renewal or a TTL change) the existing
  `{username}-kubeconfig` is not touched until the new one is written, so a
  credential in use stays valid throughout. The near-expiry reissue used when
  auto-renewal is off is different: it deletes the kubeconfig secret first and
  then requests the new certificate, so a restart in between only prolongs the
  time without a kubeconfig.
- Leader election is required whenever more than one replica runs (it is on
  by default). With `--leader-elect=false` and several replicas each pod
  would hold a different key for the same User and they would keep replacing
  each other's CSR. The controller logs a warning at startup when leader
  election is off.
- A User found in the `Renewing` phase while no rotation is due (after a
  restart, or because the reason for the rotation went away) is put back to
  its normal phase; if a rotation becomes due again it starts over.
- An in-flight key is not used after 24 hours. A signer that takes longer
  than that, or longer than the controller stays up, cannot complete a
  request; each new attempt starts with a new key.

#### Reserved secret names

`{username}-issuance-temp` and `{username}-rotation-temp` in the operator
namespace are reserved. Releases up to v0.2.0 kept the in-flight key of a
rotation in `{username}-rotation-temp`; `{username}-issuance-temp` was only
used by unreleased builds and is reserved as a precaution. The
controller no longer creates them, never reads what it finds there, and
deletes it when it reconciles that User, whatever its content, labels or owner
references. Do not use these names for your own secrets.

#### Resource Cleanup

When User resource is deleted:
- All related secrets deleted (`{username}-kubeconfig`, anything at the reserved names `{username}-issuance-temp` and `{username}-rotation-temp`, and a `{username}-key` left over from v0.2.0 or earlier)
- Any in-flight key of that User dropped from controller memory
- CSRs cleaned up automatically
- RBAC bindings removed

## Webhook Certificate Management

### Current Implementation

KubeUser uses different webhook certificate approaches depending on the environment:

#### Local Development and Testing
Uses **self-signed certificates** managed internally by the controller:

```yaml
# From config comments:
# No cert-manager needed - certificates are self-managed by the controller
```

The controller generates and manages webhook certificates automatically for local development and testing scenarios.

#### Production Environments
Uses **cert-manager** for proper certificate management:

```yaml
# Self-signed issuer for production
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: kubeuser-webhook-issuer
  namespace: kubeuser
spec:
  selfSigned: {}

# Certificate resource for production
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: kubeuser-webhook-cert
  namespace: kubeuser
spec:
  secretName: kubeuser-webhook-certs
  issuerRef:
    name: kubeuser-webhook-issuer
    kind: Issuer
  commonName: kubeuser-webhook-service.kubeuser.svc.cluster.local
  dnsNames:
  - kubeuser-webhook-service
  - kubeuser-webhook-service.kubeuser
  - kubeuser-webhook-service.kubeuser.svc
  - kubeuser-webhook-service.kubeuser.svc.cluster.local
```

**Note**: cert-manager is required for production deployments to ensure proper certificate lifecycle management and security.

## Security Considerations

### Best Practices Implemented

1. **Strong Cryptography**:
   - RSA 2048-bit keys minimum
   - Proper key usage flags (`clientAuth`)
   - Secure random number generation using `crypto/rand`

2. **Access Control**:
   - Minimal RBAC permissions for controller
   - Secrets stored in dedicated namespace
   - Proper ownership references for garbage collection

3. **Certificate Validation**:
   - Validates CSR properties before approval
   - Ensures proper signer name (`kubernetes.io/kube-apiserver-client`)
   - Verifies certificate usage flags
   - Checks required labels for security

4. **Secure Storage**:
   - Each private key is stored in a single secret, `{username}-kubeconfig`, next to its certificate; there is no second copy to keep in sync
   - While a credential is being issued or rotated the new key is held only in controller memory; no secret read from the API server is ever used as a key source
   - The names `{username}-issuance-temp` and `{username}-rotation-temp` are reserved: the controller deletes anything created there without reading it
   - Grant `create` on secrets in the operator namespace to the controller only; this is defense in depth and no longer what protects in-flight keys
   - Secrets properly labeled for identification
   - Owner references ensure cleanup when users are deleted

### Security Recommendations

1. **Monitor Certificate Health**:
   ```bash
   # Check certificate expiry for all users
   kubectl get users -o custom-columns=NAME:.metadata.name,EXPIRY:.status.expiryTime
   ```

2. **Regular Audits**:
   - Review CSR approval history
   - Verify certificate purposes and usage
   - Check for orphaned certificates or secrets

3. **Access Monitoring**:
   - Monitor CSR creation and approval rates
   - Alert on unusual certificate request patterns
   - Track certificate usage and access patterns

## Configuration

### Certificate Duration

Certificate duration is configured in the User resource:

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: alice
spec:
  auth:
    type: x509
    ttl: "2160h"  # 3 months (default)
```

### Environment Variables

- **KUBERNETES_API_SERVER**: API server URL for kubeconfig generation (default: `https://127.0.0.1:6443`)
- **KUBEUSER_MIN_DURATION**: Internal testing override for minimum TTL (default: `24h`, not exposed in Helm values.yaml)

## Troubleshooting

### Common Issues

#### 1. CSR Not Approved
```bash
# Check CSR status
kubectl get csr -l auth.openkube.io/user=username

# View CSR details
kubectl describe csr username-csr

# Manual approval if needed (troubleshooting only)
kubectl certificate approve username-csr
```

#### 2. Certificate Creation Failed
```bash
# Check controller logs
kubectl logs -n kubeuser deployment/kubeuser-controller-manager | grep -i cert

# Verify RBAC permissions (ServiceAccount: <release> with Helm, e.g. kubeuser;
# kubeuser-controller-manager with kustomize)
kubectl auth can-i create certificatesigningrequests --as=system:serviceaccount:kubeuser:kubeuser

# Check CSR approval permissions
kubectl auth can-i update certificatesigningrequests/approval --as=system:serviceaccount:kubeuser:kubeuser
```

#### 3. Private Key Issues
```bash
# The private key is the client-key-data of the kubeconfig secret
kubectl get secret username-kubeconfig -n kubeuser

# Verify key format
kubectl get secret username-kubeconfig -n kubeuser -o jsonpath='{.data.config}' | base64 -d | \
  grep client-key-data | awk '{print $2}' | base64 -d | openssl rsa -check -noout

# Initial issuance still in flight: the key is in controller memory, not in a secret.
# These reserved names should not exist; the controller deletes whatever appears there.
kubectl get secret username-issuance-temp username-rotation-temp -n kubeuser --ignore-not-found
```

Releases up to v0.2.0 also kept the key in a `username-key` secret (data key
`key.pem`). That secret is no longer written and a leftover one is deleted
after upgrading, so anything that read `key.pem` from it must read
`client-key-data` from the kubeconfig instead.

#### 4. Certificate Validation Issues
```bash
# Check certificate expiry
kubectl get secret username-kubeconfig -n kubeuser -o jsonpath='{.data.config}' | base64 -d | \
  grep client-certificate-data | base64 -d | openssl x509 -noout -dates

# Verify certificate chain and properties
kubectl get secret username-kubeconfig -n kubeuser -o jsonpath='{.data.config}' | base64 -d | \
  grep client-certificate-data | base64 -d | openssl x509 -text -noout
```

### Debug Commands

```bash
# View all certificate-related resources for a user
kubectl get secrets,csr -n kubeuser -l auth.openkube.io/user=username

# Check controller logs for certificate operations
kubectl logs -n kubeuser deployment/kubeuser-controller-manager | grep -E "(cert|csr|key)"

# Verify kubeconfig functionality
kubectl --kubeconfig <(kubectl get secret username-kubeconfig -n kubeuser -o jsonpath='{.data.config}' | base64 -d) auth can-i get pods

# Test certificate authentication
kubectl --kubeconfig <(kubectl get secret username-kubeconfig -n kubeuser -o jsonpath='{.data.config}' | base64 -d) get nodes
```

## Prerequisites

1. **Kubernetes Cluster**: v1.28+ with a signer that issues `client auth`
   certificates from a CA in the API server's `--client-ca-file`. Upstream and
   self-managed distributions qualify; Amazon EKS does not. See
   [Cluster Compatibility](cluster-compatibility.md).

2. **RBAC Permissions**: Controller needs CSR management permissions:
   ```yaml
   - apiGroups: ["certificates.k8s.io"]
     resources: ["certificatesigningrequests"]
     verbs: ["create", "get", "list", "watch", "update", "patch", "delete"]
   - apiGroups: ["certificates.k8s.io"]
     resources: ["certificatesigningrequests/approval"]
     verbs: ["update"]
   - apiGroups: ["certificates.k8s.io"]
     resources: ["signers"]
     resourceNames: ["kubernetes.io/kube-apiserver-client"]
     verbs: ["approve"]
   ```

3. **Namespace**: Dedicated namespace for storing user secrets and certificates

4. **cert-manager**: Required for production deployments, optional for local development and testing

## Best Practices

1. **Certificate Monitoring**: Set up monitoring for certificate creation and validation
2. **Secret Management**: Include certificate secrets in backup and disaster recovery procedures
3. **Access Control**: Regularly audit access to certificate secrets and CSR resources
4. **Testing**: Validate certificate creation and authentication in test environments
5. **Documentation**: Maintain documentation of certificate management procedures for operations teams

## Related Documentation

- [Auto-Renewal Feature](auto-renewal.md) - Detailed certificate renewal and rotation
- [Webhook Validation](webhook-validation.md) - Details about admission webhook certificates
- [User Management](../README.md) - Overall user management features