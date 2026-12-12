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

package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
)

const (
	// issuanceSpecNamespace is private to these specs. Other specs in the
	// suite rely on the default "kubeuser" namespace being absent, and envtest
	// runs no namespace controller, so a namespace can never be removed again.
	issuanceSpecNamespace = "kubeuser-issuance-spec"
	issuanceNamespaceEnv  = "KUBEUSER_NAMESPACE"
	// issuanceMaxPasses bounds every reconcile loop: a regression that stalls
	// issuance fails the spec instead of hanging it.
	issuanceMaxPasses = 8
)

// testSigner plays the kube-controller-manager CSR signer, which envtest does
// not run.
type testSigner struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	caPEM  []byte
	serial int64
}

func newTestSigner() *testSigner {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "issuance-spec-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return &testSigner{
		cert:   cert,
		key:    key,
		caPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		serial: 1,
	}
}

// sign issues a client certificate for the request in an approved CSR. The
// validity is exactly spec.expirationSeconds, so neither the TTL-drift check
// nor the near-expiry rotation fires on the following passes.
func (s *testSigner) sign(csr *certv1.CertificateSigningRequest) []byte {
	block, _ := pem.Decode(csr.Spec.Request)
	Expect(block).NotTo(BeNil(), "CSR spec.request must be PEM")
	req, err := x509.ParseCertificateRequest(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	Expect(req.CheckSignature()).To(Succeed())
	Expect(csr.Spec.ExpirationSeconds).NotTo(BeNil())

	s.serial++
	notBefore := time.Now().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(s.serial),
		Subject:      req.Subject,
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(time.Duration(*csr.Spec.ExpirationSeconds) * time.Second),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.cert, req.PublicKey, s.key)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func csrIsApproved(csr *certv1.CertificateSigningRequest) bool {
	for _, c := range csr.Status.Conditions {
		if c.Type == certv1.CertificateApproved && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func issuanceSecretKey(name string) types.NamespacedName {
	return types.NamespacedName{Name: name, Namespace: issuanceSpecNamespace}
}

// kubeconfigAuthInfo returns the client certificate and key embedded in the
// current context of a kubeconfig Secret.
func kubeconfigAuthInfo(secret *corev1.Secret) (certPEM, keyPEM []byte) {
	cfg, err := clientcmd.Load(secret.Data["config"])
	Expect(err).NotTo(HaveOccurred())
	kubeContext, ok := cfg.Contexts[cfg.CurrentContext]
	Expect(ok).To(BeTrue(), "kubeconfig must have a current context")
	authInfo, ok := cfg.AuthInfos[kubeContext.AuthInfo]
	Expect(ok).To(BeTrue(), "kubeconfig must have the context's user")
	return authInfo.ClientCertificateData, authInfo.ClientKeyData
}

func newThrowawayKeyPEM() []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

// Envtest specs for issue #101: the private key of an issued credential lives
// only in <user>-kubeconfig. They run against a real kube-apiserver, which is
// what the fake-client unit tests cannot cover: server-assigned UIDs in owner
// references, the CSR approval and status subresources, and delete
// preconditions enforced by the server.
var _ = Describe("x509 issuance without a key secret (issue #101)", func() {
	ctx := context.Background()
	var signer *testSigner

	BeforeEach(func() {
		useIssuanceNamespace(ctx)
		signer = newTestSigner()
		seedClusterCA(ctx, signer.caPEM)
	})

	secretExists := func(name string) bool {
		var s corev1.Secret
		err := k8sClient.Get(ctx, issuanceSecretKey(name), &s)
		if err != nil {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "unexpected error reading secret %s: %v", name, err)
			return false
		}
		return true
	}

	getSecret := func(name string) *corev1.Secret {
		s := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, issuanceSecretKey(name), s)).To(Succeed())
		return s
	}

	// createUser creates a cluster-scoped x509 User and registers the cleanup
	// of everything a reconcile may have produced for it, since envtest runs
	// no garbage collector.
	createUser := func(name string) (*authv1alpha1.User, types.NamespacedName) {
		key := types.NamespacedName{Name: name}
		u := &authv1alpha1.User{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authv1alpha1.UserSpec{
				Auth: &authv1alpha1.AuthSpec{Type: &[]string{auth.AuthTypeX509}[0], TTL: "24h"},
			},
		}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() { cleanupIssuanceUser(ctx, name) })
		return u, key
	}

	// reconcileUntil drives Reconcile until done reports true. Every pass must
	// succeed; specs that care about <user>-key check it in their done funcs.
	reconcileUntil := func(r *UserReconciler, key types.NamespacedName, what string, done func() bool) {
		for pass := 0; pass < issuanceMaxPasses; pass++ {
			if done() {
				return
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred(), "reconcile pass %d while waiting for: %s", pass+1, what)
		}
		Expect(done()).To(BeTrue(), "gave up after %d reconcile passes waiting for: %s", issuanceMaxPasses, what)
	}

	// signApprovedCSR writes a certificate through the CSR status subresource,
	// the way the real signer does.
	signApprovedCSR := func(username string) {
		var csr certv1.CertificateSigningRequest
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: username + "-csr"}, &csr)).To(Succeed())
		Expect(csrIsApproved(&csr)).To(BeTrue(), "the signer only signs approved CSRs")
		csr.Status.Certificate = signer.sign(&csr)
		Expect(k8sClient.Status().Update(ctx, &csr)).To(Succeed())
	}

	csrApproved := func(username string) func() bool {
		return func() bool {
			var csr certv1.CertificateSigningRequest
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: username + "-csr"}, &csr); err != nil {
				return false
			}
			return csrIsApproved(&csr)
		}
	}

	// issue drives a full initial issuance and returns the kubeconfig Secret.
	issue := func(r *UserReconciler, key types.NamespacedName) *corev1.Secret {
		reconcileUntil(r, key, "CSR approval", csrApproved(key.Name))
		signApprovedCSR(key.Name)
		reconcileUntil(r, key, "kubeconfig secret", func() bool { return secretExists(key.Name + "-kubeconfig") })
		reconcileUntil(r, key, "pending key removal", func() bool {
			return !secretExists(key.Name + certs.PendingKeySecretSuffix)
		})
		return getSecret(key.Name + "-kubeconfig")
	}

	// Guards against issuance regressing to a permanent second copy of the
	// private key: a <user>-key Secret appearing at any point, the pending key
	// outliving the kubeconfig, a kubeconfig built from a key other than the
	// one the CSR was signed for, or a pending Secret whose owner reference
	// does not carry the server-assigned User UID (the trust anchor of the
	// resume path, which the fake client cannot exercise).
	It("issues a kubeconfig end to end and never creates a <user>-key secret", func() {
		u, key := createUser("issue101-initial")
		r := newFinalizerTestReconciler(k8sClient)
		pendingName := key.Name + certs.PendingKeySecretSuffix
		legacyName := key.Name + certs.LegacyKeySecretSuffix

		By("the first passes park the key in the transient pending secret")
		reconcileUntil(r, key, "pending key secret", func() bool {
			Expect(secretExists(legacyName)).To(BeFalse(), "no <user>-key may ever be written")
			return secretExists(pendingName)
		})
		pending := getSecret(pendingName)
		Expect(u.UID).NotTo(BeEmpty(), "the apiserver assigns the User UID")
		Expect(pending.OwnerReferences).To(HaveLen(1))
		Expect(pending.OwnerReferences[0].UID).To(Equal(u.UID))
		Expect(pending.OwnerReferences[0].Kind).To(Equal("User"))
		Expect(pending.OwnerReferences[0].Name).To(Equal(key.Name))
		Expect(pending.OwnerReferences[0].Controller).To(HaveValue(BeTrue()))
		Expect(pending.Labels).To(HaveKeyWithValue(authv1alpha1.UserLabel, key.Name))
		pendingKeyPEM := pending.Data["key.pem"]
		Expect(pendingKeyPEM).NotTo(BeEmpty())
		Expect(secretExists(key.Name+"-kubeconfig")).To(BeFalse(), "nothing is issued before the CSR is signed")

		By("the controller approves its own CSR and waits for the signer")
		reconcileUntil(r, key, "CSR approval", func() bool {
			Expect(secretExists(legacyName)).To(BeFalse(), "no <user>-key may ever be written")
			return csrApproved(key.Name)()
		})
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(secretExists(key.Name+"-kubeconfig")).To(BeFalse(), "an unsigned CSR must not produce a kubeconfig")
		Expect(getSecret(pendingName).Data["key.pem"]).To(Equal(pendingKeyPEM), "waiting passes must reuse the pending key")

		By("the signer issues the certificate and the next passes build the kubeconfig")
		signApprovedCSR(key.Name)
		reconcileUntil(r, key, "kubeconfig secret", func() bool {
			Expect(secretExists(legacyName)).To(BeFalse(), "no <user>-key may ever be written")
			return secretExists(key.Name + "-kubeconfig")
		})
		reconcileUntil(r, key, "pending key removal", func() bool { return !secretExists(pendingName) })

		By("the kubeconfig holds exactly the pending key and a certificate for it")
		certPEM, keyPEM := kubeconfigAuthInfo(getSecret(key.Name + "-kubeconfig"))
		Expect(keyPEM).To(Equal(pendingKeyPEM))
		keyBlock, _ := pem.Decode(keyPEM)
		Expect(keyBlock).NotTo(BeNil())
		privateKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		certBlock, _ := pem.Decode(certPEM)
		Expect(certBlock).NotTo(BeNil())
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		Expect(err).NotTo(HaveOccurred())
		Expect(privateKey.PublicKey.Equal(cert.PublicKey)).To(BeTrue(), "certificate public key must match the kubeconfig key")
		Expect(cert.Subject.CommonName).To(Equal(key.Name))

		By("status carries the certificate expiry and no key copy is left")
		var persisted authv1alpha1.User
		Expect(k8sClient.Get(ctx, key, &persisted)).To(Succeed())
		Expect(persisted.Status.ExpiryTime).NotTo(BeNil())
		Expect(persisted.Status.ExpiryTime.Time).To(BeTemporally("~", cert.NotAfter, time.Second))
		Expect(secretExists(legacyName)).To(BeFalse())
		Expect(secretExists(pendingName)).To(BeFalse())
	})

	// Guards against the migration either skipping a leftover <user>-key of an
	// older release (the redundant key copy would live forever) or touching
	// the kubeconfig while removing it (a spurious write would bump its
	// resourceVersion and wake every consumer watching the Secret).
	It("deletes a legacy <user>-key owned by the User and leaves the kubeconfig untouched", func() {
		u, key := createUser("issue101-migrate-owned")
		r := newFinalizerTestReconciler(k8sClient)
		kubeconfig := issue(r, key)
		legacyName := key.Name + certs.LegacyKeySecretSuffix

		isTrue := true
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      legacyName,
				Namespace: issuanceSpecNamespace,
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: authv1alpha1.GroupVersion.String(),
					Kind:       "User",
					Name:       u.Name,
					UID:        u.UID,
					Controller: &isTrue,
				}},
			},
			// Different key material: ownership alone must be sufficient.
			Data: map[string][]byte{"key.pem": newThrowawayKeyPEM()},
		})).To(Succeed())

		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())

		Expect(secretExists(legacyName)).To(BeFalse(), "the owned legacy key secret must be migrated away")
		after := getSecret(key.Name + "-kubeconfig")
		Expect(after.Data).To(Equal(kubeconfig.Data))
		Expect(after.ResourceVersion).To(Equal(kubeconfig.ResourceVersion), "migration must not write the kubeconfig")
		Expect(after.UID).To(Equal(kubeconfig.UID))
	})

	// Guards against the pre-v0.1.0 leftover (no owner reference) surviving
	// the migration: such a Secret is recognised only by holding the very key
	// that the kubeconfig holds.
	It("deletes an unowned legacy <user>-key that is byte-identical to the kubeconfig key", func() {
		_, key := createUser("issue101-migrate-samekey")
		r := newFinalizerTestReconciler(k8sClient)
		kubeconfig := issue(r, key)
		legacyName := key.Name + certs.LegacyKeySecretSuffix
		_, keyPEM := kubeconfigAuthInfo(kubeconfig)

		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: legacyName, Namespace: issuanceSpecNamespace},
			Data:       map[string][]byte{"key.pem": keyPEM},
		})).To(Succeed())

		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())

		Expect(secretExists(legacyName)).To(BeFalse(), "an identical key copy is the operator's own leftover")
		Expect(getSecret(key.Name + "-kubeconfig").ResourceVersion).To(Equal(kubeconfig.ResourceVersion))
	})

	// Guards against the migration deleting a Secret that merely shares the
	// <user>-key name: without this User's owner reference and with different
	// key material it is somebody else's data, and removing it would be data
	// loss caused by an upgrade.
	It("leaves an unowned <user>-key with different key material in place", func() {
		_, key := createUser("issue101-migrate-foreign")
		r := newFinalizerTestReconciler(k8sClient)
		kubeconfig := issue(r, key)
		legacyName := key.Name + certs.LegacyKeySecretSuffix

		foreign := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: legacyName, Namespace: issuanceSpecNamespace},
			Data:       map[string][]byte{"key.pem": newThrowawayKeyPEM()},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())

		for pass := 0; pass < 2; pass++ {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
		}

		survivor := getSecret(legacyName)
		Expect(survivor.UID).To(Equal(foreign.UID), "the foreign secret must not be deleted or recreated")
		Expect(survivor.ResourceVersion).To(Equal(foreign.ResourceVersion), "the foreign secret must not be written")
		Expect(survivor.Data).To(Equal(foreign.Data))
		Expect(getSecret(key.Name + "-kubeconfig").ResourceVersion).To(Equal(kubeconfig.ResourceVersion))
	})

	// Guards the assumption deleteExactSecret is built on: a real apiserver
	// rejects a delete whose UID or resourceVersion precondition names an
	// object that has since been replaced under the same name. If that ever
	// stopped holding, a stale read could delete a freshly created pending key
	// or somebody else's Secret. The fake client does not enforce the UID
	// precondition, so only this spec covers it.
	It("has stale-precondition deletes of a recreated same-named secret rejected by the apiserver", func() {
		name := "issue101-precondition" + certs.PendingKeySecretSuffix
		newSecret := func() *corev1.Secret {
			return &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: issuanceSpecNamespace},
				Data:       map[string][]byte{"key.pem": []byte("placeholder")},
			}
		}
		observed := newSecret()
		Expect(k8sClient.Create(ctx, observed)).To(Succeed())
		DeferCleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, newSecret())) })
		staleUID, staleRV := observed.UID, observed.ResourceVersion

		By("the observed secret is replaced by a same-named one")
		Expect(k8sClient.Delete(ctx, observed)).To(Succeed())
		recreated := newSecret()
		Expect(k8sClient.Create(ctx, recreated)).To(Succeed())
		Expect(recreated.UID).NotTo(Equal(staleUID))

		By("a delete carrying the stale UID is rejected")
		err := k8sClient.Delete(ctx, newSecret(), client.Preconditions{UID: &staleUID})
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "expected Conflict, got: %v", err)

		By("a delete carrying the stale resourceVersion is rejected")
		err = k8sClient.Delete(ctx, newSecret(), client.Preconditions{ResourceVersion: &staleRV})
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "expected Conflict, got: %v", err)

		By("a delete carrying both stale preconditions, as deleteExactSecret sends them, is rejected")
		err = k8sClient.Delete(ctx, newSecret(), client.Preconditions{UID: &staleUID, ResourceVersion: &staleRV})
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "expected Conflict, got: %v", err)
		Expect(getSecret(name).UID).To(Equal(recreated.UID), "the recreated secret must survive every stale delete")

		By("the matching preconditions delete it")
		Expect(k8sClient.Delete(ctx, newSecret(), client.Preconditions{
			UID: &recreated.UID, ResourceVersion: &recreated.ResourceVersion,
		})).To(Succeed())
		Expect(secretExists(name)).To(BeFalse())
	})

	// Guards against a private key being orphaned when the User is deleted
	// before its certificate is signed: the finalizer must remove
	// <user>-issuance-temp itself, because nothing else will (envtest, like a
	// cluster with a lagging garbage collector, does not act on the owner
	// reference).
	It("removes the pending key secret when the User is deleted mid-issuance", func() {
		u, key := createUser("issue101-delete-midway")
		r := newFinalizerTestReconciler(k8sClient)
		pendingName := key.Name + certs.PendingKeySecretSuffix

		reconcileUntil(r, key, "CSR approval", csrApproved(key.Name))
		Expect(secretExists(pendingName)).To(BeTrue(), "issuance must be in flight")
		Expect(secretExists(key.Name + "-kubeconfig")).To(BeFalse())

		By("the User is deleted while the CSR is still unsigned")
		Expect(k8sClient.Delete(ctx, u)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())

		Expect(secretExists(pendingName)).To(BeFalse(), "the finalizer must delete the pending key")
		Expect(secretExists(key.Name + certs.LegacyKeySecretSuffix)).To(BeFalse())
		var csr certv1.CertificateSigningRequest
		err = k8sClient.Get(ctx, types.NamespacedName{Name: key.Name + "-csr"}, &csr)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the in-flight CSR must be deleted, got: %v", err)
		err = k8sClient.Get(ctx, key, &authv1alpha1.User{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the finalizer must be released, got: %v", err)
	})
})

// useIssuanceNamespace points the operator at the spec-private namespace for
// the duration of one spec and makes sure that namespace exists.
func useIssuanceNamespace(ctx context.Context) {
	previous, wasSet := os.LookupEnv(issuanceNamespaceEnv)
	Expect(os.Setenv(issuanceNamespaceEnv, issuanceSpecNamespace)).To(Succeed())
	DeferCleanup(func() {
		if wasSet {
			Expect(os.Setenv(issuanceNamespaceEnv, previous)).To(Succeed())
			return
		}
		Expect(os.Unsetenv(issuanceNamespaceEnv)).To(Succeed())
	})

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: issuanceSpecNamespace}}
	if err := k8sClient.Create(ctx, ns); err != nil {
		Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "create namespace: %v", err)
	}
}

// seedClusterCA provides default/kube-root-ca.crt, which the root-CA publisher
// of kube-controller-manager would create in a real cluster. A ConfigMap that
// is already there is left alone; one created here is removed after the spec.
func seedClusterCA(ctx context.Context, caPEM []byte) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "default"},
		Data:       map[string]string{"ca.crt": string(caPEM)},
	}
	if err := k8sClient.Create(ctx, cm); err != nil {
		Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "create CA ConfigMap: %v", err)
		return
	}
	DeferCleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, cm)) })
}

// cleanupIssuanceUser removes a User and everything issuance may have created
// for it. Envtest has no garbage collector, so nothing disappears on its own.
func cleanupIssuanceUser(ctx context.Context, name string) {
	u := &authv1alpha1.User{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: name}, u); err == nil {
		u.Finalizers = nil
		_ = k8sClient.Update(ctx, u)
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, u))
	}
	for _, suffix := range []string{"-kubeconfig", certs.PendingKeySecretSuffix, certs.LegacyKeySecretSuffix} {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name + suffix, Namespace: issuanceSpecNamespace}}
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, secret))
	}
	csr := &certv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: name + "-csr"}}
	_ = client.IgnoreNotFound(k8sClient.Delete(ctx, csr))
}
