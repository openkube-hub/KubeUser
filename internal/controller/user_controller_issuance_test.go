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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authv1alpha1 "github.com/openkube-hub/KubeUser/api/v1alpha1"
	"github.com/openkube-hub/KubeUser/internal/controller/auth"
	"github.com/openkube-hub/KubeUser/internal/controller/certs"
	"github.com/openkube-hub/KubeUser/internal/controller/helpers"
	"github.com/openkube-hub/KubeUser/internal/controller/renewal"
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

// newIssuanceReconciler builds a reconciler whose auth manager talks to the
// API server through c, so a wrapped client observes every request of the
// issuance and rotation paths. Each call builds fresh in-memory key stores:
// one instance must be shared by all passes of a spec, and a second instance
// models a restarted controller process that has lost every in-flight key.
func newIssuanceReconciler(c client.Client) *UserReconciler {
	// A FakeRecorder without an Events channel drops events; the rotation
	// path needs a non-nil recorder.
	recorder := &record.FakeRecorder{}
	return &UserReconciler{
		Client:            c,
		Scheme:            k8sClient.Scheme(),
		EventRecorder:     recorder,
		AuthManager:       auth.NewManager(c, recorder, "", "", nil),
		RenewalCalculator: renewal.NewRenewalCalculator(),
	}
}

// writeCountingClient counts every write the controller sends and remembers
// which Secrets it created or asked to delete. A Secret that is created and
// removed inside one reconcile pass is invisible to a check between passes;
// this recorder sees it.
type writeCountingClient struct {
	client.Client
	writes        int
	secretCreates []string
	secretDeletes map[string]int
}

func newWriteCountingClient(c client.Client) *writeCountingClient {
	return &writeCountingClient{Client: c, secretDeletes: map[string]int{}}
}

func (c *writeCountingClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	c.writes++
	if _, ok := obj.(*corev1.Secret); ok {
		c.secretCreates = append(c.secretCreates, obj.GetName())
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *writeCountingClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	c.writes++
	return c.Client.Update(ctx, obj, opts...)
}

func (c *writeCountingClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	c.writes++
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func (c *writeCountingClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	c.writes++
	if _, ok := obj.(*corev1.Secret); ok {
		c.secretDeletes[obj.GetName()]++
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func (c *writeCountingClient) Status() client.SubResourceWriter {
	return &writeCountingSubResource{SubResourceClient: c.Client.SubResource("status"), parent: c}
}

func (c *writeCountingClient) SubResource(subResource string) client.SubResourceClient {
	return &writeCountingSubResource{SubResourceClient: c.Client.SubResource(subResource), parent: c}
}

type writeCountingSubResource struct {
	client.SubResourceClient
	parent *writeCountingClient
}

func (s *writeCountingSubResource) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	s.parent.writes++
	return s.SubResourceClient.Create(ctx, obj, sub, opts...)
}

func (s *writeCountingSubResource) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	s.parent.writes++
	return s.SubResourceClient.Update(ctx, obj, opts...)
}

func (s *writeCountingSubResource) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	s.parent.writes++
	return s.SubResourceClient.Patch(ctx, obj, patch, opts...)
}

// publicKeyOfKeyPEM returns the public half of a PKCS#1 RSA private key.
func publicKeyOfKeyPEM(keyPEM []byte) *rsa.PublicKey {
	block, _ := pem.Decode(keyPEM)
	Expect(block).NotTo(BeNil(), "private key must be PEM")
	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return &privateKey.PublicKey
}

// csrPublicKey returns the public key a CSR asks a certificate for. It is
// what an attacker cares about: whoever holds the matching private key can
// use the certificate the signer issues.
func csrPublicKey(csr *certv1.CertificateSigningRequest) crypto.PublicKey {
	block, _ := pem.Decode(csr.Spec.Request)
	Expect(block).NotTo(BeNil(), "CSR spec.request must be PEM")
	req, err := x509.ParseCertificateRequest(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return req.PublicKey
}

// kubeconfigKeyPair parses the client key and certificate of a kubeconfig
// Secret and fails unless the certificate was issued for that key.
func kubeconfigKeyPair(secret *corev1.Secret) (*rsa.PublicKey, *x509.Certificate) {
	certPEM, keyPEM := kubeconfigAuthInfo(secret)
	public := publicKeyOfKeyPEM(keyPEM)
	certBlock, _ := pem.Decode(certPEM)
	Expect(certBlock).NotTo(BeNil())
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	Expect(err).NotTo(HaveOccurred())
	Expect(public.Equal(cert.PublicKey)).To(BeTrue(), "certificate public key must match the kubeconfig key")
	return public, cert
}

// forgedKeySecret builds what an attacker with create access to Secrets in
// the operator namespace would plant at a reserved key-secret name: every
// piece of metadata the releases before the fix for issue #146 trusted (the
// controller owner reference with the real User UID, the user label, the
// rotation label and the CSR name annotation) around a key the attacker knows.
func forgedKeySecret(u *authv1alpha1.User, suffix string, keyPEM []byte, csrName string) *corev1.Secret {
	isTrue := true
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      u.Name + suffix,
			Namespace: issuanceSpecNamespace,
			Labels: map[string]string{
				authv1alpha1.UserLabel:     u.Name,
				authv1alpha1.RotationLabel: "true",
			},
			Annotations: map[string]string{authv1alpha1.CSRNameAnnotation: csrName},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         authv1alpha1.GroupVersion.String(),
				Kind:               "User",
				Name:               u.Name,
				UID:                u.UID,
				Controller:         &isTrue,
				BlockOwnerDeletion: &isTrue,
			}},
		},
		Data: map[string][]byte{"key.pem": keyPEM},
	}
}

// foreignClientCSR builds a client-auth CSR for username and a key the
// controller did not generate, the way somebody with create access to CSRs
// would plant it under one of the controller's deterministic names.
func foreignClientCSR(name, username string, keyPEM []byte) *certv1.CertificateSigningRequest {
	block, _ := pem.Decode(keyPEM)
	Expect(block).NotTo(BeNil())
	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: username}}, privateKey)
	Expect(err).NotTo(HaveOccurred())
	expirationSeconds := int32(24 * 60 * 60)
	return &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				authv1alpha1.UserLabel:     username,
				authv1alpha1.RenewalLabel:  "true",
				authv1alpha1.RotationLabel: "true",
			},
		},
		Spec: certv1.CertificateSigningRequestSpec{
			Request:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			SignerName:        certv1.KubeAPIServerClientSignerName,
			Usages:            []certv1.KeyUsage{certv1.UsageClientAuth},
			ExpirationSeconds: &expirationSeconds,
		},
	}
}

// renewalCSRName mirrors the deterministic name of the rotation CSR.
func renewalCSRName(u *authv1alpha1.User) string {
	uid := string(u.UID)
	if len(uid) > 8 {
		uid = uid[:8]
	}
	return u.Name + "-renewal-" + uid
}

// Envtest specs for issues #101 and #146: the private key of an issued
// credential lives only in <user>-kubeconfig, and the key of a request in
// progress lives only in the memory of the controller process. They run
// against a real kube-apiserver, which is what the fake-client unit tests
// cannot cover: server-assigned UIDs in owner references, the CSR approval and
// status subresources, finalizers that turn a delete into a terminating
// object, and delete preconditions enforced by the server.
var _ = Describe("x509 issuance without a key secret (issues #101, #146)", func() {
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

	getCSR := func(name string) *certv1.CertificateSigningRequest {
		csr := &certv1.CertificateSigningRequest{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name}, csr)).To(Succeed())
		return csr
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
	// succeed; specs that care about what exists between passes check it in
	// their done funcs. All passes go through the one reconciler passed in,
	// because the key of the request in progress lives in its memory.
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
	signApprovedCSR := func(csrName string) {
		csr := getCSR(csrName)
		Expect(csrIsApproved(csr)).To(BeTrue(), "the signer only signs approved CSRs")
		csr.Status.Certificate = signer.sign(csr)
		Expect(k8sClient.Status().Update(ctx, csr)).To(Succeed())
	}

	csrApproved := func(csrName string) func() bool {
		return func() bool {
			var csr certv1.CertificateSigningRequest
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: csrName}, &csr); err != nil {
				return false
			}
			return csrIsApproved(&csr)
		}
	}

	// csrReplacedAndApproved reports whether the CSR at csrName is a different
	// object than the one with oldUID and has been approved.
	csrReplacedAndApproved := func(csrName string, oldUID types.UID) func() bool {
		return func() bool {
			var csr certv1.CertificateSigningRequest
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: csrName}, &csr); err != nil {
				return false
			}
			return csr.UID != oldUID && csrIsApproved(&csr)
		}
	}

	kubeconfigExists := func(username string) func() bool {
		return func() bool { return secretExists(username + "-kubeconfig") }
	}

	// plant creates a copy of a forged Secret, so the same forgery can be
	// planted again later, and returns the object the API server stored.
	plant := func(forged *corev1.Secret) *corev1.Secret {
		planted := forged.DeepCopy()
		Expect(k8sClient.Create(ctx, planted)).To(Succeed())
		return planted
	}

	// issue drives a full initial issuance and returns the kubeconfig Secret.
	issue := func(r *UserReconciler, key types.NamespacedName) *corev1.Secret {
		reconcileUntil(r, key, "CSR approval", csrApproved(key.Name+"-csr"))
		signApprovedCSR(key.Name + "-csr")
		reconcileUntil(r, key, "kubeconfig secret", kubeconfigExists(key.Name))
		return getSecret(key.Name + "-kubeconfig")
	}

	// Guards against issuance regressing to a copy of the private key outside
	// the kubeconfig: a Secret at <user>-key, <user>-issuance-temp or
	// <user>-rotation-temp at any point of an issuance, even one created and
	// removed inside a single pass (the Create recorder sees that). Before the
	// fix for issue #146 the key of the request in progress was parked in
	// <user>-issuance-temp, where anyone able to create Secrets could replace
	// it. The spec also pins that the passes of one issuance share one key
	// (the CSR is not replaced while waiting for the signer) and that the
	// kubeconfig holds the key the CSR was made for.
	It("issues a kubeconfig end to end and no key secret exists at any point", func() {
		_, key := createUser("issue146-initial")
		recording := newWriteCountingClient(k8sClient)
		r := newIssuanceReconciler(recording)
		csrName := key.Name + "-csr"
		noKeySecret := func() {
			for _, name := range append(helpers.RetiredKeySecretNames(key.Name), key.Name+certs.LegacyKeySecretSuffix) {
				Expect(secretExists(name)).To(BeFalse(), "no key secret %s may ever be written", name)
			}
		}

		By("the controller creates and approves its own CSR and waits for the signer")
		reconcileUntil(r, key, "CSR approval", func() bool {
			noKeySecret()
			return csrApproved(csrName)()
		})
		requested := getCSR(csrName)
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(secretExists(key.Name+"-kubeconfig")).To(BeFalse(), "an unsigned CSR must not produce a kubeconfig")
		Expect(getCSR(csrName).UID).To(Equal(requested.UID), "a waiting pass must keep the key and with it the CSR")
		Expect(recording.secretCreates).To(BeEmpty(), "nothing is written to a Secret before the CSR is signed")

		By("the signer issues the certificate and the next passes build the kubeconfig")
		signApprovedCSR(csrName)
		reconcileUntil(r, key, "kubeconfig secret", func() bool {
			noKeySecret()
			return secretExists(key.Name + "-kubeconfig")
		})

		By("the kubeconfig holds the key the CSR was made for and a certificate for it")
		public, cert := kubeconfigKeyPair(getSecret(key.Name + "-kubeconfig"))
		Expect(public.Equal(csrPublicKey(requested))).To(BeTrue(), "the kubeconfig key must be the key of the approved CSR")
		Expect(cert.Subject.CommonName).To(Equal(key.Name))

		By("status carries the certificate expiry and the kubeconfig is the only Secret ever created")
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		var persisted authv1alpha1.User
		Expect(k8sClient.Get(ctx, key, &persisted)).To(Succeed())
		Expect(persisted.Status.ExpiryTime).NotTo(BeNil())
		Expect(persisted.Status.ExpiryTime.Time).To(BeTemporally("~", cert.NotAfter, time.Second))
		noKeySecret()
		Expect(recording.secretCreates).To(Equal([]string{key.Name + "-kubeconfig"}))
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

	// Guards the assumption helpers.DeleteExactSecret is built on: a real
	// apiserver rejects a delete whose UID or resourceVersion precondition
	// names an object that has since been replaced under the same name. If
	// that ever stopped holding, the sweep of a reserved key-secret name could
	// delete a Secret created after its read. The fake client does not enforce
	// the UID precondition, so only this spec covers it.
	It("has stale-precondition deletes of a recreated same-named secret rejected by the apiserver", func() {
		name := "issue101-precondition" + helpers.IssuanceKeySecretSuffix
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

		By("DeleteExactSecret, handed the stale object, is rejected as well")
		stale := newSecret()
		stale.UID, stale.ResourceVersion = staleUID, staleRV
		err = helpers.DeleteExactSecret(ctx, k8sClient, stale)
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "expected Conflict, got: %v", err)
		Expect(getSecret(name).UID).To(Equal(recreated.UID), "the recreated secret must survive every stale delete")

		By("DeleteExactSecret, handed the object as it is now, deletes it")
		Expect(helpers.DeleteExactSecret(ctx, k8sClient, recreated)).To(Succeed())
		Expect(secretExists(name)).To(BeFalse())
	})

	// REPRO for issue #146. Guards against a Secret at <user>-issuance-temp
	// ever supplying the private key of an issuance. The forged Secret carries
	// everything the releases before the fix checked (a complete controller
	// owner reference with the real User UID, the user label) around a key the
	// attacker knows. It is planted before the first business pass and again
	// between passes. Without the fix the controller resumes from it: the CSR
	// asks for a certificate for the attacker's key and the kubeconfig ships
	// that key, so the attacker can authenticate as the user.
	It("never takes the key of an issuance from a forged <user>-issuance-temp secret", func() {
		u, key := createUser("issue146-forged-pending")
		r := newIssuanceReconciler(k8sClient)
		csrName := key.Name + "-csr"
		plantedKeyPEM := newThrowawayKeyPEM()
		plantedPublic := publicKeyOfKeyPEM(plantedKeyPEM)
		forged := forgedKeySecret(u, helpers.IssuanceKeySecretSuffix, plantedKeyPEM, csrName)

		By("the forged secret is in place before the controller has done anything")
		plant(forged)
		reconcileUntil(r, key, "CSR approval", csrApproved(csrName))
		requested := getCSR(csrName)
		Expect(plantedPublic.Equal(csrPublicKey(requested))).To(BeFalse(), "the CSR must not ask for a certificate for the planted key")
		Expect(secretExists(forged.Name)).To(BeFalse(), "the issuing pass deletes whatever sits at the reserved name")

		By("the forged secret is planted again while the CSR waits for the signer")
		plant(forged)
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		waiting := getCSR(csrName)
		Expect(waiting.UID).To(Equal(requested.UID), "a replant must not make the controller replace its CSR")
		Expect(plantedPublic.Equal(csrPublicKey(waiting))).To(BeFalse())

		By("and once more after the certificate has been signed")
		signApprovedCSR(csrName)
		if !secretExists(forged.Name) {
			plant(forged)
		}
		reconcileUntil(r, key, "kubeconfig secret", kubeconfigExists(key.Name))

		By("the kubeconfig holds the controller's key, not the planted one")
		kubeconfig := getSecret(key.Name + "-kubeconfig")
		_, keyPEM := kubeconfigAuthInfo(kubeconfig)
		Expect(keyPEM).NotTo(Equal(plantedKeyPEM))
		public, cert := kubeconfigKeyPair(kubeconfig)
		Expect(public.Equal(plantedPublic)).To(BeFalse(), "the kubeconfig must not hold the planted key")
		Expect(plantedPublic.Equal(cert.PublicKey)).To(BeFalse(), "no certificate may be issued for the planted key")
		Expect(public.Equal(csrPublicKey(requested))).To(BeTrue(), "the kubeconfig key must be the key of the controller's CSR")

		By("a plant next to the issued kubeconfig is removed and changes nothing")
		if !secretExists(forged.Name) {
			plant(forged)
		}
		reconcileUntil(r, key, "forged secret removal", func() bool { return !secretExists(forged.Name) })
		after := getSecret(key.Name + "-kubeconfig")
		Expect(after.Data).To(Equal(kubeconfig.Data))
		Expect(after.UID).To(Equal(kubeconfig.UID))
	})

	// REPRO for issue #146 on the rotation path. Guards against a forged
	// <user>-rotation-temp steering a renewal: before the fix the shadow
	// Secret supplied both the new private key and, through its csr-name
	// annotation, the CSR the controller approved and took the certificate
	// from. Here the attacker plants the shadow and a CSR for their own key
	// under the annotated name, then a TTL change forces a rotation. Without
	// the fix the attacker's CSR is approved and their key ends up in the
	// kubeconfig.
	It("never takes the key or the CSR of a rotation from a forged <user>-rotation-temp secret", func() {
		u, key := createUser("issue146-forged-shadow")
		r := newIssuanceReconciler(k8sClient)
		before := issue(r, key)
		publicBefore, _ := kubeconfigKeyPair(before)

		plantedKeyPEM := newThrowawayKeyPEM()
		plantedPublic := publicKeyOfKeyPEM(plantedKeyPEM)
		plantedCSRName := key.Name + "-planted-csr"
		plantedCSR := foreignClientCSR(plantedCSRName, key.Name, plantedKeyPEM)
		Expect(k8sClient.Create(ctx, plantedCSR)).To(Succeed())
		forged := forgedKeySecret(u, helpers.RotationKeySecretSuffix, plantedKeyPEM, plantedCSRName)
		plant(forged)

		By("a TTL change forces a rotation")
		var current authv1alpha1.User
		Expect(k8sClient.Get(ctx, key, &current)).To(Succeed())
		current.Spec.Auth.TTL = "48h"
		Expect(k8sClient.Update(ctx, &current)).To(Succeed())

		renewalName := renewalCSRName(u)
		reconcileUntil(r, key, "renewal CSR approval", csrApproved(renewalName))
		renewalCSR := getCSR(renewalName)
		Expect(plantedPublic.Equal(csrPublicKey(renewalCSR))).To(BeFalse(), "the renewal CSR must not ask for a certificate for the planted key")
		Expect(getSecret(key.Name+"-kubeconfig").Data).To(Equal(before.Data), "the old credential stays in place until the flip")

		By("the shadow is planted again while the renewal CSR waits for the signer")
		if !secretExists(forged.Name) {
			plant(forged)
		}
		signApprovedCSR(renewalName)
		reconcileUntil(r, key, "rotated kubeconfig", func() bool {
			return getSecret(key.Name+"-kubeconfig").ResourceVersion != before.ResourceVersion
		})

		By("the rotated kubeconfig holds a new controller key and a certificate for it")
		rotated := getSecret(key.Name + "-kubeconfig")
		_, keyPEM := kubeconfigAuthInfo(rotated)
		Expect(keyPEM).NotTo(Equal(plantedKeyPEM))
		public, cert := kubeconfigKeyPair(rotated)
		Expect(public.Equal(plantedPublic)).To(BeFalse(), "the rotated kubeconfig must not hold the planted key")
		Expect(public.Equal(publicBefore)).To(BeFalse(), "a rotation issues a new key")
		Expect(public.Equal(csrPublicKey(renewalCSR))).To(BeTrue(), "the rotated key must be the key of the controller's renewal CSR")
		Expect(cert.NotAfter.Sub(cert.NotBefore)).To(Equal(48*time.Hour), "the rotation must have been the one forced by the TTL change")

		By("the attacker's CSR was never approved and the forged shadow is gone")
		untouched := getCSR(plantedCSRName)
		Expect(untouched.UID).To(Equal(plantedCSR.UID))
		Expect(csrIsApproved(untouched)).To(BeFalse(), "a CSR named by a planted annotation must never be approved")
		Expect(untouched.Status.Certificate).To(BeEmpty())
		reconcileUntil(r, key, "forged shadow removal", func() bool { return !secretExists(forged.Name) })
		settled := getSecret(key.Name + "-kubeconfig")
		Expect(settled.Data).To(Equal(rotated.Data), "removing the shadow must not touch the rotated credential")
	})

	// Guards crash convergence (acceptance criterion 3 of issue #146) against
	// a real API server: a controller process that dies mid-issuance takes the
	// in-flight key with it, and its successor finds an approved and even
	// signed CSR for a key nobody holds any more. The second reconciler models
	// that successor. Without the replace-on-mismatch path it would either
	// wait forever on the old CSR or, worse, write a kubeconfig that pairs its
	// new key with the certificate of the lost one, which no API server
	// accepts.
	It("converges when a second reconciler takes over mid-issuance", func() {
		_, key := createUser("issue146-restart")
		csrName := key.Name + "-csr"

		By("the first process gets its CSR approved and signed, then dies")
		first := newIssuanceReconciler(k8sClient)
		reconcileUntil(first, key, "CSR approval", csrApproved(csrName))
		signApprovedCSR(csrName)
		lost := getCSR(csrName)
		Expect(lost.Status.Certificate).NotTo(BeEmpty())

		By("the second process replaces the CSR with one for its own key")
		second := newIssuanceReconciler(k8sClient)
		reconcileUntil(second, key, "replacement CSR approval", func() bool {
			Expect(secretExists(key.Name+"-kubeconfig")).To(BeFalse(), "the certificate of the lost key must not be written into a kubeconfig")
			return csrReplacedAndApproved(csrName, lost.UID)()
		})
		replacement := getCSR(csrName)
		Expect(replacement.Status.Certificate).To(BeEmpty())
		replacementPublic, ok := csrPublicKey(replacement).(*rsa.PublicKey)
		Expect(ok).To(BeTrue())
		Expect(replacementPublic.Equal(csrPublicKey(lost))).To(BeFalse(), "the new process cannot know the lost key")

		By("the replacement is signed and the kubeconfig key matches its certificate")
		signApprovedCSR(csrName)
		reconcileUntil(second, key, "kubeconfig secret", kubeconfigExists(key.Name))
		public, cert := kubeconfigKeyPair(getSecret(key.Name + "-kubeconfig"))
		Expect(public.Equal(replacementPublic)).To(BeTrue(), "the kubeconfig key must be the key of the replacement CSR")
		Expect(cert.Subject.CommonName).To(Equal(key.Name))
		for _, name := range helpers.RetiredKeySecretNames(key.Name) {
			Expect(secretExists(name)).To(BeFalse(), "a restart must not bring back the key secret %s", name)
		}
	})

	// Guards against a forged <user>-issuance-temp that carries
	// metadata.finalizers stalling the controller. Deleting such a Secret only
	// marks it terminating, so it stays at the reserved name for as long as
	// its creator likes. A controller that insisted on the name being free
	// would never issue; one that deleted it again on every pass would write
	// forever (each delete of an owned Secret can wake another reconcile).
	// The spec counts the passes until one makes no write at all.
	It("is neither blocked nor kept busy by a forged secret pinned with a finalizer", func() {
		u, key := createUser("issue146-pinned-pending")
		recording := newWriteCountingClient(k8sClient)
		r := newIssuanceReconciler(recording)
		plantedKeyPEM := newThrowawayKeyPEM()
		forged := forgedKeySecret(u, helpers.IssuanceKeySecretSuffix, plantedKeyPEM, key.Name+"-csr")
		forged.Finalizers = []string{"issue146.example.com/pin"}
		planted := plant(forged)

		By("issuance completes with the controller's own key")
		kubeconfig := issue(r, key)
		public, _ := kubeconfigKeyPair(kubeconfig)
		Expect(public.Equal(publicKeyOfKeyPEM(plantedKeyPEM))).To(BeFalse(), "the kubeconfig must not hold the planted key")

		By("the controller settles: a pass that writes nothing is reached and repeats")
		quietPasses := 0
		for pass := 0; pass < issuanceMaxPasses && quietPasses < 2; pass++ {
			writesBefore := recording.writes
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			if recording.writes == writesBefore {
				quietPasses++
			} else {
				quietPasses = 0
			}
		}
		Expect(quietPasses).To(Equal(2), "the controller must stop writing while the pinned secret is still there")

		By("the pinned secret was asked to go exactly once and was never rewritten")
		Expect(recording.secretDeletes[planted.Name]).To(Equal(1), "a terminating secret must not be deleted again")
		pinned := getSecret(planted.Name)
		Expect(pinned.UID).To(Equal(planted.UID))
		Expect(pinned.DeletionTimestamp).NotTo(BeNil(), "the one delete leaves the secret terminating")
		Expect(pinned.Finalizers).To(Equal(planted.Finalizers), "the controller does not strip finalizers from foreign Secrets")
		Expect(pinned.Data).To(Equal(planted.Data))
		Expect(getSecret(key.Name + "-kubeconfig").Data).To(Equal(kubeconfig.Data))
	})

	// Guards against a CSR planted at <user>-csr with metadata.finalizers
	// holding the controller's deterministic CSR name forever. A plain delete
	// only marks such a CSR terminating and the following Create fails with
	// AlreadyExists on every pass. The controller strips the finalizers and
	// deletes it; this spec confirms that a real API server permits that
	// merge patch and that the CSR that ends up signed is the controller's.
	It("replaces a foreign CSR that is pinned with a finalizer at <user>-csr", func() {
		_, key := createUser("issue146-pinned-csr")
		r := newIssuanceReconciler(k8sClient)
		csrName := key.Name + "-csr"
		plantedKeyPEM := newThrowawayKeyPEM()
		plantedPublic := publicKeyOfKeyPEM(plantedKeyPEM)
		plantedCSR := foreignClientCSR(csrName, key.Name, plantedKeyPEM)
		plantedCSR.Finalizers = []string{"issue146.example.com/pin"}
		Expect(k8sClient.Create(ctx, plantedCSR)).To(Succeed())

		reconcileUntil(r, key, "replacement CSR approval", csrReplacedAndApproved(csrName, plantedCSR.UID))
		own := getCSR(csrName)
		Expect(plantedPublic.Equal(csrPublicKey(own))).To(BeFalse(), "the approved CSR must not be for the planted key")
		Expect(own.Finalizers).To(BeEmpty())

		signApprovedCSR(csrName)
		reconcileUntil(r, key, "kubeconfig secret", kubeconfigExists(key.Name))
		public, cert := kubeconfigKeyPair(getSecret(key.Name + "-kubeconfig"))
		Expect(public.Equal(plantedPublic)).To(BeFalse(), "the kubeconfig must not hold the planted key")
		Expect(plantedPublic.Equal(cert.PublicKey)).To(BeFalse())
		Expect(public.Equal(csrPublicKey(own))).To(BeTrue())
	})

	// Guards the finalizer when a User is deleted before its certificate is
	// signed. No key Secret exists at that point any more, but the two
	// reserved names may hold a leftover of an older release or a planted
	// object, neither of which needs to carry the user label: the finalizer
	// must remove both by name, delete the in-flight CSR and release the
	// User. A finalizer that only followed the label would leave the
	// unlabelled Secrets behind (envtest, like a cluster with a lagging
	// garbage collector, does not act on owner references).
	It("removes the in-flight CSR and anything at the reserved names when the User is deleted mid-issuance", func() {
		u, key := createUser("issue146-delete-midway")
		recording := newWriteCountingClient(k8sClient)
		r := newIssuanceReconciler(recording)

		reconcileUntil(r, key, "CSR approval", csrApproved(key.Name+"-csr"))
		Expect(secretExists(key.Name+"-kubeconfig")).To(BeFalse(), "issuance must be in flight")
		Expect(recording.secretCreates).To(BeEmpty(), "an issuance in flight has written no Secret")

		By("unlabelled Secrets appear at both reserved names and the User is deleted")
		for _, name := range helpers.RetiredKeySecretNames(key.Name) {
			Expect(k8sClient.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: issuanceSpecNamespace},
				Data:       map[string][]byte{"key.pem": newThrowawayKeyPEM()},
			})).To(Succeed())
		}
		Expect(k8sClient.Delete(ctx, u)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())

		for _, name := range helpers.RetiredKeySecretNames(key.Name) {
			Expect(secretExists(name)).To(BeFalse(), "the finalizer must delete %s by name", name)
		}
		Expect(secretExists(key.Name + certs.LegacyKeySecretSuffix)).To(BeFalse())
		Expect(secretExists(key.Name + "-kubeconfig")).To(BeFalse())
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

// cleanupIssuanceUser removes a User and everything issuance or a spec may
// have created for it: every Secret of the spec namespace and every CSR whose
// name starts with "<name>-", including objects pinned by a finalizer. Envtest
// has no garbage collector, so nothing disappears on its own.
func cleanupIssuanceUser(ctx context.Context, name string) {
	u := &authv1alpha1.User{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: name}, u); err == nil {
		u.Finalizers = nil
		_ = k8sClient.Update(ctx, u)
		_ = client.IgnoreNotFound(k8sClient.Delete(ctx, u))
	}
	prefix := name + "-"

	var secrets corev1.SecretList
	Expect(k8sClient.List(ctx, &secrets, client.InNamespace(issuanceSpecNamespace))).To(Succeed())
	for i := range secrets.Items {
		if strings.HasPrefix(secrets.Items[i].Name, prefix) {
			forceDelete(ctx, &secrets.Items[i])
		}
	}

	var csrs certv1.CertificateSigningRequestList
	Expect(k8sClient.List(ctx, &csrs)).To(Succeed())
	for i := range csrs.Items {
		if strings.HasPrefix(csrs.Items[i].Name, prefix) {
			forceDelete(ctx, &csrs.Items[i])
		}
	}
}

// forceDelete removes an object even when a finalizer pins it.
func forceDelete(ctx context.Context, obj client.Object) {
	if len(obj.GetFinalizers()) > 0 {
		obj.SetFinalizers(nil)
		_ = client.IgnoreNotFound(k8sClient.Update(ctx, obj))
	}
	_ = client.IgnoreNotFound(k8sClient.Delete(ctx, obj))
}
