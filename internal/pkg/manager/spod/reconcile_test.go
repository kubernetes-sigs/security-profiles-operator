/*
Copyright The Kubernetes Authors.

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

package spod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	certmanagerv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	certmanagermetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	"github.com/stretchr/testify/require"
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const testNamespace = "security-profiles-operator"

var errTest = errors.New("test")

func reconcileTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, spodapi.AddToScheme(scheme))
	require.NoError(t, seccompprofileapi.AddToScheme(scheme))
	require.NoError(t, certmanagerv1.AddToScheme(scheme))
	require.NoError(t, monitoringv1.AddToScheme(scheme))

	return scheme
}

// newReconcileTest returns a reconciler with a fake client which holds the
// operator deployment and the provided SPOD.
func newReconcileTest(
	t *testing.T,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	funcs *interceptor.Funcs,
	objs ...client.Object,
) (*ReconcileSPOd, client.Client, *events.FakeRecorder) {
	t.Helper()

	scheme := reconcileTestScheme(t)
	operator := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: config.OperatorName, Namespace: testNamespace},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "operator", Image: "operator-image"}},
		}}},
	}

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(append(objs, spod, operator)...).
		WithStatusSubresource(spod).
		WithInterceptorFuncs(*funcs).
		Build()

	recorder := events.NewFakeRecorder(100)

	spodPolicies, err := bindata.GetSpodAdmissionPolicies(testNamespace)
	require.NoError(t, err)

	rolloutClient := webhookRolloutClient{Client: cl}

	return &ReconcileSPOd{
		spodPolicies: spodPolicies,
		client:       rolloutClient,
		clientReader: rolloutClient,
		scheme:       scheme,
		baseSPOd:     bindata.Manifest.DeepCopy(),
		record:       recorder,
		log:          logf.Log,
		namespace:    testNamespace,
		// The fake client serves the cert-manager API.
		watchesCertManager: true,
	}, cl, recorder
}

// webhookRolloutClient stands in for the Deployment and DaemonSet
// controllers: the webhook Deployment and the SPOd DaemonSet which have no
// status yet read as rolled out, the DaemonSet with a pod on one node. Tests
// which set a status get it as it is.
type webhookRolloutClient struct {
	client.Client
}

func (c webhookRolloutClient) Get(
	ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}

	if ds, ok := obj.(*appsv1.DaemonSet); ok && ds.Name == config.SPOdName &&
		reflect.DeepEqual(ds.Status, appsv1.DaemonSetStatus{}) {
		ds.Status = appsv1.DaemonSetStatus{
			ObservedGeneration:     ds.Generation,
			DesiredNumberScheduled: 1,
			CurrentNumberScheduled: 1,
			UpdatedNumberScheduled: 1,
			NumberAvailable:        1,
			NumberReady:            1,
		}
	}

	if d, ok := obj.(*appsv1.Deployment); ok && d.Name == bindata.WebhookName &&
		reflect.DeepEqual(d.Status, appsv1.DeploymentStatus{}) {
		replicas := ptr.Deref(d.Spec.Replicas, 1)
		d.Status = appsv1.DeploymentStatus{
			ObservedGeneration: d.Generation,
			Replicas:           replicas,
			UpdatedReplicas:    replicas,
			AvailableReplicas:  replicas,
		}
	}

	return nil
}

// setWebhookStatus sets the status of the webhook Deployment.
func setWebhookStatus(t *testing.T, cl client.Client, status appsv1.DeploymentStatus) {
	t.Helper()

	d := &appsv1.Deployment{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: bindata.WebhookName, Namespace: testNamespace,
	}, d))

	d.Status = status
	require.NoError(t, cl.Status().Update(t.Context(), d))
}

func testSPOD() *spodapi.SecurityProfilesOperatorDaemon {
	spod := bindata.DefaultSPOD.DeepCopy()
	spod.Namespace = testNamespace

	return spod
}

func reconcileSPOD(t *testing.T, r *ReconcileSPOd) {
	t.Helper()

	_, err := r.Reconcile(t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	})
	require.NoError(t, err)
}

func spodState(t *testing.T, cl client.Client) spodapi.SPODState {
	t.Helper()

	spod := &spodapi.SecurityProfilesOperatorDaemon{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, spod))

	return spod.Status.State
}

// TestReconcileInsecureMetricsFromEnvironment asserts that the environment
// variable which enables the insecure metrics access configures the
// ServiceMonitor like the SPOD field does, so that Prometheus scrapes the
// plain HTTP endpoint the daemon serves then.
func TestReconcileInsecureMetricsFromEnvironment(t *testing.T) {
	t.Parallel()

	r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{})
	r.env.enableInsecureMetricsAccess = true

	for range 3 {
		reconcileSPOD(t, r)
	}

	monitor := &monitoringv1.ServiceMonitor{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: "security-profiles-operator-monitor", Namespace: testNamespace,
	}, monitor))
	require.NotEmpty(t, monitor.Spec.Endpoints)

	for _, endpoint := range monitor.Spec.Endpoints {
		require.NotNil(t, endpoint.Scheme)
		require.Equal(t, monitoringv1.Scheme("http"), *endpoint.Scheme)
		require.Nil(t, endpoint.TLSConfig)
	}

	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))
	require.Contains(t,
		ds.Spec.Template.Spec.Containers[bindata.ContainerIDDaemon].Args,
		"--with-insecure-metrics-access=true",
	)
}

func TestReconcileLifecycle(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Spec.Enricher.EnableLogEnricher = new(true)

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})

	// The initial status.
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStatePending, spodState(t, cl))

	// All operands get created.
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateCreating, spodState(t, cl))

	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))
	require.Equal(t, "operator-image", ds.Spec.Template.Spec.Containers[0].Image)

	for _, obj := range []client.Object{
		&admissionregv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{
			Name: "spo-mutating-webhook-configuration",
		}},
		&admissionregv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{
			Name: "spo-validating-webhook-configuration",
		}},
		&admissionregv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{
			Name: bindata.RecordingProfilesPolicyName,
		}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
			Name: config.OperatorName + "-webhook", Namespace: testNamespace,
		}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "metrics", Namespace: testNamespace}},
		&certmanagerv1.Issuer{ObjectMeta: metav1.ObjectMeta{
			Name: "selfsigned-issuer", Namespace: testNamespace,
		}},
		&monitoringv1.ServiceMonitor{ObjectMeta: metav1.ObjectMeta{
			Name: "security-profiles-operator-monitor", Namespace: testNamespace,
		}},
		&seccompprofileapi.SeccompProfile{ObjectMeta: metav1.ObjectMeta{
			Name: config.LogEnricherProfile,
		}},
	} {
		require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj), "%T", obj)
	}

	// Nothing changed, so the SPOD is running.
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	// A configuration change updates the operands.
	spod = &spodapi.SecurityProfilesOperatorDaemon{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, spod))
	spod.Spec.Verbosity = 1
	require.NoError(t, cl.Update(t.Context(), spod))

	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
}

func TestReconcileRemovesLegacyAppArmorAnnotation(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileSPOD(t, r)

	key := types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace}
	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), key, ds))

	ds.Annotations = map[string]string{legacyAppArmorAnnotation: "unconfined"}
	require.NoError(t, cl.Update(t.Context(), ds))

	reconcileSPOD(t, r)
	require.NoError(t, cl.Get(t.Context(), key, ds))
	require.NotContains(t, ds.Annotations, legacyAppArmorAnnotation)
}

// The admission policies only harden the cluster, so failing to apply them
// must not block the operands. The reconciliation gets retried with backoff to
// apply them again, because nothing else triggers it.
func TestReconcileAdmissionPolicyFailure(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	fail := true
	r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
		Create: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
		) error {
			if _, ok := obj.(*admissionregv1.ValidatingAdmissionPolicy); ok && fail {
				return errTest
			}

			return c.Create(ctx, obj, opts...)
		},
	})

	res, err := r.Reconcile(t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	})
	require.ErrorIs(t, err, errAdmissionPoliciesFailed)
	require.ErrorIs(t, err, errTest)
	require.Zero(t, res)
	require.Equal(t, spodapi.SPODStateCreating, spodState(t, cl))
	require.Contains(t, <-recorder.Events, reasonCannotApplyAdmissionPolicies)

	fail = false

	reconcileSPOD(t, r)

	key := client.ObjectKey{Name: bindata.RecordingProfilesPolicyName}
	policy := &admissionregv1.ValidatingAdmissionPolicy{}
	require.NoError(t, cl.Get(t.Context(), key, policy))

	// A deleted policy gets restored.
	require.NoError(t, cl.Delete(t.Context(), policy))
	reconcileSPOD(t, r)
	require.NoError(t, cl.Get(t.Context(), key, policy))
}

// A conflict while restoring an admission policy only means that the cache is
// behind, so it is retried without an event.
func TestReconcileAdmissionPolicyConflict(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	var conflict atomic.Bool

	r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
		Update: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption,
		) error {
			if _, ok := obj.(*admissionregv1.ValidatingAdmissionPolicy); ok && conflict.Load() {
				return apierrors.NewConflict(schema.GroupResource{}, obj.GetName(), errTest)
			}

			return c.Update(ctx, obj, opts...)
		},
	})

	reconcileSPOD(t, r)

	key := client.ObjectKey{Name: bindata.RecordingProfilesPolicyName}
	policy := &admissionregv1.ValidatingAdmissionPolicy{}
	require.NoError(t, cl.Get(t.Context(), key, policy))

	policy.Spec.Validations = nil
	require.NoError(t, cl.Update(t.Context(), policy))

	conflict.Store(true)

	res, err := r.Reconcile(t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	})
	require.NoError(t, err)
	require.Equal(t, conflictRequeueDelay, res.RequeueAfter)

	for len(recorder.Events) > 0 {
		require.NotContains(t, <-recorder.Events, reasonCannotApplyAdmissionPolicies)
	}
}

// The operator does not apply the webhook options to a static webhook
// configuration, so the admission policy follows the recording webhook as it
// is deployed, not the options.
func TestReconcileAdmissionPolicyFollowsStaticWebhook(t *testing.T) {
	t.Parallel()

	policyExpression := func(t *testing.T, cl client.Client) string {
		t.Helper()

		policy := &admissionregv1.ValidatingAdmissionPolicy{}
		require.NoError(t, cl.Get(t.Context(),
			client.ObjectKey{Name: bindata.RecordingProfilesPolicyName}, policy))

		spec, err := json.Marshal(policy.Spec)
		require.NoError(t, err)

		return string(spec)
	}

	spod := testSPOD()
	spod.Spec.Webhook.StaticConfig = new(true)
	spod.Spec.Webhook.Options = []spodapi.WebhookOptions{{
		Name: bindata.RecordingWebhookName,
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"from-options": "true"},
		},
	}}

	t.Run("deployed configuration", func(t *testing.T) {
		t.Parallel()

		deployed := &admissionregv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: bindata.MutatingWebhookConfigName},
			Webhooks: []admissionregv1.MutatingWebhook{{
				Name: bindata.RecordingWebhookName,
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"from-static-config": "true"},
				},
			}},
		}

		r, cl, _ := newReconcileTest(t, spod.DeepCopy(), &interceptor.Funcs{}, deployed)
		reconcileUntilRunning(t, r, cl)

		expression := policyExpression(t, cl)
		require.Contains(t, expression, "from-static-config")
		require.NotContains(t, expression, "from-options")
	})

	t.Run("without deployed configuration", func(t *testing.T) {
		t.Parallel()

		r, cl, _ := newReconcileTest(t, spod.DeepCopy(), &interceptor.Funcs{})
		reconcileUntilRunning(t, r, cl)

		require.NotContains(t, policyExpression(t, cl), "from-options")
	})
}

// A static webhook configuration comes with its own certificate, which the
// operator neither creates nor changes, while it still manages the metrics
// certificate and the issuer the metrics certificate uses.
func TestReconcileStaticWebhookKeepsWebhookCert(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Spec.Webhook.StaticConfig = new(true)

	//nolint:gosec // the name of the secret of a test certificate
	ownCert := &certmanagerv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "webhook-cert", Namespace: testNamespace},
		Spec: certmanagerv1.CertificateSpec{
			IssuerRef: certmanagermetav1.IssuerReference{
				Name: "own-issuer",
				Kind: "ClusterIssuer",
			},
			SecretName: "webhook-server-cert",
			DNSNames:   []string{"own.example.com"},
		},
	}

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{}, ownCert)
	reconcileUntilRunning(t, r, cl)

	// The update path restores missing resources as well.
	reconcileSPOD(t, r)

	cert := &certmanagerv1.Certificate{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(ownCert), cert))
	require.Equal(t, ownCert.Spec.IssuerRef, cert.Spec.IssuerRef)
	require.Equal(t, ownCert.Spec.DNSNames, cert.Spec.DNSNames)

	require.NoError(t, cl.Get(
		t.Context(),
		client.ObjectKey{
			Name:      "metrics-cert",
			Namespace: testNamespace,
		},
		&certmanagerv1.Certificate{},
	))
	require.NoError(t, cl.Get(
		t.Context(),
		client.ObjectKey{
			Name:      "selfsigned-issuer",
			Namespace: testNamespace,
		},
		&certmanagerv1.Issuer{},
	))

	// A deleted webhook certificate stays deleted.
	require.NoError(t, cl.Delete(t.Context(), cert))
	reconcileSPOD(t, r)
	require.True(t, apierrors.IsNotFound(
		cl.Get(t.Context(), client.ObjectKeyFromObject(ownCert), &certmanagerv1.Certificate{})))
}

// The reconciliation creates the spod admission policies, which nothing
// watches, so it repeats after bindata.SpodPolicyResync.
func TestReconcileAppliesSpodAdmissionPolicies(t *testing.T) {
	t.Parallel()

	isSpodPolicy := func(obj client.Object) bool {
		_, ok := obj.(*admissionregv1.ValidatingAdmissionPolicy)

		return ok && strings.HasPrefix(obj.GetName(), "spo-spod-")
	}

	request := reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	}

	t.Run("created", func(t *testing.T) {
		t.Parallel()

		spod := testSPOD()
		spod.Status.StatePending()

		r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})

		res, err := r.Reconcile(t.Context(), request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{RequeueAfter: bindata.SpodPolicyResync}, res)

		for _, name := range bindata.SpodAdmissionPolicyNames {
			key := client.ObjectKey{Name: name}
			require.NoError(
				t,
				cl.Get(t.Context(), key, &admissionregv1.ValidatingAdmissionPolicy{}),
			)
			require.NoError(
				t,
				cl.Get(t.Context(), key, &admissionregv1.ValidatingAdmissionPolicyBinding{}),
			)
		}

		// Without the API, no reconciliation repeats for the policies, nor
		// for a ServiceMonitor whose API is missing too.
		r.skipAdmissionPolicies = true
		r.serviceMonitorSynced.Store(0)
		r.serviceMonitorMissing.Store(time.Now().UnixNano())

		res, err = r.Reconcile(t.Context(), request)
		require.NoError(t, err)
		require.Zero(t, res)
	})

	t.Run("failure", func(t *testing.T) {
		t.Parallel()

		spod := testSPOD()
		spod.Status.StatePending()

		fail := true
		r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
			Create: func(
				ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
			) error {
				if isSpodPolicy(obj) && fail {
					return errTest
				}

				return c.Create(ctx, obj, opts...)
			},
		})

		res, err := r.Reconcile(t.Context(), request)
		require.ErrorIs(t, err, errAdmissionPoliciesFailed)
		require.ErrorIs(t, err, errTest)
		require.Zero(t, res)
		require.Contains(t, <-recorder.Events, reasonCannotApplyAdmissionPolicies)

		// The failure is not remembered as applied.
		fail = false

		reconcileSPOD(t, r)
		require.NoError(t, cl.Get(t.Context(),
			client.ObjectKey{Name: bindata.SpodAdmissionPolicyNames[0]},
			&admissionregv1.ValidatingAdmissionPolicy{}))
	})

	t.Run("api not served", func(t *testing.T) {
		t.Parallel()

		spod := testSPOD()
		spod.Status.StatePending()

		r, _, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption,
			) error {
				if isSpodPolicy(obj) {
					return &meta.NoKindMatchError{
						GroupKind: admissionregv1.SchemeGroupVersion.WithKind("ValidatingAdmissionPolicy").
							GroupKind(),
					}
				}

				return c.Get(ctx, key, obj, opts...)
			},
		})

		_, err := r.Reconcile(t.Context(), request)
		require.NoError(t, err)

		for len(recorder.Events) > 0 {
			require.NotContains(t, <-recorder.Events, reasonCannotApplyAdmissionPolicies)
		}
	})
}

func TestReconcileSkipsUnservedAdmissionPolicies(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	var policyCalls atomic.Int32

	countPolicy := func(obj client.Object) {
		switch obj.(type) {
		case *admissionregv1.ValidatingAdmissionPolicy,
			*admissionregv1.ValidatingAdmissionPolicyBinding:
			policyCalls.Add(1)
		}
	}

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{
		Get: func(
			ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
		) error {
			countPolicy(obj)

			return c.Get(ctx, key, obj, opts...)
		},
		Create: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
		) error {
			countPolicy(obj)

			return c.Create(ctx, obj, opts...)
		},
	})
	r.skipAdmissionPolicies = true

	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateCreating, spodState(t, cl))
	require.Zero(t, policyCalls.Load())
}

func TestReconcileWithoutOperatorDeployment(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	scheme := reconcileTestScheme(t)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(spod).Build()
	r := &ReconcileSPOd{client: cl, log: logf.Log, namespace: testNamespace}

	// Nothing else reconciles the SPOD once the deployment shows up.
	res, err := r.Reconcile(t.Context(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	})
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: operatorDeploymentRetry}, res)

	require.True(t, apierrors.IsNotFound(cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, &appsv1.DaemonSet{})))
	require.Equal(t, spodapi.SPODStatePending, spodState(t, cl))
}

func TestReconcileMissingSPOD(t *testing.T) {
	t.Parallel()

	cl := fake.NewClientBuilder().WithScheme(reconcileTestScheme(t)).Build()
	r := &ReconcileSPOd{client: cl, log: logf.Log, namespace: testNamespace}

	reconcileSPOD(t, r)

	// Nothing gets created for a SPOD which does not exist.
	require.True(t, apierrors.IsNotFound(cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, &appsv1.DaemonSet{})))

	svcs := &corev1.ServiceList{}
	require.NoError(t, cl.List(t.Context(), svcs))
	require.Empty(t, svcs.Items)
}

// The garbage collector deletes the operands of a SPOD which is being
// deleted, and those deletions must not recreate them.
func TestReconcileDeletingSPOD(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()
	spod.Finalizers = []string{"foregroundDeletion"}
	spod.DeletionTimestamp = new(metav1.Now())

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileSPOD(t, r)

	require.True(t, apierrors.IsNotFound(cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, &appsv1.DaemonSet{})))
	require.True(t, apierrors.IsNotFound(cl.Get(t.Context(), types.NamespacedName{
		Name: bindata.WebhookName, Namespace: testNamespace,
	}, &appsv1.Deployment{})))
}

func TestServesAdmissionPolicies(t *testing.T) {
	t.Parallel()

	mapper := meta.NewDefaultRESTMapper(nil)
	serves, err := ServesAdmissionPolicies(mapper)
	require.NoError(t, err)
	require.False(t, serves)

	mapper.Add(
		admissionregv1.SchemeGroupVersion.WithKind("ValidatingAdmissionPolicy"),
		meta.RESTScopeRoot,
	)

	serves, err = ServesAdmissionPolicies(mapper)
	require.NoError(t, err)
	require.False(t, serves, "the binding kind is missing")

	mapper.Add(
		admissionregv1.SchemeGroupVersion.WithKind("ValidatingAdmissionPolicyBinding"),
		meta.RESTScopeRoot,
	)

	serves, err = ServesAdmissionPolicies(mapper)
	require.NoError(t, err)
	require.True(t, serves)

	// A failed discovery is not mistaken for a missing API.
	_, err = ServesAdmissionPolicies(failingRESTMapper{mapper})
	require.ErrorIs(t, err, errTest)
}

// failingRESTMapper is a REST mapper whose discovery fails.
type failingRESTMapper struct {
	meta.RESTMapper
}

func (failingRESTMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, errTest
}

// setDaemonSetStatus sets the status of the SPOd DaemonSet.
func setDaemonSetStatus(t *testing.T, cl client.Client, status appsv1.DaemonSetStatus) {
	t.Helper()

	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))

	status.ObservedGeneration = ds.Generation
	ds.Status = status
	require.NoError(t, cl.Status().Update(t.Context(), ds))
}

// The SPOD is only running once every pod is updated and available, and
// leaves that state once pods become unavailable.
func TestReconcileRunningFollowsRollout(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateCreating, spodState(t, cl))

	rolledOut := appsv1.DaemonSetStatus{
		DesiredNumberScheduled: 2,
		UpdatedNumberScheduled: 2,
		NumberAvailable:        2,
		NumberReady:            2,
	}

	rollingOut := rolledOut
	rollingOut.UpdatedNumberScheduled = 1

	setDaemonSetStatus(t, cl, rollingOut)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateCreating, spodState(t, cl))

	setDaemonSetStatus(t, cl, rolledOut)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	degraded := rolledOut
	degraded.NumberAvailable = 1
	degraded.NumberReady = 1

	setDaemonSetStatus(t, cl, degraded)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))

	setDaemonSetStatus(t, cl, rolledOut)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))
}

// drainEvents returns the events the recorder got so far.
func drainEvents(recorder *events.FakeRecorder) []string {
	var got []string

	for {
		select {
		case e := <-recorder.Events:
			got = append(got, e)
		default:
			return got
		}
	}
}

// Without a node which runs the daemon, no profile gets installed, so the
// SPOD is not running then, for example because its scheduling settings match
// no node.
func TestReconcileNotRunningWithoutScheduledDaemon(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	// The DaemonSet controller observed the spec, but no node matches.
	noNode := appsv1.DaemonSetStatus{ObservedGeneration: 1}
	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))
	ds.Status = noNode
	require.NoError(t, cl.Status().Update(t.Context(), ds))

	noDaemonEvents := func() int {
		count := 0

		for _, e := range drainEvents(recorder) {
			if strings.Contains(e, reasonNoDaemonScheduled) {
				count++
			}
		}

		return count
	}

	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
	require.Equal(t, 1, noDaemonEvents())

	// The event is not repeated by every reconcile.
	reconcileSPOD(t, r)
	require.Zero(t, noDaemonEvents())

	scheduled := appsv1.DaemonSetStatus{
		DesiredNumberScheduled: 1,
		UpdatedNumberScheduled: 1,
		NumberAvailable:        1,
		NumberReady:            1,
	}
	setDaemonSetStatus(t, cl, scheduled)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	// Losing the nodes again gets reported again.
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))
	ds.Status = noNode
	require.NoError(t, cl.Status().Update(t.Context(), ds))

	reconcileSPOD(t, r)
	require.Equal(t, 1, noDaemonEvents())
}

// The managed webhook fails closed, so the SPOD is only running while the
// webhook Deployment is rolled out as well.
func TestReconcileRunningFollowsWebhookRollout(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	webhook := &appsv1.Deployment{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: bindata.WebhookName, Namespace: testNamespace,
	}, webhook))

	replicas := ptr.Deref(webhook.Spec.Replicas, 1)
	rolledOut := appsv1.DeploymentStatus{
		ObservedGeneration: webhook.Generation,
		Replicas:           replicas,
		UpdatedReplicas:    replicas,
		AvailableReplicas:  replicas,
	}

	// A node drain evicts a replica, the disruption budget keeps the others.
	drained := rolledOut
	drained.AvailableReplicas = 1

	setWebhookStatus(t, cl, drained)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	unavailable := rolledOut
	unavailable.AvailableReplicas = 0

	setWebhookStatus(t, cl, unavailable)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))

	// A single available replica of the current spec is enough to get back
	// to Running, for example in a cluster which cannot schedule all of them.
	setWebhookStatus(t, cl, drained)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	// Replicas of an earlier spec mean that the rollout is not done yet.
	rollingOut := rolledOut
	rollingOut.Replicas = replicas + 1

	setWebhookStatus(t, cl, rollingOut)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))

	setWebhookStatus(t, cl, rolledOut)
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))
}

// A deleted metrics service gets restored, even if nothing else changed.
func TestReconcileRestoresMetricsService(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileSPOD(t, r)

	key := types.NamespacedName{Name: "metrics", Namespace: testNamespace}
	service := &corev1.Service{}
	require.NoError(t, cl.Get(t.Context(), key, service))

	stored := &spodapi.SecurityProfilesOperatorDaemon{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(spod), stored))
	require.True(t, metav1.IsControlledBy(service, stored))

	require.NoError(t, cl.Delete(t.Context(), service))
	reconcileSPOD(t, r)
	require.NoError(t, cl.Get(t.Context(), key, service))

	// A service of a previous version without owner gets adopted.
	service.OwnerReferences = nil
	require.NoError(t, cl.Update(t.Context(), service))
	reconcileSPOD(t, r)
	require.NoError(t, cl.Get(t.Context(), key, service))
	require.True(t, metav1.IsControlledBy(service, stored))
}

// A deleted default profile gets restored, even if nothing else changed,
// because the recording webhook keeps referring to it.
func TestReconcileRestoresDefaultProfile(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Spec.Enricher.EnableLogEnricher = new(true)

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	profile := &seccompprofileapi.SeccompProfile{}
	key := types.NamespacedName{Name: config.LogEnricherProfile}
	require.NoError(t, cl.Get(t.Context(), key, profile))
	require.NoError(t, cl.Delete(t.Context(), profile))

	reconcileSPOD(t, r)
	require.NoError(t, cl.Get(t.Context(), key, profile))
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))
}

// A changed webhook service gets restored on its own, without the update of
// the DaemonSet and the other operands, which would set the SPOD to Updating.
func TestReconcileRestoresWebhookServiceWithoutUpdate(t *testing.T) {
	t.Parallel()

	r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	key := types.NamespacedName{Name: "webhook-service", Namespace: testNamespace}
	service := &corev1.Service{}
	require.NoError(t, cl.Get(t.Context(), key, service))

	selector := maps.Clone(service.Spec.Selector)
	service.Spec.Selector["other"] = "selector"
	service.Spec.Type = corev1.ServiceTypeExternalName
	service.Spec.ExternalName = "example.org"
	require.NoError(t, cl.Update(t.Context(), service))

	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	require.NoError(t, cl.Get(t.Context(), key, service))
	require.Equal(t, selector, service.Spec.Selector)
	require.Equal(t, corev1.ServiceTypeClusterIP, service.Spec.Type)
	require.Empty(t, service.Spec.ExternalName)
}

// Without the admission policies, the reconciliation only repeats for the
// ServiceMonitor once it got patched. If its API gets installed after the
// operator started, serviceMonitorWatcher marks it served and reconciles the
// SPODs, which patches it and starts the resync, also when that
// reconciliation updates the operands.
func TestReconcileResyncsServiceMonitorWithoutAdmissionPolicies(t *testing.T) {
	t.Parallel()

	request := reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	}
	monitorKey := types.NamespacedName{
		Name: "security-profiles-operator-monitor", Namespace: testNamespace,
	}

	for _, update := range []bool{false, true} {
		t.Run(fmt.Sprintf("update=%v", update), func(t *testing.T) {
			t.Parallel()

			// The ServiceMonitor API is missing until it gets installed
			// below.
			var installed atomic.Bool

			missingAPI := func(obj client.Object) error {
				if _, ok := obj.(*monitoringv1.ServiceMonitor); ok && !installed.Load() {
					return &meta.NoKindMatchError{GroupKind: schema.GroupKind{
						Group: monitoringv1.SchemeGroupVersion.Group, Kind: "ServiceMonitor",
					}}
				}

				return nil
			}

			r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{
				Create: func(
					ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
				) error {
					if err := missingAPI(obj); err != nil {
						return err
					}

					return c.Create(ctx, obj, opts...)
				},
				Patch: func(
					ctx context.Context, c client.WithWatch, obj client.Object,
					patch client.Patch, opts ...client.PatchOption,
				) error {
					if err := missingAPI(obj); err != nil {
						return err
					}

					return c.Patch(ctx, obj, patch, opts...)
				},
			})
			r.skipAdmissionPolicies = true

			reconcileUntilRunning(t, r, cl)

			res, err := r.Reconcile(t.Context(), request)
			require.NoError(t, err)
			require.Zero(t, res)

			monitor := &monitoringv1.ServiceMonitor{}
			require.True(t, apierrors.IsNotFound(cl.Get(t.Context(), monitorKey, monitor)))

			if update {
				spod := &spodapi.SecurityProfilesOperatorDaemon{}
				require.NoError(t, cl.Get(t.Context(), request.NamespacedName, spod))
				spod.Spec.Verbosity = 1
				require.NoError(t, cl.Update(t.Context(), spod))
			}

			// What serviceMonitorWatcher does once the API is served.
			installed.Store(true)
			r.serviceMonitorMissing.Store(0)

			res, err = r.Reconcile(t.Context(), request)
			require.NoError(t, err)
			require.Equal(t, reconcile.Result{RequeueAfter: serviceMonitorResync}, res)
			require.NoError(t, cl.Get(t.Context(), monitorKey, monitor))

			if update {
				require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
			}
		})
	}
}

func TestDeletedWithName(t *testing.T) {
	t.Parallel()

	p := deletedWithName("name")
	obj := &seccompprofileapi.SeccompProfile{ObjectMeta: metav1.ObjectMeta{Name: "name"}}
	other := &seccompprofileapi.SeccompProfile{ObjectMeta: metav1.ObjectMeta{Name: "other"}}

	require.True(t, p.Delete(event.DeleteEvent{Object: obj}))
	require.False(t, p.Delete(event.DeleteEvent{Object: other}))
	require.False(t, p.Create(event.CreateEvent{Object: obj}))
	require.False(t, p.Update(event.UpdateEvent{ObjectOld: obj, ObjectNew: obj}))
	require.False(t, p.Generic(event.GenericEvent{Object: obj}))
}

// A missing service monitor gets created on update, while a cluster without
// the ServiceMonitor API is ignored.
func TestPatchOrCreate(t *testing.T) {
	t.Parallel()

	cl := fake.NewClientBuilder().WithScheme(reconcileTestScheme(t)).Build()
	service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: testNamespace}}

	require.NoError(t, patchOrCreate(t.Context(), cl, service.DeepCopy()))
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(service), &corev1.Service{}))

	service.Labels = map[string]string{"updated": "true"}
	require.NoError(t, patchOrCreate(t.Context(), cl, service.DeepCopy()))

	found := &corev1.Service{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(service), found))
	require.Equal(t, "true", found.Labels["updated"])
}

// A ServiceMonitor API installed after the operator started used to get no
// ServiceMonitor until the operator restarted.
func TestEnsureServiceMonitorRetriesMissingAPI(t *testing.T) {
	t.Parallel()

	installed := false
	patches := 0
	r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object,
			patch client.Patch, opts ...client.PatchOption,
		) error {
			if _, ok := obj.(*monitoringv1.ServiceMonitor); ok {
				patches++

				if !installed {
					return &meta.NoKindMatchError{GroupKind: schema.GroupKind{
						Group: monitoringv1.SchemeGroupVersion.Group, Kind: "ServiceMonitor",
					}}
				}
			}

			return c.Patch(ctx, obj, patch, opts...)
		},
	})

	monitor := &monitoringv1.ServiceMonitor{ObjectMeta: metav1.ObjectMeta{
		Name: "monitor", Namespace: testNamespace,
	}}

	require.NoError(t, r.ensureServiceMonitor(t.Context(), monitor, false))
	require.Zero(t, r.serviceMonitorSynced.Load())
	require.Equal(t, 1, patches)

	installed = true

	// The missing API is only retried once serviceMonitorRetry passed.
	require.NoError(t, r.ensureServiceMonitor(t.Context(), monitor, false))
	require.Equal(t, 1, patches)

	r.serviceMonitorMissing.Store(time.Now().Add(-serviceMonitorRetry).UnixNano())

	require.NoError(t, r.ensureServiceMonitor(t.Context(), monitor, false))
	require.Equal(t, 2, patches)
	require.NotZero(t, r.serviceMonitorSynced.Load())
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(monitor), monitor))

	// A deleted ServiceMonitor gets created again after the resync.
	require.NoError(t, cl.Delete(t.Context(), monitor))
	require.NoError(t, r.ensureServiceMonitor(t.Context(), monitor.DeepCopy(), false))
	require.Equal(t, 2, patches)

	r.serviceMonitorSynced.Store(time.Now().Add(-serviceMonitorResync).UnixNano())

	monitor = &monitoringv1.ServiceMonitor{ObjectMeta: metav1.ObjectMeta{
		Name: "monitor", Namespace: testNamespace,
	}}
	require.NoError(t, r.ensureServiceMonitor(t.Context(), monitor, false))
	require.Equal(t, 3, patches)
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(monitor), monitor))
}

func getSPOD(t *testing.T, cl client.Client) *spodapi.SecurityProfilesOperatorDaemon {
	t.Helper()

	spod := &spodapi.SecurityProfilesOperatorDaemon{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, spod))

	return spod
}

func getDaemonSet(t *testing.T, cl client.Client) *appsv1.DaemonSet {
	t.Helper()

	ds := &appsv1.DaemonSet{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: config.SPOdName, Namespace: testNamespace,
	}, ds))

	return ds
}

func reconcileRequest() reconcile.Request {
	return reconcile.Request{
		NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
	}
}

// The size limit of an emptyDir log volume of the JSON enricher counts towards
// the ephemeral storage limit of the pod.
func TestReconcileJsonEnricherEmptyDirLimit(t *testing.T) {
	t.Parallel()

	logVolume, err := json.Marshal(&corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
		SizeLimit: new(resource.MustParse("500Mi")),
	}})
	require.NoError(t, err)

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: util.OperatorConfigMap, Namespace: testNamespace},
		Data: map[string]string{
			util.JsonEnricherLogVolumeSourceJson: string(logVolume),
			util.JsonEnricherLogVolumeMountPath:  "/logs",
		},
	}

	spod := testSPOD()
	spod.Spec.Enricher.EnableJsonEnricher = new(true)
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{}, configMap)
	reconcileSPOD(t, r)

	containers := getDaemonSet(t, cl).Spec.Template.Spec.Containers
	i := slices.IndexFunc(containers, func(c corev1.Container) bool {
		return c.Name == bindata.Manifest.Spec.Template.Spec.Containers[bindata.ContainerIDJsonEnricher].Name
	})
	require.GreaterOrEqual(t, i, 0)

	limit := containers[i].Resources.Limits[corev1.ResourceEphemeralStorage]
	require.Equal(t, int64(628*1024*1024), limit.Value())

	// The base manifest keeps its limit.
	base := bindata.Manifest.Spec.Template.Spec.Containers[bindata.ContainerIDJsonEnricher]
	baseLimit := base.Resources.Limits[corev1.ResourceEphemeralStorage]
	require.Equal(t, int64(128*1024*1024), baseLimit.Value())
}

// A transient failure to read the operator ConfigMap must not render the
// JSON enricher without its log volume, which would roll every SPOd pod and
// roll them back with the next successful read.
func TestReconcileJsonEnricherConfigMapFailure(t *testing.T) {
	t.Parallel()

	logVolume, err := json.Marshal(&corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}})
	require.NoError(t, err)

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: util.OperatorConfigMap, Namespace: testNamespace},
		Data: map[string]string{
			util.JsonEnricherLogVolumeSourceJson: string(logVolume),
			util.JsonEnricherLogVolumeMountPath:  "/logs",
		},
	}

	spod := testSPOD()
	spod.Spec.Enricher.EnableJsonEnricher = new(true)
	spod.Status.StatePending()

	fail := false
	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{
		Get: func(
			ctx context.Context, c client.WithWatch, key client.ObjectKey,
			obj client.Object, opts ...client.GetOption,
		) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && fail {
				return apierrors.NewServiceUnavailable("test")
			}

			return c.Get(ctx, key, obj, opts...)
		},
	}, configMap)

	reconcileSPOD(t, r)

	before := getDaemonSet(t, cl)
	require.True(
		t,
		slices.ContainsFunc(before.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool {
			return v.Name == "json-enricher-log-output-volume"
		}),
	)

	fail = true

	_, err = r.Reconcile(t.Context(), reconcileRequest())
	require.Error(t, err)

	after := getDaemonSet(t, cl)
	require.Equal(t, before.ResourceVersion, after.ResourceVersion)
	require.Equal(t, before.Spec.Template, after.Spec.Template)

	// The failure is reported in the status of the SPOD.
	stored := getSPOD(t, cl)
	require.Equal(t, spodapi.SPODStateError, stored.Status.State)
	require.Equal(t, stored.Generation, stored.Status.ObservedGeneration)

	ready := stored.Status.GetReadyCondition()
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Contains(t, ready.Message, "JSON enricher log volume")
	require.Equal(t, stored.Generation, ready.ObservedGeneration)

	// The next successful read leaves the DaemonSet alone and the SPOD
	// leaves the error state.
	fail = false

	reconcileSPOD(t, r)
	require.Equal(t, before.Spec.Template, getDaemonSet(t, cl).Spec.Template)
	require.NotEqual(t, spodapi.SPODStateError, spodState(t, cl))
}

// An update which fails after the webhook got updated reports a warning
// event and the error state, except for a conflict, which the next
// reconciliation resolves.
func TestReconcileUpdateFailure(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		patchErr  error
		wantError bool
	}{
		"error":    {patchErr: errTest, wantError: true},
		"conflict": {patchErr: apierrors.NewConflict(appsv1.Resource("daemonsets"), "spod", errTest)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			spod := testSPOD()
			spod.Status.StatePending()

			fail := false
			r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
				Patch: func(
					ctx context.Context, c client.WithWatch, obj client.Object,
					patch client.Patch, opts ...client.PatchOption,
				) error {
					if _, ok := obj.(*appsv1.DaemonSet); ok && fail {
						return tc.patchErr
					}

					return c.Patch(ctx, obj, patch, opts...)
				},
			})

			reconcileSPOD(t, r)
			before := getDaemonSet(t, cl)

			stored := getSPOD(t, cl)
			stored.Spec.Verbosity = 2
			require.NoError(t, cl.Update(t.Context(), stored))

			fail = true

			res, err := r.Reconcile(t.Context(), reconcileRequest())
			if tc.wantError {
				require.ErrorIs(t, err, tc.patchErr)
			} else {
				// A conflict is retried shortly without an error.
				require.NoError(t, err)
				require.Equal(t, conflictRequeueDelay, res.RequeueAfter)
			}

			require.Equal(t, before.Spec.Template, getDaemonSet(t, cl).Spec.Template)
			require.Equal(t, tc.wantError, spodState(t, cl) == spodapi.SPODStateError)

			var recorded []string

			for len(recorder.Events) > 0 {
				recorded = append(recorded, <-recorder.Events)
			}

			require.Equal(t, tc.wantError, slices.ContainsFunc(recorded, func(e string) bool {
				return strings.Contains(e, reasonCannotUpdateSPOD)
			}), recorded)

			// The update goes through once the DaemonSet can be written.
			fail = false

			reconcileSPOD(t, r)
			require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
			require.NotEqual(t, before.Spec.Template, getDaemonSet(t, cl).Spec.Template)
		})
	}
}

// The status records the generation it was computed for.
func TestReconcileObservedGeneration(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Generation = 3

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})

	reconcileSPOD(t, r)

	stored := getSPOD(t, cl)
	require.Equal(t, spodapi.SPODStatePending, stored.Status.State)
	require.Equal(t, stored.Generation, stored.Status.ObservedGeneration)
	require.Equal(t, stored.Generation, stored.Status.GetReadyCondition().ObservedGeneration)
}

// A spec change which touches neither the DaemonSet nor the webhook still
// gets observed.
func TestReconcileObservedGenerationWithoutOperandChange(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Status.StatePending()

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileSPOD(t, r)

	setDaemonSetStatus(t, cl, appsv1.DaemonSetStatus{
		DesiredNumberScheduled: 1,
		UpdatedNumberScheduled: 1,
		NumberAvailable:        1,
		NumberReady:            1,
	})
	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))

	before := getDaemonSet(t, cl)

	stored := getSPOD(t, cl)
	stored.Spec.Security.AllowedSyscalls = []string{"read", "write"}
	stored.Generation++
	require.NoError(t, cl.Update(t.Context(), stored))

	generation := getSPOD(t, cl).Generation
	require.NotEqual(t, getSPOD(t, cl).Status.ObservedGeneration, generation)

	reconcileSPOD(t, r)

	require.Equal(t, before.Spec.Template, getDaemonSet(t, cl).Spec.Template)

	stored = getSPOD(t, cl)
	require.Equal(t, spodapi.SPODStateRunning, stored.Status.State)
	require.Equal(t, generation, stored.Status.ObservedGeneration)
	require.Equal(t, generation, stored.Status.GetReadyCondition().ObservedGeneration)
}

// reconcileUntilRunning reconciles the SPOD until it reports the running state.
func reconcileUntilRunning(t *testing.T, r *ReconcileSPOd, cl client.Client) {
	t.Helper()

	for range 5 {
		reconcileSPOD(t, r)

		if spodState(t, cl) == spodapi.SPODStateRunning {
			return
		}
	}

	require.Equal(t, spodapi.SPODStateRunning, spodState(t, cl))
}

// countingWrites returns interceptor funcs which count every write. The
// created and updated workloads get the defaults of the API server, see
// applyServerDefaults.
func countingWrites(t *testing.T, writes *atomic.Int32) *interceptor.Funcs {
	t.Helper()

	return &interceptor.Funcs{
		Create: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
		) error {
			writes.Add(1)
			applyServerDefaults(t, obj)

			return c.Create(ctx, obj, opts...)
		},
		Update: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption,
		) error {
			writes.Add(1)
			applyServerDefaults(t, obj)

			return c.Update(ctx, obj, opts...)
		},
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object,
			patch client.Patch, opts ...client.PatchOption,
		) error {
			writes.Add(1)

			return c.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption,
		) error {
			writes.Add(1)

			return c.Delete(ctx, obj, opts...)
		},
		SubResourceUpdate: func(
			ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption,
		) error {
			writes.Add(1)

			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(
			ctx context.Context, c client.Client, sub string, obj client.Object,
			patch client.Patch, opts ...client.SubResourcePatchOption,
		) error {
			writes.Add(1)

			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
}

// A running SPOD whose operands match the configuration causes no writes, also
// with the fields which the API server defaults on the workloads.
func TestReconcileSteadyStateIsIdempotent(t *testing.T) {
	t.Parallel()

	for name, static := range map[string]bool{"managed webhook": false, "static webhook": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			spod := testSPOD()
			spod.Spec.Webhook.StaticConfig = new(static)
			spod.Spec.Enricher.EnableJsonEnricher = new(true)

			var writes atomic.Int32

			r, cl, _ := newReconcileTest(
				t,
				spod,
				countingWrites(t, &writes),
				operatorConfigMap(nil),
			)
			reconcileUntilRunning(t, r, cl)

			ctr := getDaemonSet(t, cl).Spec.Template.Spec.Containers[0]
			require.Equal(t, corev1.TerminationMessagePathDefault, ctr.TerminationMessagePath,
				"the DaemonSet carries the defaults of the API server")
			require.NotNil(t, ctr.SecurityContext.ProcMount)

			writes.Store(0)
			reconcileSPOD(t, r)
			reconcileSPOD(t, r)
			require.Zero(t, writes.Load())

			// A static webhook is deployed by the administrator.
			err := cl.Get(t.Context(), types.NamespacedName{
				Name: config.OperatorName + "-webhook", Namespace: testNamespace,
			}, &appsv1.Deployment{})
			require.Equal(t, static, apierrors.IsNotFound(err), err)
		})
	}
}

// The namespaced webhook objects and the cert-manager resources are not owned
// by the SPOD, so that deleting the SPOD keeps the webhook running for the
// webhook configurations which stay behind. Deleted ones get restored.
func TestReconcileRestoresUnownedWebhookObjects(t *testing.T) {
	t.Parallel()

	r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	webhookName := config.OperatorName + "-webhook"
	unowned := []client.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: webhookName}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "webhook-service"}},
		&policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Name: webhookName}},
		&certmanagerv1.Issuer{ObjectMeta: metav1.ObjectMeta{Name: "selfsigned-issuer"}},
		&certmanagerv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: "webhook-cert"}},
		&certmanagerv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: "metrics-cert"}},
	}

	for _, obj := range unowned {
		obj.SetNamespace(testNamespace)
		require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj), "%T", obj)
		require.Empty(t, obj.GetOwnerReferences(), "%T", obj)
		require.NoError(t, cl.Delete(t.Context(), obj), "%T", obj)
	}

	reconcileSPOD(t, r)

	for _, obj := range unowned {
		require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj), "%T", obj)
	}
}

// A deleted cert-manager resource gets created again by the next update
// instead of failing every update of the SPOD.
func TestReconcileRecreatesDeletedCertificate(t *testing.T) {
	t.Parallel()

	r, cl, _ := newReconcileTest(t, testSPOD(), &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	cert := &certmanagerv1.Certificate{ObjectMeta: metav1.ObjectMeta{
		Name: "webhook-cert", Namespace: testNamespace,
	}}
	require.NoError(t, cl.Delete(t.Context(), cert))

	stored := getSPOD(t, cl)
	stored.Spec.Verbosity = 1
	require.NoError(t, cl.Update(t.Context(), stored))

	reconcileSPOD(t, r)
	require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(cert), cert))
}

// Webhook options which weaken the binding webhook are applied with a warning.
func TestReconcileWarnsAboutWeakenedBinding(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Spec.Webhook.Options = []spodapi.WebhookOptions{{
		Name:          "binding.spo.io",
		FailurePolicy: new(admissionregv1.Ignore),
	}}

	r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{})
	reconcileUntilRunning(t, r, cl)

	var recorded []string

	for len(recorder.Events) > 0 {
		recorded = append(recorded, <-recorder.Events)
	}

	require.True(t, slices.ContainsFunc(recorded, func(e string) bool {
		return strings.Contains(e, reasonWeakenedBindingWebhook)
	}), recorded)

	hooks := &admissionregv1.MutatingWebhookConfiguration{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: bindata.MutatingWebhookConfigName,
	}, hooks))
	require.Equal(t, admissionregv1.Ignore, *hooks.Webhooks[0].FailurePolicy)
}

// A SPOD which is not named spod reports that it is not reconciled, and
// renders nothing which would clash with the operands of the SPOD named spod.
func TestReconcileUnsupportedName(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Name = "other"

	var writes atomic.Int32

	r, cl, _ := newReconcileTest(t, spod, countingWrites(t, &writes))
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(spod)}

	_, err := r.Reconcile(t.Context(), req)
	require.NoError(t, err)

	stored := &spodapi.SecurityProfilesOperatorDaemon{}
	require.NoError(t, cl.Get(t.Context(), req.NamespacedName, stored))
	require.Equal(t, spodapi.SPODStateError, stored.Status.State)

	ready := stored.Status.GetReadyCondition()
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, reasonUnsupportedName, ready.Reason)
	require.Contains(t, ready.Message, "named spod")

	for _, obj := range []client.Object{
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: testNamespace}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "metrics", Namespace: testNamespace}},
		&admissionregv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{
			Name: bindata.MutatingWebhookConfigName,
		}},
	} {
		err := cl.Get(t.Context(), client.ObjectKeyFromObject(obj), obj)
		require.True(t, apierrors.IsNotFound(err), "%T: %v", obj, err)
	}

	// The status is only written once.
	writes.Store(0)

	_, err = r.Reconcile(t.Context(), req)
	require.NoError(t, err)
	require.Zero(t, writes.Load())
}

// The maximum of unavailable daemon pods of the SPOD gets applied to the
// existing DaemonSet without rolling its pods, and unsetting it restores the
// default.
func TestReconcileDaemonUpdateStrategy(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.Spec.DaemonUpdateStrategy = &spodapi.SPODDaemonUpdateStrategy{
		MaxUnavailable: new(intstr.FromInt32(1)),
	}

	var writes atomic.Int32

	r, cl, _ := newReconcileTest(t, spod, countingWrites(t, &writes))
	reconcileUntilRunning(t, r, cl)

	maxUnavailable := func() intstr.IntOrString {
		t.Helper()

		rollingUpdate := getDaemonSet(t, cl).Spec.UpdateStrategy.RollingUpdate
		require.NotNil(t, rollingUpdate)
		// The defaults of the API server are kept.
		require.Equal(t, intstr.FromInt32(0), *rollingUpdate.MaxSurge)

		return *rollingUpdate.MaxUnavailable
	}

	require.Equal(t, intstr.FromInt32(1), maxUnavailable())

	// The fake client does not default the patched DaemonSet like the API
	// server.
	template := func() corev1.PodTemplateSpec {
		t.Helper()

		ds := getDaemonSet(t, cl)
		applyServerDefaults(t, ds)

		return ds.Spec.Template
	}
	before := template()

	for _, value := range []*intstr.IntOrString{new(intstr.FromString("25%")), nil} {
		stored := getSPOD(t, cl)
		stored.Spec.DaemonUpdateStrategy = nil

		if value != nil {
			stored.Spec.DaemonUpdateStrategy = &spodapi.SPODDaemonUpdateStrategy{
				MaxUnavailable: value,
			}
		}

		require.NoError(t, cl.Update(t.Context(), stored))

		reconcileSPOD(t, r)
		require.Equal(t, spodapi.SPODStateUpdating, spodState(t, cl))
		require.Equal(t, before, template())

		want := intstr.FromString("100%")
		if value != nil {
			want = *value
		}

		require.Equal(t, want, maxUnavailable())

		setDaemonSetStatus(t, cl, appsv1.DaemonSetStatus{})
		reconcileUntilRunning(t, r, cl)

		writes.Store(0)
		reconcileSPOD(t, r)
		require.Zero(t, writes.Load())
	}
}

func Test_updateStrategyDiffers(t *testing.T) {
	t.Parallel()

	configured := bindata.Manifest.DeepCopy()
	found := configured.DeepCopy()
	applyServerDefaults(t, found)
	require.False(t, updateStrategyDiffers(configured, found))

	found.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable = new(intstr.FromInt32(1))
	require.True(t, updateStrategyDiffers(configured, found))

	applyUpdateStrategy(found, configured)
	require.False(t, updateStrategyDiffers(configured, found))
	require.NotNil(t, found.Spec.UpdateStrategy.RollingUpdate.MaxSurge)

	found.Spec.UpdateStrategy = appsv1.DaemonSetUpdateStrategy{
		Type: appsv1.OnDeleteDaemonSetStrategyType,
	}
	require.True(t, updateStrategyDiffers(configured, found))

	applyUpdateStrategy(found, configured)
	require.False(t, updateStrategyDiffers(configured, found))
}

// The ignored SELinux type tag used to be reported on every reconcile until
// the status recorded the generation, so a reconcile which failed or
// conflicted reported it again.
func TestReconcileWarnsAboutIgnoredSelinuxTypeTagOnceDespiteErrors(t *testing.T) {
	t.Parallel()

	spod := testSPOD()
	spod.UID = "spod-uid"
	spod.Generation = 1
	spod.Spec.EnableAppArmor = new(true)
	spod.Spec.Selinux.TypeTag = "unconfined_t"

	errConflict := apierrors.NewConflict(
		spodapi.GroupVersion.WithResource("securityprofilesoperatordaemons").GroupResource(),
		config.SPOdName, errTest,
	)

	r, _, recorder := newReconcileTest(t, spod, &interceptor.Funcs{
		SubResourceUpdate: func(
			context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption,
		) error {
			return errConflict
		},
		SubResourcePatch: func(
			context.Context, client.Client, string, client.Object, client.Patch,
			...client.SubResourcePatchOption,
		) error {
			return errConflict
		},
	})

	warnings := func() int {
		count := 0

		for len(recorder.Events) > 0 {
			if strings.Contains(<-recorder.Events, reasonIgnoredSelinuxTypeTag) {
				count++
			}
		}

		return count
	}

	for range 3 {
		//nolint:errcheck // the status writes fail on purpose
		r.Reconcile(t.Context(), reconcile.Request{
			NamespacedName: types.NamespacedName{Name: config.SPOdName, Namespace: testNamespace},
		})
	}

	require.Equal(t, 1, warnings())

	// A spec change gets reported again, as does another SPOD.
	changed := spod.DeepCopy()
	changed.Generation = 2
	r.warnIgnoredSelinuxTypeTag(changed)
	r.warnIgnoredSelinuxTypeTag(changed)
	require.Equal(t, 1, warnings())

	recreated := changed.DeepCopy()
	recreated.UID = "other-uid"
	r.warnIgnoredSelinuxTypeTag(recreated)
	require.Equal(t, 1, warnings())
}

// A SELinux type tag which gets ignored because of AppArmor is reported once
// per spec change.
func TestReconcileWarnsAboutIgnoredSelinuxTypeTag(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		appArmor bool
		typeTag  string
		want     bool
	}{
		"ignored type tag": {appArmor: true, typeTag: "unconfined_t", want: true},
		"default type tag": {appArmor: true, typeTag: bindata.DefaultSelinuxTypeTag},
		"unset type tag":   {appArmor: true},
		"applied type tag": {typeTag: "unconfined_t"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			spod := testSPOD()
			spod.Generation = 1
			spod.Spec.EnableAppArmor = new(tc.appArmor)
			spod.Spec.Selinux.TypeTag = tc.typeTag

			r, cl, recorder := newReconcileTest(t, spod, &interceptor.Funcs{})
			reconcileUntilRunning(t, r, cl)

			var recorded []string

			for len(recorder.Events) > 0 {
				recorded = append(recorded, <-recorder.Events)
			}

			count := 0

			for _, e := range recorded {
				if strings.Contains(e, reasonIgnoredSelinuxTypeTag) {
					count++
				}
			}

			if tc.want {
				require.Equal(t, 1, count, recorded)
			} else {
				require.Zero(t, count, recorded)
			}
		})
	}
}

// The daemons write the default profile at the same time, so an update of its
// spec which conflicts gets retried. Only the reconciliation which updates the
// DaemonSet updates the spec, so it would keep the spec of the old release.
func TestSyncDefaultProfilesRetriesConflict(t *testing.T) {
	t.Parallel()

	old := bindata.DefaultLogEnricherProfile()
	old.Spec.DefaultAction = seccompprofileapi.ActAllow

	var updates atomic.Int32

	spod := testSPOD()
	spod.Spec.Enricher.EnableLogEnricher = new(true)

	r, cl, _ := newReconcileTest(t, spod, &interceptor.Funcs{
		Update: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption,
		) error {
			if _, ok := obj.(*seccompprofileapi.SeccompProfile); ok && updates.Add(1) == 1 {
				return apierrors.NewConflict(schema.GroupResource{}, obj.GetName(), errTest)
			}

			return c.Update(ctx, obj, opts...)
		},
	}, old)

	require.NoError(t, r.syncDefaultProfiles(t.Context(), spod, true))
	require.Equal(t, int32(2), updates.Load())

	found := &seccompprofileapi.SeccompProfile{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(old), found))
	require.Equal(t, bindata.DefaultLogEnricherProfile().Spec, found.Spec)
}
