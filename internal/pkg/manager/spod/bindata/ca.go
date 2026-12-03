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

package bindata

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	certmanagerv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	certmanagermetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/go-logr/logr"
	configv1 "github.com/openshift/api/config/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
)

type CAInjectType uint

const (
	// CAInjectTypeCertManager can be used to rely on Cert Manager for CA
	// injection.
	CAInjectTypeCertManager CAInjectType = 0

	// CAInjectTypeOpenShift can be used in OpenShift environments.
	CAInjectTypeOpenShift CAInjectType = 1
)

// caInjectTypeKey is the context key of the detected certificate provider,
// see WithCAInjectType.
type caInjectTypeKey struct{}

// WithCAInjectType returns a context which provides the certificate provider
// to GetCAInjectType, so that it is detected only once on startup.
func WithCAInjectType(ctx context.Context, t CAInjectType) context.Context {
	return context.WithValue(ctx, caInjectTypeKey{}, t)
}

// GetCAInjectType detects the certificate provider of the cluster, unless
// the context provides it, see WithCAInjectType. It reads a single cluster
// operator, so an uncached reader is sufficient and avoids an informer for
// the kind.
func GetCAInjectType(
	ctx context.Context, log logr.Logger, c client.Reader,
) (res CAInjectType, err error) {
	if t, ok := ctx.Value(caInjectTypeKey{}).(CAInjectType); ok {
		return t, nil
	}

	err = c.Get(ctx,
		types.NamespacedName{Name: "openshift-apiserver"},
		&configv1.ClusterOperator{},
	)
	if err == nil {
		log.V(config.VerboseLevel).Info("Using OpenShift as certificate provider")

		return CAInjectTypeOpenShift, nil
	}

	if IsNotFound(err) {
		log.V(config.VerboseLevel).Info("Using cert-manager as certificate provider")

		return CAInjectTypeCertManager, nil
	}

	return res, fmt.Errorf("unable to determine certificate provider: %w", err)
}

// IsNotFound returns true if the error indicates that the resource is not registered.
func IsNotFound(err error) bool {
	if runtime.IsNotRegisteredError(err) ||
		meta.IsNoMatchError(err) ||
		apierrors.IsNotFound(err) {
		return true
	}

	// Introduced in controller-runtime v0.15.0, which makes a simple
	// `apierrors.IsNotFound(err)` not work any more.
	if groupErr, ok := errors.AsType[*discovery.ErrGroupDiscoveryFailed](err); ok {
		for _, err := range groupErr.Groups {
			if apierrors.IsNotFound(err) {
				return true
			}
		}
	}

	return false
}

const (
	issuerName = "selfsigned-issuer"
)

type CertManagerResources struct {
	issuer      *certmanagerv1.Issuer
	metricsCert *certmanagerv1.Certificate
	webhookCert *certmanagerv1.Certificate
}

func GetCertManagerResources(namespace string) *CertManagerResources {
	i := issuer.DeepCopy()
	i.Namespace = namespace

	mc := metricsCert.DeepCopy()
	mc.Namespace = namespace
	// Update DNS names to use the correct namespace
	mc.Spec.DNSNames = []string{
		"metrics." + namespace,
		"metrics." + namespace + ".svc",
		"metrics." + namespace + ".svc.cluster.local",
	}

	wc := webhookCert.DeepCopy()
	wc.Namespace = namespace
	// Update DNS names to use the correct namespace
	wc.Spec.DNSNames = []string{
		"webhook-service." + namespace + ".svc",
		"webhook-service." + namespace + ".svc.cluster.local",
	}

	return &CertManagerResources{
		issuer:      i,
		metricsCert: mc,
		webhookCert: wc,
	}
}

// IsCertManagerResourceName returns true if the name is the one of a
// cert-manager resource of the operator.
func IsCertManagerResourceName(name string) bool {
	return name == issuer.Name || name == metricsCert.Name || name == webhookCert.Name
}

// Missing returns true if any of the cert-manager resources does not exist,
// for example because it got deleted.
func (c *CertManagerResources) Missing(ctx context.Context, cl client.Reader) (bool, error) {
	for k, o := range c.objects() {
		existing, ok := o.DeepCopyObject().(client.Object)
		if !ok {
			return false, fmt.Errorf("copying %s", k)
		}

		if err := cl.Get(ctx, client.ObjectKeyFromObject(o), existing); err != nil {
			if apierrors.IsNotFound(err) {
				return true, nil
			}

			return false, fmt.Errorf("getting %s: %w", k, err)
		}
	}

	return false, nil
}

func (c *CertManagerResources) Create(ctx context.Context, cl client.Client) error {
	for k, o := range c.objects() {
		if err := cl.Create(ctx, o); err != nil {
			if apierrors.IsAlreadyExists(err) {
				continue
			}

			return fmt.Errorf("creating %s: %w", k, err)
		}
	}

	return nil
}

// Update patches the cert-manager resources and creates the ones which are
// missing, for example because they got deleted.
func (c *CertManagerResources) Update(ctx context.Context, cl client.Client) error {
	for k, o := range c.objects() {
		err := cl.Patch(ctx, o, client.Merge)
		if apierrors.IsNotFound(err) {
			err = cl.Create(ctx, o)
		}

		if err != nil {
			return fmt.Errorf("updating %s: %w", k, err)
		}
	}

	return nil
}

// WithoutWebhookCert returns the cert-manager resources without the
// certificate of the webhook, which a static webhook configuration deploys
// together with the webhook, see SPODWebhookConfig.StaticConfig. The issuer
// stays, because the metrics certificate uses it.
func (c *CertManagerResources) WithoutWebhookCert() *CertManagerResources {
	return &CertManagerResources{issuer: c.issuer, metricsCert: c.metricsCert}
}

// objects returns the cert-manager resources by name, the issuer of the
// certificates first.
func (c *CertManagerResources) objects() iter.Seq2[string, client.Object] {
	objects := []namedObject{
		{"issuer", c.issuer},
		{"metrics cert", c.metricsCert},
	}

	if c.webhookCert != nil {
		objects = append(objects, namedObject{"webhook cert", c.webhookCert})
	}

	return namedObjects(objects)
}

var issuer = certmanagerv1.Issuer{
	ObjectMeta: metav1.ObjectMeta{
		Name: issuerName,
		Labels: map[string]string{
			labelApp: config.OperatorName,
		},
	},
	Spec: certmanagerv1.IssuerSpec{
		IssuerConfig: certmanagerv1.IssuerConfig{
			SelfSigned: &certmanagerv1.SelfSignedIssuer{},
		},
	},
}

var metricsCert = certmanagerv1.Certificate{
	ObjectMeta: metav1.ObjectMeta{
		Name: "metrics-cert",
		Labels: map[string]string{
			labelApp: config.OperatorName,
		},
	},
	Spec: certmanagerv1.CertificateSpec{
		IssuerRef: certmanagermetav1.IssuerReference{
			Name: issuerName,
			Kind: "Issuer",
		},
		SecretName:  metricsServerCert,
		Duration:    &metav1.Duration{Duration: 365 * 24 * time.Hour},
		RenewBefore: &metav1.Duration{Duration: 30 * 24 * time.Hour},
		DNSNames: []string{
			"metrics.security-profiles-operator",
			"metrics.security-profiles-operator.svc",
			"metrics.security-profiles-operator.svc.cluster.local",
		},
		Subject: &certmanagerv1.X509Subject{
			Organizations: []string{config.OperatorName},
		},
	},
}

var webhookCert = certmanagerv1.Certificate{
	ObjectMeta: metav1.ObjectMeta{
		Name: "webhook-cert",
		Labels: map[string]string{
			labelApp: config.OperatorName,
		},
	},
	Spec: certmanagerv1.CertificateSpec{
		IssuerRef: certmanagermetav1.IssuerReference{
			Name: issuerName,
			Kind: "Issuer",
		},
		SecretName:  webhookServerCert,
		Duration:    &metav1.Duration{Duration: 365 * 24 * time.Hour},
		RenewBefore: &metav1.Duration{Duration: 30 * 24 * time.Hour},
		DNSNames: []string{
			"webhook-service.security-profiles-operator.svc",
			"webhook-service.security-profiles-operator.svc.cluster.local",
		},
	},
}
