package config_test

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	secretPolicy       = "holos-secrets-manager-secret"
	secretDeletePolicy = "holos-secrets-manager-secret-delete"
)

func newSecret(namespace string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      uniqueName("example"),
			Labels:    map[string]string{managedByLabel: domain},
		},
		StringData: map[string]string{"API_KEY": "placeholder"},
	}
}

func TestSecret(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("owner creates a secret", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, as(t, alice).Create(ctx, newSecret(f.projectNamespace)))
	})

	t.Run("share annotation denied for a person", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		s.Annotations = map[string]string{domain + "/share-users": `[{"principal":"bob@example.com","role":"viewer"}]`}
		requireDenied(t, as(t, alice).Create(ctx, s), secretPolicy, "share annotations are written only by the console")
	})

	t.Run("share annotation update denied for a person", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		requireAllowed(t, as(t, alice).Create(ctx, s))
		s.Annotations = map[string]string{domain + "/share-roles": `[{"principal":"platform","role":"editor"}]`}
		requireDenied(t, as(t, alice).Update(ctx, s), secretPolicy, "share annotations are written only by the console")
	})

	t.Run("share annotation allowed for the console", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		s.Annotations = map[string]string{domain + "/share-users": `[{"principal":"alice@example.com","role":"owner"}]`}
		requireAllowed(t, as(t, consoleUser).Create(ctx, s))
	})

	t.Run("creator annotation must be the requester", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		s.Annotations = map[string]string{creatorAnnotation: bob}
		requireDenied(t, as(t, alice).Create(ctx, s), secretPolicy, "creator annotation of a Secret must equal")
	})

	t.Run("ownerReference denied for a person", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		s.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "v1",
			Kind:       "ConfigMap",
			Name:       "example",
			UID:        "00000000-0000-0000-0000-000000000000",
		}}
		requireDenied(t, as(t, alice).Create(ctx, s), secretPolicy, "ownerReferences or finalizers")
	})

	t.Run("finalizer denied for a person", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		requireAllowed(t, as(t, alice).Create(ctx, s))
		s.Finalizers = []string{"example.com/hold"}
		requireDenied(t, as(t, alice).Update(ctx, s), secretPolicy, "ownerReferences or finalizers")
	})

	t.Run("service account token denied", func(t *testing.T) {
		f := newFixture(t)
		s := newSecret(f.projectNamespace)
		s.Type = corev1.SecretTypeServiceAccountToken
		s.Annotations = map[string]string{corev1.ServiceAccountNameKey: "default"}
		s.StringData = nil
		requireDenied(t, as(t, alice).Create(ctx, s), secretPolicy, "service-account-token Secrets are not allowed")
	})

	t.Run("service account token allowed outside holos namespaces", func(t *testing.T) {
		s := newSecret("default")
		s.Type = corev1.SecretTypeServiceAccountToken
		s.Annotations = map[string]string{corev1.ServiceAccountNameKey: "default"}
		s.StringData = nil
		requireAllowed(t, admin.Create(ctx, s))
	})
}

func TestSecretDelete(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		opts    []client.DeleteOption
		allowed bool
		message string
	}{
		{name: "background", opts: []client.DeleteOption{client.PropagationPolicy(metav1.DeletePropagationBackground)}, allowed: true},
		{name: "default", allowed: true},
		{name: "dry run", opts: []client.DeleteOption{client.DryRunAll}, message: "cannot be deleted as a dry run"},
		{name: "foreground", opts: []client.DeleteOption{client.PropagationPolicy(metav1.DeletePropagationForeground)}, message: "Background propagation policy"},
		{name: "orphan", opts: []client.DeleteOption{client.PropagationPolicy(metav1.DeletePropagationOrphan)}, message: "Background propagation policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			s := newSecret(f.projectNamespace)
			requireAllowed(t, as(t, alice).Create(ctx, s))
			err := as(t, alice).Delete(ctx, s, tc.opts...)
			if tc.allowed {
				requireAllowed(t, err)
			} else {
				requireDenied(t, err, secretDeletePolicy, tc.message)
			}
		})
	}
}
