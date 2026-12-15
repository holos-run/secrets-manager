package config_test

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const paramPolicy = "holos-secrets-manager-param"

func TestParamGuard(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	// erin may write every ConfigMap in the install Namespace, as an
	// operator of the secrets manager might, but is not the installer.
	const erin = "oidc:erin@example.com"
	editor := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: "configmap-editor"},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""},
			Resources: []string{"configmaps"},
			Verbs:     []string{"get", "create", "update", "patch", "delete"},
		}},
	}
	requireAllowed(t, admin.Create(ctx, editor))
	requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: "configmap-editor"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: editor.Name},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: erin}},
	}))

	get := func(t *testing.T) *corev1.ConfigMap {
		t.Helper()
		cm := &corev1.ConfigMap{}
		if err := admin.Get(ctx, objectKey(installNamespace, paramName), cm); err != nil {
			t.Fatal(err)
		}
		cm.Data["consoleServiceAccount"] = "oidc:erin@example.com"
		return cm
	}
	const message = "written only by cluster administrators"

	t.Run("update denied without policyparams", func(t *testing.T) {
		requireDenied(t, as(t, erin).Update(ctx, get(t), client.DryRunAll), paramPolicy, message)
	})

	t.Run("delete denied without policyparams", func(t *testing.T) {
		requireDenied(t, as(t, erin).Delete(ctx, get(t), client.DryRunAll), paramPolicy, message)
	})

	t.Run("create denied without policyparams", func(t *testing.T) {
		// The param exists, so the create can only fail; the policy refuses
		// it before the API server finds the name taken.
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: paramName},
			Data:       get(t).Data,
		}
		requireDenied(t, as(t, erin).Create(ctx, cm, client.DryRunAll), paramPolicy, message)
	})

	t.Run("other configmaps allowed", func(t *testing.T) {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: uniqueName("other")}}
		requireAllowed(t, as(t, erin).Create(ctx, cm, client.DryRunAll))
	})

	t.Run("cluster admin allowed", func(t *testing.T) {
		requireAllowed(t, admin.Update(ctx, get(t), client.DryRunAll))
	})

	t.Run("installer allowed", func(t *testing.T) {
		const frank = "oidc:frank@example.com"
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: "installer"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: editor.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: frank}},
		}))
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: installNamespace, Name: "param-writer"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-policy-param-writer"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: frank}},
		}))
		poll(t, func() bool { return as(t, frank).Update(ctx, get(t), client.DryRunAll) == nil })
		requireAllowed(t, as(t, frank).Delete(ctx, get(t), client.DryRunAll))
	})
}
