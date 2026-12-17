package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/holos-run/secrets-manager/console/resolver"
)

// ConsoleSecretsRole is the ClusterRole of the console's rights on the
// Secrets of a project, config/deploy/console/annotations. It is also the
// name of the RoleBinding of it ConsoleSecretsReconciler keeps in each
// project Namespace. The controller fence, config/policy, names it too.
const ConsoleSecretsRole = "secrets-manager-console-secrets"

// SourceConsole is the source annotation value of the console's
// RoleBinding of ConsoleSecretsRole.
const SourceConsole = "console"

// serviceAccountUserPrefix starts the user name of every ServiceAccount.
const serviceAccountUserPrefix = "system:serviceaccount:"

// ConsoleSecretsReconciler keeps, in each project Namespace, the RoleBinding
// of ConsoleSecretsRole to the console's ServiceAccount, Config.ConsoleUser.
// It is the console's only right on Secrets, so the console reaches the
// Secrets of every project, whoever made it, and of no other Namespace.
//
// Unlike the other reconcilers it writes in every authorization mode: the
// binding grants the console, never a person. In the kubernetes mode the
// console's overlay leaves ConsoleSecretsRole out, so the binding grants
// nothing there, and a rollback has the console's rights back in every
// project as soon as the shadow overlay brings the ClusterRole back.
//
// It writes the binding again if a person deletes it, and replaces a
// RoleBinding of its name that binds anything else.
type ConsoleSecretsReconciler struct {
	Config
	Client client.Client
	// APIReader reads a RoleBinding of the name to write that is already
	// there, to check it is the one to write.
	APIReader client.Reader
	Recorder  events.EventRecorder
}

// Reconcile keeps the console's RoleBinding in the Namespace named by req.
func (r *ConsoleSecretsReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var ns corev1.Namespace
	if err := r.Client.Get(ctx, req.NamespacedName, &ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ns.DeletionTimestamp.IsZero() || r.ResourceType(&ns) != resolver.ResourceTypeProject {
		return ctrl.Result{}, nil
	}

	subject, err := consoleSubject(r.ConsoleUser)
	if err != nil {
		// A flag set wrong: no reconcile mends it, so do not requeue.
		log.FromContext(ctx).Error(err, "not binding the console")
		return ctrl.Result{}, nil
	}

	var current rbacv1.RoleBinding
	err = r.Client.Get(ctx, client.ObjectKey{Namespace: ns.Name, Name: ConsoleSecretsRole}, &current)
	if err == nil && r.isConsoleBinding(&current, subject) {
		return ctrl.Result{}, nil
	}
	if client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns.Name,
			Name:      ConsoleSecretsRole,
			Annotations: map[string]string{
				r.GrantedByAnnotation(): r.ControllerUser,
				r.SourceAnnotation():    SourceConsole,
			},
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: ConsoleSecretsRole},
		Subjects: []rbacv1.Subject{subject},
	}
	if err := createBinding(ctx, r.Client, r.APIReader, rb, r.ExpiresAnnotation(), nil); err != nil {
		return ctrl.Result{}, fmt.Errorf("binding %s to the console in %s: %w", ConsoleSecretsRole, ns.Name, err)
	}
	log.FromContext(ctx).Info("bound the console", "namespace", ns.Name, "serviceaccount", subject.Namespace+"/"+subject.Name)
	r.Recorder.Eventf(&ns, nil, corev1.EventTypeNormal, "BoundConsole", "Bind",
		"bound %s to the console's ServiceAccount %s/%s", ConsoleSecretsRole, subject.Namespace, subject.Name)
	return ctrl.Result{}, nil
}

// isConsoleBinding reports whether rb binds ConsoleSecretsRole to subject
// alone.
func (r *ConsoleSecretsReconciler) isConsoleBinding(rb *rbacv1.RoleBinding, subject rbacv1.Subject) bool {
	return rb.DeletionTimestamp.IsZero() &&
		rb.RoleRef == rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: ConsoleSecretsRole} &&
		len(rb.Subjects) == 1 && rb.Subjects[0] == subject
}

// consoleSubject returns the ServiceAccount of a user name, as a subject.
func consoleSubject(user string) (rbacv1.Subject, error) {
	sa, ok := strings.CutPrefix(user, serviceAccountUserPrefix)
	ns, name, _ := strings.Cut(sa, ":")
	if !ok || ns == "" || name == "" || strings.Contains(name, ":") {
		return rbacv1.Subject{}, fmt.Errorf("the console user %q is not the user name of a ServiceAccount", user)
	}
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}, nil
}
