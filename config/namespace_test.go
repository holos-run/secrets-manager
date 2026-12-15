package config_test

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	namespaceCreate    = "holos-secrets-manager-namespace-create"
	namespaceUnmanaged = "holos-secrets-manager-namespace-unmanaged"
	namespaceUpdate    = "holos-secrets-manager-namespace-update"
)

func TestNamespaceCreate(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("organization creator creates an organization", func(t *testing.T) {
		org := uniqueName("org")
		requireAllowed(t, as(t, alice).Create(ctx, organizationNamespace(org, alice)))
	})

	t.Run("organization denied without create organizations", func(t *testing.T) {
		org := uniqueName("org")
		requireDenied(t, as(t, bob).Create(ctx, organizationNamespace(org, bob)), namespaceCreate, "creating an organization needs create organizations")
	})

	t.Run("unlabelled namespace denied for a person", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("squat")}}
		requireDenied(t, as(t, bob).Create(ctx, ns), namespaceUnmanaged, "needs create unmanagednamespaces")
	})

	t.Run("unlabelled namespace with a project name denied for a person", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "holos-prj-" + uniqueName("squat")}}
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceUnmanaged, "needs create unmanagednamespaces")
	})

	// The check holds for every user but ServiceAccounts and the control
	// plane, whatever their name, so it needs no subject prefix of its own.
	for _, tc := range []struct {
		user    string
		allowed bool
	}{
		{user: automationUser, allowed: true},
		{user: dave},
		{user: robot},
	} {
		t.Run("unlabelled namespace for "+tc.user, func(t *testing.T) {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("automation")}}
			err := as(t, tc.user).Create(ctx, ns)
			if tc.allowed {
				requireAllowed(t, err)
			} else {
				requireDenied(t, err, namespaceUnmanaged, "needs create unmanagednamespaces")
			}
		})
	}

	t.Run("unlabelled namespace allowed with create unmanagednamespaces", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("unmanaged")}}
		requireAllowed(t, admin.Create(ctx, ns))
	})

	t.Run("creator annotation must be the requester", func(t *testing.T) {
		org := uniqueName("org")
		requireDenied(t, as(t, alice).Create(ctx, organizationNamespace(org, bob)), namespaceCreate, "must carry the creator annotation")
	})

	t.Run("creator annotation is required", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.Annotations = nil
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceCreate, "must carry the creator annotation")
	})

	t.Run("organization name must match its label", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.Name = "holos-org-" + uniqueName("other")
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceCreate, "must be named")
	})

	t.Run("organization managed by another domain is an unmanaged namespace", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.Labels[managedByLabel] = "example.com"
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceUnmanaged, "needs create unmanagednamespaces")
	})

	t.Run("organization owner creates a project", func(t *testing.T) {
		f := newFixture(t)
		project := uniqueName("web")
		requireAllowed(t, as(t, alice).Create(ctx, projectNamespace(project, f.org, alice)))
	})

	t.Run("project denied without organization owner", func(t *testing.T) {
		f := newFixture(t)
		project := uniqueName("web")
		requireDenied(t, as(t, bob).Create(ctx, projectNamespace(project, f.org, bob)), namespaceCreate, "create projects.secrets.holos.run in the organization")
	})

	t.Run("project denied for an organization viewer", func(t *testing.T) {
		f := newFixture(t)
		bind(t, f.orgNamespace, bob, "holos-org-viewer")
		project := uniqueName("web")
		requireDenied(t, as(t, bob).Create(ctx, projectNamespace(project, f.org, bob)), namespaceCreate, "create projects.secrets.holos.run in the organization")
	})

	t.Run("project denied without an organization", func(t *testing.T) {
		project := uniqueName("web")
		requireDenied(t, as(t, alice).Create(ctx, projectNamespace(project, "", alice)), namespaceCreate, "create projects.secrets.holos.run in the organization")
	})

	for _, key := range []string{"share-users", "share-roles", "default-share-users", "default-share-roles", "owner-bound", "default-sharing-since"} {
		t.Run(key+" annotation denied at create for a person", func(t *testing.T) {
			ns := organizationNamespace(uniqueName("org"), alice)
			ns.Annotations[domain+"/"+key] = `[{"principal":"bob@example.com","role":"owner"}]`
			requireDenied(t, as(t, alice).Create(ctx, ns), namespaceCreate, "not "+domain+"/"+key)
		})
	}

	t.Run("display name and description allowed at create", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.Annotations[domain+"/display-name"] = "ACME"
		ns.Annotations[domain+"/description"] = "The ACME organization"
		ns.Annotations["example.com/team"] = "platform"
		requireAllowed(t, as(t, alice).Create(ctx, ns))
	})

	t.Run("ownerReference denied at create for a person", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "v1",
			Kind:       "ConfigMap",
			Name:       "example",
			UID:        "00000000-0000-0000-0000-000000000000",
		}}
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceCreate, "ownerReferences or metadata.finalizers")
	})

	t.Run("finalizer denied at create for a person", func(t *testing.T) {
		ns := organizationNamespace(uniqueName("org"), alice)
		ns.Finalizers = []string{"example.com/hold"}
		requireDenied(t, as(t, alice).Create(ctx, ns), namespaceCreate, "ownerReferences or metadata.finalizers")
	})

	t.Run("console creates a project without a creator", func(t *testing.T) {
		ns := projectNamespace(uniqueName("web"), "", "")
		ns.Annotations = nil
		requireAllowed(t, as(t, consoleUser).Create(ctx, ns))
	})
}

func TestNamespaceUpdate(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	// update gets the project Namespace of a new fixture, applies change, and
	// updates it as user.
	update := func(t *testing.T, user string, change func(f fixture, ns *corev1.Namespace)) error {
		t.Helper()
		f := newFixture(t)
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
			t.Fatal(err)
		}
		change(f, ns)
		return as(t, user).Update(ctx, ns)
	}

	t.Run("owner changes the display name", func(t *testing.T) {
		requireAllowed(t, update(t, alice, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/display-name"] = "API"
			ns.Annotations[domain+"/description"] = "The API project"
		}))
	})

	t.Run("owner changes default sharing", func(t *testing.T) {
		requireAllowed(t, update(t, alice, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/default-share-users"] = `[{"principal":"carol@example.com","role":"viewer"}]`
		}))
	})

	t.Run("creator cannot change", func(t *testing.T) {
		requireDenied(t, update(t, alice, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[creatorAnnotation] = bob
		}), namespaceUpdate, "creator annotation of a Namespace cannot be")
	})

	t.Run("creator cannot be removed by the cluster admin", func(t *testing.T) {
		f := newFixture(t)
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
			t.Fatal(err)
		}
		delete(ns.Annotations, creatorAnnotation)
		requireDenied(t, admin.Update(ctx, ns), namespaceUpdate, "creator annotation of a Namespace cannot be")
	})

	t.Run("holos labels cannot change", func(t *testing.T) {
		f := newFixture(t)
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
			t.Fatal(err)
		}
		ns.Labels[organizationLabel] = uniqueName("other")
		requireDenied(t, admin.Update(ctx, ns), namespaceUpdate, "holos labels of a Namespace cannot be")
	})

	t.Run("holos labels cannot be added to another namespace", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("unmanaged")}}
		requireAllowed(t, admin.Create(ctx, ns))
		ns.Labels = map[string]string{managedByLabel: domain, resourceTypeLabel: "project"}
		requireDenied(t, admin.Update(ctx, ns), namespaceUpdate, "holos labels of a Namespace cannot be")
	})

	t.Run("share annotations denied for a person", func(t *testing.T) {
		requireDenied(t, update(t, alice, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/share-users"] = `[{"principal":"bob@example.com","role":"owner"}]`
		}), namespaceUpdate, "share annotations are written only by the console")
	})

	t.Run("share annotations allowed for the console", func(t *testing.T) {
		requireAllowed(t, update(t, consoleUser, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/share-users"] = `[{"principal":"bob@example.com","role":"owner"}]`
		}))
	})

	t.Run("other labels denied for a person", func(t *testing.T) {
		requireDenied(t, update(t, alice, func(_ fixture, ns *corev1.Namespace) {
			ns.Labels["example.com/team"] = "platform"
		}), namespaceUpdate, "a person may change only the display name")
	})

	t.Run("controller markers denied for the console", func(t *testing.T) {
		requireDenied(t, update(t, consoleUser, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/owner-bound"] = "true"
		}), namespaceUpdate, "are controller markers")
	})

	t.Run("metadata domain annotations allowed on another namespace", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("unmanaged")}}
		requireAllowed(t, admin.Create(ctx, ns))
		ns.Annotations = map[string]string{
			domain + "/owner-bound": "true",
			domain + "/share-users": `[{"principal":"bob@example.com","role":"owner"}]`,
		}
		requireAllowed(t, admin.Update(ctx, ns))
	})

	t.Run("controller markers allowed for the controller", func(t *testing.T) {
		requireAllowed(t, update(t, controllerUser, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/owner-bound"] = "true"
		}))
	})

	t.Run("default-sharing-since allowed for the controller", func(t *testing.T) {
		requireAllowed(t, update(t, controllerUser, func(_ fixture, ns *corev1.Namespace) {
			ns.Annotations[domain+"/default-sharing-since"] = "2026-01-01T00:00:00Z"
		}))
	})

	for _, user := range []string{alice, consoleUser} {
		t.Run("default-sharing-since denied for "+user, func(t *testing.T) {
			requireDenied(t, update(t, user, func(_ fixture, ns *corev1.Namespace) {
				ns.Annotations[domain+"/default-sharing-since"] = "2026-01-01T00:00:00Z"
			}), namespaceUpdate, "are controller markers")
		})

		t.Run("default-sharing-since cannot be changed by "+user, func(t *testing.T) {
			f := newFixture(t)
			ns := &corev1.Namespace{}
			if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
				t.Fatal(err)
			}
			ns.Annotations[domain+"/default-sharing-since"] = "2026-01-01T00:00:00Z"
			requireAllowed(t, as(t, controllerUser).Update(ctx, ns))
			for _, change := range []func(){
				func() { ns.Annotations[domain+"/default-sharing-since"] = "2020-01-01T00:00:00Z" },
				func() { delete(ns.Annotations, domain+"/default-sharing-since") },
			} {
				if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
					t.Fatal(err)
				}
				change()
				requireDenied(t, as(t, user).Update(ctx, ns), namespaceUpdate, "are controller markers")
			}
		})
	}
}
