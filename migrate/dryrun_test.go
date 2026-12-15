package migrate

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// metadataOnly is a reader that fails any read of a Secret with its data: a
// read of Secrets must be of PartialObjectMetadata.
type metadataOnly struct {
	client.Reader
	t *testing.T
}

// secretData reports whether a read into obj would return Secret data.
func secretData(obj any) bool {
	switch o := obj.(type) {
	case *corev1.Secret, *corev1.SecretList:
		return true
	case *unstructured.Unstructured:
		return o.GetKind() == "Secret"
	case *unstructured.UnstructuredList:
		return o.GetKind() == "SecretList"
	}
	return false
}

func (r metadataOnly) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if secretData(obj) {
		r.t.Errorf("read the data of Secret %s", key)
		return fmt.Errorf("read the data of Secret %s", key)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r metadataOnly) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if secretData(list) {
		r.t.Error("listed Secrets with their data")
		return fmt.Errorf("listed Secrets with their data")
	}
	return r.Reader.List(ctx, list, opts...)
}

func TestDryRun(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	r := &Reconciler{Converter: Converter{Config: testConfig}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clocktesting.NewFakePassiveClock(now)}

	org := uniqueName("acme")
	orgNS := newNamespace(t, organizationNamespace(org, shares(t,
		[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "bob@example.com", Role: "viewer"}}, nil)))
	prj := newNamespace(t, projectNamespace(uniqueName("api"), org, nil))
	newSecret(t, prj.Name, "db", shares(t, []secrets.AnnotationGrant{
		{Principal: "carol@example.com", Role: "owner"},
		{Principal: "dave@example.com", Role: "viewer", Exp: unix(now.Add(-time.Hour))},
	}, nil))
	reconcile := func() {
		if _, err := r.Reconcile(ctx, request(orgNS.Name)); err != nil {
			t.Fatal(err)
		}
		settled(t, orgNS.Name)
	}
	reconcile()

	// Bob's grant is gone, and erin's is new, since the conversion last ran.
	must(t, as(t, consoleUser).Get(ctx, client.ObjectKeyFromObject(orgNS), orgNS))
	maps.Copy(orgNS.Annotations, shares(t,
		[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "erin@example.com", Role: "editor"}}, nil))
	must(t, as(t, consoleUser).Update(ctx, orgNS))
	setMode(t, controller.ModeAnnotations)

	in, err := ReadInstall(ctx, admin, controller.DefaultParam)
	must(t, err)
	if in.Mode != controller.ModeAnnotations || in.ConsoleUser != consoleUser || in.ControllerUser != controller.DefaultControllerUser {
		t.Fatalf("want the install of the param, got %+v", in)
	}

	before := versionsOf(t, orgNS.Name)
	var out bytes.Buffer
	must(t, DryRun(ctx, metadataOnly{admin, t}, in, now, &out))
	if after := versionsOf(t, orgNS.Name); !maps.Equal(before, after) {
		t.Errorf("want nothing written:\n before %v\n after %v", before, after)
	}

	text := out.String()
	for _, want := range []string{
		"# In the shadow mode the controller writes these objects, and they are in force at once",
		"# Namespace " + orgNS.Name,
		"# unchanged RoleBinding " + orgNS.Name + "/migration-holos-org-owner-",
		"# delete RoleBinding " + orgNS.Name + "/migration-holos-org-viewer-",
		"# create RoleBinding " + orgNS.Name + "/migration-holos-org-editor-",
		"# create Role " + prj.Name + "/" + bindings.SecretRoleName("db", bindings.SecretViewer),
		"# create RoleBinding " + prj.Name + "/migration-" + bindings.SecretRoleName("db", bindings.SecretEditor),
		"name: oidc:erin@example.com",
		"narrowed carol@example.com owner: editor of the Secret",
		"skipped dave@example.com viewer: expired",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("want the output to contain %q:\n%s", want, text)
		}
	}

	// The output is a stream of YAML documents of objects, and comments.
	for _, doc := range strings.Split(text, "\n---\n") {
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			t.Errorf("not a YAML document: %v\n%s", err, doc)
		}
	}
}
