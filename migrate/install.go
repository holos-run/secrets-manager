package migrate

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/controller"
)

// Install is what the migrate command knows of an install: the names its
// policy param holds, which the console, the controller and the admission
// policies share, and its authorization mode.
type Install struct {
	controller.Config
	// ConsoleUser is the user name of the console's ServiceAccount, the only
	// user the admission policies let write the share annotations.
	ConsoleUser string
	// Mode is the authorization mode of the param.
	Mode controller.Mode
}

// ReadInstall reads the install from its policy param.
func ReadInstall(ctx context.Context, r client.Reader, param types.NamespacedName) (*Install, error) {
	var cm corev1.ConfigMap
	if err := r.Get(ctx, param, &cm); err != nil {
		return nil, fmt.Errorf("reading the policy param %s: %w", param, err)
	}
	data := map[string]string{}
	for _, k := range []string{"namespacePrefix", "organizationPrefix", "projectPrefix", "metadataDomain",
		"subjectPrefix", "consoleServiceAccount", "controllerServiceAccount"} {
		v, ok := cm.Data[k]
		if !ok {
			return nil, fmt.Errorf("the policy param %s has no %s", param, k)
		}
		data[k] = v
	}
	in := &Install{
		Config: controller.Config{
			Resolver: &resolver.Resolver{
				NamespacePrefix:    data["namespacePrefix"],
				OrganizationPrefix: data["organizationPrefix"],
				ProjectPrefix:      data["projectPrefix"],
				MetadataDomain:     data["metadataDomain"],
			},
			SubjectPrefix:  data["subjectPrefix"],
			ControllerUser: data["controllerServiceAccount"],
			Param:          param,
		},
		ConsoleUser: data["consoleServiceAccount"],
	}
	if err := in.Resolver.ValidateMetadataDomain(); err != nil {
		return nil, fmt.Errorf("the metadataDomain of the policy param %s: %w", param, err)
	}
	mode, err := in.Config.Mode(ctx, r)
	if err != nil {
		return nil, err
	}
	in.Mode = mode
	return in, nil
}

// ConsoleClient returns a client of cfg that impersonates the console's
// ServiceAccount, the only user the admission policies let write the share
// annotations. The caller needs impersonate on it.
func ConsoleClient(cfg *rest.Config, in *Install) (client.Client, error) {
	cfg = rest.CopyConfig(cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: in.ConsoleUser}
	return client.New(cfg, client.Options{Scheme: controller.NewScheme()})
}
