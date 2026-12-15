// Package api holds the Kubernetes API types of the secrets manager, one
// package per group and version.
//
// The directives below write the deepcopy functions beside the types and the
// CustomResourceDefinitions under config/crd/bases. Run them with
// make manifests, or go generate ./api, and commit the result.
//
//go:generate go run sigs.k8s.io/controller-tools/cmd/controller-gen object paths=./...
//go:generate go run sigs.k8s.io/controller-tools/cmd/controller-gen crd paths=./... output:crd:artifacts:config=../config/crd/bases
package api
