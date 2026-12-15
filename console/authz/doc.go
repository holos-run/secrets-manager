// Package authz decides how the console authorizes a request: the
// authorization mode it runs in, and, in the shadow and kubernetes modes,
// the questions it asks the Kubernetes API as the person.
//
// The mode is the lesser of the console's --authorization-mode flag and the
// authorization-mode annotation of the policy param, the install's mode
// marker, in the order annotations < shadow < kubernetes. The flag is a
// ceiling: a marker that goes down takes effect, one that goes up never
// takes the console past the flag.
//
//   - annotations: the share annotations decide, in the console, which acts
//     as its own ServiceAccount. Nothing here is consulted.
//   - shadow: the share annotations still decide. Beside each decision the
//     console asks the same question with a SelfSubjectAccessReview as the
//     person, and counts the disagreements (Shadow).
//   - kubernetes: the console calls the Kubernetes API as the person, with
//     their ID token, and the API server decides. The console's own checks
//     are skipped.
package authz
