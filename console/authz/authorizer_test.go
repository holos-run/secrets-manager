package authz

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
)

// TestGrantWrites asserts that a request that would write grants the
// controller no longer converts is refused with FailedPrecondition, and
// every other passes.
func TestGrantWrites(t *testing.T) {
	tests := []struct {
		name    string
		authz   *Authorizer
		mode    Mode
		refused bool
	}{
		{name: "annotations ceiling", authz: nil, mode: ModeAnnotations},
		{name: "shadow", authz: &Authorizer{Modes: StaticModes(ModeShadow)}, mode: ModeShadow},
		{name: "kubernetes", authz: &Authorizer{Modes: StaticModes(ModeKubernetes)}, mode: ModeKubernetes},
		{name: "shadow under a kubernetes marker", authz: &Authorizer{Modes: StaticModesWithMarker(ModeShadow, ModeKubernetes)}, mode: ModeShadow, refused: true},
		// A request that read the shadow mode before the console moved up
		// to kubernetes still writes the annotations.
		{name: "shadow request after the move", authz: &Authorizer{Modes: StaticModes(ModeKubernetes)}, mode: ModeShadow, refused: true},
		{name: "shadow ceiling over a shadow marker", authz: &Authorizer{Modes: StaticModesWithMarker(ModeAnnotations, ModeShadow)}, mode: ModeAnnotations},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.authz.GrantWrites(tt.mode)
			if !tt.refused {
				if err != nil {
					t.Fatalf("GrantWrites(%s) = %v, want nil", tt.mode, err)
				}
				return
			}
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("GrantWrites(%s) = %v, want FailedPrecondition", tt.mode, err)
			}
			if !strings.Contains(err.Error(), "the authorization mode is changing") {
				t.Errorf("GrantWrites(%s) = %v, want it to say the mode is changing", tt.mode, err)
			}
		})
	}
}
