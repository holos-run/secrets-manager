package authz

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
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
		{name: "no modes", authz: &Authorizer{}, mode: ModeAnnotations},
		{name: "shadow", authz: &Authorizer{Modes: StaticModes(ModeShadow)}, mode: ModeShadow},
		{name: "kubernetes", authz: &Authorizer{Modes: StaticModes(ModeKubernetes)}, mode: ModeKubernetes},
		{name: "shadow under a kubernetes marker", authz: &Authorizer{Modes: StaticModesWithMarker(ModeShadow, ModeKubernetes)}, mode: ModeShadow, refused: true},
		// A request that read the shadow mode before the console moved up
		// to kubernetes still writes the annotations.
		{name: "shadow request after the move", authz: &Authorizer{Modes: StaticModes(ModeKubernetes)}, mode: ModeShadow, refused: true},
		{name: "annotations under a shadow marker", authz: &Authorizer{Modes: StaticModesWithMarker(ModeAnnotations, ModeShadow)}, mode: ModeAnnotations},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.authz.GrantWrites(context.Background(), tt.mode)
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

// TestGrantWritesReadsTheMarker asserts that GrantWrites reads the marker
// before it allows a grant change, rather than trusting the read of up to an
// interval ago: the controller sees a move of the marker at once. It sets
// the console's state and gauge from that read, and refuses with
// Unavailable when it cannot read the marker.
func TestGrantWritesReadsTheMarker(t *testing.T) {
	ctx := context.Background()
	m, cs := marker(param("shadow"))
	modes, err := NewModes(ctx, ModeShadow, m)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authorizer{Modes: modes}
	if err := a.GrantWrites(ctx, ModeShadow); err != nil {
		t.Fatalf("GrantWrites under a shadow marker = %v, want nil", err)
	}

	// The marker moves between two polls.
	if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param("kubernetes"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if modes.Changing() {
		t.Fatal("Changing() before any read of the moved marker")
	}
	if err := a.GrantWrites(ctx, ModeShadow); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("GrantWrites after the marker moved = %v, want FailedPrecondition", err)
	}
	if !modes.Changing() || modes.Marker() != ModeKubernetes {
		t.Errorf("Changing() = %v, Marker() = %s after the read, want true and kubernetes", modes.Changing(), modes.Marker())
	}
	if got := testutil.ToFloat64(modeChanging); got != 1 {
		t.Errorf("%s = %v after the read, want 1", ModeChangingMetric, got)
	}

	// The marker comes down again, and cannot be read.
	if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param("shadow"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unreachable")
	})
	err = a.GrantWrites(ctx, ModeShadow)
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("GrantWrites on a failed read = %v, want Unavailable", err)
	}
	if strings.Contains(err.Error(), "unreachable") {
		t.Errorf("GrantWrites = %v, want the read's error kept out of the answer", err)
	}

	// The kubernetes mode writes RoleBindings, and reads nothing.
	if err := a.GrantWrites(ctx, ModeKubernetes); err != nil {
		t.Errorf("GrantWrites(kubernetes) = %v, want nil without a read", err)
	}
}
