package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var testParam = types.NamespacedName{Namespace: "secrets-manager", Name: "secrets-manager-policy"}

const testAnnotation = "holos.run/authorization-mode"

func param(mode string) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testParam.Namespace, Name: testParam.Name}}
	if mode != "" {
		cm.Annotations = map[string]string{testAnnotation: mode}
	}
	return cm
}

func marker(objs ...runtime.Object) (*Marker, *fake.Clientset) {
	cs := fake.NewClientset(objs...)
	return &Marker{Client: cs, Param: testParam, Annotation: testAnnotation}, cs
}

func TestParseMode(t *testing.T) {
	for _, s := range []string{"annotations", "shadow", "kubernetes"} {
		m, err := ParseMode(s)
		if err != nil || string(m) != s {
			t.Errorf("ParseMode(%q) = %q, %v", s, m, err)
		}
	}
	for _, s := range []string{"", "Kubernetes", "rbac"} {
		if _, err := ParseMode(s); err == nil {
			t.Errorf("ParseMode(%q) succeeded", s)
		}
	}
}

func TestLesser(t *testing.T) {
	tests := []struct{ a, b, want Mode }{
		{ModeAnnotations, ModeKubernetes, ModeAnnotations},
		{ModeKubernetes, ModeAnnotations, ModeAnnotations},
		{ModeShadow, ModeKubernetes, ModeShadow},
		{ModeKubernetes, ModeShadow, ModeShadow},
		{ModeKubernetes, ModeKubernetes, ModeKubernetes},
		{ModeShadow, ModeShadow, ModeShadow},
	}
	for _, tt := range tests {
		if got := Lesser(tt.a, tt.b); got != tt.want {
			t.Errorf("Lesser(%s, %s) = %s, want %s", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestMarkerRead(t *testing.T) {
	tests := []struct {
		name string
		objs []runtime.Object
		want Mode
	}{
		{name: "missing param", want: ModeAnnotations},
		{name: "no annotation", objs: []runtime.Object{param("")}, want: ModeAnnotations},
		{name: "unknown mode", objs: []runtime.Object{param("rbac")}, want: ModeAnnotations},
		{name: "annotations", objs: []runtime.Object{param("annotations")}, want: ModeAnnotations},
		{name: "shadow", objs: []runtime.Object{param("shadow")}, want: ModeShadow},
		{name: "kubernetes", objs: []runtime.Object{param("kubernetes")}, want: ModeKubernetes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := marker(tt.objs...)
			got, err := m.Read(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("Read() = %s, want %s", got, tt.want)
			}
		})
	}

	t.Run("error", func(t *testing.T) {
		m, cs := marker(param("kubernetes"))
		cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("unreachable")
		})
		if _, err := m.Read(context.Background()); err == nil {
			t.Fatal("Read() succeeded on an error")
		}
	})
}

func TestNewModes(t *testing.T) {
	tests := []struct {
		name    string
		ceiling Mode
		marker  string
		want    Mode
		wantErr bool
	}{
		{name: "annotations ignores the marker", ceiling: ModeAnnotations, marker: "kubernetes", want: ModeAnnotations},
		{name: "shadow under kubernetes", ceiling: ModeShadow, marker: "kubernetes", want: ModeShadow},
		{name: "shadow over annotations", ceiling: ModeShadow, marker: "annotations", want: ModeAnnotations},
		{name: "shadow without a param", ceiling: ModeShadow, want: ModeAnnotations},
		{name: "kubernetes", ceiling: ModeKubernetes, marker: "kubernetes", want: ModeKubernetes},
		{name: "kubernetes refused over shadow", ceiling: ModeKubernetes, marker: "shadow", wantErr: true},
		{name: "kubernetes refused over annotations", ceiling: ModeKubernetes, marker: "annotations", wantErr: true},
		{name: "kubernetes refused without a param", ceiling: ModeKubernetes, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs []runtime.Object
			if tt.marker != "" {
				objs = append(objs, param(tt.marker))
			}
			m, _ := marker(objs...)
			modes, err := NewModes(context.Background(), tt.ceiling, m)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NewModes succeeded in %s", modes.Mode())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := modes.Mode(); got != tt.want {
				t.Errorf("Mode() = %s, want %s", got, tt.want)
			}
		})
	}

	t.Run("annotations reads nothing", func(t *testing.T) {
		m, cs := marker(param("kubernetes"))
		if _, err := NewModes(context.Background(), ModeAnnotations, m); err != nil {
			t.Fatal(err)
		}
		if n := len(cs.Actions()); n != 0 {
			t.Errorf("NewModes made %d API calls in the annotations mode", n)
		}
	})

	t.Run("read error refused", func(t *testing.T) {
		m, cs := marker(param("shadow"))
		cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("unreachable")
		})
		if _, err := NewModes(context.Background(), ModeShadow, m); err == nil {
			t.Fatal("NewModes succeeded without reading the marker")
		}
	})
}

// TestModesRefresh asserts that a marker going down takes effect, that one
// going up never passes the ceiling, and that a marker that cannot be read
// leaves the mode as it was.
func TestModesRefresh(t *testing.T) {
	ctx := context.Background()
	m, cs := marker(param("kubernetes"))
	modes, err := NewModes(ctx, ModeKubernetes, m)
	if err != nil {
		t.Fatal(err)
	}
	set := func(mode string) {
		t.Helper()
		if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param(mode), metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	steps := []struct {
		marker string
		want   Mode
	}{
		{"shadow", ModeShadow},
		{"annotations", ModeAnnotations},
		{"kubernetes", ModeKubernetes},
		{"bogus", ModeAnnotations},
		{"shadow", ModeShadow},
	}
	for _, s := range steps {
		set(s.marker)
		if err := modes.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if got := modes.Mode(); got != s.want {
			t.Errorf("after marker %s: Mode() = %s, want %s", s.marker, got, s.want)
		}
	}

	if err := cs.CoreV1().ConfigMaps(testParam.Namespace).Delete(ctx, testParam.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := modes.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := modes.Mode(); got != ModeAnnotations {
		t.Errorf("after the param is deleted: Mode() = %s, want annotations", got)
	}

	cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unreachable")
	})
	if err := modes.Refresh(ctx); err == nil {
		t.Error("Refresh succeeded on an error")
	}
	if got := modes.Mode(); got != ModeAnnotations {
		t.Errorf("after a read error: Mode() = %s, want annotations as before", got)
	}

	t.Run("shadow ceiling", func(t *testing.T) {
		m, cs := marker(param("annotations"))
		modes, err := NewModes(ctx, ModeShadow, m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param("kubernetes"), metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := modes.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if got := modes.Mode(); got != ModeShadow {
			t.Errorf("Mode() = %s, want the shadow ceiling", got)
		}
	})
}

func TestStaticModes(t *testing.T) {
	for _, m := range []Mode{ModeAnnotations, ModeShadow, ModeKubernetes} {
		if got := StaticModes(m).Mode(); got != m {
			t.Errorf("StaticModes(%s).Mode() = %s", m, got)
		}
	}
	var nilModes *Modes
	if got := nilModes.Mode(); got != ModeAnnotations {
		t.Errorf("nil Modes: Mode() = %s, want annotations", got)
	}
}

// TestModeMetrics asserts that the mode gauge follows the mode, and that the
// marker's last read time moves on each read that succeeds and on no other.
func TestModeMetrics(t *testing.T) {
	ctx := context.Background()
	wantMode := func(t *testing.T, want Mode) {
		t.Helper()
		for _, m := range []Mode{ModeAnnotations, ModeShadow, ModeKubernetes} {
			v := 0.0
			if m == want {
				v = 1
			}
			if got := testutil.ToFloat64(modeGauge.WithLabelValues(string(m))); got != v {
				t.Errorf("secrets_manager_authorization_mode{mode=%q} = %v, want %v", m, got, v)
			}
		}
	}

	m, cs := marker(param("kubernetes"))
	before := time.Now().Unix()
	modes, err := NewModes(ctx, ModeKubernetes, m)
	if err != nil {
		t.Fatal(err)
	}
	wantMode(t, ModeKubernetes)
	read := testutil.ToFloat64(markerReadTime)
	if read < float64(before) {
		t.Errorf("last read %v, want at least %v", read, before)
	}

	if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param("shadow"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := modes.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	wantMode(t, ModeShadow)

	markerReadTime.Set(0)
	cs.PrependReactor("get", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unreachable")
	})
	if err := modes.Refresh(ctx); err == nil {
		t.Fatal("Refresh succeeded on an error")
	}
	if got := testutil.ToFloat64(markerReadTime); got != 0 {
		t.Errorf("a failed read set the last read time to %v", got)
	}
	wantMode(t, ModeShadow)

	RecordMode(ModeAnnotations)
	wantMode(t, ModeAnnotations)
}

// TestGrantsLost asserts the rule of the flip window: grants written to the
// share annotations are lost while the marker says kubernetes and the
// request runs in a mode that writes them.
func TestGrantsLost(t *testing.T) {
	tests := []struct {
		mode, marker Mode
		want         bool
	}{
		{ModeAnnotations, ModeAnnotations, false},
		{ModeAnnotations, ModeShadow, false},
		{ModeAnnotations, ModeKubernetes, true},
		{ModeShadow, ModeShadow, false},
		{ModeShadow, ModeKubernetes, true},
		{ModeKubernetes, ModeKubernetes, false},
		{ModeKubernetes, ModeShadow, false},
	}
	for _, tt := range tests {
		if got := GrantsLost(tt.mode, tt.marker); got != tt.want {
			t.Errorf("GrantsLost(%s, %s) = %v, want %v", tt.mode, tt.marker, got, tt.want)
		}
	}
}

// TestModesChanging asserts that a console below a kubernetes marker says
// so, in Changing and its gauge, and stops when the marker comes down.
func TestModesChanging(t *testing.T) {
	ctx := context.Background()
	wantChanging := func(t *testing.T, modes *Modes, want bool) {
		t.Helper()
		if got := modes.Changing(); got != want {
			t.Errorf("Changing() = %v, want %v", got, want)
		}
		v := 0.0
		if want {
			v = 1
		}
		if got := testutil.ToFloat64(modeChanging); got != v {
			t.Errorf("%s = %v, want %v", ModeChangingMetric, got, v)
		}
	}

	m, cs := marker(param("kubernetes"))
	modes, err := NewModes(ctx, ModeShadow, m)
	if err != nil {
		t.Fatal(err)
	}
	if got := modes.Marker(); got != ModeKubernetes {
		t.Errorf("Marker() = %s, want kubernetes", got)
	}
	wantChanging(t, modes, true)

	for _, s := range []struct {
		marker string
		want   bool
	}{
		{"shadow", false},
		{"kubernetes", true},
		{"annotations", false},
	} {
		if _, err := cs.CoreV1().ConfigMaps(testParam.Namespace).Update(ctx, param(s.marker), metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := modes.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		wantChanging(t, modes, s.want)
	}

	t.Run("kubernetes ceiling", func(t *testing.T) {
		m, _ := marker(param("kubernetes"))
		modes, err := NewModes(ctx, ModeKubernetes, m)
		if err != nil {
			t.Fatal(err)
		}
		wantChanging(t, modes, false)
	})

	t.Run("static", func(t *testing.T) {
		if StaticModes(ModeShadow).Changing() {
			t.Error("StaticModes(shadow).Changing() = true")
		}
		if !StaticModesWithMarker(ModeShadow, ModeKubernetes).Changing() {
			t.Error("StaticModesWithMarker(shadow, kubernetes).Changing() = false")
		}
		var nilModes *Modes
		if nilModes.Changing() || nilModes.Marker() != ModeAnnotations {
			t.Errorf("nil Modes: Changing() = %v, Marker() = %s", nilModes.Changing(), nilModes.Marker())
		}
	})
}
