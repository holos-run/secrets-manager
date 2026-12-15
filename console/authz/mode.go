package authz

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// Mode is an authorization mode. Its values are those of the
// authorization-mode annotation of the policy param, as controller.Mode
// reads them.
type Mode string

// The authorization modes, in increasing order.
const (
	ModeAnnotations Mode = "annotations"
	ModeShadow      Mode = "shadow"
	ModeKubernetes  Mode = "kubernetes"
)

// rank orders the modes; an unknown mode ranks lowest, with annotations.
func (m Mode) rank() int {
	switch m {
	case ModeShadow:
		return 1
	case ModeKubernetes:
		return 2
	default:
		return 0
	}
}

// ParseMode parses the value of the --authorization-mode flag.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case ModeAnnotations, ModeShadow, ModeKubernetes:
		return m, nil
	default:
		return "", fmt.Errorf("unknown authorization mode %q: want annotations, shadow or kubernetes", s)
	}
}

// Lesser returns the lesser of two modes.
func Lesser(a, b Mode) Mode {
	if b.rank() < a.rank() {
		return b
	}
	return a
}

// Marker reads the install's mode marker, the authorization-mode annotation
// of the policy param, with the console's own ServiceAccount, which may get
// that ConfigMap by name (config/deploy/console/base).
type Marker struct {
	Client kubernetes.Interface
	// Param is the policy param ConfigMap.
	Param types.NamespacedName
	// Annotation is the key of the mode annotation, in the metadata domain.
	Annotation string
}

// Read returns the mode of the marker. A missing param, or a mode it does not
// know, is the annotations mode, as the controller reads it.
func (m *Marker) Read(ctx context.Context) (Mode, error) {
	cm, err := m.Client.CoreV1().ConfigMaps(m.Param.Namespace).Get(ctx, m.Param.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return ModeAnnotations, nil
		}
		return "", fmt.Errorf("reading the authorization mode of %s: %w", m.Param, err)
	}
	mode, err := ParseMode(cm.Annotations[m.Annotation])
	if err != nil {
		return ModeAnnotations, nil
	}
	return mode, nil
}

var (
	modeGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "secrets_manager_authorization_mode",
		Help: "The console's current authorization mode: 1 for the mode it runs in, 0 for the others.",
	}, []string{"mode"})

	markerReadTime = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "secrets_manager_authorization_mode_last_read_timestamp_seconds",
		Help: "Unix time the console last read the authorization mode marker. Not set in the annotations mode, which reads no marker.",
	})
)

// RecordMode sets secrets_manager_authorization_mode to 1 for mode and 0
// for the other modes. Modes records each mode it takes; the console records
// the annotations mode, in which it has no Modes, itself.
func RecordMode(mode Mode) {
	for _, m := range []Mode{ModeAnnotations, ModeShadow, ModeKubernetes} {
		v := 0.0
		if m == mode {
			v = 1
		}
		modeGauge.WithLabelValues(string(m)).Set(v)
	}
}

// Modes is the console's authorization mode: the lesser of its ceiling, the
// --authorization-mode flag, and the marker. A nil *Modes is the annotations
// mode.
type Modes struct {
	ceiling Mode
	marker  *Marker
	current atomic.Value // Mode
}

// NewModes reads the marker and returns the console's mode. With the
// annotations ceiling it reads nothing: the console runs as it always has.
// It refuses the kubernetes ceiling unless the marker says kubernetes, so a
// console is never deployed in the kubernetes mode ahead of its install, and
// refuses any ceiling above annotations if the marker cannot be read.
func NewModes(ctx context.Context, ceiling Mode, marker *Marker) (*Modes, error) {
	m := &Modes{ceiling: ceiling, marker: marker}
	if ceiling == ModeAnnotations {
		m.set(ModeAnnotations)
		return m, nil
	}
	got, err := marker.Read(ctx)
	if err != nil {
		return nil, err
	}
	markerReadTime.SetToCurrentTime()
	if ceiling == ModeKubernetes && got != ModeKubernetes {
		return nil, fmt.Errorf("--authorization-mode=kubernetes needs the authorization mode of %s to be kubernetes, not %s", marker.Param, got)
	}
	m.set(Lesser(ceiling, got))
	return m, nil
}

// set sets the current mode and records it.
func (m *Modes) set(mode Mode) {
	m.current.Store(mode)
	RecordMode(mode)
}

// StaticModes returns a Modes fixed at mode, which reads no marker. The tests
// of the handlers use it.
func StaticModes(mode Mode) *Modes {
	m := &Modes{ceiling: mode}
	m.current.Store(mode)
	return m
}

// Mode returns the current mode.
func (m *Modes) Mode() Mode {
	if m == nil {
		return ModeAnnotations
	}
	mode, _ := m.current.Load().(Mode)
	if mode == "" {
		return ModeAnnotations
	}
	return mode
}

// Refresh reads the marker again and sets the mode to the lesser of the
// ceiling and the marker. If the marker cannot be read the mode stays as it
// was, and Refresh returns the error.
func (m *Modes) Refresh(ctx context.Context) error {
	if m.marker == nil || m.ceiling == ModeAnnotations {
		return nil
	}
	got, err := m.marker.Read(ctx)
	if err != nil {
		return err
	}
	markerReadTime.SetToCurrentTime()
	next := Lesser(m.ceiling, got)
	if prev := m.Mode(); prev != next {
		m.set(next)
		slog.InfoContext(ctx, "authorization mode changed",
			slog.String("from", string(prev)),
			slog.String("to", string(next)),
			slog.String("ceiling", string(m.ceiling)),
			slog.String("marker", string(got)),
		)
	}
	return nil
}

// Run refreshes the mode every interval until ctx is done. A marker that goes
// down takes effect within an interval. A failed read is logged, and the mode
// stays as it was until a read succeeds.
func (m *Modes) Run(ctx context.Context, interval time.Duration) {
	if m.marker == nil || m.ceiling == ModeAnnotations {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			readCtx, cancel := context.WithTimeout(ctx, interval)
			if err := m.Refresh(readCtx); err != nil {
				slog.WarnContext(ctx, "reading the authorization mode marker failed; keeping the current mode",
					slog.String("mode", string(m.Mode())),
					slog.Any("error", err),
				)
			}
			cancel()
		}
	}
}
