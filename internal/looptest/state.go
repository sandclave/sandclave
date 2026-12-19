package looptest

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/runtime"
)

// scenarioRows is private to a single test. Session state never sets an expiry.
type scenarioRows struct {
	mu   sync.Mutex
	rows map[string]string
}

func (s *scenarioRows) PutRow(_ context.Context, key, value string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[key] = value
	return nil
}

func (s *scenarioRows) GetRow(_ context.Context, key string) (runtime.Row, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.rows[key]
	return runtime.Row{Key: key, Value: value}, ok, nil
}

func (s *scenarioRows) DeleteRow(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, key)
	return nil
}

func (s *scenarioRows) ListRows(_ context.Context, prefix string) ([]runtime.Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rows []runtime.Row
	for key, value := range s.rows {
		if strings.HasPrefix(key, prefix) {
			rows = append(rows, runtime.Row{Key: key, Value: value})
		}
	}
	return rows, nil
}

func (*scenarioRows) SweepExpired(context.Context) (int, error) { return 0, nil }
