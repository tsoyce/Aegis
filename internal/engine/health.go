package engine

// v0.3: здоровье самого сторожа — живы ли датчики, не забита ли очередь,
// сколько он ест. Сторож, который тихо ослеп, хуже, чем никакой.

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

type sensorState struct {
	last     atomic.Int64 // unix-мс последнего события
	restarts atomic.Int64
	mu       sync.Mutex
	err      string
	errAt    time.Time
}

type sensors struct {
	ssh, web, app sensorState
}

func (s *sensors) of(src event.Source) *sensorState {
	switch src {
	case event.SourceSSH:
		return &s.ssh
	case event.SourceWeb:
		return &s.web
	default:
		return &s.app
	}
}

// SensorFailed — датчик упал и будет перезапущен (зовёт main).
func (e *Engine) SensorFailed(src event.Source, err error) {
	st := e.sens.of(src)
	st.restarts.Add(1)
	st.mu.Lock()
	if err != nil {
		st.err = err.Error()
	}
	st.errAt = time.Now()
	st.mu.Unlock()
}

// SensorInfo — для экрана «Здоровье».
type SensorInfo struct {
	Last     time.Time
	Restarts int64
	Err      string
	ErrAt    time.Time
}

func (e *Engine) Sensor(src event.Source) SensorInfo {
	st := e.sens.of(src)
	i := SensorInfo{Restarts: st.restarts.Load()}
	if v := st.last.Load(); v > 0 {
		i.Last = time.UnixMilli(v)
	}
	st.mu.Lock()
	i.Err, i.ErrAt = st.err, st.errAt
	st.mu.Unlock()
	return i
}

// Queue — сколько событий ждёт разбора и сколько влезает.
func (e *Engine) Queue() (n, capacity int) { return len(e.In), cap(e.In) }
