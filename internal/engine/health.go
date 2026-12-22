package engine

// v0.3: здоровье самого стража — живы ли датчики, не забита ли очередь,
// сколько он ест. Страж, который тихо ослеп, хуже, чем никакой.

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

// lineStats — v0.8.3: сколько строк логов сайтов не разобрано за последний
// час. Не разобранная строка — посетитель, которого страж не видит.
type lineStats struct {
	mu   sync.Mutex
	min  [60]struct{ m, ok, bad int64 }
	site string
	line string
	at   time.Time
}

func (l *lineStats) add(now time.Time, ok, bad int64) {
	m := now.Unix() / 60
	b := &l.min[m%60]
	if b.m != m {
		b.m, b.ok, b.bad = m, 0, 0
	}
	b.ok += ok
	b.bad += bad
}

// BadLine — датчик не понял строку лога сайта.
func (e *Engine) BadLine(site, line string) {
	if r := []rune(line); len(r) > 120 {
		line = string(r[:120]) + "…"
	}
	now := time.Now()
	e.lines.mu.Lock()
	defer e.lines.mu.Unlock()
	e.lines.add(now, 0, 1)
	e.lines.site, e.lines.line, e.lines.at = site, line, now
}

// LinesInfo — разбор логов сайтов за час и пример последней неудачи.
type LinesInfo struct {
	OK, Bad    int64
	Site, Line string
	At         time.Time
}

// Alarm — не случайный мусор: не меньше 20 строк и 1% за час.
func (i LinesInfo) Alarm() bool { return i.Bad >= 20 && i.Bad*100 >= i.OK+i.Bad }

func (e *Engine) Lines() LinesInfo {
	m := time.Now().Unix() / 60
	e.lines.mu.Lock()
	defer e.lines.mu.Unlock()
	i := LinesInfo{Site: e.lines.site, Line: e.lines.line, At: e.lines.at}
	for _, b := range e.lines.min {
		if m-b.m < 60 {
			i.OK += b.ok
			i.Bad += b.bad
		}
	}
	return i
}
