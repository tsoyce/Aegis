package engine

import (
	"sync"

	"github.com/tsoyce/aegis/internal/store"
)

// Feed раздаёт новые события подписчикам живой ленты (SSE).
// Медленный подписчик теряет события, а не тормозит движок.
type Feed struct {
	mu   sync.Mutex
	subs map[chan store.Row]struct{}
}

func NewFeed() *Feed { return &Feed{subs: map[chan store.Row]struct{}{}} }

func (f *Feed) Subscribe() chan store.Row {
	c := make(chan store.Row, 64)
	f.mu.Lock()
	f.subs[c] = struct{}{}
	f.mu.Unlock()
	return c
}

func (f *Feed) Unsubscribe(c chan store.Row) {
	f.mu.Lock()
	delete(f.subs, c)
	f.mu.Unlock()
}

func (f *Feed) Publish(r store.Row) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.subs {
		select {
		case c <- r:
		default:
		}
	}
}
