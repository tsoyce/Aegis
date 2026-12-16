package notify

// v0.3: вебхуки — те же события, что видит панель, для своих систем
// (TSOY ID, чат, SIEM). Тело — JSON, подпись — HMAC-SHA256 от тела в
// заголовке X-Aegis-Signature: sha256=<hex>. Очередь ограничена: если
// приёмник лежит, события теряются, а агент не тормозит.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

type Hook struct {
	URL    string
	Secret string
	Events map[string]bool // пусто — все события
}

type Webhooks struct {
	Hooks  []Hook
	Client *http.Client
	q      chan msg
}

type msg struct {
	h    Hook
	body []byte
}

// Event — что уходит наружу.
type Event struct {
	Type string         `json:"type"` // ban, ban_net, audit, ssh_login
	At   time.Time      `json:"at"`
	Data map[string]any `json:"data"`
}

func (w *Webhooks) Enabled() bool { return w != nil && len(w.Hooks) > 0 }

// Send ставит событие в очередь каждому подписанному приёмнику.
func (w *Webhooks) Send(typ string, data map[string]any) {
	if !w.Enabled() || w.q == nil {
		return
	}
	body, err := json.Marshal(Event{Type: typ, At: time.Now().UTC(), Data: data})
	if err != nil {
		return
	}
	for _, h := range w.Hooks {
		if len(h.Events) > 0 && !h.Events[typ] {
			continue
		}
		select {
		case w.q <- msg{h, body}:
		default:
			log.Printf("вебхук %s: очередь полна, событие пропущено", typ)
		}
	}
}

// Start запускает отправщика; без приёмников ничего не делает.
func (w *Webhooks) Start(ctx context.Context) {
	if !w.Enabled() {
		return
	}
	if w.Client == nil {
		w.Client = &http.Client{Timeout: 5 * time.Second}
	}
	w.q = make(chan msg, 256)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-w.q:
				if err := w.post(ctx, m); err != nil {
					log.Printf("вебхук: %v", err)
				}
			}
		}
	}()
}

func (w *Webhooks) post(ctx context.Context, m msg) error {
	req, err := http.NewRequestWithContext(ctx, "POST", m.h.URL, bytes.NewReader(m.body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aegis-webhook")
	if m.h.Secret != "" {
		req.Header.Set("X-Aegis-Signature", "sha256="+Sign(m.h.Secret, m.body))
	}
	resp, err := w.Client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s ответил %d", m.h.URL, resp.StatusCode)
	}
	return nil
}

// Sign — подпись тела: приёмник считает так же и сравнивает.
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
