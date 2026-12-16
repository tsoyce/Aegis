package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookSignedAndFiltered(t *testing.T) {
	got := make(chan *http.Request, 4)
	bodies := make(chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r
		bodies <- b
	}))
	defer srv.Close()
	w := &Webhooks{Hooks: []Hook{{URL: srv.URL, Secret: "s3cret", Events: map[string]bool{"ban": true}}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	w.Send("audit", map[string]any{"who": "x"}) // не подписан — не уходит
	w.Send("ban", map[string]any{"ip": "203.0.113.5"})
	select {
	case r := <-got:
		b := <-bodies
		if r.Header.Get("X-Aegis-Signature") != "sha256="+Sign("s3cret", b) {
			t.Fatal("подпись не сходится")
		}
		var e Event
		json.Unmarshal(b, &e)
		if e.Type != "ban" || e.Data["ip"] != "203.0.113.5" {
			t.Fatalf("тело: %s", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("вебхук не пришёл")
	}
	select {
	case <-got:
		t.Fatal("ушло событие, на которое не подписан")
	case <-time.After(200 * time.Millisecond):
	}
}
