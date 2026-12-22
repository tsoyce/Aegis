// Package notify — оповещения в Telegram. Без токена молчит: никаких
// данных наружу по умолчанию.
package notify

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Telegram struct {
	Token  string
	ChatID string
	Every  time.Duration // как часто слать сводку банов
	API    string        // подменяется в тестах

	mu     sync.Mutex
	digest []string
	client *http.Client
}

func (t *Telegram) Enabled() bool { return t != nil && t.Token != "" && t.ChatID != "" }

// Now — срочное оповещение (вход root с нового адреса).
func (t *Telegram) Now(text string) {
	if !t.Enabled() {
		log.Printf("оповещение: %s", text)
		return
	}
	go func() {
		if err := t.send(context.Background(), text); err != nil {
			log.Printf("telegram: %v", err)
		}
	}()
}

// Digest — строка в сводку (баны), уходит раз в Every.
func (t *Telegram) Digest(line string) {
	if !t.Enabled() {
		return
	}
	t.mu.Lock()
	if len(t.digest) < 200 {
		t.digest = append(t.digest, line)
	}
	t.mu.Unlock()
}

// Run отправляет сводки до отмены ctx.
func (t *Telegram) Run(ctx context.Context) {
	if !t.Enabled() {
		return
	}
	if t.Every <= 0 {
		t.Every = 15 * time.Minute
	}
	tk := time.NewTicker(t.Every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		t.mu.Lock()
		d := t.digest
		t.digest = nil
		t.mu.Unlock()
		if len(d) == 0 {
			continue
		}
		head := fmt.Sprintf("Aegis: %d новых решений за %s", len(d), t.Every)
		if len(d) > 20 {
			d = append(d[:20], fmt.Sprintf("… и ещё %d", len(d)-20))
		}
		if err := t.send(ctx, head+"\n"+strings.Join(d, "\n")); err != nil {
			log.Printf("telegram: %v", err)
		}
	}
}

// Send — отправить и дождаться ответа (для `aegis alert`: процесс живёт
// ровно одно сообщение).
func (t *Telegram) Send(ctx context.Context, text string) error { return t.send(ctx, text) }

func (t *Telegram) send(ctx context.Context, text string) error {
	api := t.API
	if api == "" {
		api = "https://api.telegram.org"
	}
	if t.client == nil {
		t.client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"chat_id": {t.ChatID}, "text": {text}, "disable_web_page_preview": {"true"}}
	req, _ := http.NewRequestWithContext(ctx, "POST", api+"/bot"+t.Token+"/sendMessage", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("ответ %d", resp.StatusCode)
	}
	return nil
}
