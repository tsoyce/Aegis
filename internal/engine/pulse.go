package engine

// v0.9: кто сообщит, что упал сам страж. Три слоя, от простого к крайнему:
//   - systemd после каждого сбоя зовёт `aegis alert` (ExecStopPost);
//   - поднявшись после сбоя или обрыва питания, агент сообщает об этом сам;
//   - если молчит весь сервер, это замечает второй (internal/bridge).
// Зависший агент перезапускает systemd (WatchdogSec): главный цикл обязан
// подавать знак жизни.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/notify"
)

const (
	pulseStable = 2 * time.Minute // столько проработал — поднялся, а не падает по кругу
	pulseQuiet  = time.Hour       // не чаще: сбой по кругу — одно сообщение
)

type pulse struct {
	Alive   time.Time `json:"alive"`   // последний признак жизни
	Clean   bool      `json:"clean"`   // остановлен штатно
	Alerted time.Time `json:"alerted"` // когда сказали о сбое
	Back    time.Time `json:"back"`    // когда сказали, что поднялся
}

func pulsePath(dir string) string { return filepath.Join(dir, "pulse.json") }

func readPulse(dir string) (pulse, bool) {
	var p pulse
	b, err := os.ReadFile(pulsePath(dir))
	return p, err == nil && json.Unmarshal(b, &p) == nil
}

func writePulse(dir string, p pulse) {
	b, _ := json.Marshal(p)
	tmp := pulsePath(dir) + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, pulsePath(dir))
	}
	if err != nil {
		log.Printf("признак жизни не записан: %v", err)
	}
}

func (e *Engine) pulseStart(ctx context.Context) {
	if e.Cfg.DataDir == "" {
		return
	}
	was, ok := readPulse(e.Cfg.DataDir)
	now := e.Now()
	p := was
	p.Alive, p.Clean = now, false
	writePulse(e.Cfg.DataDir, p)
	if !ok || was.Clean || now.Sub(was.Back) < pulseQuiet {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pulseStable):
		}
		e.pulseBack(was)
	}()
}

// pulseBack — поднялся после сбоя и держится.
func (e *Engine) pulseBack(was pulse) {
	e.Notify.Now(fmt.Sprintf("Aegis снова работает. До этого он остановился не по команде: последний признак жизни %s, запущен %s. "+
		"Баны на это время оставались в силе, если сервер не перезагружался. Причина: journalctl -u aegis.",
		was.Alive.Local().Format("02.01 15:04"), e.Started.Local().Format("02.01 15:04")))
	if !e.Notify.Enabled() {
		return // сказано только в журнал: не глушить сообщение, когда Telegram настроят
	}
	if p, ok := readPulse(e.Cfg.DataDir); ok {
		p.Back = e.Now()
		writePulse(e.Cfg.DataDir, p)
	}
}

func (e *Engine) pulseBeat() {
	if p, ok := readPulse(e.Cfg.DataDir); ok {
		p.Alive = e.Now()
		writePulse(e.Cfg.DataDir, p)
	}
}

func (e *Engine) pulseStop() {
	if p, ok := readPulse(e.Cfg.DataDir); ok {
		p.Alive, p.Clean = e.Now(), true
		writePulse(e.Cfg.DataDir, p)
	}
}

// Alert — `aegis alert`: systemd зовёт его после каждой остановки агента и
// передаёт итог в SERVICE_RESULT. Штатная остановка — молчим.
func Alert(cfg config.Config, result string, now time.Time) error {
	if result == "" || result == "success" {
		return nil
	}
	p, _ := readPulse(cfg.DataDir)
	if now.Sub(p.Alerted) < pulseQuiet {
		return nil
	}
	why := map[string]string{"oom-kill": "не хватило памяти", "watchdog": "завис", "signal": "убит сигналом",
		"core-dump": "аварийно завершился", "exit-code": "завершился с ошибкой", "timeout": "не остановился вовремя"}[result]
	if why == "" {
		why = result
	}
	tg := &notify.Telegram{Token: cfg.Telegram.Token, ChatID: cfg.Telegram.ChatID, API: alertAPI}
	if !tg.Enabled() {
		return fmt.Errorf("агент упал (%s), но Telegram не настроен: сообщить некому", why)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tg.Send(ctx, "⚠ Aegis упал: "+why+". systemd запускает его снова. Если через пару минут не придёт «снова работает», "+
		"зайдите на сервер: systemctl status aegis."); err != nil {
		return err
	}
	p.Alerted = now
	writePulse(cfg.DataDir, p)
	return nil
}

var alertAPI string // подменяется в тестах

// watchdog — знак жизни для systemd (WatchdogSec). Без systemd молчит.
type watchdog struct {
	addr string
	last time.Time
}

func newWatchdog() *watchdog {
	w := &watchdog{}
	if os.Getenv("WATCHDOG_USEC") != "" {
		w.addr = os.Getenv("NOTIFY_SOCKET")
	}
	return w
}

func (w *watchdog) kick(now time.Time) {
	if w.addr == "" || now.Sub(w.last) < 10*time.Second {
		return
	}
	w.last = now
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: w.addr, Net: "unixgram"})
	if err != nil {
		log.Printf("watchdog: %v", err)
		return
	}
	defer c.Close()
	c.Write([]byte("WATCHDOG=1"))
}
