package engine

// v0.8.3: сверка с настоящим фаерволом. Режим «защита включена» — это
// намерение; работает ли она, знает только nft. Чужой `nft flush ruleset`
// снимал все баны, а страж об этом не узнавал.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/tsoyce/aegis/internal/ban"
)

const (
	guardEvery = time.Minute
	healPause  = 10 * time.Second // не чаще: сломанный nft не дёргать на каждый запрос
	alertPause = time.Hour
)

type shield struct {
	checked  time.Time
	err      string // защита сейчас не работает
	fails    int    // неудачных проверок подряд
	restored int
	why      string
	at       time.Time // последнего восстановления
	healed   time.Time // последней попытки из banIP
	alerted  time.Time
	dropped  int64
	forward  string // v0.8.4: почему баны не действуют на контейнеры
}

// ShieldInfo — состояние таблицы блокировок для панели.
type ShieldInfo struct {
	Checked    time.Time
	Err        string // не пусто — баны сейчас не действуют или это неизвестно
	Restored   int    // сколько раз восстанавливали с запуска
	Why        string
	RestoredAt time.Time
	Dropped    int64  // v0.9: отброшено пакетов с последней пересборки таблицы
	Forward    string // v0.8.4: не пусто — баны не действуют на контейнеры, и почему
}

func (e *Engine) Shield() ShieldInfo {
	// Не fwMu: он занят всё время, пока работает nft, а панель ждать не должна.
	e.mu.Lock()
	defer e.mu.Unlock()
	s := &e.shield
	i := ShieldInfo{Checked: s.checked, Restored: s.restored, Why: s.why, RestoredAt: s.at}
	if e.Enforcing() {
		i.Err, i.Forward, i.Dropped = s.err, s.forward, s.dropped
	}
	return i
}

func (e *Engine) guardLoop(ctx context.Context) {
	t := time.NewTicker(guardEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.CheckFirewall()
		}
	}
}

// fwBans — баны, которые должны стоять в nft. Своих и CDN среди них нет, даже
// если запись осталась с тех пор, когда адрес ещё не был в белом списке.
func (e *Engine) fwBans(now time.Time, least time.Duration) ban.Bans {
	b := ban.Bans{IPs: map[netip.Addr]time.Duration{}, Nets: map[netip.Prefix]time.Duration{}}
	e.mu.Lock()
	for ip, u := range e.banned {
		if ttl := u.Sub(now); ttl > least {
			b.IPs[ip] = ttl
		}
	}
	for p, u := range e.bannedNet {
		if ttl := u.Sub(now); ttl > least {
			b.Nets[p] = ttl
		}
	}
	e.mu.Unlock()
	for ip := range b.IPs {
		if own, _ := e.Allow.Allowed(ip); own {
			delete(b.IPs, ip)
		}
	}
	for p := range b.Nets {
		if e.Banner.NetError(p) != nil {
			delete(b.Nets, p)
		}
	}
	return b
}

// applyFW ставит таблицу с банами. Нужен fwMu.
func (e *Engine) applyFW(now time.Time) error {
	err := e.Banner.FW.Setup(e.Allow.Prefixes(), e.fwBans(now, time.Second))
	// `aegis panic` — отдельный процесс: сначала пишет флаг паузы, потом
	// снимает таблицу. Если он успел между проверкой и нами — снять и нашу.
	if !e.Enforcing() {
		return errors.Join(err, e.Banner.FW.Teardown())
	}
	e.mu.Lock()
	if err != nil {
		e.shield.err = err.Error()
	} else {
		e.shield.err, e.shield.fails, e.shield.checked = "", 0, now
	}
	if f, ok := e.Banner.FW.(interface{ ForwardErr() string }); ok {
		if s := f.ForwardErr(); s != e.shield.forward {
			e.shield.forward = s
			if s != "" {
				log.Printf("баны не действуют на контейнеры: %s", s)
			}
		}
	}
	e.mu.Unlock()
	return err
}

// CheckFirewall сверяет таблицу и восстанавливает её, если сбросили.
func (e *Engine) CheckFirewall() {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	e.checkFW()
}

func (e *Engine) checkFW() {
	if !e.Enforcing() {
		return
	}
	now := e.Now()
	// Бан, который вот-вот истечёт, мог уже уйти из набора: не считаем.
	why, err := e.Banner.FW.Missing(e.fwBans(now, 30*time.Second))
	if !e.Enforcing() {
		return // пауза или наблюдение включены, пока шла проверка
	}
	e.mu.Lock()
	was := e.shield.err
	switch {
	case err != nil:
		e.shield.fails++
		if e.shield.fails > 1 { // один сбой — случайность
			e.shield.err = "не удаётся проверить таблицу: " + err.Error()
		}
	case why == "":
		e.shield.err, e.shield.fails, e.shield.checked = "", 0, now
		if d, ok := e.Banner.FW.(interface{ Dropped() int64 }); ok {
			e.shield.dropped = d.Dropped()
		}
	}
	bad := e.shield.err
	e.mu.Unlock()
	switch {
	case err != nil:
		if was == "" && bad != "" {
			e.alarm(now, true, "⚠ Фаервол: "+bad+". Действуют ли баны, неизвестно.")
		}
		return
	case why == "":
		if was != "" {
			e.alarm(now, true, "Фаервол снова в порядке: баны действуют.")
		}
		return
	}
	n := e.fwBans(now, time.Second).Len()
	if err := e.applyFW(now); err != nil {
		e.alarm(now, was == "", fmt.Sprintf("⚠ Баны не действуют: %s, восстановить не удалось: %v", why, err))
		return
	}
	if !e.Enforcing() {
		return
	}
	e.mu.Lock()
	e.shield.restored++
	e.shield.why, e.shield.at = why, now
	e.mu.Unlock()
	e.alarm(now, was != "", fmt.Sprintf("⚠ Таблицу блокировок сбросили (%s). Aegis восстановил её, банов: %d. "+
		"Если это были не вы, проверьте и остальные правила фаервола: их могли сбросить вместе с ней.", why, n))
}

// alarm — в журнал всегда, человеку не чаще раза в час (force — сразу).
func (e *Engine) alarm(now time.Time, force bool, txt string) {
	if !force && now.Sub(e.shield.alerted) < alertPause {
		log.Print(txt)
		return
	}
	e.shield.alerted = now
	e.Notify.Now(txt)
	e.hook("firewall", map[string]any{"text": txt})
}

// banIP ставит бан и запоминает его. Если nft отказал, таблицу могли
// сбросить только что: сверить, восстановить и попробовать ещё раз.
func (e *Engine) banIP(ip netip.Addr, ttl time.Duration, now time.Time) (bool, error) {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	applied, err := e.Banner.Ban(ip, ttl)
	if err != nil && !errors.Is(err, ban.ErrAllowed) && e.heal() {
		applied, err = e.Banner.Ban(ip, ttl)
	}
	if err != nil {
		return false, err
	}
	e.mu.Lock()
	e.banned[ip] = now.Add(ttl)
	e.mu.Unlock()
	return applied, nil
}

func (e *Engine) banNet(p netip.Prefix, ttl time.Duration, now time.Time) (bool, error) {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	applied, err := e.Banner.BanNet(p, ttl)
	if err != nil && e.Banner.NetError(p) == nil && e.heal() {
		applied, err = e.Banner.BanNet(p, ttl)
	}
	if err != nil {
		return false, err
	}
	e.mu.Lock()
	e.bannedNet[p] = now.Add(ttl)
	e.mu.Unlock()
	return applied, nil
}

func (e *Engine) heal() bool {
	now := e.Now()
	if d := now.Sub(e.shield.healed); d >= 0 && d < healPause {
		return false
	}
	e.shield.healed = now
	e.checkFW()
	return true
}

// spare — адрес CDN набрал на бан по логам сайтов: не банить, но сказать.
func (e *Engine) spare(ip netip.Addr, sc float64) {
	e.mu.Lock()
	_, seen := e.spared[ip]
	e.spared[ip] = e.Now()
	e.mu.Unlock()
	if !seen {
		log.Printf("не забанен %s (счёт %.0f): это сеть CDN, за адресом другие посетители; настройте в nginx настоящий адрес (real_ip)", ip, sc)
	}
}

// Spared — сколько адресов CDN за сутки набрали на бан.
func (e *Engine) Spared() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.spared)
}
