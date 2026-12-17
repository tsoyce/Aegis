package engine

// v0.3: недельный отчёт — что было на сервере за семь дней, одним
// сообщением в Telegram (и вебхуком «weekly»). По понедельникам в 09:00 по
// времени сервера; посмотреть в любой момент — aegis weekly.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (e *Engine) Weekly(now time.Time) string {
	week := now.Add(-7 * 24 * time.Hour)
	var b strings.Builder
	fmt.Fprintf(&b, "Aegis: неделя %s — %s\n", week.Local().Format("02.01"), now.Local().Format("02.01"))
	mode := "защита отключена (только наблюдение)"
	if e.Enforcing() {
		mode = "защита включена"
	} else if e.Paused() {
		mode = "пауза после panic"
	}
	fmt.Fprintf(&b, "Режим: %s\n\n", mode)

	fails, ips := e.Store.Count("ssh", "ssh_fail", week)
	inv, _ := e.Store.Count("ssh", "ssh_invalid_user", week)
	fmt.Fprintf(&b, "SSH: %s неудачных входов с %s адресов, %s попыток под несуществующими именами.\n", n(fails), n(ips), n(inv))
	if top, _ := e.Store.Top("ip", "source='ssh' AND kind IN ('ssh_fail','ssh_invalid_user')", week, 3); len(top) > 0 {
		var t []string
		for _, x := range top {
			t = append(t, x[0]+" ("+x[1]+")")
		}
		fmt.Fprintf(&b, "Чаще всех: %s.\n", strings.Join(t, ", "))
	}
	if logins, _ := e.Store.NewLogins(week); len(logins) > 0 {
		var t []string
		for _, l := range logins {
			t = append(t, l[0]+"@"+l[1])
		}
		if len(t) > 8 {
			t = append(t[:8], fmt.Sprintf("и ещё %d", len(logins)-8))
		}
		fmt.Fprintf(&b, "Входы с новых адресов: %s.\n", strings.Join(t, ", "))
	}

	bs := e.Store.BanStats(week)
	switch {
	case bs.All == 0:
		b.WriteString("\nБанов не было.\n")
	case bs.Applied == 0:
		fmt.Fprintf(&b, "\nБыло бы банов: %s (из них подсетей %d).\n", n(bs.All), bs.Nets)
	default:
		fmt.Fprintf(&b, "\nБанов: %s, из них в фаерволе %s, подсетей %d, вручную %d.\n", n(bs.All), n(bs.Applied), bs.Nets, bs.Manual)
	}

	web := 0
	for _, v := range e.Store.Hourly("web", "web_hit", now, 7*24) {
		web += v
	}
	fmt.Fprintf(&b, "\nСайты: %s запросов.\n", n(web))
	if hits, _ := e.Store.BotHits(week); len(hits) > 0 {
		byBot := map[string]int{}
		for _, h := range hits {
			byBot[h.Bot] += h.N
		}
		type kv struct {
			k string
			v int
		}
		var l []kv
		for k, v := range byBot {
			l = append(l, kv{k, v})
		}
		sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v })
		var t []string
		for i, x := range l {
			if i == 5 {
				break
			}
			t = append(t, fmt.Sprintf("%s %s", x.k, n(x.v)))
		}
		fmt.Fprintf(&b, "Боты: %s.\n", strings.Join(t, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

// n — число с пробелами по тысячам.
func n(v int) string {
	s := fmt.Sprint(v)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + " " + s[i:]
	}
	return s
}

// nextWeekly — ближайший понедельник 09:00 по времени сервера.
func nextWeekly(now time.Time) time.Time {
	now = now.Local()
	d := (int(time.Monday) - int(now.Weekday()) + 7) % 7
	t := time.Date(now.Year(), now.Month(), now.Day()+d, 9, 0, 0, 0, time.Local)
	if !t.After(now) {
		t = t.AddDate(0, 0, 7)
	}
	return t
}

func (e *Engine) weeklyLoop(ctx context.Context) {
	if !e.Cfg.Telegram.Weekly {
		return
	}
	for {
		t := time.NewTimer(time.Until(nextWeekly(time.Now())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			txt := e.Weekly(time.Now())
			e.Notify.Now(txt)
			e.hook("weekly", map[string]any{"text": txt})
		}
	}
}
