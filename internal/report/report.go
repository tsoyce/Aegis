// Package report — разовый отчёт по логам без агента: «кто ломится уже
// сейчас» и сколько адресов Aegis забанил бы. Ничего не меняет на сервере.
package report

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/sensor"
	"github.com/tsoyce/aegis/internal/store"
)

type counter map[string]int

func (c counter) top(n int) [][2]string {
	type kv struct {
		k string
		v int
	}
	var xs []kv
	for k, v := range c {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].v > xs[j].v || xs[i].v == xs[j].v && xs[i].k < xs[j].k })
	if len(xs) > n {
		xs = xs[:n]
	}
	out := make([][2]string, len(xs))
	for i, x := range xs {
		out[i] = [2]string{x.k, fmt.Sprint(x.v)}
	}
	return out
}

// Options отчёта.
type Options struct {
	Since  time.Duration
	Events []event.Event // готовые события вместо чтения логов (тесты)
	NoSSH  bool
	NoWeb  bool
}

// Run собирает события, прогоняет их через движок в режиме наблюдения
// и печатает итог.
func Run(ctx context.Context, cfg config.Config, o Options, w io.Writer) error {
	since := time.Now().Add(-o.Since)
	evs := o.Events
	if evs == nil {
		ch := make(chan event.Event, 4096)
		done := make(chan struct{})
		go func() {
			for e := range ch {
				evs = append(evs, e)
			}
			close(done)
		}()
		if !o.NoSSH {
			var err error
			if cfg.SSH.Source == "journald" {
				err = sensor.SSHJournald(ctx, false, since, ch)
			} else {
				err = readSyslog(cfg.SSH.Source, since, ch)
			}
			if err != nil {
				fmt.Fprintf(w, "SSH не прочитан: %v\n", err)
			}
		}
		if !o.NoWeb {
			re, err := regexp.Compile(cfg.Web.SiteFrom)
			if err != nil {
				return fmt.Errorf("web.site_from: %w", err)
			}
			ws := &sensor.Web{Globs: cfg.Web.Logs, Exclude: cfg.Web.Exclude, SiteFrom: re}
			fmt.Fprintf(w, "Файлов логов сайтов: %d\n", len(ws.Files()))
			bad, sample := 0, ""
			ws.OnBad = func(site, line string) {
				bad++
				sample = site + ": " + line
			}
			ws.ReadAll(ctx, since, true, ch)
			if bad > 0 {
				fmt.Fprintf(w, "Не разобрано строк: %d, например %s\n", bad, clip(sample, 160))
			}
		}
		close(ch)
		<-done
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Time.Before(evs[j].Time) })

	// Движок в режиме наблюдения на временном хранилище.
	dir, err := os.MkdirTemp("", "aegis-report-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg.Mode, cfg.DataDir = "observe", dir
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	defer st.Close()
	e, err := engine.New(cfg, st, nil)
	if err != nil {
		return err
	}

	ssh := counter{}
	sshIP, webIP, sites, aiBots, kinds := counter{}, counter{}, counter{}, counter{}, counter{}
	users := counter{}
	var webN int
	acc := []string{}
	for _, ev := range evs {
		e.Now = func() time.Time { return ev.Time }
		e.Handle(ev)
		switch ev.Source {
		case event.SourceSSH:
			ssh[string(ev.Kind)]++
			if ev.Kind == event.SSHFail || ev.Kind == event.SSHInvalidUser {
				sshIP[ev.IP.String()]++
				users[ev.User]++
			}
			if ev.Kind == event.SSHAccepted {
				acc = append(acc, fmt.Sprintf("%s %s %s по %s %s", ev.Time.Local().Format("02.01 15:04"), ev.User, ev.IP, ev.Method, ev.Key))
			}
		case event.SourceWeb:
			webN++
			webIP[ev.IP.String()]++
			sites[ev.Site]++
			b := bots.Identify(ev.UA)
			k := string(b.Kind)
			if k == "" {
				k = "human"
			}
			kinds[k]++
			if b.Kind == bots.AI || b.Kind == bots.Search {
				aiBots[b.Name]++
			}
		}
		if len(e.Pending()) >= 500 {
			e.Flush()
		}
	}
	e.Flush()

	fmt.Fprintf(w, "\n== Aegis: отчёт за %s (с %s) ==\n", o.Since, since.Local().Format("02.01 15:04"))
	fmt.Fprintf(w, "\nSSH\n  неверный пароль (как grep 'Failed password'): %d\n  несуществующее имя (Invalid user): %d\n  обрыв до входа: %d\n  входы: %d\n  адресов с неудачами: %d\n",
		ssh["ssh_fail"], ssh["ssh_invalid_user"], ssh["ssh_preauth"], ssh["ssh_accepted"], len(sshIP))
	section(w, "  топ адресов по неудачам", sshIP.top(10))
	section(w, "  топ имён", users.top(10))
	if len(acc) > 0 {
		fmt.Fprintln(w, "  входы:")
		for _, a := range acc {
			fmt.Fprintln(w, "    "+a)
		}
	}
	fmt.Fprintf(w, "\nСайты\n  запросов: %d, адресов: %d\n", webN, len(webIP))
	section(w, "  кто", kinds.top(10))
	section(w, "  поисковики и ИИ-боты", aiBots.top(15))
	section(w, "  сайты", sites.top(15))
	section(w, "  топ адресов", webIP.top(10))

	bans, _ := st.Bans(time.Now().Add(100*365*24*time.Hour), false, 100000)
	uniq := map[string]bool{}
	byWhy := counter{}
	for _, b := range bans {
		uniq[b.IP] = true
		first, _, _ := strings.Cut(b.Reason, " (+")
		if i := strings.Index(first, ": /"); i > 0 {
			first = first[:i+2] + "…"
		}
		byWhy[first]++
	}
	fmt.Fprintf(w, "\nAegis забанил бы: %d адресов (%d решений)\n", len(uniq), len(bans))
	section(w, "  за что (по главной причине)", byWhy.top(12))
	fmt.Fprintln(w, "  последние решения:")
	for i, b := range bans {
		if i >= 15 {
			break
		}
		fmt.Fprintf(w, "    %s  %-15s  %s\n", b.At.Local().Format("02.01 15:04"), b.IP, clip(b.Reason, 110))
	}
	var own []string
	for _, p := range e.Allow.Prefixes() {
		own = append(own, p.String())
	}
	fmt.Fprintf(w, "\nБелый список (%d записей) — эти адреса не банятся никогда.\n", len(own))
	return nil
}

func section(w io.Writer, title string, xs [][2]string) {
	if len(xs) == 0 {
		return
	}
	fmt.Fprintln(w, title+":")
	for _, x := range xs {
		fmt.Fprintf(w, "    %8s  %s\n", x[1], clip(x[0], 90))
	}
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func readSyslog(path string, since time.Time, out chan<- event.Event) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, l := range strings.Split(string(b), "\n") {
		if ev, ok := sensor.SyslogLine(l, now); ok && !ev.Time.Before(since) {
			out <- ev
		}
	}
	return nil
}
