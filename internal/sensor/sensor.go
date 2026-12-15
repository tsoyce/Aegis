// Package sensor — датчики: читают журнал sshd и access-логи сайтов и
// отдают нормализованные события. Ничего не пишут в чужие файлы.
package sensor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/parse"
	"github.com/tsoyce/aegis/internal/tail"
)

// SSHJournald читает sshd из journald. follow=false с since — разовый
// проход для отчёта.
func SSHJournald(ctx context.Context, follow bool, since time.Time, out chan<- event.Event) error {
	args := []string{"-o", "json", "--no-pager", "-t", "sshd", "-t", "sshd-session"}
	if follow {
		args = append(args, "-f", "-n", "0")
	} else {
		args = append(args, "--since", since.Format("2006-01-02 15:04:05"))
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	err = ReadJournalJSON(ctx, pipe, out)
	cmd.Wait()
	return err
}

// ReadJournalJSON разбирает вывод `journalctl -o json`.
func ReadJournalJSON(ctx context.Context, r io.Reader, out chan<- event.Event) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var j struct {
			Msg json.RawMessage `json:"MESSAGE"`
			TS  string          `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(sc.Bytes(), &j) != nil {
			continue
		}
		msg := journalString(j.Msg)
		us, _ := strconv.ParseInt(j.TS, 10, 64)
		t := time.UnixMicro(us)
		if ev, ok := parse.SSHD(t, msg); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
				return nil
			}
		}
	}
	return sc.Err()
}

// В journald MESSAGE бывает строкой или массивом байтов (не UTF-8).
func journalString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var arr []int
	if json.Unmarshal(raw, &arr) == nil {
		for _, c := range arr {
			b = append(b, byte(c))
		}
	}
	return string(b)
}

// SyslogLine разбирает строку /var/log/auth.log или /var/log/secure:
// «Dec 15 20:22:43 host sshd[123]: сообщение».
func SyslogLine(line string, now time.Time) (event.Event, bool) {
	i := strings.Index(line, " sshd[")
	if i < 0 {
		i = strings.Index(line, " sshd-session[")
	}
	if i < 0 || len(line) < 15 {
		return event.Event{}, false
	}
	j := strings.Index(line[i:], "]: ")
	if j < 0 {
		return event.Event{}, false
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local)
	if err != nil {
		// RFC 3339 в начале строки (rsyslog с высокой точностью).
		f, _, _ := strings.Cut(line, " ")
		if t, err = time.Parse(time.RFC3339Nano, f); err != nil {
			return event.Event{}, false
		}
	} else {
		t = t.AddDate(now.Year(), 0, 0)
		if t.After(now.Add(24 * time.Hour)) { // запись прошлого года
			t = t.AddDate(-1, 0, 0)
		}
	}
	return parse.SSHD(t, line[i+j+3:])
}

// SSHFile читает sshd из файла syslog.
func SSHFile(ctx context.Context, path string, fromStart bool, out chan<- event.Event) error {
	lines := make(chan string, 256)
	go func() {
		if err := tail.Follow(ctx, path, fromStart, 0, lines); err != nil {
			log.Printf("ssh: %v", err)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case l := <-lines:
			if ev, ok := SyslogLine(l, time.Now()); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}

// Web следит за access-логами по шаблонам и подхватывает новые файлы.
type Web struct {
	Globs    []string
	Exclude  []string
	SiteFrom *regexp.Regexp
	Rescan   time.Duration

	mu      sync.Mutex
	watched map[string]bool
}

// SiteOf — имя сайта по имени файла.
func (w *Web) SiteOf(path string) string {
	base := filepath.Base(path)
	if w.SiteFrom != nil {
		if m := w.SiteFrom.FindStringSubmatch(base); len(m) > 1 {
			return m[1]
		}
	}
	return base
}

// Files — текущие файлы по шаблонам без исключённых.
func (w *Web) Files() []string {
	var out []string
	seen := map[string]bool{}
	for _, g := range w.Globs {
		ms, _ := filepath.Glob(g)
	next:
		for _, m := range ms {
			if seen[m] {
				continue
			}
			for _, e := range w.Exclude {
				if ok, _ := filepath.Match(e, filepath.Base(m)); ok {
					continue next
				}
			}
			if fi, err := os.Stat(m); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// Run следит за всеми файлами до отмены ctx.
func (w *Web) Run(ctx context.Context, out chan<- event.Event) {
	if w.Rescan <= 0 {
		w.Rescan = time.Minute
	}
	w.watched = map[string]bool{}
	first := true
	for {
		for _, f := range w.Files() {
			w.mu.Lock()
			seen := w.watched[f]
			w.watched[f] = true
			w.mu.Unlock()
			if seen {
				continue
			}
			// Файл, появившийся после старта, читаем с начала: это новый сайт.
			go w.follow(ctx, f, !first, out)
		}
		first = false
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.Rescan):
		}
	}
}

func (w *Web) follow(ctx context.Context, path string, fromStart bool, out chan<- event.Event) {
	defer func() {
		w.mu.Lock()
		delete(w.watched, path)
		w.mu.Unlock()
	}()
	site := w.SiteOf(path)
	lines := make(chan string, 1024)
	go func() {
		if err := tail.Follow(ctx, path, fromStart, 0, lines); err != nil {
			log.Printf("web %s: %v", path, err)
		}
		close(lines)
	}()
	for l := range lines {
		if ev, ok := parse.Web(l, site); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}
}

// Count — сколько файлов под наблюдением.
func (w *Web) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.watched)
}

// ReadAll — разовый проход по файлам (для отчёта): события новее since.
// Читает и ротированные копии вида file.1 / file-20261215, если есть.
func (w *Web) ReadAll(ctx context.Context, since time.Time, withRotated bool, out chan<- event.Event) error {
	for _, f := range w.Files() {
		files := []string{f}
		if withRotated {
			if rs, _ := filepath.Glob(f + ".1"); len(rs) > 0 {
				files = append(rs, files...)
			}
		}
		site := w.SiteOf(f)
		for _, p := range files {
			fh, err := os.Open(p)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				ev, ok := parse.Web(sc.Text(), site)
				if !ok || ev.Time.Before(since) {
					continue
				}
				select {
				case out <- ev:
				case <-ctx.Done():
					fh.Close()
					return nil
				}
			}
			fh.Close()
		}
	}
	return nil
}
