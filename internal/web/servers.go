package web

// v0.5.2 «Мост»: экран «Серверы» и приём снимков со вторых серверов.
// Снимок этого сервера собирается здесь же и тем же кодом уходит по мосту,
// если этот сервер — второй (bridge.url задан).

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/fail2ban"
	"github.com/tsoyce/aegis/internal/store"
)

// f2bCache — fail2ban-client не зовётся чаще раза в минуту.
type f2bCache struct {
	mu  sync.Mutex
	at  time.Time
	val *bridge.Fail2ban
}

func (c *f2bCache) get() *bridge.Fail2ban {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) < time.Minute {
		return c.val
	}
	c.at = time.Now()
	jails, err := fail2ban.Status(context.Background())
	switch {
	case errors.Is(err, fail2ban.ErrAbsent):
		c.val = nil
	case err != nil:
		c.val = &bridge.Fail2ban{Err: "fail2ban-client: " + err.Error()}
	default:
		f := &bridge.Fail2ban{Running: true}
		for _, j := range jails {
			f.Jails = append(f.Jails, bridge.Jail{Name: j.Name, Failed: j.Failed, Banned: j.Banned, TotalBanned: j.TotalBanned})
		}
		c.val = f
	}
	return c.val
}

// Snapshot — состояние этого сервера: для экрана «Серверы» и для моста.
func (s *Server) Snapshot() bridge.Snapshot {
	now := time.Now()
	day := now.Add(-24 * time.Hour)
	host, _ := os.Hostname()
	mode := "observe"
	switch {
	case s.E.Paused():
		mode = "paused"
	case s.E.Enforcing():
		mode = "enforce"
	}
	snap := bridge.Snapshot{
		Name: s.E.Cfg.BridgeName(), Host: host, Version: Version, At: now.UTC(),
		Started: s.E.Started, Mode: mode, Enforcing: s.E.Enforcing(),
		Tracked: s.E.Tracked(), ActiveBans: s.E.ActiveBans(),
	}
	snap.Load1 = loadAvg()
	snap.MemTotal, snap.MemAvail = memInfo()
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) == nil {
		snap.DiskFree, snap.DiskTotal = fs.Bavail*uint64(fs.Bsize), fs.Blocks*uint64(fs.Bsize)
	}
	snap.SSHFail24h, snap.SSHFailIPs24h = s.S.Count("ssh", "ssh_fail", day)
	snap.SSHInvalid24h, _ = s.S.Count("ssh", "ssh_invalid_user", day)
	snap.SSHHourly = s.S.Hourly("ssh", "ssh_fail", now, 24)
	snap.Web24h = sum(s.S.Hourly("web", "web_hit", now, 24))

	up := now.Sub(s.E.Started)
	sensor := func(name string, src event.Source, quiet time.Duration) {
		i := s.E.Sensor(src)
		x := bridge.Sensor{Name: name, Last: i.Last, Restarts: i.Restarts, Err: i.Err}
		x.Bad = (i.Last.IsZero() && up > quiet) || (!i.Last.IsZero() && now.Sub(i.Last) > quiet)
		snap.Sensors = append(snap.Sensors, x)
	}
	sensor("SSH", event.SourceSSH, 6*time.Hour)
	if len(s.E.Cfg.Web.Logs) > 0 {
		sensor("Сайты", event.SourceWeb, 15*time.Minute)
	}

	if active, err := s.S.Bans(now, true, 100000); err == nil {
		for _, b := range active {
			if b.Applied {
				snap.AppliedBans++
			}
		}
	}
	if recent, err := s.S.Bans(now, false, 10); err == nil {
		for _, b := range recent {
			snap.Bans = append(snap.Bans, bridge.Ban{IP: b.IP, At: b.At, Until: b.Until, Score: b.Score, Reason: b.Reason, Applied: b.Applied})
		}
	}
	if rows, _, err := s.S.Recent(store.Filter{Source: "ssh", Limit: 500}); err == nil {
		for _, l := range rows {
			if l.Kind != string(event.SSHAccepted) {
				continue
			}
			own := false
			if a, err := netip.ParseAddr(l.IP); err == nil {
				own, _ = s.E.Allow.Allowed(a)
			}
			snap.Logins = append(snap.Logins, bridge.Login{At: l.TS, User: l.User, IP: l.IP, Own: own})
			if len(snap.Logins) == 10 {
				break
			}
		}
	}
	snap.Fail2ban = s.f2b.get()
	return snap
}

func loadAvg() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func memInfo() (total, avail uint64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = v << 10
		case "MemAvailable:":
			avail = v << 10
		}
	}
	return
}

// apiBridge — POST /v1/bridge: снимок со второго сервера. Подпись — HMAC
// с секретом этого сервера; ответ без подробностей, кроме часов и повтора.
func (s *Server) apiBridge(w http.ResponseWriter, r *http.Request) {
	if !s.Bridge.Enabled() {
		writeJSON(w, 404, map[string]string{"error": "мост не настроен"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bridge.MaxBody+1))
	if err != nil || len(body) > bridge.MaxBody {
		writeJSON(w, 413, map[string]string{"error": bridge.ErrSize.Error()})
		return
	}
	name := r.Header.Get("X-Aegis-Peer")
	err = s.Bridge.Accept(name, r.Header.Get("X-Aegis-Time"), r.Header.Get("X-Aegis-Signature"), body, viewer(r).String())
	switch {
	case err == nil:
		writeJSON(w, 202, map[string]any{"ok": true})
	case errors.Is(err, bridge.ErrUnknown):
		log.Printf("мост: отклонён снимок %q с %s: подпись", name, viewer(r))
		writeJSON(w, 401, map[string]string{"error": err.Error()})
	case errors.Is(err, bridge.ErrTime), errors.Is(err, bridge.ErrReplay):
		writeJSON(w, 409, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, 400, map[string]string{"error": "снимок не разобран"})
	}
}

type serverCard struct {
	Name  string
	Self  bool
	Snap  *bridge.Snapshot
	Seen  time.Time
	Stale bool
	From  string
}

func (s *Server) cards() []serverCard {
	self := s.Snapshot()
	out := []serverCard{{Name: self.Name, Self: true, Snap: &self, Seen: time.Now()}}
	for _, p := range s.Bridge.List() {
		c := serverCard{Name: p.Name, Stale: p.Stale}
		if p.Seen != nil {
			snap := p.Seen.Snap
			c.Snap, c.Seen, c.From = &snap, p.Seen.Received, p.Seen.From
		}
		out = append(out, c)
	}
	return out
}

func (s *Server) serversPage(w http.ResponseWriter, r *http.Request) {
	var sender map[string]any
	if s.Sender != nil {
		ok, e := s.Sender.State()
		sender = map[string]any{"URL": s.Sender.URL, "OK": ok, "Err": e}
	}
	s.render(w, r, "servers", map[string]any{"Title": "Серверы", "Cards": s.cards(), "Sender": sender,
		"Peers": len(s.E.Cfg.Bridge.Peers)})
}

func (s *Server) serverPage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for _, c := range s.cards() {
		if c.Name == name {
			s.render(w, r, "server", map[string]any{"Title": c.Name, "C": c})
			return
		}
	}
	http.NotFound(w, r)
}
