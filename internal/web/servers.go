package web

// v0.6.1 «Мост»: экран «Серверы» и приём снимков со вторых серверов.
// Снимок этого сервера собирается здесь же и тем же кодом уходит по мосту,
// если этот сервер — второй (bridge.url задан).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/fail2ban"
	"github.com/tsoyce/aegis/internal/learn"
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
	// Те же цифры, что на карточке обзора.
	l := readSysload(s.E.Cfg.DataDir)
	snap.Load1 = l.Load1
	snap.MemTotal, snap.MemAvail = uint64(l.MemAll)<<20, uint64(l.MemAll-l.MemUsed)<<20
	snap.DiskTotal, snap.DiskFree = uint64(l.DiskAll)<<30, uint64(l.DiskFree)<<30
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

	// v0.8.3: таблица блокировок — тоже датчик: в снимке второго сервера
	// видно, что защита включена, но не действует.
	if sh := s.E.Shield(); sh.Err != "" {
		snap.Sensors = append(snap.Sensors, bridge.Sensor{Name: "фаервола", Last: sh.Checked, Err: sh.Err, Bad: true})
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
		// v0.6.2 «Пульт»: в ответе — команды, которые ждут этот сервер.
		reply := map[string]any{"ok": true, "commands": s.Bridge.Pending(name)}
		if s.Relay != nil {
			s.exchangeIntel(name, body, reply)
		}
		// v0.8.2: общие настройки — если сервер их принимает и у него другая версия.
		if st := s.settingsFor(name); st != nil {
			reply["settings"] = st
		}
		writeJSON(w, 202, reply)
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
	Name    string
	Label   string // название из панели; пусто — имя
	Self    bool
	Snap    *bridge.Snapshot
	Seen    time.Time
	Stale   bool
	From    string
	Control map[string]bool
	NodeURL string // v0.8.1: адрес панели этого сервера через основную
}

// Title — как сервер называется на экране.
func (c serverCard) Title() string {
	if c.Label != "" {
		return c.Label
	}
	return c.Name
}

func (s *Server) cards() []serverCard {
	self := s.Snapshot()
	out := []serverCard{{Name: self.Name, Label: s.Bridge.Labels()[self.Name], Self: true, Snap: &self, Seen: time.Now()}}
	return append(out, s.peerCards()...)
}

// serverTitle — название сервера в панели или его имя.
func (s *Server) serverTitle(name string) string {
	if l := s.Bridge.Labels()[name]; l != "" {
		return l
	}
	return name
}

// peerCards — вторые серверы, без снимка этого.
func (s *Server) peerCards() []serverCard {
	labels := s.Bridge.Labels()
	var out []serverCard
	for _, p := range s.Bridge.List() {
		c := serverCard{Name: p.Name, Label: labels[p.Name], Stale: p.Stale, Control: map[string]bool{}, NodeURL: s.NodeURL(p.Name)}
		if p.Seen != nil {
			snap := p.Seen.Snap
			c.Snap, c.Seen, c.From = &snap, p.Seen.Received, p.Seen.From
			for _, k := range snap.Control {
				c.Control[k] = true
			}
		}
		out = append(out, c)
	}
	return out
}

func (s *Server) serversPage(w http.ResponseWriter, r *http.Request) {
	var sender map[string]any
	if s.Sender != nil {
		ok, e := s.Sender.State()
		sender = map[string]any{"URL": s.Sender.URL, "OK": ok, "Err": e, "Control": s.Sender.ControlKinds()}
	}
	s.render(w, r, "servers", map[string]any{"Title": "Серверы", "Cards": s.cards(), "Sender": sender,
		"Peers": len(s.E.Cfg.Bridge.Peers)})
}

func (s *Server) serverPage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for _, c := range s.cards() {
		if c.Name == name {
			sh := s.sharedSettings()
			sh.Seal("", "")
			data := map[string]any{"Title": c.Title(), "C": c, "SharedVersion": sh.Version, "Msg": r.URL.Query().Get("m"),
				"Trusted": s.trusted(r).OK}
			if !c.Self {
				data["History"] = s.Bridge.History(name)
			}
			s.render(w, r, "server", data)
			return
		}
	}
	http.NotFound(w, r)
}

// serverLabel — POST /servers/{name}/label: название сервера в панели.
func (s *Server) serverLabel(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.knownServer(name) {
		http.NotFound(w, r)
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	msg := "Название сохранено"
	if err := s.Bridge.SetLabel(name, label); err != nil {
		msg = "Не сохранилось: " + err.Error()
	} else {
		s.E.Audit(s.session(r).Sub, "server_label", name, label)
	}
	http.Redirect(w, r, "/servers/"+name+"?m="+urlq(msg), http.StatusSeeOther)
}

func (s *Server) knownServer(name string) bool {
	if name == s.E.Cfg.BridgeName() {
		return true
	}
	for _, p := range s.E.Cfg.Bridge.Peers {
		if p.Name == name {
			return true
		}
	}
	return false
}

// serverCmd — POST /servers/{name}/cmd: команда второму серверу через мост.
// Те же правила, что у своих кнопок: защиту включают только с доверенного
// места и с подтверждением; белый список расширяют только с доверенного места.
func (s *Server) serverCmd(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == s.E.Cfg.BridgeName() || !s.knownServer(name) {
		http.NotFound(w, r)
		return
	}
	back := func(msg string) { http.Redirect(w, r, "/servers/"+name+"?m="+urlq(msg), http.StatusSeeOther) }
	kind := r.FormValue("do")
	arg := strings.TrimSpace(r.FormValue("arg"))
	ttl := strings.TrimSpace(r.FormValue("ttl"))
	from := viewer(r)
	trusted := s.trusted(r).OK
	switch kind {
	case "observe", "enforce":
		if kind == "enforce" {
			if !trusted {
				back("Включить защиту на другом сервере можно только с доверенного места")
				return
			}
			if r.FormValue("confirm") != "on" {
				back("Отметьте подтверждение")
				return
			}
		}
		kind, arg, ttl = "mode", kind, ""
	case "ban":
		if _, err := netip.ParseAddr(arg); err != nil {
			if p, perr := netip.ParsePrefix(arg); perr != nil || (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
				back("Нужен адрес или сеть не шире /24 (IPv6 — /48)")
				return
			}
		}
		if ttl != "" {
			if d, err := time.ParseDuration(ttl); err != nil || d <= 0 || d > 30*24*time.Hour {
				back("Срок: например 1h, 24h, 168h — не больше 30 суток")
				return
			}
		}
	case "unban":
		if _, err := netip.ParseAddr(arg); err != nil {
			if _, err := netip.ParsePrefix(arg); err != nil {
				back("Нужен адрес или сеть")
				return
			}
		}
		ttl = ""
	case "allow":
		if !trusted {
			back("Расширять белый список другого сервера можно только с доверенного места")
			return
		}
		if _, err := allowParse(arg); err != nil {
			back(err.Error())
			return
		}
		ttl = ""
	default:
		back("Неизвестная команда")
		return
	}
	who := s.session(r).Sub
	st, err := s.Bridge.Enqueue(name, kind, arg, ttl, from.String(), who)
	if err != nil {
		back(err.Error())
		return
	}
	s.E.Audit(who, "server_cmd", name, fmt.Sprintf("%s %s %s — отправлено (адрес %s)", st.KindText(), arg, ttl, from))
	back("Команда отправлена: сервер заберёт её в течение минуты")
}

// execCommand — второй сервер выполняет команду основной панели.
func (s *Server) execCommand(c bridge.Command) (string, error) {
	who := "мост: " + c.By
	switch c.Kind {
	case "mode":
		switch c.Arg {
		case "enforce":
			// Не запереть владельца: адрес нажавшего должен быть в белом
			// списке ЭТОГО сервера.
			a, err := netip.ParseAddr(c.From)
			if err != nil {
				return "", fmt.Errorf("неизвестно, с какого адреса нажата кнопка")
			}
			if own, _ := s.E.Allow.Allowed(a); !own {
				return "", fmt.Errorf("адрес %s не в белом списке этого сервера, сначала добавьте его", a)
			}
			if err := s.E.SetMode("enforce"); err != nil {
				return "", err
			}
			s.E.Audit(who, "mode", "enforce", "по мосту, адрес "+c.From)
			s.E.Notify.Now(fmt.Sprintf("Aegis: защита включена из основной панели (%s, адрес %s)", c.By, c.From))
			return "Защита включена", nil
		case "observe":
			if err := s.E.SetMode("observe"); err != nil {
				return "", err
			}
			s.E.Audit(who, "mode", "observe", "по мосту, адрес "+c.From)
			s.E.Notify.Now(fmt.Sprintf("Aegis: защита отключена из основной панели (%s, адрес %s)", c.By, c.From))
			return "Защита отключена: только наблюдение", nil
		}
		return "", fmt.Errorf("режим %q — бывает observe или enforce", c.Arg)
	case "ban":
		var ttl time.Duration
		if c.TTL != "" {
			d, err := time.ParseDuration(c.TTL)
			if err != nil || d <= 0 || d > 30*24*time.Hour {
				return "", fmt.Errorf("срок %q", c.TTL)
			}
			ttl = d
		}
		note := "из основной панели: " + c.By
		if p, err := netip.ParsePrefix(c.Arg); err == nil {
			if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
				return "", fmt.Errorf("сеть шире /24 не банится")
			}
			applied, err := s.E.ManualBanNet(p, ttl, note)
			if err != nil {
				return "", err
			}
			s.E.Audit(who, "ban", p.Masked().String(), note)
			return banText(applied), nil
		}
		ip, err := netip.ParseAddr(c.Arg)
		if err != nil {
			return "", fmt.Errorf("адрес %q", c.Arg)
		}
		applied, err := s.E.ManualBan(ip.Unmap(), ttl, note)
		if err != nil {
			return "", err
		}
		s.E.Audit(who, "ban", ip.Unmap().String(), note)
		return banText(applied), nil
	case "unban":
		if err := s.E.Lift(c.Arg); err != nil {
			return "", err
		}
		s.E.Audit(who, "unban", c.Arg, "из основной панели")
		return "Бан снят", nil
	case "allow":
		if _, err := allowParse(c.Arg); err != nil {
			return "", err
		}
		if err := s.E.AddAllow(c.Arg, "из основной панели: "+c.By); err != nil {
			return "", err
		}
		s.E.Audit(who, "allow", c.Arg, "из основной панели")
		s.E.Notify.Now(fmt.Sprintf("Aegis: %s добавлен в белый список из основной панели (%s)", c.Arg, c.By))
		return "Добавлено в белый список", nil
	}
	return "", fmt.Errorf("неизвестная команда %q", c.Kind)
}

func banText(applied bool) string {
	if applied {
		return "Забанен"
	}
	return "Записан бан (защита отключена — только наблюдение)"
}

// allowParse — адрес или сеть для белого списка: не шире /16 (IPv6 — /32),
// чтобы опечатка не открыла полмира.
func allowParse(v string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return p, fmt.Errorf("нужен адрес или сеть")
	}
	if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32) {
		return p, fmt.Errorf("в белый список — не шире /16 (IPv6 — /32)")
	}
	return p.Masked(), nil
}

// exchangeIntel — v0.7 «Общий опыт»: улики сервера name (снимок уже
// проверен подписью) — в опыт этого сервера и в раздачу; в ответ — свежие
// улики остальных и свои, подписанные секретом name.
func (s *Server) exchangeIntel(name string, body []byte, reply map[string]any) {
	now := time.Now()
	var snap bridge.Snapshot
	if json.Unmarshal(body, &snap) == nil {
		in := bridge.CleanIntel(snap.Intel, now)
		s.Relay.Add(name, in)
		xs := fromIntel(in)
		for i := range xs {
			xs[i].Server = name
		}
		s.E.Learn.Sighted(xs)
	}
	self := s.E.Cfg.BridgeName()
	if own := toIntel(s.E.Learn.TakeIntel(1000)); len(own) > 0 {
		s.Relay.Add(self, own)
	}
	out := s.Relay.For(name, now)
	if len(out) == 0 {
		return
	}
	var secret string
	for _, p := range s.E.Cfg.Bridge.Peers {
		if p.Name == name {
			secret = p.Secret
		}
	}
	reply["intel"] = out
	reply["intel_sig"] = bridge.SignIntel(secret, name, snap.At.Unix(), out)
}

func toIntel(xs []learn.Sighting) []bridge.Intel {
	out := make([]bridge.Intel, 0, len(xs))
	for _, x := range xs {
		out = append(out, bridge.Intel{IP: x.IP, Source: x.Source, At: x.At, Server: x.Server})
	}
	return out
}

func fromIntel(xs []bridge.Intel) []learn.Sighting {
	out := make([]learn.Sighting, 0, len(xs))
	for _, x := range xs {
		out = append(out, learn.Sighting{IP: x.IP, Source: x.Source, At: x.At, Server: x.Server})
	}
	return out
}
