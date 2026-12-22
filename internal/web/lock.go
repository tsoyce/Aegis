package web

// v0.4: замок панели. Раньше панель закрывал allow-список в nginx: с
// мобильной сети или из офиса в неё было не попасть, а список правился
// только руками на сервере. Теперь доступ решает сама панель:
//
//   - замок закрыт (по умолчанию): панель видна только с доверенного места —
//     белый список Aegis, доверенная сеть или запомненное устройство;
//     остальным 403 ещё до страницы входа;
//   - замок открыт на время (не дольше суток, потом закрывается сам): видна
//     всем, но войти можно только через SSO — пароль панели работает лишь
//     с доверенного места.
//
// Доверие — второй фактор, а не замена входу: сессия нужна всегда.
// Запомненное устройство — случайный ключ в cookie, в базе только его хеш.
// Каждое открытие замка, новое доверие и вход с недоверенного места
// записываются в журнал и уходят в Telegram.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

const (
	devCookie   = "aegis_dev"
	maxOpen     = 24 * time.Hour
	deviceStale = 90 * 24 * time.Hour // неиспользуемое устройство забывается
)

type lockFile struct {
	OpenUntil time.Time `json:"open_until"`
	By        string    `json:"by"`
}

func (s *Server) lockPath() string { return filepath.Join(s.E.Cfg.DataDir, "panel_lock.json") }

func (s *Server) lockState() lockFile {
	var l lockFile
	if b, err := os.ReadFile(s.lockPath()); err == nil {
		json.Unmarshal(b, &l)
	}
	return l
}

// OpenUntil — до какого времени замок открыт (нулевое — закрыт).
func (s *Server) OpenUntil() time.Time {
	l := s.lockState()
	if time.Now().Before(l.OpenUntil) {
		return l.OpenUntil
	}
	return time.Time{}
}

// SetOpen открывает замок на d (0 — закрыть). Срок не больше суток.
func (s *Server) SetOpen(d time.Duration, who string) (time.Time, error) {
	if d > maxOpen {
		d = maxOpen
	}
	l := lockFile{By: who}
	if d > 0 {
		if !s.SSO.Enabled() || s.SSO.Creds() == nil {
			return time.Time{}, fmt.Errorf("открыть вход для всех можно только после подключения SSO: с чужих адресов пароль панели не принимается")
		}
		l.OpenUntil = time.Now().Add(d).Truncate(time.Second)
	}
	b, _ := json.Marshal(l)
	if err := os.WriteFile(s.lockPath(), b, 0o600); err != nil {
		return time.Time{}, err
	}
	if d > 0 {
		s.E.Audit(who, "panel_open", "", "вход открыт для всех до "+l.OpenUntil.Local().Format("15:04"))
		s.E.Notify.Now(fmt.Sprintf("Aegis: вход в панель открыт для всех до %s (%s). Войти можно только через SSO.", l.OpenUntil.Local().Format("15:04"), who))
	} else {
		s.E.Audit(who, "panel_lock", "", "вход закрыт")
	}
	return l.OpenUntil, nil
}

// trustInfo — откуда пришёл запрос и почему ему доверяем.
type trustInfo struct {
	IP     netip.Addr
	OK     bool
	Why    string
	Device int64 // id запомненного устройства, если узнали по cookie
}

func devHash(key string) string {
	h := sha256.Sum256([]byte("aegis-device|" + key))
	return hex.EncodeToString(h[:])
}

func (s *Server) trusted(r *http.Request) trustInfo {
	ip := viewer(r)
	t := trustInfo{IP: ip}
	if !ip.IsValid() {
		return t
	}
	// Прямой заход с самого сервера (SSH-туннель) — свой.
	if ip.IsLoopback() {
		t.OK, t.Why = true, "сам сервер"
		return t
	}
	// v0.8.1 «Шлюз»: замок основной панели уже пропустил.
	if s.proxied(r) != "" {
		t.OK, t.Why = true, "через основную панель"
		return t
	}
	if ok, why := s.E.Allow.Allowed(ip); ok {
		t.OK, t.Why = true, "белый список Aegis: "+why
	}
	trusts, _ := s.S.Trusts()
	dev := ""
	if c, err := r.Cookie(devCookie); err == nil && len(c.Value) >= 32 {
		dev = devHash(c.Value)
	}
	now := time.Now()
	nodeDev, _ := s.nodeTrust(r)
	for _, tr := range trusts {
		switch tr.Kind {
		case "net":
			if p, err := netip.ParsePrefix(tr.Value); err == nil && p.Contains(ip) && !t.OK {
				t.OK, t.Why = true, "доверенная сеть "+tr.Value+noteOf(tr.Note)
			}
		case "device":
			fresh := now.Sub(maxTime(tr.At, tr.LastUsed)) < deviceStale
			if (dev != "" && tr.Value == dev || nodeDev != 0 && tr.ID == nodeDev) && fresh {
				t.Device = tr.ID
				if !t.OK {
					t.OK, t.Why = true, "запомненное устройство"+noteOf(tr.Note)
				}
			}
		}
	}
	return t
}

func noteOf(n string) string {
	if n == "" {
		return ""
	}
	return " «" + n + "»"
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// gate — замок перед всей панелью. API сайтов (токен), обратный канал
// SSO (подпись провайдера) и статика замком не закрываются.
func (s *Server) gate(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/v1/") || strings.HasPrefix(p, "/static/") || p == "/sso/backchannel.php" ||
			p == "/.well-known/sso-portal.json" {
			h.ServeHTTP(w, r)
			return
		}
		t := s.trusted(r)
		if t.Device != 0 {
			s.S.TouchTrust(t.Device, t.IP.String(), time.Now())
		}
		if !t.OK {
			if s.OpenUntil().IsZero() {
				// v0.8.4: на адресе второго сервера устройство узнать нечем —
				// пусть его узнает основная панель. Чужому она ответит тем же 403.
				if n, ok := s.nodeFor(r); ok && r.Method == http.MethodGet && p != "/_aegis/enter" {
					http.Redirect(w, r, s.nodeEnterURL(n)+"?back="+url.QueryEscape(safeBack(r.URL.RequestURI())), http.StatusSeeOther)
					return
				}
				s.lockedPage(w, r, t)
				return
			}
			// Замок открыт: снаружи — только вход через SSO.
			if (p == "/login" && r.Method == http.MethodPost) || p == "/sso/install.php" {
				http.Error(w, "С этого адреса вход только через SSO", http.StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) lockedPage(w http.ResponseWriter, r *http.Request, t trustInfo) {
	var buf strings.Builder
	err := s.t["locked"].Execute(&buf, map[string]any{"Title": "Вход закрыт", "Page": "locked", "IP": t.IP.String(), "Version": Version})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	if err != nil {
		w.Write([]byte("Вход в панель закрыт"))
		return
	}
	w.Write([]byte(buf.String()))
}

// ---------- экран «Доступ» ----------

func (s *Server) accessPage(w http.ResponseWriter, r *http.Request) {
	t := s.trusted(r)
	trusts, _ := s.S.Trusts()
	var nets, devs []store.Trust
	now := time.Now()
	for _, tr := range trusts {
		if tr.Kind == "net" {
			nets = append(nets, tr)
		} else if now.Sub(maxTime(tr.At, tr.LastUsed)) < deviceStale {
			devs = append(devs, tr)
		}
	}
	ip := t.IP
	var wide netip.Prefix
	if ip.Is4() {
		wide, _ = ip.Prefix(24)
	} else if ip.IsValid() {
		wide, _ = ip.Prefix(48)
	}
	s.render(w, r, "access", map[string]any{"Title": "Доступ", "T": t, "Geo": s.E.Geo.Lookup(ip).String(),
		"Nets": nets, "Devs": devs, "Allow": prefixes(s.E.Allow.Prefixes()), "Wide": wide.String(),
		"SSOReady": s.SSO.Enabled() && s.SSO.Creds() != nil, "Msg": r.URL.Query().Get("m")})
}

func (s *Server) accessSet(w http.ResponseWriter, r *http.Request) {
	who := s.session(r).Sub
	t := s.trusted(r)
	msg := ""
	var err error
	note := strings.TrimSpace(r.FormValue("note"))
	do, arg, _ := strings.Cut(r.FormValue("do"), ":")
	switch do {
	case "open":
		d, perr := time.ParseDuration(arg)
		if perr != nil || d <= 0 {
			d = time.Hour
		}
		var until time.Time
		if until, err = s.SetOpen(d, who); err == nil {
			msg = "Вход открыт для всех до " + until.Local().Format("15:04") + ", потом закроется сам"
		}
	case "lock":
		if _, err = s.SetOpen(0, who); err == nil {
			msg = "Вход закрыт"
		}
	case "net":
		var p netip.Prefix
		if !strings.Contains(arg, "/") {
			if a, aerr := netip.ParseAddr(arg); aerr == nil {
				arg = netip.PrefixFrom(a, a.BitLen()).String()
			}
		}
		if p, err = netip.ParsePrefix(arg); err == nil {
			p = p.Masked()
			// Не шире /24 (/48): доверять целому оператору связи нельзя.
			if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
				err = fmt.Errorf("сеть %s слишком широкая: не шире /24 (/48)", p)
			} else if !p.Contains(t.IP) {
				err = fmt.Errorf("запомнить можно только сеть, из которой вы сейчас зашли (%s)", t.IP)
			} else if err = s.S.AddTrust(store.Trust{Kind: "net", Value: p.String(), Note: note, Who: who, At: time.Now()}); err == nil {
				msg = "Сеть " + p.String() + " теперь доверенная"
				s.trustNotice(who, "сеть "+p.String(), t)
			}
		}
	case "device":
		key := make([]byte, 32)
		rand.Read(key)
		k := hex.EncodeToString(key)
		if note == "" {
			note = shortUA(r.UserAgent())
		}
		if err = s.S.AddTrust(store.Trust{Kind: "device", Value: devHash(k), Note: note, Who: who, At: time.Now()}); err == nil {
			http.SetCookie(w, &http.Cookie{Name: devCookie, Value: k, Path: "/", HttpOnly: true,
				SameSite: http.SameSiteLaxMode, Secure: secureReq(r), MaxAge: 365 * 24 * 3600})
			msg = "Устройство запомнено: с него панель откроется из любой сети"
			s.trustNotice(who, "устройство «"+note+"»", t)
		}
	case "forget":
		id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err = s.S.DelTrust(id); err == nil {
			msg = "Забыто"
			s.E.Audit(who, "trust_del", strconv.FormatInt(id, 10), "")
		}
	}
	if err != nil {
		msg = err.Error()
	}
	http.Redirect(w, r, "/access?m="+urlq(msg), http.StatusSeeOther)
}

func (s *Server) trustNotice(who, what string, t trustInfo) {
	s.E.Audit(who, "trust_add", what, "с адреса "+t.IP.String())
	s.E.Notify.Now(fmt.Sprintf("Aegis: новое доверенное место панели: %s (кто: %s, адрес %s %s).", what, who, t.IP, s.E.Geo.Lookup(t.IP)))
}

// loginNotice — вход с недоверенного места (замок открыт): журнал и Telegram.
func (s *Server) loginNotice(r *http.Request, sub string) {
	t := s.trusted(r)
	if t.OK {
		return
	}
	s.E.Audit(sub, "login_outside", t.IP.String(), "вход, когда вход был открыт для всех")
	s.E.Notify.Now(fmt.Sprintf("Aegis: вход в панель с недоверенного адреса %s %s (кто: %s).", t.IP, s.E.Geo.Lookup(t.IP), sub))
}

// apiPanel — замок из командной строки: aegis panel [open 1h|lock].
func (s *Server) apiPanel(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var q struct {
			For string `json:"for"`
		}
		json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q)
		var d time.Duration
		if q.For != "" {
			var err error
			if d, err = time.ParseDuration(q.For); err != nil {
				writeJSON(w, 400, map[string]string{"error": err.Error()})
				return
			}
		}
		if _, err := s.SetOpen(d, "cli"); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
	}
	u := s.OpenUntil()
	trusts, _ := s.S.Trusts()
	writeJSON(w, 200, map[string]any{"locked": u.IsZero(), "open_until": u, "trusted": len(trusts)})
}
