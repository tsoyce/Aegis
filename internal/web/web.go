// Package web — панель (серверный рендер + немного JS, живая лента по SSE)
// и API: управление для CLI через unix-сокет и API сайтов по токену.
package web

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/nginx"
	"github.com/tsoyce/aegis/internal/score"
	sensorpkg "github.com/tsoyce/aegis/internal/sensor"
	"github.com/tsoyce/aegis/internal/sso"
	"github.com/tsoyce/aegis/internal/store"
)

//go:embed tmpl/*.html
var tmplFS embed.FS

//go:embed static
var staticFS embed.FS

var Version = "dev"

type Server struct {
	E *engine.Engine
	S *store.Store

	SSO *sso.Client

	// v0.6.1 «Мост»: приём снимков (основная панель) и отправка (второй сервер).
	Bridge *bridge.Receiver
	Sender *bridge.Sender
	Relay  *bridge.Relay // v0.7 «Общий опыт»: улики для раздачи серверам
	f2b    f2bCache

	t      map[string]*template.Template
	secret []byte

	mu      sync.Mutex
	revoked map[string]time.Time // sub → сессии, выданные раньше, недействительны
}

func New(e *engine.Engine) (*Server, error) {
	s := &Server{E: e, S: e.Store, t: map[string]*template.Template{}, revoked: loadRevoked(e.Cfg.DataDir),
		SSO: sso.New(e.Cfg.SSO.Issuer, e.Cfg.DataDir)}
	var peers []bridge.Peer
	for _, p := range e.Cfg.Bridge.Peers {
		peers = append(peers, bridge.Peer{Name: p.Name, Secret: p.Secret})
	}
	s.Bridge = bridge.NewReceiver(filepath.Join(e.Cfg.DataDir, "peers"), peers)
	if b := e.Cfg.Bridge; b.URL != "" {
		s.Sender = &bridge.Sender{URL: b.URL, Name: b.Name, Secret: b.Secret, Every: b.Every.Duration, Build: s.Snapshot}
		s.Sender.Control = map[string]bool{}
		for _, k := range b.Control {
			s.Sender.Control[k] = true
		}
		s.Sender.Exec = s.execCommand
		s.Sender.DonePath = filepath.Join(e.Cfg.DataDir, "bridge_done.json")
		// v0.8.2: общие настройки с основной панели.
		s.Sender.Follow = b.Follow
		s.Sender.SharedPath = filepath.Join(e.Cfg.DataDir, "shared.json")
		s.Sender.ApplySettings = s.applyShared
		if st, ok := bridge.LoadShared(s.Sender.SharedPath); ok && b.Follow {
			if err := s.applyShared(st.Settings); err != nil {
				st.Err = "после перезапуска: " + err.Error()
			}
			s.Sender.SetShared(st)
		}
		if e.Cfg.Bridge.Intel {
			s.Sender.TakeIntel = func() []bridge.Intel { return toIntel(e.Learn.TakeIntel(bridge.MaxIntel)) }
			s.Sender.IntelBack = func(xs []bridge.Intel) { e.Learn.IntelBack(fromIntel(xs)) }
			s.Sender.OnIntel = func(xs []bridge.Intel) { e.Learn.Sighted(fromIntel(xs)) }
		}
	}
	if s.Bridge.Enabled() && e.Cfg.Bridge.Intel {
		s.Relay = bridge.NewRelay()
	}
	key, err := panelKey(e.Cfg.DataDir)
	if err != nil {
		return nil, err
	}
	// v1.1: ключ сессий — случайный и свой, а не производный от пароля:
	// с входом через SSO пароля может не быть вовсе. Смена пароля по-прежнему
	// гасит сессии, вошедшие паролем.
	h := sha256.Sum256(append(key, []byte("|"+e.Cfg.Panel.Password)...))
	s.secret = h[:]
	funcs := template.FuncMap{
		"ago":     ago,
		"clock":   func(t time.Time) string { return t.Local().Format("15:04:05") },
		"hm":      func(t time.Time) string { return t.Local().Format("15:04") },
		"date":    func(t time.Time) string { return t.Local().Format("02.01 15:04") },
		"num":     num,
		"verdict": verdict,
		"botname": func(r store.Row) string {
			if r.Bot != "" {
				return r.Bot
			}
			return shortUA(r.UA)
		},
		"what":     what,
		"kindtext": kindText,
		"pct": func(v, max int) int {
			if max == 0 {
				return 0
			}
			return v * 100 / max
		},
		"left":      func(t time.Time) string { return left(time.Until(t)) },
		"deg":       func(v int) int { return v * 360 / 100 },
		"levelname": levelName,
		"dur":       func(d time.Duration) string { return engineHuman(d) },
		"isnet":     func(s string) bool { return strings.Contains(s, "/") },
		"mul100":    func(v float64) float64 { return v * 100 },
		// v0.7: «=/путь» — точное правило; на экране — путь и пометка.
		"rulename": func(r string) string { return strings.TrimPrefix(r, "=") },
		"exact":    func(r string) bool { return strings.HasPrefix(r, "=") },
		"join": func(xs []string) string {
			out := make([]string, 0, len(xs))
			for _, x := range xs {
				out = append(out, strings.TrimPrefix(x, "p:"))
			}
			return strings.Join(out, " ")
		},
		"pair": func(k, v string) map[string]string { return map[string]string{"K": k, "V": v} },
		// v0.6.1: экран «Серверы».
		"gib": func(v uint64) string { return fmt.Sprintf("%.1f", float64(v)/(1<<30)) },
		"mib": func(v uint64) string { return strconv.FormatUint(v>>20, 10) },
		"usedpct": func(total, free uint64) int {
			if total == 0 {
				return 0
			}
			return int((total - free) * 100 / total)
		},
		"inc":     func(i int) int { return i + 1 },
		"plural":  plural,
		"loadpct": func(v float64) int { return min(100, int(v*100)) }, // v0.6.3: доля одного ядра
		"load":    func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) },
		// v0.3: код страны в ленте (пусто без баз гео).
		"cc": func(ip string) string {
			a, err := netip.ParseAddr(ip)
			if err != nil || e.Geo == nil {
				return ""
			}
			return e.Geo.Lookup(a).Country
		},
	}
	pages, _ := fs.Glob(tmplFS, "tmpl/*.html")
	for _, p := range pages {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "tmpl/"), ".html")
		if name == "layout" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(tmplFS, "tmpl/layout.html", p)
		if err != nil {
			return nil, err
		}
		s.t[name] = t
	}
	return s, nil
}

// Panel — обработчик для TCP: страницы за паролем, API сайтов за токеном.
func (s *Server) Panel() http.Handler {
	m := http.NewServeMux()
	st, _ := fs.Sub(staticFS, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(st))))
	// v0.4.1: манифест портала для SSO — по нему провайдер берёт логотип
	// и цвет портала. Секретов в нём нет, поэтому он открыт и мимо замка.
	m.HandleFunc("GET /.well-known/sso-portal.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		writeJSON(w, 200, map[string]any{"sso_portal": 1, "name": "Aegis",
			"branding": map[string]string{"accent": "#FF3E6C", "logo": "/static/logo.png", "tagline": "Страж сервера"}})
	})
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", s.logout)
	m.HandleFunc("GET /sso/start", s.ssoStart)
	m.HandleFunc("GET /sso/callback.php", s.ssoCallback)
	m.HandleFunc("GET /sso/install.php", s.ssoInstall)
	m.HandleFunc("POST /sso/backchannel.php", s.ssoBackchannel)
	m.HandleFunc("GET /{$}", s.auth(s.summary))
	m.HandleFunc("GET /feed", s.auth(s.feed))
	m.HandleFunc("GET /incidents", s.auth(s.incidentsPage))
	m.HandleFunc("GET /find", s.auth(s.find))
	m.HandleFunc("GET /feed/stream", s.auth(s.stream))
	m.HandleFunc("GET /ip/{ip}", s.auth(s.ipCard))
	m.HandleFunc("POST /ip/{ip}", s.auth(s.csrf(s.ipAction)))
	m.HandleFunc("GET /bans", s.auth(s.bans))
	m.HandleFunc("POST /bans/lift", s.auth(s.csrf(s.liftBan)))
	m.HandleFunc("POST /bans/extend", s.auth(s.csrf(s.extendBan)))
	m.HandleFunc("GET /ssh", s.auth(s.ssh))
	m.HandleFunc("GET /bots", s.auth(s.botsPage))
	m.HandleFunc("POST /bots", s.auth(s.csrf(s.botsSave)))
	m.HandleFunc("GET /health", s.auth(s.healthPage))
	m.HandleFunc("POST /health", s.auth(s.csrf(s.healthCheck)))
	m.HandleFunc("GET /learn", s.auth(s.learnPage))
	m.HandleFunc("POST /learn", s.auth(s.csrf(s.learnAction)))
	m.HandleFunc("GET /allow", s.auth(s.allowPage))
	m.HandleFunc("POST /allow", s.auth(s.csrf(s.allowAdd)))
	m.HandleFunc("GET /audit", s.auth(s.auditPage))
	m.HandleFunc("GET /access", s.auth(s.accessPage))
	m.HandleFunc("POST /access", s.auth(s.csrf(s.accessSet)))
	m.HandleFunc("GET /mode", s.auth(s.modePage))
	m.HandleFunc("POST /mode", s.auth(s.csrf(s.modeSet)))
	// v0.6.1 «Мост»
	m.HandleFunc("GET /servers", s.auth(s.serversPage))
	m.HandleFunc("GET /servers/{name}", s.auth(s.serverPage))
	m.HandleFunc("POST /servers/{name}/cmd", s.auth(s.csrf(s.serverCmd)))
	m.HandleFunc("POST /servers/{name}/label", s.auth(s.csrf(s.serverLabel)))
	m.HandleFunc("POST /v1/bridge", s.apiBridge)
	// API сайтов
	m.HandleFunc("POST /v1/events", s.site(s.apiEvents))
	m.HandleFunc("POST /v1/check", s.site(s.apiCheck))
	m.HandleFunc("GET /v1/ip/{ip}", s.site(s.apiIP))
	// v0.8.1 «Шлюз»: вход в панели вторых серверов.
	m.HandleFunc("GET /node/{num}/enter", s.auth(s.nodeEnter))
	return secure(s.gate(s.withNodes(m)))
}

// Control — обработчик для unix-сокета (только root): управление из CLI.
func (s *Server) Control() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/status", s.apiStatus)
	m.HandleFunc("POST /api/ban", s.apiBan)
	m.HandleFunc("POST /api/unban", s.apiUnban)
	m.HandleFunc("POST /api/allow", s.apiAllow)
	m.HandleFunc("POST /api/allow/remove", s.apiAllowDel)
	m.HandleFunc("GET /api/offenders", func(w http.ResponseWriter, r *http.Request) {
		xs, err := s.E.Offenders(50)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, xs)
	})
	m.HandleFunc("POST /api/resume", s.apiResume)
	m.HandleFunc("POST /api/mode", s.apiMode)
	m.HandleFunc("GET /api/panel", s.apiPanel)
	m.HandleFunc("POST /api/panel", s.apiPanel)
	m.HandleFunc("GET /api/weekly", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"text": s.E.Weekly(time.Now())})
	})
	m.HandleFunc("GET /v1/ip/{ip}", s.apiIP)
	m.HandleFunc("POST /v1/check", s.apiCheck)
	// v0.5: слой «Опыт».
	m.HandleFunc("GET /api/learn", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		writeJSON(w, 200, map[string]any{"status": s.E.Learn.Status(now), "top": s.E.Learn.Top(15),
			"frozen": s.E.Learn.Frozen(), "hold": hold(s.E.Learn), "siege": s.E.Learn.SiegeInfo(now), "campaigns": s.E.Learn.Campaigns(),
			"proposals": s.E.Proposals()})
	})
	m.HandleFunc("GET /api/learn/ip/{ip}", func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.PathValue("ip"))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "нужен адрес"})
			return
		}
		writeJSON(w, 200, s.E.Learn.Explain(ip.Unmap(), time.Now()))
	})
	m.HandleFunc("POST /api/learn/sleep", func(w http.ResponseWriter, r *http.Request) {
		if !s.E.Learn.Cfg.Enabled {
			writeJSON(w, 409, map[string]string{"error": "опыт выключен: [learn] enabled = true"})
			return
		}
		st := s.E.Learn.Sleep(time.Now())
		s.E.Audit("root", "learn_sleep", "", fmt.Sprintf("модель %d", st.Model))
		writeJSON(w, 200, st)
	})
	return m
}

func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

// ---------- вход ----------

func (s *Server) sign(v string) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

// panelKey — 32 случайных байта в data_dir, создаются при первом запуске.
func panelKey(dir string) ([]byte, error) {
	p := filepath.Join(dir, "panel.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	os.MkdirAll(dir, 0o700)
	b := make([]byte, 32)
	rand.Read(b)
	return b, os.WriteFile(p, b, 0o600)
}

// Сессия в cookie: срок.выдана.кто.подпись; «кто» — sub из SSO или «password».
type session struct {
	Sub    string
	Issued time.Time
	Raw    string
}

func (s *Server) session(r *http.Request) session {
	// v0.8.1 «Шлюз»: на втором сервере — человек, вошедший в основную панель.
	if u := s.proxied(r); u != "" {
		return session{Sub: u, Issued: time.Now(), Raw: "proxy|" + u}
	}
	c, err := r.Cookie("aegis")
	if err != nil {
		return session{}
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 {
		return session{}
	}
	body := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(parts[3]), []byte(s.sign("s|"+body))) {
		return session{}
	}
	exp, _ := strconv.ParseInt(parts[0], 10, 64)
	iat, _ := strconv.ParseInt(parts[1], 10, 64)
	sub, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || time.Now().Unix() > exp {
		return session{}
	}
	ss := session{Sub: string(sub), Issued: time.Unix(iat, 0), Raw: c.Value}
	if s.isRevoked(ss.Sub, ss.Issued) || s.isRevoked("sid:"+sid(ss.Raw), ss.Issued) {
		return session{} // провайдер прислал выход или нажали «Выйти»
	}
	if ss.Sub == "password" && s.E.Cfg.Panel.Password == "" {
		return session{}
	}
	return ss
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, sub string) {
	now := time.Now()
	body := fmt.Sprintf("%d.%d.%s", now.Add(12*time.Hour).Unix(), now.Unix(), base64.RawURLEncoding.EncodeToString([]byte(sub)))
	// Lax, а не Strict: после входа браузер приходит редиректом от провайдера.
	http.SetCookie(w, &http.Cookie{Name: "aegis", Value: body + "." + s.sign("s|"+body), Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: secureReq(r), MaxAge: 12 * 3600})
}

func secureReq(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.E.Cfg.Panel.Password == "" && !s.SSO.Enabled() {
			http.Error(w, "Панель выключена: задайте panel.password или sso.issuer в /etc/aegis/aegis.toml", http.StatusForbidden)
			return
		}
		ss := s.session(r)
		if ss.Sub == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// v0.4: сессия по паролю действует только с доверенного места.
		if ss.Sub == "password" && !s.trusted(r).OK {
			http.Redirect(w, r, "/login?e="+urlq("С этого адреса вход только через SSO"), http.StatusSeeOther)
			return
		}
		h(w, r)
	}
}

func (s *Server) csrfToken(r *http.Request) string { return s.sign("c|" + s.session(r).Raw)[:32] }

func (s *Server) csrf(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrfToken(r))) != 1 {
			http.Error(w, "Форма устарела, обновите страницу", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (s *Server) loginData(errText string) map[string]any {
	d := map[string]any{"Title": "Вход", "Error": errText, "Password": s.E.Cfg.Panel.Password != ""}
	if s.SSO.Enabled() {
		if cr := s.SSO.Creds(); cr != nil {
			d["SSO"] = cr.AppName
			if cr.AppName == "" {
				d["SSO"] = "SSO"
			}
		} else {
			d["SSONotInstalled"] = true
		}
	}
	return d
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	d := s.loginData(r.URL.Query().Get("e"))
	if !s.trusted(r).OK {
		d["Password"] = false // замок открыт, а место чужое: только SSO
		d["Outside"] = true
	}
	s.render(w, r, "login", d)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	pw := s.E.Cfg.Panel.Password
	if pw == "" || subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(pw)) != 1 {
		time.Sleep(time.Second) // перебор пароля панели — медленно
		s.render(w, r, "login", s.loginData("Неверный пароль"))
		return
	}
	s.startSession(w, r, "password")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	ss := s.session(r)
	if ss.Sub != "" {
		// v0.8.4: выход гасит саму сессию, а не только куку в браузере, и
		// вместе с ней — входы в панели вторых серверов, открытые из неё.
		s.revoke("sid:" + sid(ss.Raw))
	}
	http.SetCookie(w, &http.Cookie{Name: "aegis", Value: "", Path: "/", MaxAge: -1})
	if ss.Sub != "" && ss.Sub != "password" {
		if u := s.SSO.LogoutURL(r.Context()); u != "" {
			http.Redirect(w, r, u, http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- вход через SSO ----------

// ssoStart — отправить браузер к провайдеру. state, nonce и verifier PKCE
// живут в подписанной cookie на 10 минут.
func (s *Server) ssoStart(w http.ResponseWriter, r *http.Request) {
	f := sso.NewFlow()
	u, err := s.SSO.AuthURL(r.Context(), f)
	if err != nil {
		http.Redirect(w, r, "/login?e="+urlq(err.Error()), http.StatusSeeOther)
		return
	}
	body := f.State + "." + f.Nonce + "." + f.Verifier
	http.SetCookie(w, &http.Cookie{Name: "aegis_flow", Value: body + "." + s.sign("f|"+body), Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: secureReq(r), MaxAge: 600})
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		http.Redirect(w, r, "/login?e="+urlq(msg), http.StatusSeeOther)
	}
	c, err := r.Cookie("aegis_flow")
	http.SetCookie(w, &http.Cookie{Name: "aegis_flow", Value: "", Path: "/", MaxAge: -1})
	if err != nil {
		fail("Вход устарел, начните заново")
		return
	}
	p := strings.Split(c.Value, ".")
	if len(p) != 4 || !hmac.Equal([]byte(p[3]), []byte(s.sign("f|"+strings.Join(p[:3], ".")))) {
		fail("Вход устарел, начните заново")
		return
	}
	f := sso.Flow{State: p[0], Nonce: p[1], Verifier: p[2]}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		fail("Провайдер отказал: " + e)
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		fail("Вход устарел, начните заново")
		return
	}
	cl, err := s.SSO.Exchange(r.Context(), q.Get("code"), f)
	if err != nil {
		fail(err.Error())
		return
	}
	if !s.SSO.Allowed(cl, s.E.Cfg.SSO.MinLevel) {
		fail("У этой учётной записи нет доступа к панели")
		return
	}
	s.startSession(w, r, cl.Sub)
	s.loginNotice(r, cl.Sub)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ssoInstall — ссылка установки от провайдера: билет меняется на реквизиты.
// Билет одноразовый и живёт минуты — он и есть авторизация этого шага.
func (s *Server) ssoInstall(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("ticket")
	d := map[string]any{"Title": "Подключение входа"}
	if t == "" {
		d["Error"] = "В ссылке нет билета"
	} else if cr, err := s.SSO.Install(r.Context(), t); err != nil {
		d["Error"] = err.Error()
	} else {
		d["Done"] = cr
	}
	s.render(w, r, "install", d)
}

// ssoBackchannel — провайдер сообщает о выходе: сессии этого человека,
// выданные раньше, гаснут.
func (s *Server) ssoBackchannel(w http.ResponseWriter, r *http.Request) {
	cl, err := s.SSO.Verify(r.Context(), r.FormValue("logout_token"))
	if err != nil || cl.Events == nil || cl.Nonce != "" {
		http.Error(w, "logout_token не принят", http.StatusBadRequest)
		return
	}
	if _, ok := cl.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		http.Error(w, "нет события выхода", http.StatusBadRequest)
		return
	}
	s.revoke(cl.Sub)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// ---------- страницы ----------

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	data["Page"] = name
	data["Sec"], data["Tabs"] = s.nav(name)
	data["Version"] = Version
	data["Fault"] = s.E.Shield().Err // v0.8.3: включена, но не работает
	data["Observe"] = !s.E.Enforcing() && !s.E.Paused()
	data["Paused"] = s.E.Paused()
	if ss := s.session(r); ss.Sub != "" {
		data["CSRF"] = s.csrfToken(r)
		data["Who"] = ss.Sub
		// v0.4: полоса замка в шапке.
		data["OpenUntil"] = s.OpenUntil()
		data["Here"] = s.trusted(r)
	}
	// v0.3: сначала в буфер — ошибка шаблона не смешивается с половиной
	// страницы, а обрыв соединения клиентом не даёт второй WriteHeader.
	var buf bytes.Buffer
	if err := s.t[name].Execute(&buf, data); err != nil {
		log.Printf("шаблон %s: %v", name, err)
		http.Error(w, "ошибка страницы: "+err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

type tile struct {
	K, V, D string
	Hot     bool
	Href    string
}

// summary — v0.6 (Aegis 2.0): одна главная цифра, график по часам,
// карточка сервера, инциденты и «требует внимания».
func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	day := now.Add(-24 * time.Hour)
	st := s.sumStats(now)
	fails, failIPs, inv, web, aiN, aiBots, hum, humanIPs := st.Fails, st.FailIPs, st.Inv, st.Web, st.AiN, st.AiBots, st.Hum, st.HumanIPs
	active, _ := s.S.Bans(now, true, 100000)
	lastHour := 0
	for _, b := range active {
		if b.At.After(now.Add(-time.Hour)) {
			lastHour++
		}
	}
	recent, _ := s.S.Bans(now, false, 5000)
	inc := incidents(recent, day)
	more := 0
	if len(inc) > 6 {
		more, inc = len(inc)-6, inc[:6]
	}
	logins, _ := s.S.NewLogins(day)
	hourly := st.Hourly
	maxH := 0
	for _, v := range hourly {
		if v > maxH {
			maxH = v
		}
	}
	banLabel := "в бане сейчас"
	if !s.E.Enforcing() {
		banLabel = "был бы в бане сейчас"
	}
	host, _ := os.Hostname()
	sens, sensOK := 0, 0
	for _, src := range []event.Source{event.SourceSSH, event.SourceWeb} {
		sens++
		if i := s.E.Sensor(src); !i.Last.IsZero() && i.Restarts == 0 {
			sensOK++
		}
	}
	topBots := st.TopBots
	s.render(w, r, "summary", map[string]any{
		"Msg": r.URL.Query().Get("m"), "Enforcing": s.E.Enforcing(), "Own": ownViewer(s, r),
		"AllowN": len(s.E.Allow.Prefixes()), "Steps": s.E.Policy.Steps,
		"TopSSH": st.TopSSH, "BotBars": topBars(topBots, nil),
		"Title": "Обзор", "Peers": s.peerCards(), "SelfName": s.E.Cfg.BridgeName(), "SelfTitle": s.serverTitle(s.E.Cfg.BridgeName()), "Fails": fails, "FailIPs": failIPs, "Invalid": inv,
		"InBan": len(active), "LastHour": lastHour, "BanLabel": banLabel, "NewLogins": len(logins),
		"Hourly": hourly, "MaxH": maxH, "Peak": peakHour(hourly, now),
		"Web": web, "Humans": humanIPs, "HumanHits": hum, "AI": aiN, "AIBots": aiBots, "TopBots": topBots,
		"Tracked": s.E.Tracked(), "Host": host, "Load": readSysload(s.E.Cfg.DataDir),
		"Sensors": sens, "SensorsOK": sensOK, "Learn": s.E.Cfg.Learn.Enabled,
		"Incidents": inc, "MoreInc": more, "Attn": s.attention(now),
	})
}

// incidentsPage — v0.6: все кампании за неделю.
func (s *Server) incidentsPage(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	bans, _ := s.S.Bans(now, false, 50000)
	s.render(w, r, "incidents", map[string]any{"Title": "Инциденты", "Days": incidentDays(incidents(bans, now.Add(-7*24*time.Hour)), now)})
}

// peakHour — «пик в 04:00» для подписи графика; пусто, если всё по нулям.
func peakHour(h []int, now time.Time) string {
	best, at := 0, -1
	for i, v := range h {
		if v > best {
			best, at = v, i
		}
	}
	if at < 0 {
		return ""
	}
	t := now.Truncate(time.Hour).Add(time.Duration(at-len(h)+1) * time.Hour)
	return "пик в " + t.Local().Format("15:00") + ", " + num(best)
}

func topBotsDay(st *store.Store, since time.Time) ([][2]string, error) {
	rows, err := st.DB.Query(`SELECT bucket, sum(n) c FROM rollups WHERE source='web' AND hour>=? GROUP BY bucket ORDER BY c DESC`, since.Truncate(time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var b string
		var c int
		rows.Scan(&b, &c)
		out = append(out, [2]string{bucketName(b), num(c)})
	}
	return out, nil
}

func (s *Server) feed(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.Filter{Source: q.Get("src"), Site: q.Get("site"), BotKind: q.Get("bot"), Limit: 100}
	f.MinScore, _ = strconv.Atoi(q.Get("min"))
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	rows, ids, err := s.S.Recent(f)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var next int64
	if len(ids) == f.Limit {
		next = ids[len(ids)-1]
	}
	sites, _ := s.S.Top("site", "source='web' AND site<>''", time.Now().Add(-24*time.Hour), 30)
	s.render(w, r, "feed", map[string]any{"Title": "Лента", "Rows": rows, "F": f, "Next": next, "Sites": sites,
		"Live": f.Before == 0, "Query": r.URL.RawQuery})
}

// stream — живая лента: новые события фрагментами HTML по SSE.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "нет потока", 500)
		return
	}
	q := r.URL.Query()
	minScore, _ := strconv.Atoi(q.Get("min"))
	src, site, bot := q.Get("src"), q.Get("site"), q.Get("bot")
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	c := s.E.Feed.Subscribe()
	defer s.E.Feed.Unsubscribe(c)
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	t := s.t["feed"]
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case row := <-c:
			if row.Score < minScore || (src != "" && row.Source != src) || (site != "" && row.Site != site) {
				continue
			}
			if bot == "human" && row.BotKind != "" || bot != "" && bot != "human" && row.BotKind != bot {
				continue
			}
			var b strings.Builder
			if err := t.ExecuteTemplate(&b, "row", row); err != nil {
				continue
			}
			fmt.Fprintf(w, "data: %s\n\n", strings.ReplaceAll(b.String(), "\n", ""))
			fl.Flush()
		}
	}
}

func (s *Server) ipCard(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ip = ip.Unmap()
	snap := s.E.IPSnapshot(ip)
	prof, _ := s.S.Profile(ip.String())
	bans, _ := s.S.IPBans(ip.String())
	rows, _, _ := s.S.Recent(store.Filter{IP: ip.String(), Limit: 50})
	if snap.Score == 0 && prof.MaxScore > 0 {
		snap.Level = score.OK
	}
	s.render(w, r, "ip", map[string]any{"Title": ip.String(), "IP": ip.String(), "Snap": snap, "Prof": prof,
		"Bans": bans, "Rows": rows, "Msg": r.URL.Query().Get("m")})
}

func (s *Server) ipAction(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ip = ip.Unmap()
	msg := ""
	switch r.FormValue("do") {
	case "ban":
		var ok bool
		ok, err = s.E.ManualBan(ip, 0, "вручную из панели")
		msg = "Бан записан"
		if ok {
			msg = "Забанен"
		}
	case "unban":
		err = s.E.Unban(ip)
		msg = "Бан снят"
	case "allow":
		err = s.E.AddAllow(ip.String(), "из панели")
		msg = "В белом списке"
	}
	if err != nil {
		msg = err.Error()
	}
	s.E.Audit(s.session(r).Sub, r.FormValue("do"), ip.String(), msg)
	http.Redirect(w, r, "/ip/"+ip.String()+"?m="+urlq(msg), http.StatusSeeOther)
}

func (s *Server) liftBan(w http.ResponseWriter, r *http.Request) {
	t := r.FormValue("target")
	msg, key := t+": бан снят", "m"
	if err := s.E.Lift(t); err != nil {
		msg, key = err.Error(), "e"
	}
	s.E.Audit(s.session(r).Sub, "unban", t, msg)
	// v0.8.4: после снятия — на ту же выборку и страницу.
	back := url.Values{key: {msg}}
	for _, k := range []string{"q", "kind", "view", "p"} {
		if v := r.FormValue(k); v != "" {
			back.Set(k, v)
		}
	}
	http.Redirect(w, r, "/bans?"+back.Encode(), http.StatusSeeOther)
}

func (s *Server) ssh(w http.ResponseWriter, r *http.Request) {
	day := time.Now().Add(-24 * time.Hour)
	top, _ := s.S.Top("ip", "source='ssh' AND kind IN ('ssh_fail','ssh_invalid_user')", day, 20)
	users, _ := s.S.Top("user", "source='ssh' AND kind IN ('ssh_fail','ssh_invalid_user')", day, 20)
	logins, _, _ := s.S.Recent(store.Filter{Source: "ssh", Limit: 500})
	var acc []store.Row
	for _, l := range logins {
		if l.Kind == string(event.SSHAccepted) {
			acc = append(acc, l)
		}
	}
	fails, ips := s.S.Count("ssh", "ssh_fail", day)
	s.render(w, r, "ssh", map[string]any{"Title": "SSH", "Top": top, "Users": users, "Accepted": acc,
		"Fails": fails, "IPs": ips, "Hourly": s.S.Hourly("ssh", "ssh_fail", time.Now(), 24)})
}

// v0.3: экран «Здоровье» — сам страж: датчики, очередь, память, диск,
// связи; ниже журнал действий людей.

type hrow struct {
	K, V, D string
	Bad     bool
}

func (s *Server) healthPage(w http.ResponseWriter, r *http.Request) {
	rows := s.healthRows(time.Now())
	bad := 0
	for _, r := range rows {
		if r.Bad {
			bad++
		}
	}
	s.render(w, r, "health", map[string]any{"Title": "Здоровье", "Rows": rows, "Bad": bad,
		"Enforcing": s.E.Enforcing(), "Msg": r.URL.Query().Get("m"), "Err": r.URL.Query().Get("e")})
}

// healthRows — v0.6: проверки «Здоровья» отдельно от страницы: те же строки
// поднимаются в «Требует внимания» на обзоре.
func (s *Server) healthRows(now time.Time) []hrow {
	cfg := s.E.Cfg
	var rows []hrow
	add := func(k, v, d string, bad bool) { rows = append(rows, hrow{k, v, d, bad}) }

	up := now.Sub(s.E.Started)
	add("Агент", "работает "+ago(s.E.Started), "версия "+Version, false)
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	pct := 0.0
	if up > 0 {
		pct = float64(cpu) / float64(up) * 100
	}
	rss := procRSS()
	add("Ресурсы", fmt.Sprintf("%d МБ памяти, %.1f%% ядра", rss>>20, pct),
		fmt.Sprintf("в среднем с запуска; потолок systemd 200 МБ и 25%%; горутин %d", runtime.NumGoroutine()), rss > 150<<20 || pct > 20)
	qn, qc := s.E.Queue()
	add("Очередь событий", fmt.Sprintf("%d из %d", qn, qc), fmt.Sprintf("разобрано с запуска: %s", num(int(s.E.Events.Load()))), qn*2 > qc)

	sensor := func(name string, src event.Source, quiet time.Duration, d string) {
		i := s.E.Sensor(src)
		v, bad := "событий ещё не было", up > quiet
		if !i.Last.IsZero() {
			v, bad = "последнее "+ago(i.Last), now.Sub(i.Last) > quiet
		}
		if i.Restarts > 0 {
			d += fmt.Sprintf("; перезапусков %d, последняя ошибка %s: %s", i.Restarts, ago(i.ErrAt), i.Err)
		}
		add(name, v, d, bad)
	}
	sensor("Датчик SSH", event.SourceSSH, 6*time.Hour, "источник: "+cfg.SSH.Source+"; на открытом сервере попытки идут постоянно, тишина дольше 6 ч — повод проверить")
	files := 0
	if re, err := regexp.Compile(cfg.Web.SiteFrom); err == nil {
		files = len((&sensorpkg.Web{Globs: cfg.Web.Logs, Exclude: cfg.Web.Exclude, SiteFrom: re}).Files())
	}
	sensor("Датчик сайтов", event.SourceWeb, 15*time.Minute, fmt.Sprintf("читает логов: %d", files))
	if li := s.E.Lines(); li.OK+li.Bad > 0 {
		d := ""
		if li.Bad > 0 {
			d = "последняя " + ago(li.At) + ", " + li.Site + ": " + li.Line
		}
		add("Разбор логов сайтов", fmt.Sprintf("за час не разобрано строк: %d из %d", li.Bad, li.OK+li.Bad), d, li.Alarm())
	}
	if len(cfg.API.Sites) > 0 {
		i := s.E.Sensor(event.SourceApp)
		v := "сайты ещё ничего не присылали"
		if !i.Last.IsZero() {
			v = "последнее " + ago(i.Last)
		}
		var names []string
		for _, a := range cfg.API.Sites {
			names = append(names, a.Name)
		}
		add("Сообщения сайтов", v, "по API: "+strings.Join(names, ", "), false)
	}

	var db int64
	for _, f := range []string{"aegis.db", "aegis.db-wal"} {
		if st, err := os.Stat(filepath.Join(cfg.DataDir, f)); err == nil {
			db += st.Size()
		}
	}
	var fs syscall.Statfs_t
	free, total := uint64(0), uint64(0)
	if syscall.Statfs(cfg.DataDir, &fs) == nil {
		free, total = fs.Bavail*uint64(fs.Bsize), fs.Blocks*uint64(fs.Bsize)
	}
	diskBad := total > 0 && free*10 < total
	add("База", fmt.Sprintf("%d МБ", db>>20), fmt.Sprintf("на диске свободно %d ГБ из %d; события хранятся %s", free>>30, total>>30, engineHuman(cfg.Store.Events.Duration)), diskBad)

	mode := "защита отключена: только наблюдение"
	if s.E.Enforcing() {
		mode = "защита включена"
	} else if s.E.Paused() {
		mode = "аварийная пауза"
	}
	fwD, fwBad := fmt.Sprintf("действующих банов: %d; белый список: %d сетей", s.E.ActiveBans(), len(s.E.Allow.Prefixes())), s.E.Paused()
	// v0.8.3: не только намерение, но и настоящая таблица nft.
	if sh := s.E.Shield(); sh.Err != "" {
		mode, fwBad = "баны не действуют: "+sh.Err, true
	} else if s.E.Enforcing() {
		if !sh.Checked.IsZero() {
			fwD += "; таблица сверена " + ago(sh.Checked) + "; отброшено пакетов: " + num(int(sh.Dropped))
		}
		if sh.Restored > 0 {
			fwD += fmt.Sprintf("; восстановлена %s (%s), всего раз с запуска: %d", ago(sh.RestoredAt), sh.Why, sh.Restored)
			fwBad = fwBad || now.Sub(sh.RestoredAt) < 24*time.Hour
			if fwBad {
				mode += ", но таблицу сбрасывали"
			}
		}
	}
	add("Фаервол", mode, fwD, fwBad)
	if sh := s.E.Shield(); sh.Forward != "" {
		add("Контейнеры", "баны на них не действуют", "ядро не приняло цепочку forward: "+sh.Forward, true)
	}
	if n := s.E.Spared(); n > 0 {
		add("Адреса CDN", fmt.Sprintf("набрали на бан за сутки: %d, не забанены", n), "за таким адресом все, кто пришёл через CDN; чтобы видеть настоящих нарушителей, настройте в nginx real_ip", true)
	}

	sso := "не настроен"
	if s.SSO.Enabled() {
		sso = "ждёт ссылку установки"
		if s.SSO.Creds() != nil {
			sso = "вход через " + cfg.SSO.Issuer
		}
	}
	add("SSO", sso, "", false)
	tg := "выключен"
	if s.E.Notify.Enabled() {
		tg = "включён"
		if cfg.Telegram.Weekly {
			tg += ", недельный отчёт по понедельникам в 09:00"
		}
	}
	add("Telegram", tg, fmt.Sprintf("вебхуков: %d", len(cfg.Webhook)), false)
	// v0.6.1 «Мост».
	if s.Sender != nil {
		ok, e := s.Sender.State()
		v, bad := "ещё не отправлял", up > 5*time.Minute
		switch {
		case e != "":
			v, bad = "ошибка: "+e, true
		case !ok.IsZero():
			v, bad = "последняя отправка принята "+ago(ok), now.Sub(ok) > 5*time.Minute
		}
		d := "данные сервера " + s.Sender.Name + " уходят на " + s.Sender.URL
		if !s.E.Notify.Enabled() {
			d += ". Если основной сервер пропадёт, этот заметит, но сообщить не сможет: настройте здесь [telegram]"
		}
		add("Мост", v, d, bad)
		if s.Sender.Follow {
			sh := s.Sender.Shared()
			v, bad := "ещё не приходили", up > 10*time.Minute
			if sh.Settings.Version != "" {
				v, bad = fmt.Sprintf("версия %s, применены %s: белый список %d, правил %d", sh.Settings.Version, ago(sh.Applied), len(sh.Settings.Allow), len(sh.Settings.Rules)), false
			}
			d := "пороги, веса, лестница банов, белый список и правила путей — с основного сервера"
			if sh.Err != "" {
				d, bad = "ошибка: "+sh.Err, true
			}
			add("Общие настройки", v, d, bad)
		}
	}
	if s.Bridge.Enabled() {
		var lost []string
		for _, p := range s.Bridge.List() {
			if p.Stale {
				lost = append(lost, p.Name)
			}
		}
		v := fmt.Sprintf("на связи %d из %d", len(cfg.Bridge.Peers)-len(lost), len(cfg.Bridge.Peers))
		d := ""
		if len(lost) > 0 {
			d = "нет связи: " + strings.Join(lost, ", ")
		}
		add("Серверы", v, d, len(lost) > 0)
	}
	ng, ngBad := "применение выключено (aegis nginx-enable)", false
	if _, err := os.Stat(NginxUnit); err == nil {
		ng = "включено, ещё не применялось"
		if res, ok := nginx.ReadResult(nginx.DefaultPaths(cfg.DataDir)); ok {
			if res.OK {
				ng = fmt.Sprintf("применено %s, действует на %d из %d сайтов", ago(res.At), res.Covered, res.Sites)
			} else {
				ng, ngBad = "ошибка "+ago(res.At)+": "+res.Error, true
			}
		}
	}
	add("Правила ботов", ng, "", ngBad)
	switch {
	case s.E.Geo == nil:
		add("Страна и сеть", "выключено", "geo.enabled = true в конфиге; базы DB-IP Lite, CC BY 4.0", false)
	case !s.E.Geo.Ready():
		add("Страна и сеть", "баз ещё нет", "агент скачает их сам (geo.update) или aegis geo-update", up > time.Hour)
	default:
		b := s.E.Geo.Built()
		add("Страна и сеть", "базы от "+b.Local().Format("02.01.2006"), "IP Geolocation by DB-IP; обновление раз в месяц", now.Sub(b) > 70*24*time.Hour)
	}

	return rows
}

// procRSS — резидентная память процесса из /proc (0, если нет /proc).
func procRSS() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				return v << 10
			}
		}
	}
	return 0
}

// v0.3: экран «Боты» — ИИ-краулеры по сайтам и правила для nginx.

type botLine struct {
	Name, Action string
	N            int
}

type botSite struct {
	Site, Action string
	N            int
	Bots         []botLine
}

// NginxUnit — путь юнита применения; подменяется в тестах.
var NginxUnit = nginx.PathUnit

func (s *Server) botsPage(w http.ResponseWriter, r *http.Request) {
	ai := map[string]bool{}
	for _, n := range bots.AINames() {
		ai[n] = true
	}
	rules, _ := s.S.BotRules()
	act := map[[2]string]string{}
	for _, ru := range rules {
		act[[2]string{ru.Site, ru.Bot}] = ru.Action
	}
	hits, _ := s.S.BotHits(time.Now().Add(-7 * 24 * time.Hour))
	total := map[string]int{}
	sites := map[string]*botSite{}
	site := func(name string) *botSite {
		if sites[name] == nil {
			sites[name] = &botSite{Site: name, Action: act[[2]string{name, nginx.Any}]}
		}
		return sites[name]
	}
	for _, h := range hits {
		if !ai[h.Bot] || h.Site == "" {
			continue
		}
		total[h.Bot] += h.N
		st := site(h.Site)
		st.N += h.N
		st.Bots = append(st.Bots, botLine{Name: h.Bot, N: h.N, Action: act[[2]string{h.Site, h.Bot}]})
	}
	// Правила для сайтов и ботов без трафика за неделю тоже показываем:
	// форма сохраняет весь набор разом, иначе они бы потерялись.
	for _, ru := range rules {
		if ru.Site == nginx.Any {
			continue
		}
		st := site(ru.Site)
		if ru.Bot == nginx.Any {
			continue
		}
		found := false
		for _, b := range st.Bots {
			found = found || b.Name == ru.Bot
		}
		if !found {
			st.Bots = append(st.Bots, botLine{Name: ru.Bot, Action: ru.Action})
		}
	}
	for _, ru := range rules {
		if ru.Site == nginx.Any && ru.Bot != nginx.Any {
			if _, ok := total[ru.Bot]; !ok {
				total[ru.Bot] = 0
			}
		}
	}
	var global []botLine
	for n, c := range total {
		global = append(global, botLine{Name: n, N: c, Action: act[[2]string{nginx.Any, n}]})
	}
	sort.Slice(global, func(i, j int) bool {
		return global[i].N > global[j].N || global[i].N == global[j].N && global[i].Name < global[j].Name
	})
	var list []botSite
	for _, st := range sites {
		sort.Slice(st.Bots, func(i, j int) bool { return st.Bots[i].N > st.Bots[j].N })
		list = append(list, *st)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].N > list[j].N || list[i].N == list[j].N && list[i].Site < list[j].Site
	})

	res, applied := nginx.ReadResult(nginx.DefaultPaths(s.E.Cfg.DataDir))
	_, err := os.Stat(NginxUnit)
	s.render(w, r, "bots", map[string]any{"Title": "Боты", "All": act[[2]string{nginx.Any, nginx.Any}],
		"Global": global, "Sites": list, "Enabled": err == nil, "Result": res, "Applied": applied,
		"Msg": r.URL.Query().Get("m")})
}

func (s *Server) botsSave(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	var rules []nginx.Rule
	var stored []store.BotRule
	for k, v := range r.PostForm {
		f := strings.Split(k, "|")
		if len(f) != 3 || f[0] != "a" || len(v) == 0 || v[0] == "" {
			continue
		}
		ru := nginx.Rule{Site: strings.ToLower(f[1]), Bot: f[2], Action: v[0]}
		if err := ru.Validate(); err != nil {
			http.Redirect(w, r, "/bots?m="+urlq(err.Error()), http.StatusSeeOther)
			return
		}
		rules = append(rules, ru)
		stored = append(stored, store.BotRule{Site: ru.Site, Bot: ru.Bot, Action: ru.Action})
	}
	conf, err := nginx.Render(rules, bots.AINames())
	if err == nil {
		err = s.S.SetBotRules(stored)
	}
	msg := fmt.Sprintf("Сохранено правил: %d.", len(rules))
	if err != nil {
		msg = err.Error()
	} else if _, e := os.Stat(NginxUnit); e != nil {
		msg += " В nginx пока не применяются: на сервере один раз aegis nginx-enable."
	} else if e := nginx.Stage(nginx.DefaultPaths(s.E.Cfg.DataDir), conf); e != nil {
		msg = "заготовка для nginx: " + e.Error()
	} else {
		msg += " Применяю в nginx (с проверкой nginx -t), итог — ниже через пару секунд."
	}
	s.E.Audit(s.session(r).Sub, "bots", "", msg)
	http.Redirect(w, r, "/bots?m="+urlq(msg), http.StatusSeeOther)
}

// viewer — адрес того, кто смотрит панель. За своим nginx — X-Real-IP
// (верим заголовку только с петли), через SSH-туннель — петля.
func viewer(r *http.Request) netip.Addr {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	a = a.Unmap()
	if a.IsLoopback() {
		if x, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
			return x.Unmap()
		}
	}
	return a
}

func (s *Server) modePage(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	ip := viewer(r)
	own, why := s.E.Allow.Allowed(ip)
	active, _ := s.S.Bans(now, true, 100000)
	would := 0
	for _, b := range active {
		if !b.Applied {
			would++
		}
	}
	day, _ := s.S.Bans(now.Add(-24*time.Hour), false, 100000)
	dayN := 0
	for _, b := range day {
		if b.At.After(now.Add(-24 * time.Hour)) {
			dayN++
		}
	}
	s.render(w, r, "mode", map[string]any{"Title": "Режим", "Mode": s.E.Mode(), "Enforcing": s.E.Enforcing(),
		"Viewer": ip.String(), "Own": own, "Why": why, "Would": would, "Day": dayN,
		"Allow": s.E.Allow.Prefixes(), "T": s.E.Cfg.Score.Thresholds, "Steps": s.E.Policy.Steps,
		"Msg": r.URL.Query().Get("m")})
}

// modeSet — рубильник. Включить защиту (баны) можно, только если адрес смотрящего
// в белом списке: иначе первым забаненным легко оказаться самому.
func (s *Server) modeSet(w http.ResponseWriter, r *http.Request) {
	msg := ""
	switch r.FormValue("do") {
	case "enforce":
		ip := viewer(r)
		if own, _ := s.E.Allow.Allowed(ip); !own {
			msg = "Ваш адрес " + ip.String() + " не в белом списке, сначала добавьте его"
			break
		}
		if r.FormValue("confirm") != "on" {
			msg = "Отметьте подтверждение"
			break
		}
		if err := s.E.SetMode("enforce"); err != nil {
			msg = err.Error()
			break
		}
		msg = "Защита включена"
		s.modeLog(r, "enforce")
	case "observe":
		if err := s.E.SetMode("observe"); err != nil {
			msg = err.Error()
			break
		}
		msg = "Защита отключена: правила Aegis сняты, наблюдение продолжается"
		s.modeLog(r, "observe")
	case "resume":
		if err := s.E.Resume(); err != nil {
			msg = err.Error()
			break
		}
		msg = "Пауза снята"
	}
	if do := r.FormValue("do"); do != "" {
		s.E.Audit(s.session(r).Sub, "mode", do, msg+" (адрес "+viewer(r).String()+")")
	}
	back := "/mode"
	if r.FormValue("back") == "/" {
		back = "/" // v0.6.3: щит на обзоре
	}
	http.Redirect(w, r, back+"?m="+urlq(msg), http.StatusSeeOther)
}

func (s *Server) modeLog(r *http.Request, mode string) {
	txt := "Aegis: защита отключена — только наблюдение"
	if mode == "enforce" {
		txt = "Aegis: защита включена"
	}
	s.E.Notify.Now(fmt.Sprintf("%s (адрес %s)", txt, viewer(r)))
}

func (s *Server) apiMode(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if err := s.E.SetMode(q.Mode); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "mode", q.Mode, "из командной строки")
	writeJSON(w, 200, map[string]any{"mode": s.E.Mode(), "enforcing": s.E.Enforcing()})
}

// ---------- API ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type ipReq struct {
	IP   string `json:"ip"`
	TTL  string `json:"ttl"`
	Note string `json:"note"`
}

func readIP(r *http.Request) (ipReq, netip.Addr, error) {
	return readIPBody(r)
}

func readIPBody(r *http.Request) (ipReq, netip.Addr, error) {
	var q ipReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		return q, netip.Addr{}, err
	}
	a, err := netip.ParseAddr(strings.TrimSpace(q.IP))
	return q, a.Unmap(), err
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	mode := s.E.Mode()
	if s.E.Paused() {
		mode += " (аварийная пауза)"
	}
	fails, ips := s.S.Count("ssh", "ssh_fail", time.Now().Add(-24*time.Hour))
	fw := "ok"
	if sh := s.E.Shield(); sh.Err != "" {
		fw = sh.Err
	} else if !s.E.Enforcing() {
		fw = "off"
	}
	cont := fw // v0.8.4: действуют ли баны на контейнеры
	if sh := s.E.Shield(); fw == "ok" && !s.E.Cfg.Ban.Forward {
		cont = "off"
	} else if fw == "ok" && sh.Forward != "" {
		cont = sh.Forward
	}
	writeJSON(w, 200, map[string]any{
		"firewall": fw, "containers": cont, "unparsed_1h": s.E.Lines().Bad,
		"version": Version, "mode": mode, "enforcing": s.E.Enforcing(), "started": s.E.Started,
		"events": s.E.Events.Load(), "tracked_ips": s.E.Tracked(), "active_bans": s.E.ActiveBans(),
		"ssh_fail_24h": fails, "ssh_fail_ips_24h": ips, "allow": prefixes(s.E.Allow.Prefixes()),
	})
}

func prefixes(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func (s *Server) apiBan(w http.ResponseWriter, r *http.Request) {
	var q ipReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	var ttl time.Duration
	var err error
	if q.TTL != "" {
		if ttl, err = time.ParseDuration(q.TTL); err != nil {
			writeJSON(w, 400, map[string]string{"error": "ttl: " + err.Error()})
			return
		}
	}
	if p, perr := netip.ParsePrefix(strings.TrimSpace(q.IP)); perr == nil {
		applied, err := s.E.ManualBanNet(p, ttl, q.Note)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		s.E.Audit("cli", "ban", p.Masked().String(), q.Note)
		writeJSON(w, 200, map[string]any{"net": p.Masked().String(), "applied": applied})
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(q.IP))
	ip = ip.Unmap()
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	applied, err := s.E.ManualBan(ip, ttl, q.Note)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "ban", ip.String(), q.Note)
	writeJSON(w, 200, map[string]any{"ip": ip.String(), "applied": applied})
}

func (s *Server) apiUnban(w http.ResponseWriter, r *http.Request) {
	var q ipReq
	err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q)
	if err == nil {
		err = s.E.Lift(strings.TrimSpace(q.IP))
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "unban", q.IP, "")
	writeJSON(w, 200, map[string]any{"target": q.IP, "unbanned": true})
}

func (s *Server) apiAllow(w http.ResponseWriter, r *http.Request) {
	var q ipReq
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if err := s.E.AddAllow(q.IP, q.Note); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "allow", q.IP, q.Note)
	writeJSON(w, 200, map[string]any{"allowed": q.IP})
}

func (s *Server) apiAllowDel(w http.ResponseWriter, r *http.Request) {
	var q ipReq
	err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q)
	if err == nil {
		err = s.E.RemoveAllow(q.IP)
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "allow_del", q.IP, "")
	writeJSON(w, 200, map[string]any{"removed": q.IP})
}

func (s *Server) apiResume(w http.ResponseWriter, r *http.Request) {
	if err := s.E.Resume(); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.E.Audit("cli", "resume", "", "")
	writeJSON(w, 200, map[string]any{"resumed": true, "enforcing": s.E.Enforcing()})
}

// site — проверка токена сайта; имя сайта кладётся в заголовок запроса.
func (s *Server) site(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		for _, a := range s.E.Cfg.API.Sites {
			if tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.Token)) == 1 {
				r.Header.Set("X-Aegis-Site", a.Name)
				h(w, r)
				return
			}
		}
		writeJSON(w, 401, map[string]string{"error": "нужен токен сайта"})
	}
}

type siteEvent struct {
	Site     string `json:"site"`
	Kind     string `json:"kind"`
	IP       string `json:"ip"`
	UA       string `json:"ua"`
	UserHash string `json:"user_hash"`
	Action   string `json:"action"`
}

// apiEvents — POST /v1/events: сайт сообщает о входе, регистрации, боте.
// Логин не передаётся: только хеш с солью сайта (user_hash), и он не хранится.
func (s *Server) apiEvents(w http.ResponseWriter, r *http.Request) {
	var q siteEvent
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	ip, err := netip.ParseAddr(q.IP)
	if err != nil || !event.AppKinds[event.Kind(q.Kind)] {
		writeJSON(w, 400, map[string]string{"error": "нужны ip и kind: login_fail|login_ok|signup|signup_bot|reset|blocked"})
		return
	}
	site := r.Header.Get("X-Aegis-Site")
	ev := event.Event{Time: time.Now(), Source: event.SourceApp, Kind: event.Kind(q.Kind), IP: ip.Unmap(), Site: site, UA: q.UA}
	select {
	case s.E.In <- ev:
		writeJSON(w, 202, map[string]any{"ok": true})
	default:
		writeJSON(w, 503, map[string]string{"error": "очередь полна"})
	}
}

// apiCheck — POST /v1/check: что сервер знает об адресе. Ответ сразу из
// памяти, без DNS и базы: сайт ждёт не дольше 150 мс и при молчании
// работает по своим правилам (fail-open).
func (s *Server) apiCheck(w http.ResponseWriter, r *http.Request) {
	var q siteEvent
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&q); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	ip, err := netip.ParseAddr(q.IP)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "ip"})
		return
	}
	writeJSON(w, 200, s.check(ip.Unmap(), q.UA))
}

type checkResp struct {
	IP      string   `json:"ip"`
	Score   int      `json:"score"`
	Level   string   `json:"level"`
	Advice  string   `json:"advice"` // allow | step_up | deny
	Reasons []string `json:"reasons"`
	Banned  bool     `json:"banned"`
	Own     bool     `json:"own"`
	Bot     string   `json:"bot,omitempty"`
	BotKind string   `json:"bot_kind,omitempty"`
}

func (s *Server) check(ip netip.Addr, ua string) checkResp {
	sn := s.E.IPSnapshot(ip)
	c := checkResp{IP: ip.String(), Score: sn.Score, Level: string(sn.Level), Banned: !sn.Banned.IsZero(), Own: sn.Own != "", Reasons: []string{}}
	if c.Level == "" {
		c.Level = string(score.OK)
	}
	for _, r := range sn.Reasons {
		c.Reasons = append(c.Reasons, fmt.Sprintf("%s (+%.0f)", r.Text, r.Points))
	}
	b := sn.Bot
	if b.Kind == bots.Human && ua != "" {
		b = bots.Identify(ua)
	}
	c.Bot, c.BotKind = b.Name, string(b.Kind)
	switch {
	case c.Own:
		c.Advice = "allow"
	case c.Banned || sn.Level == score.Ban:
		c.Advice = "deny"
	case sn.Level == score.Limit || sn.Level == score.Watch || sn.BotOK == bots.Fake:
		c.Advice = "step_up"
	case sn.Learn.Live >= learnStepUp:
		// v0.7: опыт в совете или бою узнал схему прошлых атак — сайт
		// спрашивает капчу раньше, чем адрес наберёт счёт поведением.
		c.Advice = "step_up"
		for _, r := range sn.Learn.Reasons {
			if r.Mode == "advise" || r.Mode == "active" {
				c.Reasons = append(c.Reasons, fmt.Sprintf("опыт: %s (+%.0f)", r.Text, r.Points))
			}
		}
	default:
		c.Advice = "allow"
	}
	return c
}

func (s *Server) apiIP(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "ip"})
		return
	}
	ip = ip.Unmap()
	prof, _ := s.S.Profile(ip.String())
	bans, _ := s.S.IPBans(ip.String())
	writeJSON(w, 200, map[string]any{"check": s.check(ip, ""), "profile": prof, "bans": bans})
}

// ---------- помощники ----------

func sum(xs []int) int {
	n := 0
	for _, x := range xs {
		n += x
	}
	return n
}

func num(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 4 {
		return s
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteString(" ")
		}
		b.WriteRune(c)
	}
	return b.String()
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "только что"
	case d < time.Hour:
		return fmt.Sprintf("%d мин назад", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d ч назад", int(d.Hours()))
	}
	return t.Local().Format("02.01.2006")
}

func left(d time.Duration) string {
	switch {
	case d <= 0:
		return "истёк"
	case d < time.Hour:
		return fmt.Sprintf("ещё %d мин", int(d.Minutes())+1)
	case d < 48*time.Hour:
		return fmt.Sprintf("ещё %d ч", int(d.Hours()))
	}
	return fmt.Sprintf("ещё %d сут", int(d.Hours()/24))
}

func shortUA(ua string) string {
	switch {
	case ua == "" || ua == "-":
		return "без UA"
	case strings.Contains(ua, "iPhone"):
		return "iPhone"
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "Edg/"):
		return "Edge"
	case strings.Contains(ua, "Firefox/"):
		return "Firefox"
	case strings.Contains(ua, "Chrome/"):
		return "Chrome"
	case strings.Contains(ua, "Safari/"):
		return "Safari"
	}
	if len(ua) > 24 {
		return ua[:24] + "…"
	}
	return ua
}

// what — что сделал гость, одной строкой.
func what(r store.Row) string {
	switch r.Source {
	case "ssh":
		u := strings.TrimPrefix(r.User, "?")
		switch r.Kind {
		case "ssh_fail":
			return "sshd · пароль " + u
		case "ssh_invalid_user":
			return "sshd · нет имени " + u
		case "ssh_accepted":
			return "sshd · вошёл " + u
		}
		return "sshd · обрыв"
	case "app":
		return r.Site + " · " + kindText(r.Kind)
	}
	p := r.Path
	if len(p) > 60 {
		p = p[:60] + "…"
	}
	return r.Site + " " + p
}

func kindText(k string) string {
	switch k {
	case "login_fail":
		return "неудачный вход"
	case "login_ok":
		return "вход"
	case "signup":
		return "регистрация"
	case "signup_bot":
		return "бот на регистрации"
	case "reset":
		return "сброс пароля"
	case "blocked":
		return "закрыт сайтом"
	}
	return k
}

type chip struct{ Class, Text string }

func verdict(r store.Row) chip {
	switch {
	case r.Score >= 90:
		return chip{"c-ban", fmt.Sprintf("бан · %d", r.Score)}
	case r.Score >= 40:
		return chip{"c-w", fmt.Sprintf("подозр. · %d", r.Score)}
	case r.Kind == "ssh_accepted":
		return chip{"c-ok", "вход"}
	case r.BotKind == "search":
		return chip{"c-ok", "поисковик"}
	case r.BotKind == "ai":
		return chip{"c-ai", "ИИ"}
	case r.BotKind == "tool":
		return chip{"c-w", fmt.Sprintf("скрипт · %d", r.Score)}
	case r.BotKind == "preview":
		return chip{"c-ok", "превью"}
	case r.Score > 0:
		return chip{"c-w", fmt.Sprintf("%d", r.Score)}
	case r.Source == "web" && r.BotKind == "":
		return chip{"c-h", "человек"}
	}
	return chip{"c-h", "—"}
}

func levelName(l score.Level) string {
	switch l {
	case score.Ban:
		return "бан"
	case score.Limit:
		return "ограничить"
	case score.Watch:
		return "наблюдать"
	}
	return "норма"
}

func bucketName(b string) string {
	switch b {
	case "human":
		return "Люди и прочие"
	case "search":
		return "Поисковики"
	case "ai":
		return "ИИ-краулеры"
	case "preview":
		return "Превью ссылок"
	case "tool":
		return "Скрипты и сканеры"
	case "bot":
		return "Прочие боты"
	}
	return b
}

func urlq(s string) string {
	r := strings.NewReplacer("%", "%25", "&", "%26", "+", "%2B", " ", "+", "#", "%23", "?", "%3F")
	return r.Replace(s)
}

func engineHuman(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%d сут", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d ч", d/time.Hour)
	}
	return fmt.Sprintf("%d мин", d/time.Minute)
}

// healthCheck — v0.9: сверить фаервол сейчас, не дожидаясь минуты.
func (s *Server) healthCheck(w http.ResponseWriter, r *http.Request) {
	was := s.E.Shield().Restored
	s.E.CheckFirewall()
	sh := s.E.Shield()
	k, m := "m", fmt.Sprintf("Фаервол проверен: таблица и баны на месте, действующих банов: %d", s.E.ActiveBans())
	switch {
	case !s.E.Enforcing():
		k, m = "e", "Защита отключена: таблицы блокировок сейчас нет"
	case sh.Err != "":
		k, m = "e", "Баны не действуют: "+sh.Err
	case sh.Restored > was:
		k, m = "e", "Таблица была повреждена ("+sh.Why+"), Aegis восстановил её вместе с банами"
	}
	s.E.Audit(s.session(r).Sub, "firewall_check", "", m)
	http.Redirect(w, r, "/health?"+k+"="+urlq(m), http.StatusSeeOther)
}
