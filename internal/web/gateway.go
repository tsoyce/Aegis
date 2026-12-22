package web

// v0.8.1 «Шлюз»: панели вторых серверов через основную.
//
// Вход один — в основную панель (TSOY ID или пароль). Панель второго
// сервера открывается по адресу aegis-<номер>.example.com: nginx отдаёт его
// той же основной панели, она проверяет вход и замок и передаёт запрос на
// второй сервер через обратный SSH-туннель, который второй сервер сам
// держит к основному (127.0.0.1:8792 → его 127.0.0.1:8790). Портов наружу на
// втором сервере нет.
//
// Как второй сервер узнаёт человека: основная панель подписывает каждый
// запрос заголовком X-Aegis-Proxy (общий секрет моста, метод, путь,
// время ±60 с). Второй сервер верит заголовку только с петли и только с
// [bridge] gateway = true.
//
// Куки основной панели на чужой адрес не летят, поэтому вход на адрес
// второго сервера — коротким билетом: основная панель (где ты уже вошёл)
// выдаёт билет на минуту, адрес второго сервера меняет его на свою куку.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/config"
)

const (
	proxyHeader = "X-Aegis-Proxy"
	proxySkew   = 60 * time.Second
	nodeCookie  = "aegis_node"
	ticketTTL   = time.Minute
	nodeSession = 12 * time.Hour
)

// ---------- второй сервер: верить основной панели ----------

func proxySign(secret, peer, method, uri, user string, ts int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "aegis-proxy-v1\n%s\n%s\n%s\n%s\n%d", peer, method, uri, user, ts)
	return hex.EncodeToString(m.Sum(nil))
}

// proxyHeaderValue — заголовок для запроса на второй сервер.
func proxyHeaderValue(secret, peer, method, uri, user string, now time.Time) string {
	ts := now.Unix()
	return fmt.Sprintf("%d.%s.%s", ts, base64.RawURLEncoding.EncodeToString([]byte(user)), proxySign(secret, peer, method, uri, user, ts))
}

// proxied — кто пришёл через основную панель; пусто — заголовка нет или он
// не сошёлся.
func (s *Server) proxied(r *http.Request) string {
	h := r.Header.Get(proxyHeader)
	b := s.E.Cfg.Bridge
	if h == "" || !b.Gateway || b.Secret == "" {
		return ""
	}
	if a := remoteAddr(r); !a.IsLoopback() {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) != 3 {
		return ""
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return ""
	}
	if d := time.Since(time.Unix(ts, 0)); d > proxySkew || d < -proxySkew {
		return ""
	}
	user, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(user) == 0 || len(user) > 200 {
		return ""
	}
	want := proxySign(b.Secret, b.Name, r.Method, r.URL.RequestURI(), string(user), ts)
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return ""
	}
	return string(user)
}

// remoteAddr — адрес соединения, без X-Real-IP.
func remoteAddr(r *http.Request) netip.Addr {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

// ---------- основная панель: адреса вторых серверов ----------

func (s *Server) nodeHost(p config.BridgePeer) string {
	if p.Number == 0 || p.Tunnel == "" || s.E.Cfg.Bridge.NodeHost == "" {
		return ""
	}
	return fmt.Sprintf(s.E.Cfg.Bridge.NodeHost, p.Number)
}

// NodeURL — адрес панели второго сервера ("" — не настроен).
func (s *Server) NodeURL(name string) string {
	for _, p := range s.E.Cfg.Bridge.Peers {
		if p.Name == name {
			if h := s.nodeHost(p); h != "" {
				return "https://" + h + "/"
			}
		}
	}
	return ""
}

// nodeFor — какой второй сервер обслуживает этот адрес.
func (s *Server) nodeFor(r *http.Request) (config.BridgePeer, bool) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, p := range s.E.Cfg.Bridge.Peers {
		if h := s.nodeHost(p); h != "" && h == host {
			return p, true
		}
	}
	return config.BridgePeer{}, false
}

// withNodes — запросы на адреса вторых серверов уходят в шлюз, остальные —
// в основную панель.
func (s *Server) withNodes(main http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := s.nodeFor(r); ok {
			s.node(w, r, p)
			return
		}
		main.ServeHTTP(w, r)
	})
}

// pass — кого и как основная панель пустила на адрес второго сервера.
type pass struct {
	User string
	// v0.8.4: запомненное устройство, с которого вошли в основную (0 — вошли
	// с доверенного адреса). Его кука на адрес второго сервера не летит, и
	// без этой пометки вход закрывал второй сервер от владельца.
	Dev int64
	SID string // след сессии основной панели: выход из неё гасит и этот вход
}

func (p pass) sealed(s *Server, kind string, num int, exp int64) string {
	body := fmt.Sprintf("%d.%d.%s", num, exp, base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%d\n%s\n%s", p.Dev, p.SID, p.User))))
	return body + "." + s.sign(kind+"|"+body)
}

// readPass — «номер.срок.кто.подпись» с меткой kind; life — на сколько такие
// выдаются: из срока получается, когда выдан.
func (s *Server) readPass(kind, v string, num int, life time.Duration) (pass, bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return pass{}, false
	}
	body := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(parts[3]), []byte(s.sign(kind+"|"+body))) {
		return pass{}, false
	}
	if n, _ := strconv.Atoi(parts[0]); n != num {
		return pass{}, false
	}
	exp, _ := strconv.ParseInt(parts[1], 10, 64)
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	f := strings.SplitN(string(raw), "\n", 3)
	if err != nil || time.Now().Unix() > exp || len(f) != 3 || f[2] == "" {
		return pass{}, false
	}
	p := pass{SID: f[1], User: f[2]}
	p.Dev, _ = strconv.ParseInt(f[0], 10, 64)
	// Выход у провайдера и кнопка «Выйти» гасят и вход во вторые серверы.
	issued := time.Unix(exp, 0).Add(-life)
	if s.isRevoked(p.User, issued) || (p.SID != "" && s.isRevoked("sid:"+p.SID, issued)) {
		return pass{}, false
	}
	return p, true
}

// nodeTrust — v0.8.4: на адрес второго сервера пришли с билетом или кукой,
// выданными запомненному устройству, и его с тех пор не забыли.
func (s *Server) nodeTrust(r *http.Request) (int64, bool) {
	p, ok := s.nodeFor(r)
	if !ok {
		return 0, false
	}
	var ps pass
	if r.URL.Path == "/_aegis/enter" {
		ps, ok = s.readPass("t", r.URL.Query().Get("t"), p.Number, ticketTTL)
	} else if c, err := r.Cookie(nodeCookie); err == nil {
		ps, ok = s.readPass("n", c.Value, p.Number, nodeSession)
	} else {
		return 0, false
	}
	return ps.Dev, ok && ps.Dev != 0
}

// nodeEnter — GET /node/{num}/enter на основной панели: ты здесь вошёл,
// вот билет на минуту для адреса второго сервера.
func (s *Server) nodeEnter(w http.ResponseWriter, r *http.Request) {
	num, _ := strconv.Atoi(r.PathValue("num"))
	for _, p := range s.E.Cfg.Bridge.Peers {
		if p.Number == num && s.nodeHost(p) != "" {
			back := safeBack(r.URL.Query().Get("back"))
			ss := s.session(r)
			t := pass{User: ss.Sub, Dev: s.trusted(r).Device, SID: sid(ss.Raw)}.sealed(s, "t", num, time.Now().Add(ticketTTL).Unix())
			http.Redirect(w, r, "https://"+s.nodeHost(p)+"/_aegis/enter?t="+url.QueryEscape(t)+"&back="+url.QueryEscape(back), http.StatusSeeOther)
			return
		}
	}
	http.NotFound(w, r)
}

func safeBack(v string) string {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") || strings.HasPrefix(v, "/_aegis/") {
		return "/"
	}
	return v
}

func (s *Server) nodeEnterURL(p config.BridgePeer) string {
	return strings.TrimRight(s.E.Cfg.Bridge.PanelURL, "/") + "/node/" + strconv.Itoa(p.Number) + "/enter"
}

// node — всё, что приходит на адрес второго сервера.
func (s *Server) node(w http.ResponseWriter, r *http.Request, p config.BridgePeer) {
	enter := s.nodeEnterURL(p)
	switch {
	case r.URL.Path == "/_aegis/enter":
		ps, ok := s.readPass("t", r.URL.Query().Get("t"), p.Number, ticketTTL)
		if !ok {
			http.Error(w, "Билет входа недействителен или просрочен: откройте панель сервера заново из основной.", http.StatusForbidden)
			return
		}
		exp := time.Now().Add(nodeSession).Unix()
		http.SetCookie(w, &http.Cookie{Name: nodeCookie, Value: ps.sealed(s, "n", p.Number, exp), Path: "/", HttpOnly: true,
			Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: int(nodeSession / time.Second)})
		s.E.Audit(ps.User, "node_enter", p.Name, "вход в панель сервера через основную, адрес "+viewer(r).String())
		http.Redirect(w, r, safeBack(r.URL.Query().Get("back")), http.StatusSeeOther)
		return
	case strings.HasPrefix(r.URL.Path, "/v1/") || strings.HasPrefix(r.URL.Path, "/sso/") || r.URL.Path == "/login":
		// API и вход второго сервера через шлюз не открываются: вход — только основной.
		if r.URL.Path == "/login" {
			http.Redirect(w, r, enter+"?back=/", http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
		return
	case r.URL.Path == "/logout":
		http.SetCookie(w, &http.Cookie{Name: nodeCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
		http.Redirect(w, r, strings.TrimRight(s.E.Cfg.Bridge.PanelURL, "/")+"/", http.StatusSeeOther)
		return
	}
	user := ""
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		c, err := r.Cookie(nodeCookie)
		ok := false
		if err == nil {
			var ps pass
			ps, ok = s.readPass("n", c.Value, p.Number, nodeSession)
			user = ps.User
		}
		if !ok {
			if r.Method != http.MethodGet {
				http.Error(w, "Сессия истекла: откройте страницу заново.", http.StatusForbidden)
				return
			}
			http.Redirect(w, r, enter+"?back="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
	}
	s.proxyTo(w, r, p, user)
}

func (s *Server) proxyTo(w http.ResponseWriter, r *http.Request, p config.BridgePeer, user string) {
	clientIP := viewer(r).String()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: p.Tunnel})
			pr.Out.Host = p.Tunnel
			h := pr.Out.Header
			for _, k := range []string{"Cookie", "Authorization", proxyHeader, "X-Forwarded-For", "X-Forwarded-Host"} {
				h.Del(k)
			}
			h.Set("X-Real-IP", clientIP)
			h.Set("X-Forwarded-Proto", "https")
			if user != "" {
				h.Set(proxyHeader, proxyHeaderValue(p.Secret, p.Name, pr.Out.Method, pr.Out.URL.RequestURI(), user, time.Now()))
			}
		},
		// Куки второго сервера на его адрес не ставятся: вход держит шлюз.
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			return nil
		},
		FlushInterval: -1, // живая лента (SSE)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Нет связи с сервером "+p.Name+": туннель к нему не поднят. Проверьте на нём systemctl status aegis-tunnel.", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}
