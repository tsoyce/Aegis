package web

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeIdP — провайдер OIDC с порталами по билету, как в SSO-установке.
type fakeIdP struct {
	t       *testing.T
	srv     *httptest.Server
	key     *rsa.PrivateKey
	sub     string // кто входит
	level   int
	aud     string // подменить aud
	badSig  bool
	pending map[string][2]string // code → nonce, challenge
}

func newIdP(t *testing.T) *fakeIdP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &fakeIdP{t: t, key: k, sub: "owner-sub", pending: map[string][2]string{}}
	m := http.NewServeMux()
	m.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/jwks.json", "end_session_endpoint": p.srv.URL + "/logout"})
	})
	m.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}})
	})
	m.HandleFunc("/portal/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("ticket") != "good" {
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Ссылка установки недействительна"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "app_name": "Test ID", "issuer": p.srv.URL, "client_id": "cli_aegis",
			"client_secret": "s3cret", "redirect_uri": "https://panel.example/sso/callback.php",
			"owner": map[string]string{"sub": "owner-sub", "name": "Владелец"}})
	})
	m.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "cli_aegis" || r.FormValue("client_secret") != "s3cret" {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		pc, ok := p.pending[r.FormValue("code")]
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != pc[1] {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		aud := "cli_aegis"
		if p.aud != "" {
			aud = p.aud
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": p.jwt(map[string]any{"iss": p.srv.URL, "sub": p.sub, "aud": aud,
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": pc[0], "access_level": p.level})})
	})
	p.srv = httptest.NewServer(m)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIdP) jwt(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	b, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if p.badSig {
		sig[0] ^= 0xff
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// authorize — то, что сделал бы провайдер после входа человека.
func (p *fakeIdP) authorize(loc string) (code, state string) {
	u, _ := url.Parse(loc)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "cli_aegis" || !strings.Contains(q.Get("scope"), "roles") {
		p.t.Fatalf("authorize: %s", loc)
	}
	code = "code-" + q.Get("state")[:6]
	p.pending[code] = [2]string{q.Get("nonce"), q.Get("code_challenge")}
	return code, q.Get("state")
}

type browser struct {
	t   *testing.T
	h   http.Handler
	jar map[string]*http.Cookie
}

func (b *browser) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	for _, c := range b.jar {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c
		}
	}
	return w
}

func ssoServer(t *testing.T, idp *fakeIdP, password string) (*Server, *browser) {
	s, e := setup(t)
	e.Cfg.Panel.Password = password
	e.Cfg.SSO.Issuer = idp.srv.URL
	e.Cfg.SSO.MinLevel = 70
	s.SSO.Issuer = idp.srv.URL
	return s, &browser{t: t, h: s.Panel(), jar: map[string]*http.Cookie{}}
}

func login(t *testing.T, idp *fakeIdP, b *browser) *httptest.ResponseRecorder {
	w := b.do("GET", "/sso/start", nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("start: %d %s", w.Code, w.Header().Get("Location"))
	}
	code, state := idp.authorize(w.Header().Get("Location"))
	return b.do("GET", "/sso/callback.php?code="+code+"&state="+state, nil)
}

func TestSSOInstallAndLogin(t *testing.T) {
	idp := newIdP(t)
	s, b := ssoServer(t, idp, "")
	// До установки: кнопки нет, подсказка есть.
	if w := b.do("GET", "/login", nil); !strings.Contains(w.Body.String(), "ещё не подключён") {
		t.Fatal("нет подсказки про установку")
	}
	if w := b.do("GET", "/sso/install.php?ticket=bad", nil); !strings.Contains(w.Body.String(), "недействительна") {
		t.Fatalf("плохой билет: %s", w.Body)
	}
	if w := b.do("GET", "/sso/install.php?ticket=good", nil); !strings.Contains(w.Body.String(), "Вход подключён") {
		t.Fatalf("установка: %s", w.Body)
	}
	fi, err := os.Stat(filepath.Join(s.E.Cfg.DataDir, "sso.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("реквизиты: %v %v", err, fi)
	}
	if w := b.do("GET", "/login", nil); !strings.Contains(w.Body.String(), "Войти через Test ID") || strings.Contains(w.Body.String(), "Пароль панели") {
		t.Fatal("кнопка входа / лишняя форма пароля")
	}
	w := login(t, idp, b)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("callback: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := b.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("после входа: %d", w.Code)
	}
	// Повтор того же callback (state уже израсходован) не пускает.
	code, state := "x", "y"
	b2 := &browser{t: t, h: b.h, jar: map[string]*http.Cookie{}}
	if w := b2.do("GET", "/sso/callback.php?code="+code+"&state="+state, nil); !strings.Contains(w.Header().Get("Location"), "/login?e=") {
		t.Fatal("callback без своей cookie пустил")
	}

	// Обратный канал: провайдер прислал выход — сессия гаснет.
	time.Sleep(1100 * time.Millisecond) // сессия выдана в прошлую секунду
	lt := idp.jwt(map[string]any{"iss": idp.srv.URL, "sub": "owner-sub", "aud": "cli_aegis", "iat": time.Now().Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}})
	if w := b.do("POST", "/sso/backchannel.php", url.Values{"logout_token": {lt}}); w.Code != 200 {
		t.Fatalf("backchannel: %d %s", w.Code, w.Body)
	}
	if w := b.do("GET", "/", nil); w.Code != http.StatusSeeOther {
		t.Fatal("после выхода у провайдера сессия жива")
	}
	// Вход снова работает.
	time.Sleep(1100 * time.Millisecond)
	login(t, idp, b)
	if w := b.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("повторный вход: %d", w.Code)
	}
}

func TestSSOWhoMayEnter(t *testing.T) {
	idp := newIdP(t)
	_, b := ssoServer(t, idp, "")
	b.do("GET", "/sso/install.php?ticket=good", nil)
	cases := []struct {
		name   string
		sub    string
		level  int
		aud    string
		badSig bool
		ok     bool
	}{
		{"чужой пользователь", "stranger", 20, "", false, false},
		{"администратор сервиса", "admin2", 70, "", false, true},
		{"подпись подделана", "owner-sub", 0, "", true, false},
		{"токен другой панели", "owner-sub", 0, "cli_other", false, false},
	}
	for _, c := range cases {
		idp.sub, idp.level, idp.aud, idp.badSig = c.sub, c.level, c.aud, c.badSig
		b.jar = map[string]*http.Cookie{}
		login(t, idp, b)
		got := b.do("GET", "/", nil).Code == 200
		if got != c.ok {
			t.Errorf("%s: вошёл=%v, ждали %v", c.name, got, c.ok)
		}
	}
}

func TestPasswordFallback(t *testing.T) {
	idp := newIdP(t)
	_, b := ssoServer(t, idp, "secret")
	b.do("GET", "/sso/install.php?ticket=good", nil)
	if w := b.do("GET", "/login", nil); !strings.Contains(w.Body.String(), "Войти паролем") {
		t.Fatal("нет запасного входа паролем")
	}
	b.do("POST", "/login", url.Values{"password": {"secret"}})
	if w := b.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("вход паролем: %d", w.Code)
	}
}
