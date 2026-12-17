// Package sso — вход в панель через внешний OIDC-провайдер.
//
// Подключение — по ссылке установки провайдера: администратор выдаёт ссылку
// вида https://<панель>/sso/install.php?ticket=…, панель сама обменивает билет
// на реквизиты (POST {issuer}/portal/bootstrap) и запоминает, кто её
// установил. Ручного копирования client_secret нет.
//
// Вход — Authorization Code + PKCE (S256), id_token проверяется по подписи
// RS256 из JWKS, по iss, aud, exp и nonce.
package sso

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Creds — реквизиты, полученные по билету установки.
type Creds struct {
	AppName       string    `json:"app_name"`
	Issuer        string    `json:"issuer"`
	ClientID      string    `json:"client_id"`
	ClientSecret  string    `json:"client_secret"`
	RedirectURI   string    `json:"redirect_uri"`
	PostLogoutURI string    `json:"post_logout_uri"`
	Scopes        string    `json:"scopes"`
	Owner         *User     `json:"owner"`
	Installed     time.Time `json:"installed"`
}

// User — кто вошёл.
type User struct {
	Sub   string `json:"sub"`
	Login string `json:"login"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// Claims id_token, которые нужны панели.
type Claims struct {
	Iss         string         `json:"iss"`
	Sub         string         `json:"sub"`
	Aud         audience       `json:"aud"`
	Exp         int64          `json:"exp"`
	Iat         int64          `json:"iat"`
	Nonce       string         `json:"nonce"`
	Name        string         `json:"name"`
	Email       string         `json:"email"`
	Login       string         `json:"preferred_username"`
	AccessLevel int            `json:"access_level"`
	Roles       []string       `json:"roles"`
	Sid         string         `json:"sid"`
	Events      map[string]any `json:"events"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = audience{s}
		return nil
	}
	var xs []string
	err := json.Unmarshal(b, &xs)
	*a = xs
	return err
}

func (a audience) has(v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}

// Client — вход через провайдера.
type Client struct {
	Issuer string // из конфига: какому провайдеру доверяем
	Dir    string // где лежит sso.json
	HTTP   *http.Client
	Now    func() time.Time

	mu    sync.Mutex
	creds *Creds
	disc  *discovery
	keys  map[string]*rsa.PublicKey
	keyAt time.Time
}

type discovery struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	JWKS          string `json:"jwks_uri"`
	EndSession    string `json:"end_session_endpoint"`
}

func New(issuer, dir string) *Client {
	return &Client{Issuer: strings.TrimRight(issuer, "/"), Dir: dir,
		HTTP: &http.Client{Timeout: 10 * time.Second}, Now: time.Now}
}

func (c *Client) path() string { return filepath.Join(c.Dir, "sso.json") }

// Enabled — провайдер задан в конфиге.
func (c *Client) Enabled() bool { return c != nil && c.Issuer != "" }

// Creds — реквизиты, если портал уже установлен.
func (c *Client) Creds() *Creds {
	if !c.Enabled() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.creds == nil {
		b, err := os.ReadFile(c.path())
		if err != nil {
			return nil
		}
		var cr Creds
		if json.Unmarshal(b, &cr) != nil || cr.ClientID == "" {
			return nil
		}
		c.creds = &cr
	}
	return c.creds
}

// Install обменивает билет установки на реквизиты и сохраняет их.
func (c *Client) Install(ctx context.Context, ticket string) (*Creds, error) {
	if !c.Enabled() {
		return nil, errors.New("в конфиге не задан sso.issuer")
	}
	form := url.Values{"ticket": {ticket}}
	req, _ := http.NewRequestWithContext(ctx, "POST", c.Issuer+"/portal/bootstrap", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Creds
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("ответ провайдера: %w", err)
	}
	if !out.OK {
		if out.Error == "" {
			out.Error = resp.Status
		}
		return nil, errors.New(out.Error)
	}
	cr := out.Creds
	// Доверяем только провайдеру из конфига: билет не может подменить issuer.
	if strings.TrimRight(cr.Issuer, "/") != c.Issuer {
		return nil, fmt.Errorf("провайдер назвался %q, а в конфиге %q", cr.Issuer, c.Issuer)
	}
	if cr.ClientID == "" || cr.ClientSecret == "" || cr.RedirectURI == "" {
		return nil, errors.New("в ответе нет реквизитов")
	}
	if cr.Owner == nil || cr.Owner.Sub == "" {
		return nil, errors.New("провайдер не назвал, кто устанавливает")
	}
	cr.Installed = c.Now()
	b, _ := json.MarshalIndent(cr, "", "  ")
	tmp := c.path() + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, c.path()); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.creds = &cr
	c.mu.Unlock()
	return &cr, nil
}

func (c *Client) discover(ctx context.Context) (*discovery, error) {
	c.mu.Lock()
	d := c.disc
	c.mu.Unlock()
	if d != nil {
		return d, nil
	}
	var nd discovery
	if err := c.getJSON(ctx, c.Issuer+"/.well-known/openid-configuration", &nd); err != nil {
		return nil, err
	}
	if strings.TrimRight(nd.Issuer, "/") != c.Issuer || nd.Authorization == "" || nd.Token == "" || nd.JWKS == "" {
		return nil, errors.New("discovery провайдера неполный или чужой")
	}
	c.mu.Lock()
	c.disc = &nd
	c.mu.Unlock()
	return &nd, nil
}

func (c *Client) getJSON(ctx context.Context, u string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// Flow — одноразовые значения одного входа: state, nonce, verifier PKCE.
type Flow struct {
	State, Nonce, Verifier string
}

func NewFlow() Flow { return Flow{rnd(), rnd(), rnd() + rnd()} }

func rnd() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuthURL — куда отправить браузер.
func (c *Client) AuthURL(ctx context.Context, f Flow) (string, error) {
	cr := c.Creds()
	if cr == nil {
		return "", errors.New("вход через провайдера ещё не подключён")
	}
	d, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(f.Verifier))
	scope := "openid profile email roles"
	q := url.Values{
		"response_type": {"code"}, "client_id": {cr.ClientID}, "redirect_uri": {cr.RedirectURI},
		"scope": {scope}, "state": {f.State}, "nonce": {f.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	return d.Authorization + "?" + q.Encode(), nil
}

// Exchange меняет код на id_token и проверяет его.
func (c *Client) Exchange(ctx context.Context, code string, f Flow) (*Claims, error) {
	cr := c.Creds()
	if cr == nil {
		return nil, errors.New("вход через провайдера не подключён")
	}
	d, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	// client_secret_post: без двусмысленностей кодирования в Basic.
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cr.RedirectURI},
		"code_verifier": {f.Verifier}, "client_id": {cr.ClientID}, "client_secret": {cr.ClientSecret}}
	req, _ := http.NewRequestWithContext(ctx, "POST", d.Token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return nil, fmt.Errorf("ответ /token: %w", err)
	}
	if tok.IDToken == "" {
		return nil, fmt.Errorf("провайдер не выдал вход: %s %s", tok.Error, tok.Desc)
	}
	cl, err := c.Verify(ctx, tok.IDToken)
	if err != nil {
		return nil, err
	}
	if cl.Nonce != f.Nonce {
		return nil, errors.New("nonce не совпал")
	}
	return cl, nil
}

// Verify проверяет подпись RS256 и обязательные поля JWT от провайдера.
func (c *Client) Verify(ctx context.Context, jwt string) (*Claims, error) {
	cr := c.Creds()
	if cr == nil {
		return nil, errors.New("не подключено")
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errors.New("токен не JWT")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSeg(parts[0], &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("алгоритм %q не принимается", hdr.Alg)
	}
	key, err := c.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("подпись не base64url")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("подпись токена не сошлась")
	}
	var cl Claims
	if err := decodeSeg(parts[1], &cl); err != nil {
		return nil, err
	}
	now := c.Now().Unix()
	switch {
	case strings.TrimRight(cl.Iss, "/") != c.Issuer:
		return nil, errors.New("токен выдан чужим провайдером")
	case !cl.Aud.has(cr.ClientID):
		return nil, errors.New("токен выдан не этой панели")
	case cl.Exp != 0 && now > cl.Exp+60:
		return nil, errors.New("токен просрочен")
	case cl.Sub == "":
		return nil, errors.New("в токене нет sub")
	}
	return &cl, nil
}

func decodeSeg(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("часть JWT не base64url")
	}
	return json.Unmarshal(b, v)
}

// key — открытый ключ по kid; при незнакомом kid JWKS перечитывается
// (провайдер сменил ключ), но не чаще раза в минуту.
func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	k, ok := c.keys[kid]
	fresh := c.Now().Sub(c.keyAt) < time.Minute
	c.mu.Unlock()
	if ok {
		return k, nil
	}
	if fresh {
		return nil, errors.New("ключ подписи не найден")
	}
	d, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kty, Kid, N, E, Use, Alg string
		} `json:"keys"`
	}
	if err := c.getJSON(ctx, d.JWKS, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, j := range set.Keys {
		if j.Kty != "RSA" || (j.Use != "" && j.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(j.N)
		e, err2 := base64.RawURLEncoding.DecodeString(j.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[j.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	c.mu.Lock()
	c.keys, c.keyAt = keys, c.Now()
	c.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, errors.New("ключ подписи не найден")
}

// LogoutURL — выход и у провайдера.
func (c *Client) LogoutURL(ctx context.Context) string {
	cr := c.Creds()
	d, err := c.discover(ctx)
	if cr == nil || err != nil || d.EndSession == "" {
		return ""
	}
	q := url.Values{"client_id": {cr.ClientID}}
	if cr.PostLogoutURI != "" {
		q.Set("post_logout_redirect_uri", cr.PostLogoutURI)
	}
	return d.EndSession + "?" + q.Encode()
}

// Allowed — пускать ли в панель: установивший портал или уровень доступа
// у этого портала не ниже minLevel (0 — только установивший).
func (c *Client) Allowed(cl *Claims, minLevel int) bool {
	cr := c.Creds()
	if cr == nil {
		return false
	}
	if cr.Owner != nil && cl.Sub == cr.Owner.Sub {
		return true
	}
	return minLevel > 0 && cl.AccessLevel >= minLevel
}
