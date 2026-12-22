// Package config — один файл /etc/aegis/aegis.toml.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tsoyce/aegis/internal/allow"
	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/score"
)

const DefaultPath = "/etc/aegis/aegis.toml"

// Duration читается из строки «10m», «1h», «168h».
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	d.Duration = v
	return err
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

type Config struct {
	// observe — только смотреть и записывать; enforce — банить.
	Mode    string `toml:"mode"`
	DataDir string `toml:"data_dir"`

	Allow struct {
		CIDRs []string `toml:"cidrs"`
	} `toml:"allow"`

	SSH struct {
		// journald или путь к файлу (/var/log/secure, /var/log/auth.log).
		Source string `toml:"source"`
	} `toml:"ssh"`

	Web struct {
		// Шаблоны путей к access-логам. Имя сайта берётся из имени файла
		// по SiteFrom (регулярка с одной группой) или из поля хоста в строке.
		Logs     []string `toml:"logs"`
		SiteFrom string   `toml:"site_from"`
		Exclude  []string `toml:"exclude"` // шаблоны файлов, которые не читать
		Scanner  []string `toml:"scanner_paths"`
		RateMin  int      `toml:"rate_per_minute"`
		Max404   int      `toml:"max_404"`
	} `toml:"web"`

	Score struct {
		HalfLife   Duration         `toml:"half_life"`
		Thresholds score.Thresholds `toml:"thresholds"`
		Weights    score.Weights    `toml:"weights"`
	} `toml:"score"`

	Ban struct {
		Steps  []Duration `toml:"steps"`
		Memory Duration   `toml:"memory"`
		// Столько разных адресов одной /24 (/48) забанено за crowd_window —
		// баним всю подсеть. 0 — не банить подсети.
		Crowd       int      `toml:"crowd"`
		CrowdWindow Duration `toml:"crowd_window"`
		// v0.8.3: сети CDN. Адрес отсюда банится только за SSH, подсеть —
		// никогда. Пустой список — без этой защиты.
		CDN []string `toml:"cdn"`
		// v0.8.4: баны закрывают и порты контейнеров (цепочка forward).
		Forward bool `toml:"forward"`
		// v0.8.4: столько неудачных входов по SSH с адреса за сутки — бан,
		// как бы редко они ни шли. 0 — без этого правила.
		SlowSSH int `toml:"slow_ssh"`
		// v0.8.4: добавка к первой плохой причине за каждый прошлый бан (не
		// больше трёх) и за атаку на другом сервере моста. 0 — без добавки.
		Repeat float64 `toml:"repeat"`
	} `toml:"ban"`

	Store struct {
		Events   Duration `toml:"events"`   // сырые события
		Profiles Duration `toml:"profiles"` // профили адресов
		Rollups  Duration `toml:"rollups"`  // почасовые свёртки
		// Сырые события проверенных поисковиков и ИИ-краулеров не писать:
		// их считают свёртки. На живом сервере это ~65% трафика.
		RawBots bool `toml:"raw_bots"`
	} `toml:"store"`

	Panel struct {
		Listen   string `toml:"listen"`
		Password string `toml:"password"`
	} `toml:"panel"`

	// Вход в панель через OIDC-провайдер. Пусто — только пароль.
	SSO struct {
		Issuer string `toml:"issuer"`
		// Кроме установившего, пускать тех, у кого access_level у этого
		// портала не ниже (70 — администратор сервиса). 0 — только установивший.
		MinLevel int `toml:"min_level"`
	} `toml:"sso"`

	// API для сайтов: события входа и вопрос «насколько опасен адрес».
	// У каждого сайта свой токен (заголовок Authorization: Bearer …).
	API struct {
		Sites []struct {
			Name  string `toml:"name"`
			Token string `toml:"token"`
		} `toml:"sites"`
	} `toml:"api"`

	Telegram struct {
		Token  string `toml:"token"`
		ChatID string `toml:"chat_id"`
		// Не сообщать о входах по этим ключам (деплой из CI и т.п.): SHA256:…
		QuietKeys []string `toml:"quiet_keys"`
		// Сводка банов не чаще раза в N минут; входы root — сразу.
		Every Duration `toml:"every"`
		// v0.3: недельный отчёт по понедельникам в 09:00 (время сервера).
		Weekly bool `toml:"weekly"`
	} `toml:"telegram"`

	// v0.3: страна и сеть адреса по базам DB-IP Lite (CC BY 4.0).
	Geo struct {
		Enabled bool   `toml:"enabled"`
		Update  bool   `toml:"update"` // раз в месяц брать свежие базы самому
		URL     string `toml:"url"`    // шаблон адреса: %s — country|asn, %s — ГГГГ-ММ
	} `toml:"geo"`

	// v0.3: вебхуки — события JSON-ом на свои адреса, с подписью HMAC.
	Webhook []struct {
		URL    string   `toml:"url"`
		Secret string   `toml:"secret"`
		Events []string `toml:"events"` // ban, ban_net, audit, ssh_login; пусто — все
	} `toml:"webhook"`

	// v0.5: слой «Опыт» — docs/LEARNING.md.
	Learn learn.Config `toml:"learn"`

	// v0.6.1 «Мост»: несколько серверов в одной панели — docs/BRIDGE.md.
	Bridge struct {
		// Имя этого сервера в снимках и на экране «Серверы».
		Name string `toml:"name"`
		// Второй сервер: куда слать снимки (https://основная-панель/v1/bridge)
		// и общий с основной панелью секрет. Пусто — не слать.
		URL    string   `toml:"url"`
		Secret string   `toml:"secret"`
		Every  Duration `toml:"every"`
		// v0.6.2 «Пульт»: какие команды основной панели принимать: mode, ban,
		// unban, allow. Пусто — никаких, мост только показывает.
		Control []string `toml:"control"`
		// v0.8.1 «Шлюз»: второй сервер пускает в свою панель людей, вошедших в
		// основную (подписанный заголовок через туннель с петли).
		Gateway bool `toml:"gateway"`
		// v0.8.2: принимать общие настройки основной панели (белый список,
		// правила путей, пороги и веса, лестница банов).
		Follow bool `toml:"follow"`
		// Основная панель: адрес её самой и шаблон адресов панелей вторых
		// серверов, %d — номер сервера.
		PanelURL string `toml:"panel_url"`
		NodeHost string `toml:"node_host"`
		// Основная панель: от кого принимать снимки.
		Peers []BridgePeer `toml:"peers"`
		// v0.7 «Общий опыт»: обмениваться уликами (жёсткие и ручные плохие
		// метки) с другими серверами. По умолчанию — да; false с любой
		// стороны — эта сторона улик не шлёт и не берёт.
		Intel bool `toml:"intel"`
	} `toml:"bridge"`

	// v0.6.1: соседство с fail2ban.
	Fail2ban struct {
		// Брать адреса из ignoreip fail2ban в белый список Aegis.
		TrustIgnoreIP bool `toml:"trust_ignoreip"`
	} `toml:"fail2ban"`
}

type BridgePeer struct {
	Name   string `toml:"name"`
	Secret string `toml:"secret"`
	// v0.8.1 «Шлюз»: постоянный номер сервера (2, 3, …) — из него адрес
	// панели aegis-<номер>.example.com — и адрес обратного SSH-туннеля к его
	// панели на этом сервере (127.0.0.1:8792). Пусто — панель не открывается.
	Number int    `toml:"number"`
	Tunnel string `toml:"tunnel"`
}

// Default — значения, с которыми агент работает без конфига.
func Default() Config {
	var c Config
	c.Mode = "observe"
	c.DataDir = "/var/lib/aegis"
	c.SSH.Source = "journald"
	// BrainyCP пишет логи nginx по сайтам в /etc/nginx/vhost_logs/<домен>_access.
	c.Web.Logs = []string{"/etc/nginx/vhost_logs/*_access", "/var/log/nginx/*access.log"}
	c.Web.SiteFrom = `([^/]+?)[._-](?:ssl[._-])?access(?:\.log)?$`
	c.Web.Scanner = score.DefaultScanner
	c.Bridge.Intel = true
	c.Web.RateMin = 240
	c.Web.Max404 = 40
	c.Score.HalfLife = Duration{time.Hour}
	c.Score.Thresholds = score.DefaultThresholds()
	c.Score.Weights = score.DefaultWeights()
	c.Ban.Steps = []Duration{{10 * time.Minute}, {time.Hour}, {24 * time.Hour}, {7 * 24 * time.Hour}}
	c.Ban.Memory = Duration{30 * 24 * time.Hour}
	c.Ban.Crowd = 3
	c.Ban.Forward, c.Ban.SlowSSH, c.Ban.Repeat = true, 20, 10
	c.Ban.CrowdWindow = Duration{24 * time.Hour}
	c.Ban.CDN = ban.DefaultCDN
	c.Store.Events = Duration{14 * 24 * time.Hour}
	c.Store.Profiles = Duration{90 * 24 * time.Hour}
	c.Store.Rollups = Duration{365 * 24 * time.Hour}
	c.Panel.Listen = "127.0.0.1:8790"
	c.Telegram.Every = Duration{15 * time.Minute}
	c.Telegram.Weekly = true
	c.Geo.Update = true
	c.SSO.MinLevel = 70
	c.Learn = learn.DefaultConfig()
	c.Bridge.Every = Duration{time.Minute}
	return c
}

// Load читает файл поверх значений по умолчанию. Нет файла — не ошибка.
func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return c, c.Validate()
	}
	if err != nil {
		return c, err
	}
	if _, err := toml.Decode(string(b), &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.Mode != "observe" && c.Mode != "enforce" {
		return fmt.Errorf("mode: %q — нужно observe или enforce", c.Mode)
	}
	for _, s := range c.Allow.CIDRs {
		if _, err := allow.ParsePrefix(s); err != nil {
			return err
		}
	}
	for _, s := range c.Ban.CDN {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("ban.cdn: %q — не сеть", s)
		}
	}
	if c.Ban.SlowSSH < 0 || (c.Ban.SlowSSH > 0 && c.Ban.SlowSSH < 5) {
		return fmt.Errorf("ban.slow_ssh: 0 или не меньше 5, иначе забанит за опечатки")
	}
	if c.Ban.Repeat < 0 || c.Ban.Repeat > 20 {
		return fmt.Errorf("ban.repeat: от 0 до 20")
	}
	t := c.Score.Thresholds
	if !(t.Watch < t.Limit && t.Limit <= t.Ban && t.Ban <= 100) {
		return fmt.Errorf("пороги: нужно watch < limit ≤ ban ≤ 100")
	}
	for _, a := range c.API.Sites {
		if a.Name == "" || len(a.Token) < 24 {
			return fmt.Errorf("api.sites: у сайта нужно имя и токен не короче 24 символов")
		}
	}
	for _, h := range c.Webhook {
		if !strings.HasPrefix(h.URL, "https://") && !strings.HasPrefix(h.URL, "http://127.0.0.1") && !strings.HasPrefix(h.URL, "http://localhost") {
			return fmt.Errorf("webhook: адрес %q — нужен https:// (http только на петле)", h.URL)
		}
	}
	if len(c.Ban.Steps) == 0 {
		return fmt.Errorf("ban.steps пуст")
	}
	if err := c.validateBridge(); err != nil {
		return err
	}
	return c.Learn.Validate(t.Limit)
}

var bridgeName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

func (c Config) validateBridge() error {
	b := c.Bridge
	if b.Name != "" && !bridgeName.MatchString(b.Name) {
		return fmt.Errorf("bridge.name: %q — латиница в нижнем регистре, цифры, - и _, до 32 знаков", b.Name)
	}
	if b.URL != "" {
		if !strings.HasPrefix(b.URL, "https://") && !strings.HasPrefix(b.URL, "http://127.0.0.1") && !strings.HasPrefix(b.URL, "http://localhost") {
			return fmt.Errorf("bridge.url: %q — нужен https:// (http только на петле)", b.URL)
		}
		if b.Name == "" {
			return fmt.Errorf("bridge: чтобы слать снимки, нужно имя сервера bridge.name")
		}
		if len(b.Secret) < 32 {
			return fmt.Errorf("bridge.secret: нужен секрет не короче 32 символов")
		}
	}
	seen := map[string]bool{}
	for _, k := range b.Control {
		switch k {
		case "mode", "ban", "unban", "allow":
		default:
			return fmt.Errorf("bridge.control: %q — бывают mode, ban, unban, allow", k)
		}
	}
	if len(b.Control) > 0 && b.URL == "" {
		return fmt.Errorf("bridge.control: команды принимает только второй сервер — нужен bridge.url")
	}
	if b.Follow && b.URL == "" {
		return fmt.Errorf("bridge.follow: общие настройки принимает только второй сервер — нужен bridge.url")
	}
	if b.Gateway && b.URL == "" {
		return fmt.Errorf("bridge.gateway: пускать через основную панель может только второй сервер — нужен bridge.url")
	}
	nums := map[int]bool{}
	for _, p := range b.Peers {
		if p.Number == 0 && p.Tunnel == "" {
			continue
		}
		if p.Number < 2 || p.Number > 999 || nums[p.Number] {
			return fmt.Errorf("bridge.peers %s: number — 2…999, у каждого свой", p.Name)
		}
		nums[p.Number] = true
		h, _, err := net.SplitHostPort(p.Tunnel)
		if err != nil || (h != "127.0.0.1" && h != "::1" && h != "localhost") {
			return fmt.Errorf("bridge.peers %s: tunnel — адрес на петле, например 127.0.0.1:8792", p.Name)
		}
		if !strings.HasPrefix(b.PanelURL, "https://") || strings.Count(b.NodeHost, "%d") != 1 {
			return fmt.Errorf("bridge: для панелей вторых серверов нужны panel_url (https://…) и node_host с %%d, например aegis-%%d.example.com")
		}
	}
	for _, p := range b.Peers {
		if !bridgeName.MatchString(p.Name) {
			return fmt.Errorf("bridge.peers: имя %q — латиница в нижнем регистре, цифры, - и _, до 32 знаков", p.Name)
		}
		if p.Name == c.BridgeName() || seen[p.Name] {
			return fmt.Errorf("bridge.peers: имя %q повторяется", p.Name)
		}
		seen[p.Name] = true
		if len(p.Secret) < 32 {
			return fmt.Errorf("bridge.peers %s: нужен секрет не короче 32 символов", p.Name)
		}
	}
	return nil
}

// BridgeName — имя этого сервера на экране «Серверы».
func (c Config) BridgeName() string {
	if c.Bridge.Name != "" {
		return c.Bridge.Name
	}
	return "main"
}

// Enforce — боевой режим.
func (c Config) Enforce() bool { return c.Mode == "enforce" }
