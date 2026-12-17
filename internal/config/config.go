// Package config — один файл /etc/aegis/aegis.toml.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tsoyce/aegis/internal/allow"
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
	c.Web.RateMin = 240
	c.Web.Max404 = 40
	c.Score.HalfLife = Duration{time.Hour}
	c.Score.Thresholds = score.DefaultThresholds()
	c.Score.Weights = score.DefaultWeights()
	c.Ban.Steps = []Duration{{10 * time.Minute}, {time.Hour}, {24 * time.Hour}, {7 * 24 * time.Hour}}
	c.Ban.Memory = Duration{30 * 24 * time.Hour}
	c.Ban.Crowd = 3
	c.Ban.CrowdWindow = Duration{24 * time.Hour}
	c.Store.Events = Duration{14 * 24 * time.Hour}
	c.Store.Profiles = Duration{90 * 24 * time.Hour}
	c.Store.Rollups = Duration{365 * 24 * time.Hour}
	c.Panel.Listen = "127.0.0.1:8790"
	c.Telegram.Every = Duration{15 * time.Minute}
	c.Telegram.Weekly = true
	c.Geo.Update = true
	c.SSO.MinLevel = 70
	c.Learn = learn.DefaultConfig()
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
	return c.Learn.Validate(t.Limit)
}

// Enforce — боевой режим.
func (c Config) Enforce() bool { return c.Mode == "enforce" }
