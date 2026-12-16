// Package nginx — правила ботов на сайт: агент пишет карты для nginx,
// отдельный непесочный юнит проверяет их `nginx -t` и применяет с откатом.
//
// Агент сам в /etc не пишет (systemd ProtectSystem=strict): он кладёт
// заготовку в data_dir/nginx и трогает файл apply. Юнит aegis-nginx.path
// замечает это и запускает `aegis nginx-apply`.
//
// В nginx получается два файла:
//   - http.conf (подключается из conf.d) — карты: какой бот, что с ним делать;
//   - server.conf — две строки, которые надо подключить в каждый сайт:
//     include /etc/nginx/aegis/server*.conf;
//     Шаблон с * не ломает nginx, если Aegis удалён: файлов нет — нет и include.
package nginx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Действия с ботом.
const (
	Allow = "allow" // пускать
	Slow  = "slow"  // не чаще 30 запросов в минуту с адреса
	Block = "block" // 403
)

// Any — «любой» сайт или бот.
const Any = "*"

// Rule — что делать с ботом Bot на сайте Site.
type Rule struct {
	Site   string `json:"site"`
	Bot    string `json:"bot"`
	Action string `json:"action"`
}

var siteRe = regexp.MustCompile(`^[a-z0-9.-]+$|^\*$`)
var botRe = regexp.MustCompile(`^[A-Za-z0-9 ._-]+$|^\*$`)

// Validate — защита от инъекции в конфиг nginx через имя сайта или бота.
func (r Rule) Validate() error {
	if !siteRe.MatchString(r.Site) {
		return fmt.Errorf("сайт %q: только буквы, цифры, точки и дефисы", r.Site)
	}
	if !botRe.MatchString(r.Bot) {
		return fmt.Errorf("бот %q: недопустимые символы", r.Bot)
	}
	switch r.Action {
	case Allow, Slow, Block:
	default:
		return fmt.Errorf("действие %q: allow, slow или block", r.Action)
	}
	return nil
}

// Render собирает http.conf и server.conf. bots — имена ИИ-краулеров,
// которых узнаём по User-Agent.
func Render(rules []Rule, bots []string) (httpConf, serverConf string, err error) {
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			return "", "", err
		}
	}
	var b strings.Builder
	b.WriteString("# Aegis: правила ботов. Файл пишет агент — руками не править.\n")
	b.WriteString("# Откат: aegis nginx-off (или удалить /etc/nginx/conf.d/aegis-bots.conf и /etc/nginx/aegis).\n\n")
	b.WriteString("map $http_user_agent $aegis_bot {\n\tdefault \"\";\n")
	sorted := append([]string(nil), bots...)
	sort.Strings(sorted)
	for _, n := range sorted {
		if !botRe.MatchString(n) || n == Any {
			continue
		}
		fmt.Fprintf(&b, "\t\"~*%s\" %q;\n", regexp.QuoteMeta(n), n)
	}
	b.WriteString("}\n\n")

	// Порядок важен: в map побеждает первая подошедшая регулярка —
	// сайт+бот, сайт+все, все+бот, все+все.
	order := func(r Rule) int {
		switch {
		case r.Site != Any && r.Bot != Any:
			return 0
		case r.Site != Any:
			return 1
		case r.Bot != Any:
			return 2
		}
		return 3
	}
	rs := append([]Rule(nil), rules...)
	sort.SliceStable(rs, func(i, j int) bool {
		if order(rs[i]) != order(rs[j]) {
			return order(rs[i]) < order(rs[j])
		}
		return rs[i].Site+rs[i].Bot < rs[j].Site+rs[j].Bot
	})
	b.WriteString("map \"$host|$aegis_bot\" $aegis_bot_action {\n\tdefault \"\";\n\t\"~\\|$\" \"\";\n")
	for _, r := range rs {
		host := "[^|]*"
		if r.Site != Any {
			host = `(www\.)?` + regexp.QuoteMeta(r.Site)
		}
		bot := ".+"
		if r.Bot != Any {
			bot = regexp.QuoteMeta(r.Bot)
		}
		fmt.Fprintf(&b, "\t\"~*^%s\\|%s$\" %s;\n", host, bot, r.Action)
	}
	b.WriteString("}\n\n")
	b.WriteString("map $aegis_bot_action $aegis_bot_deny {\n\tdefault 0;\n\tblock 1;\n}\n\n")
	b.WriteString("map $aegis_bot_action $aegis_bot_slow {\n\tdefault \"\";\n\tslow $binary_remote_addr;\n}\n\n")
	b.WriteString("limit_req_zone $aegis_bot_slow zone=aegis_bots:2m rate=30r/m;\n")

	s := "# Aegis: подключается в каждый сайт строкой include /etc/nginx/aegis/server*.conf;\n" +
		"if ($aegis_bot_deny) { return 403; }\n" +
		"limit_req zone=aegis_bots burst=10 nodelay;\n" +
		"limit_req_status 429;\n"
	return b.String(), s, nil
}

// Paths — где что лежит.
type Paths struct {
	Stage   string // data_dir/nginx: заготовка от агента
	Target  string // /etc/nginx/aegis
	Include string // /etc/nginx/conf.d/aegis-bots.conf
	Sites   string // шаблон конфигов сайтов для подсчёта охвата
}

func DefaultPaths(dataDir string) Paths {
	return Paths{Stage: filepath.Join(dataDir, "nginx"), Target: "/etc/nginx/aegis",
		Include: "/etc/nginx/conf.d/aegis-bots.conf", Sites: "/etc/nginx/sites-available/*.conf"}
}

// Stage — агент кладёт заготовку и просит применить.
func Stage(p Paths, httpConf, serverConf string) error {
	if err := os.MkdirAll(p.Stage, 0o700); err != nil {
		return err
	}
	for name, body := range map[string]string{"http.conf": httpConf, "server.conf": serverConf} {
		if err := os.WriteFile(filepath.Join(p.Stage, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(p.Stage, "apply"), []byte(time.Now().Format(time.RFC3339Nano)), 0o600)
}

// Result — итог последнего применения (пишет nginx-apply, читает панель).
type Result struct {
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
	Sites   int       `json:"sites"`   // конфигов сайтов всего
	Covered int       `json:"covered"` // из них подключили server*.conf
}

func ReadResult(p Paths) (Result, bool) {
	var r Result
	b, err := os.ReadFile(filepath.Join(p.Stage, "result.json"))
	if err != nil {
		return r, false
	}
	return r, json.Unmarshal(b, &r) == nil
}

// Runner — запуск nginx; подменяется в тестах.
type Runner func(args ...string) (string, error)

func RunNginx(args ...string) (string, error) {
	out, err := exec.Command("nginx", args...).CombinedOutput()
	return string(out), err
}

// Apply — заготовку в /etc/nginx/aegis, `nginx -t`, перезагрузка;
// при ошибке прежние файлы возвращаются на место. Запускается от root
// юнитом aegis-nginx.service.
func Apply(p Paths, run Runner) Result {
	res := Result{At: time.Now()}
	finish := func() Result {
		res.Sites, res.Covered = coverage(p.Sites)
		b, _ := json.MarshalIndent(res, "", "  ")
		os.WriteFile(filepath.Join(p.Stage, "result.json"), b, 0o600)
		return res
	}
	files := []string{"http.conf", "server.conf"}
	newData := map[string][]byte{}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(p.Stage, f))
		if err != nil {
			res.Error = "нет заготовки: " + err.Error()
			return finish()
		}
		newData[f] = b
	}
	if err := os.MkdirAll(p.Target, 0o755); err != nil {
		res.Error = err.Error()
		return finish()
	}
	old := map[string][]byte{}
	for _, f := range files {
		if b, err := os.ReadFile(filepath.Join(p.Target, f)); err == nil {
			old[f] = b
		}
	}
	oldInclude, incErr := os.ReadFile(p.Include)
	include := []byte("# Aegis: карты правил ботов\ninclude " + filepath.Join(p.Target, "http.conf") + ";\n")

	restore := func() {
		for _, f := range files {
			if b, ok := old[f]; ok {
				os.WriteFile(filepath.Join(p.Target, f), b, 0o644)
			} else {
				os.Remove(filepath.Join(p.Target, f))
			}
		}
		if incErr == nil {
			os.WriteFile(p.Include, oldInclude, 0o644)
		} else {
			os.Remove(p.Include)
		}
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(p.Target, f), newData[f], 0o644); err != nil {
			restore()
			res.Error = err.Error()
			return finish()
		}
	}
	if !bytes.Equal(oldInclude, include) {
		if err := os.WriteFile(p.Include, include, 0o644); err != nil {
			restore()
			res.Error = err.Error()
			return finish()
		}
	}
	if out, err := run("-t"); err != nil {
		restore()
		res.Error = "nginx -t не прошёл, прежние правила возвращены: " + strings.TrimSpace(out)
		return finish()
	}
	if out, err := run("-s", "reload"); err != nil {
		res.Error = "nginx не перезагрузился: " + strings.TrimSpace(out)
		return finish()
	}
	res.OK = true
	return finish()
}

// Off — убрать правила ботов из nginx целиком.
func Off(p Paths, run Runner) error {
	os.Remove(p.Include)
	os.RemoveAll(p.Target)
	if out, err := run("-t"); err != nil {
		return fmt.Errorf("nginx -t: %s", out)
	}
	_, err := run("-s", "reload")
	return err
}

// coverage — сколько конфигов сайтов подключают server*.conf.
func coverage(glob string) (total, covered int) {
	fs, _ := filepath.Glob(glob)
	for _, f := range fs {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		total++
		if bytes.Contains(b, []byte("/etc/nginx/aegis/server")) {
			covered++
		}
	}
	return
}
