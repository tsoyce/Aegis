// aegis — страж сервера: агент (aegis run) и команды управления.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/tsoyce/aegis/deploy"
	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/geo"
	"github.com/tsoyce/aegis/internal/nginx"
	"github.com/tsoyce/aegis/internal/report"
	"github.com/tsoyce/aegis/internal/sensor"
	"github.com/tsoyce/aegis/internal/store"
	"github.com/tsoyce/aegis/internal/web"
)

var version = "dev"

const sock = "/run/aegis/aegis.sock"

const usage = `aegis — страж сервера

  aegis run                 агент (запускает systemd)
  aegis status              что делает агент
  aegis report [-since 24h] отчёт по логам без агента: кто ломится, кого забанил бы
  aegis ban IP [-for 1h]    забанить вручную
  aegis unban IP            снять бан
  aegis allow IP|СЕТЬ       в белый список навсегда (не шире /16)
  aegis disallow IP|СЕТЬ    убрать из белого списка
  aegis offenders           кого банили не раз за последний месяц
  aegis panic               снять ВСЕ правила Aegis за секунду и поставить паузу
  aegis resume              снять паузу
  aegis mode observe|enforce переключить режим (запоминается)
  aegis panel [open 1h|lock] замок панели: состояние, открыть на время (до суток), закрыть
  aegis weekly              недельный отчёт (тот, что уходит в Telegram)
  aegis learn status        опыт: детекторы, модель, метрики за 14 дней
  aegis learn explain IP    что опыт думает об адресе и почему
  aegis learn replay [-since 336h] [-accept] повтор на истории: метрики без агента;
                            -accept — ещё и как если бы приняли все предложения правил
  aegis learn sleep         ночной пересчёт сейчас
  aegis check               проверить конфиг
  aegis geo-update          скачать базы стран и сетей (DB-IP Lite)
  aegis nginx-enable        разрешить панели применять правила ботов в nginx
  aegis nginx-off           убрать правила ботов из nginx и выключить применение
  aegis nginx-apply         применить заготовку (запускает юнит aegis-nginx)
  aegis install             установить (systemd, режим наблюдения)
  aegis uninstall [-purge]  удалить и вернуть сервер как было
  aegis version

Общий флаг: -c /etc/aegis/aegis.toml
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("c", config.DefaultPath, "файл настроек")
	since := fs.Duration("since", 24*time.Hour, "период отчёта")
	dur := fs.Duration("for", 0, "срок бана (по умолчанию — по лестнице)")
	purge := fs.Bool("purge", false, "удалить и настройки, и данные")
	note := fs.String("note", "", "заметка")
	whatIf := fs.Bool("accept", false, "learn replay: ещё раз, будто приняты все предложения правил")
	// Флаги можно ставить и после аргумента: aegis ban 192.0.2.1 -for 1h
	var pos []string
	for len(args) > 0 {
		fs.Parse(args)
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	web.Version = version

	load := func() config.Config {
		c, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("конфиг: %v", err)
		}
		return c
	}
	arg := func() string {
		if len(pos) < 1 {
			log.Fatalf("нужен адрес: aegis %s IP", cmd)
		}
		return pos[0]
	}

	switch cmd {
	case "run":
		run(load())
	case "status":
		call("GET", "/api/status", nil)
	case "report":
		c := load()
		if err := report.Run(context.Background(), c, report.Options{Since: *since}, os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "ban":
		call("POST", "/api/ban", map[string]string{"ip": arg(), "ttl": durStr(*dur), "note": *note})
	case "unban":
		call("POST", "/api/unban", map[string]string{"ip": arg()})
	case "allow":
		call("POST", "/api/allow", map[string]string{"ip": arg(), "note": *note})
	case "disallow":
		call("POST", "/api/allow/remove", map[string]string{"ip": arg()})
	case "alert":
		// Зовёт systemd (ExecStopPost); SERVICE_RESULT — чем кончил агент.
		if err := engine.Alert(load(), os.Getenv("SERVICE_RESULT"), time.Now()); err != nil {
			log.Fatal(err)
		}
	case "offenders":
		call("GET", "/api/offenders", nil)
	case "panic":
		c := load()
		start := time.Now()
		if err := engine.Panic(c, ban.NewNFT()); err != nil {
			log.Fatalf("panic: %v", err)
		}
		fmt.Printf("Правила Aegis сняты за %s. Агент на паузе: баны только записываются.\nВернуть: aegis resume\n", time.Since(start).Round(time.Millisecond))
	case "resume":
		call("POST", "/api/resume", nil)
	case "weekly":
		weekly()
	case "learn":
		learnCmd(load, pos, fs, *whatIf)
	case "panel":
		// v0.4: замок панели с сервера — на случай, если доверенных мест под рукой нет.
		switch {
		case len(pos) == 0:
			call("GET", "/api/panel", nil)
		case pos[0] == "lock":
			call("POST", "/api/panel", map[string]string{"for": ""})
		case pos[0] == "open":
			d := "1h"
			if len(pos) > 1 {
				d = pos[1]
			}
			call("POST", "/api/panel", map[string]string{"for": d})
		default:
			log.Fatal("aegis panel [open 1h|lock]")
		}
	case "mode":
		if len(pos) == 0 {
			call("GET", "/api/status", nil)
			return
		}
		call("POST", "/api/mode", map[string]string{"mode": pos[0]})
	case "check":
		c := load()
		if _, err := regexp.Compile(c.Web.SiteFrom); err != nil {
			log.Fatalf("web.site_from: %v", err)
		}
		re := regexp.MustCompile(c.Web.SiteFrom)
		w := &sensor.Web{Globs: c.Web.Logs, Exclude: c.Web.Exclude, SiteFrom: re}
		fs := w.Files()
		fmt.Printf("Конфиг в порядке. Режим: %s. Логов сайтов: %d.\n", c.Mode, len(fs))
		for i, f := range fs {
			if i == 5 {
				fmt.Printf("  … и ещё %d\n", len(fs)-5)
				break
			}
			fmt.Printf("  %s → %s\n", f, w.SiteOf(f))
		}
	case "nginx-apply":
		c := load()
		r := nginx.Apply(nginx.DefaultPaths(c.DataDir), nginx.RunNginx)
		if !r.OK {
			log.Fatalf("правила ботов не применены: %s", r.Error)
		}
		fmt.Printf("Правила ботов применены: действуют на %d из %d сайтов.\n", r.Covered, r.Sites)
	case "geo-update":
		c := load()
		dir := filepath.Join(c.DataDir, "geo")
		if err := geo.Update(context.Background(), dir, c.Geo.URL, time.Now()); err != nil {
			log.Fatalf("гео: %v", err)
		}
		fmt.Printf("Базы стран и сетей обновлены в %s. Агент подхватит их в течение часа.\n", dir)
		if !c.Geo.Enabled {
			fmt.Println("Чтобы они использовались: [geo] enabled = true в конфиге и systemctl restart aegis.")
		}
	case "nginx-enable":
		nginxEnable(load())
	case "nginx-off":
		nginxOff(load())
	case "install":
		install(*cfgPath)
	case "uninstall":
		uninstall(*cfgPath, *purge)
	case "version", "-v", "--version":
		fmt.Println("aegis", version)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

// learnCmd — v0.5: команды слоя «Опыт».
func learnCmd(load func() config.Config, pos []string, fs *flag.FlagSet, whatIf bool) {
	sub := "status"
	if len(pos) > 0 {
		sub = pos[0]
	}
	switch sub {
	case "status":
		call("GET", "/api/learn", nil)
	case "explain":
		if len(pos) < 2 {
			log.Fatal("aegis learn explain IP")
		}
		call("GET", "/api/learn/ip/"+pos[1], nil)
	case "sleep":
		call("POST", "/api/learn/sleep", nil)
	case "replay":
		c := load()
		since := 14 * 24 * time.Hour
		fs.Visit(func(f *flag.Flag) { // -since задан явно; по умолчанию — 14 дней (срок сырых событий)
			if f.Name == "since" {
				since, _ = time.ParseDuration(f.Value.String())
			}
		})
		st, err := store.Open(c.DataDir)
		if err != nil {
			log.Fatalf("хранилище: %v", err)
		}
		defer st.Close()
		now := time.Now()
		start := time.Now()
		r, err := engine.Replay(c, st, now.Add(-since), now, whatIf)
		if err != nil {
			log.Fatalf("повтор: %v", err)
		}
		r.Print(os.Stdout)
		fmt.Printf("\nЗаняло %s. Ничего не записано, фаервол не тронут.\n", time.Since(start).Round(time.Second))
	default:
		log.Fatal("aegis learn status|explain IP|replay [-since 336h] [-accept]|sleep")
	}
}

func durStr(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}

func run(cfg config.Config) {
	log.SetFlags(log.LstdFlags)
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("хранилище: %v", err)
	}
	defer st.Close()
	e, err := engine.New(cfg, st, ban.NewNFT())
	if err != nil {
		log.Fatal(err)
	}
	if err := e.Setup(); err != nil {
		log.Fatalf("nftables: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Датчики.
	go func() {
		for ctx.Err() == nil {
			var err error
			if cfg.SSH.Source == "journald" {
				err = sensor.SSHJournald(ctx, true, time.Time{}, e.In)
			} else {
				err = sensor.SSHFile(ctx, cfg.SSH.Source, false, e.In)
			}
			if ctx.Err() == nil {
				e.SensorFailed(event.SourceSSH, err)
				log.Printf("датчик SSH остановился (%v), перезапуск через 5 с", err)
				time.Sleep(5 * time.Second)
			}
		}
	}()
	re, err := regexp.Compile(cfg.Web.SiteFrom)
	if err != nil {
		log.Fatalf("web.site_from: %v", err)
	}
	ws := &sensor.Web{Globs: cfg.Web.Logs, Exclude: cfg.Web.Exclude, SiteFrom: re, OnBad: e.BadLine}
	go ws.Run(ctx, e.In)

	srv, err := web.New(e)
	if err != nil {
		log.Fatal(err)
	}
	// Управление: unix-сокет только для root.
	os.MkdirAll(filepath.Dir(sock), 0o700)
	os.Remove(sock)
	ul, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatalf("сокет: %v", err)
	}
	os.Chmod(sock, 0o600)
	go (&http.Server{Handler: srv.Control(), ReadHeaderTimeout: 5 * time.Second}).Serve(ul)
	// Панель и API сайтов.
	if cfg.Panel.Listen != "" {
		hs := &http.Server{Addr: cfg.Panel.Listen, Handler: srv.Panel(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("панель: %v", err)
			}
		}()
		go func() { <-ctx.Done(); hs.Close() }()
	}
	mode := "наблюдение: никого не банит"
	if e.Enforcing() {
		mode = "боевой: банит"
	} else if e.Paused() {
		mode = "пауза после panic"
	}
	log.Printf("aegis %s запущен, режим — %s; белый список: %d записей", version, mode, len(e.Allow.Prefixes()))
	// v0.6.1 «Мост»: второй сервер шлёт снимки, основная панель следит за связью.
	if srv.Sender != nil {
		log.Printf("мост: снимки сервера %s уходят на %s раз в %s", srv.Sender.Name, srv.Sender.URL, cfg.Bridge.Every.Duration)
		srv.Sender.Say = e.Notify.Now
		go srv.Sender.Run(ctx)
	}
	if srv.Bridge.Enabled() {
		log.Printf("мост: принимаю снимки от %d серверов", len(srv.Bridge.Peers))
		go srv.Bridge.Watch(ctx, e.Notify.Now)
	}
	e.Run(ctx)
	ul.Close()
	log.Printf("aegis остановлен")
}

// call — запрос к агенту через unix-сокет.
func call(method, path string, body any) {
	v, code := fetch(method, path, body)
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
	if code >= 300 {
		os.Exit(1)
	}
}

// weekly печатает недельный отчёт текстом, как он уходит в Telegram.
func weekly() {
	v, code := fetch("GET", "/api/weekly", nil)
	m, _ := v.(map[string]any)
	if code >= 300 || m == nil {
		log.Fatalf("агент: %v", v)
	}
	fmt.Println(m["text"])
}

func fetch(method, path string, body any) (any, int) {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://aegis"+path, rd)
	resp, err := c.Do(req)
	if err != nil {
		log.Fatalf("агент не отвечает (%v). Он запущен? systemctl status aegis", err)
	}
	defer resp.Body.Close()
	var v any
	json.NewDecoder(resp.Body).Decode(&v)
	return v, resp.StatusCode
}

const (
	binPath       = "/usr/local/bin/aegis"
	unitPath      = "/etc/systemd/system/aegis.service"
	nginxPathUnit = nginx.PathUnit
	nginxSvcUnit  = "/etc/systemd/system/aegis-nginx.service"
)

// nginxEnable — v0.3: разрешить панели применять правила ботов в nginx.
// Отдельный шаг, а не часть install: это правка общего конфига веб-сервера.
func nginxEnable(c config.Config) {
	if os.Geteuid() != 0 {
		log.Fatal("нужен root")
	}
	if _, err := exec.LookPath("nginx"); err != nil {
		log.Fatal("nginx не найден")
	}
	if out, err := nginx.RunNginx("-t"); err != nil {
		log.Fatalf("nginx -t не проходит ещё до Aegis — сначала починить:\n%s", out)
	}
	p := nginx.DefaultPaths(c.DataDir)
	must(os.MkdirAll(p.Stage, 0o700), "каталог заготовки")
	must(os.WriteFile(nginxSvcUnit, deploy.NginxUnit, 0o644), "юнит")
	must(os.WriteFile(nginxPathUnit, deploy.NginxPath, 0o644), "юнит")
	must(sh("systemctl", "daemon-reload"), "systemctl daemon-reload")
	must(sh("systemctl", "enable", "--now", "aegis-nginx.path"), "запуск")
	fmt.Println("Готово: правила ботов из панели (раздел «Боты») теперь применяются в nginx.")
	fmt.Println("Каждое применение проходит nginx -t, при ошибке прежние правила возвращаются.")
	fmt.Println("Выключить и убрать всё из nginx: aegis nginx-off")
}

// nginxOff убирает правила ботов из nginx и отключает применение.
func nginxOff(c config.Config) {
	if os.Geteuid() != 0 {
		log.Fatal("нужен root")
	}
	sh("systemctl", "disable", "--now", "aegis-nginx.path")
	os.Remove(nginxPathUnit)
	os.Remove(nginxSvcUnit)
	sh("systemctl", "daemon-reload")
	if err := nginx.Off(nginx.DefaultPaths(c.DataDir), nginx.RunNginx); err != nil {
		log.Fatalf("nginx: %v", err)
	}
	fmt.Println("Правила ботов убраны из nginx, применение выключено. Сохранённые правила остались в панели.")
}

func must(err error, what string) {
	if err != nil {
		log.Fatalf("%s: %v", what, err)
	}
}

func sh(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

// install ставит агента в режиме наблюдения. Существующий конфиг не трогает.
func install(cfgPath string) {
	if os.Geteuid() != 0 {
		log.Fatal("нужен root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		log.Fatal("нет nft (пакет nftables) — без него банить нечем")
	}
	self, err := os.Executable()
	must(err, "путь к себе")
	if self != binPath {
		b, err := os.ReadFile(self)
		must(err, "чтение бинарника")
		must(os.WriteFile(binPath+".new", b, 0o755), "запись бинарника")
		must(os.Rename(binPath+".new", binPath), "замена бинарника")
	}
	must(os.MkdirAll(filepath.Dir(cfgPath), 0o700), "каталог настроек")
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		conf := string(deploy.Config)
		var allow []string
		// Адрес SSH-сессии установщика — в белый список, чтобы не забанить себя.
		if f := strings.Fields(os.Getenv("SSH_CONNECTION")); len(f) > 0 {
			allow = append(allow, fmt.Sprintf("  %q, # адрес SSH-сессии при установке", f[0]))
		}
		conf = strings.Replace(conf, "cidrs = [\n", "cidrs = [\n"+strings.Join(append(allow, ""), "\n"), 1)
		pw := randHex(12)
		conf = strings.Replace(conf, "password = \"\"", fmt.Sprintf("password = %q", pw), 1)
		must(os.WriteFile(cfgPath, []byte(conf), 0o600), "запись конфига")
		fmt.Printf("Конфиг: %s (режим наблюдения).\nПароль панели: %s\n", cfgPath, pw)
		if len(allow) > 0 {
			fmt.Println("В белый список добавлен адрес этой SSH-сессии.")
		}
	} else {
		fmt.Printf("Конфиг %s уже есть — не трогаю.\n", cfgPath)
	}
	if _, err := config.Load(cfgPath); err != nil {
		log.Fatalf("конфиг: %v", err)
	}
	must(os.WriteFile(unitPath, deploy.Unit, 0o644), "юнит systemd")
	must(sh("systemctl", "daemon-reload"), "systemctl daemon-reload")
	must(sh("systemctl", "enable", "aegis"), "автозапуск")
	must(sh("systemctl", "restart", "aegis"), "запуск") // и при обновлении поверх
	fmt.Println("Готово. Проверка: aegis status; журнал: journalctl -u aegis -f")
	fmt.Println("Панель: ssh -L 8790:127.0.0.1:8790 root@<сервер>, затем http://127.0.0.1:8790")
	fmt.Println("Откат одной командой: aegis uninstall")
}

// uninstall возвращает сервер в исходное состояние.
func uninstall(cfgPath string, purge bool) {
	if os.Geteuid() != 0 {
		log.Fatal("нужен root")
	}
	sh("systemctl", "disable", "--now", "aegis")
	if _, err := os.Stat(nginxPathUnit); err == nil {
		c, _ := config.Load(cfgPath)
		nginxOff(c)
	}
	if err := ban.NewNFT().Teardown(); err != nil {
		log.Printf("nft: %v", err)
	}
	os.Remove(unitPath)
	sh("systemctl", "daemon-reload")
	os.Remove(sock)
	if purge {
		c, _ := config.Load(cfgPath)
		os.RemoveAll(c.DataDir)
		os.RemoveAll(filepath.Dir(cfgPath))
		fmt.Println("Настройки и данные удалены.")
	} else {
		fmt.Printf("Настройки (%s) и данные оставлены; удалить всё: aegis uninstall -purge\n", filepath.Dir(cfgPath))
	}
	os.Remove(binPath)
	fmt.Println("Aegis удалён, его правила nftables сняты.")
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
