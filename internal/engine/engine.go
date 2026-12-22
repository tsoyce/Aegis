// Package engine связывает датчики, оценщик, палача и хранилище.
// Состоянием адресов владеет одна горутина; панель читает его под мьютексом.
package engine

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/fail2ban"
	"github.com/tsoyce/aegis/internal/geo"
	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/notify"
	"github.com/tsoyce/aegis/internal/score"
	"github.com/tsoyce/aegis/internal/store"
)

type Engine struct {
	Cfg      config.Config
	Scorer   *score.Scorer
	Allow    *allow.List
	Banner   *ban.Banner
	Store    *store.Store
	Verifier *bots.Verifier
	Notify   *notify.Telegram
	Hooks    *notify.Webhooks
	Geo      *geo.DB        // v0.3: nil, если гео выключено
	Learn    *learn.Learner // v0.5: слой «Опыт»; выключен — ничего не делает
	geoBusy  atomic.Bool
	Policy   ban.Policy
	Now      func() time.Time

	In   chan event.Event
	Feed *Feed

	// fwMu — v0.8.3: фаервол и карты банов меняются вместе. Без него сверка
	// таблицы пересоздала бы её по снимку, в котором нет только что
	// поставленного бана. Берётся раньше mu.
	fwMu   sync.Mutex
	shield shield
	lines  lineStats

	mu        sync.Mutex // Scorer, banned, bannedNet, crowd, netSkip, spared
	banned    map[netip.Addr]time.Time
	onScore   func(st *score.State, sc float64, now time.Time) // v0.9.1: только повтор
	bannedNet map[netip.Prefix]time.Time
	crowd     map[netip.Prefix]map[netip.Addr]time.Time
	netSkip   map[netip.Prefix]time.Time // подсеть банить нельзя — не пробовать до
	spared    map[netip.Addr]time.Time   // адреса CDN, которых не забанили
	verify    chan verifyJob
	verified  chan verifyResult
	pending   map[netip.Addr]bool

	rows  []store.Row
	roll  map[store.Rollup]int
	dirty map[netip.Addr]int // адрес → новых хитов с последней записи профиля
	quiet map[string]bool

	enforce atomic.Bool // боевой режим; меняется из панели и CLI на ходу

	Events  atomic.Int64 // всего событий с запуска
	sens    sensors
	Started time.Time
}

type verifyJob struct {
	ip  netip.Addr
	bot bots.Bot
}

type verifyResult struct {
	verifyJob
	v    bots.Verdict
	host string
}

// New собирает движок из конфига. fw=nil — без фаервола (отчёт, тесты).
func New(cfg config.Config, st *store.Store, fw ban.Firewall) (*Engine, error) {
	al, err := allow.New(cfg.Allow.CIDRs)
	if err != nil {
		return nil, err
	}
	// v0.6.1: кому верит fail2ban (ignoreip), того не банит и Aegis.
	if cfg.Fail2ban.TrustIgnoreIP {
		for _, a := range fail2ban.IgnoreIPs() {
			al.Add(a, "ignoreip fail2ban", allow.Fail2ban)
		}
	}
	if st != nil {
		extra, _ := st.Allows()
		for _, a := range extra {
			al.Add(a[0], a[1], allow.Panel)
		}
	}
	sc := score.New()
	sc.W, sc.T, sc.HalfLife = cfg.Score.Weights, cfg.Score.Thresholds, cfg.Score.HalfLife.Duration
	sc.Scanner, sc.RateMin, sc.Max404 = cfg.Web.Scanner, cfg.Web.RateMin, cfg.Web.Max404
	sc.SlowSSH = cfg.Ban.SlowSSH
	pol := ban.Policy{Memory: cfg.Ban.Memory.Duration}
	for _, d := range cfg.Ban.Steps {
		pol.Steps = append(pol.Steps, d.Duration)
	}
	e := &Engine{
		Cfg: cfg, Scorer: sc, Allow: al, Store: st, Verifier: bots.NewVerifier(), Policy: pol,
		Now: time.Now, In: make(chan event.Event, 8192), Feed: NewFeed(),
		banned: map[netip.Addr]time.Time{}, bannedNet: map[netip.Prefix]time.Time{},
		crowd:   map[netip.Prefix]map[netip.Addr]time.Time{},
		netSkip: map[netip.Prefix]time.Time{}, spared: map[netip.Addr]time.Time{}, verify: make(chan verifyJob, 256),
		verified: make(chan verifyResult, 256), pending: map[netip.Addr]bool{},
		roll: map[store.Rollup]int{}, dirty: map[netip.Addr]int{}, quiet: map[string]bool{},
		Notify: &notify.Telegram{Token: cfg.Telegram.Token, ChatID: cfg.Telegram.ChatID, Every: cfg.Telegram.Every.Duration},
	}
	for _, k := range cfg.Telegram.QuietKeys {
		e.quiet[k] = true
	}
	if cfg.Geo.Enabled {
		e.Geo = geo.Open(e.GeoDir())
		e.Scorer.Geo = func(ip netip.Addr) (string, bool) {
			i := e.Geo.Lookup(ip)
			return i.String(), i.DC
		}
	}
	e.Learn = learn.New(cfg.Learn)
	e.Scorer.Past = e.past
	if n, ok := fw.(*ban.NFT); ok {
		n.Forward = cfg.Ban.Forward
	}
	e.Learn.Store = st
	e.Learn.Safe = al.Allowed
	if e.Geo != nil {
		e.Learn.Geo = func(ip netip.Addr) (uint, bool) {
			i := e.Geo.Lookup(ip)
			return i.ASN, i.DC
		}
	}
	if st != nil {
		e.Learn.Tenured = func(now time.Time) map[string]bool {
			m, _ := st.Tenured(now.Add(-7*24*time.Hour), now.Add(-24*time.Hour))
			return m
		}
	}
	if cfg.DataDir != "" {
		// v0.8: режимы детекторов, выбранные в панели.
		e.Learn.ModesFile = filepath.Join(cfg.DataDir, "learn-modes.json")
		if err := e.Learn.LoadModes(); err != nil {
			log.Printf("опыт: режимы из панели: %v — действуют режимы aegis.toml", err)
		}
	}
	if cfg.Learn.Enabled {
		if err := e.Learn.Load(time.Now()); err != nil {
			log.Printf("опыт: загрузка: %v", err)
		} else if st != nil {
			e.warmLearn(st, time.Now())
		}
	}
	// v0.7 «осада»: вес «сеть хостинга» ×2, пока она идёт и детектор в бою.
	e.Scorer.DCBoost = func(t time.Time) float64 {
		if _, active := e.Learn.Siege(t); active {
			return 2
		}
		return 1
	}
	// v0.8: резкий сдвиг за ночь — снимок закреплён, человеку сообщение.
	e.Learn.OnDrift = func(why string) {
		txt := "опыт: резкий сдвиг модели (" + why + ") — новые баллы не применены, действует прежний снимок. Проверьте экран «Опыт» и снимите закрепление, если всё в порядке."
		log.Print(txt)
		e.Notify.Now("⚠ " + txt)
		e.hook("learn_drift", map[string]any{"why": why})
	}
	e.Learn.OnSiege = func(on bool, k int, norm float64, active bool) {
		txt := learn.SiegeText(k, norm, active)
		log.Printf("опыт: %s", txt)
		e.Notify.Now("⚔ " + txt)
		e.hook("siege", map[string]any{"attackers": k, "norm": norm, "active": active})
	}
	// v0.7: принятые предложения опыта — в правила сканеров.
	if st != nil {
		e.applyRulePaths()
	}
	e.Hooks = &notify.Webhooks{}
	for _, h := range cfg.Webhook {
		hk := notify.Hook{URL: h.URL, Secret: h.Secret, Events: map[string]bool{}}
		for _, ev := range h.Events {
			hk.Events[ev] = true
		}
		e.Hooks.Hooks = append(e.Hooks.Hooks, hk)
	}
	// v0.3: режим, выбранный в панели или `aegis mode`, хранится в data_dir
	// и важнее строки mode в конфиге (конфиг в /etc агенту не записать).
	if m, err := os.ReadFile(e.modeFile()); err == nil {
		if v := strings.TrimSpace(string(m)); v == "observe" || v == "enforce" {
			cfg.Mode = v
			e.Cfg.Mode = v
		}
	}
	e.enforce.Store(cfg.Enforce())
	e.Banner = &ban.Banner{Enforce: e.enforce.Load, FW: fw, Allow: al, Paused: e.Paused}
	for _, c := range cfg.Ban.CDN {
		if p, err := netip.ParsePrefix(c); err == nil {
			e.Banner.CDN = append(e.Banner.CDN, p.Masked())
		}
	}
	return e, nil
}

// PanicFile — флаг паузы после `aegis panic`.
func (e *Engine) PanicFile() string { return filepath.Join(e.Cfg.DataDir, "panic") }

func (e *Engine) Paused() bool {
	_, err := os.Stat(e.PanicFile())
	return err == nil
}

// Enforcing — баны ставятся на самом деле.
func (e *Engine) Enforcing() bool { return e.enforce.Load() && e.Banner.FW != nil && !e.Paused() }

// Mode — observe или enforce.
func (e *Engine) Mode() string {
	if e.enforce.Load() {
		return "enforce"
	}
	return "observe"
}

func (e *Engine) modeFile() string { return filepath.Join(e.Cfg.DataDir, "mode") }

// SetMode переключает режим на ходу и запоминает выбор.
// В боевой режим попадают только новые решения: записи «был бы бан»,
// сделанные в наблюдении, в фаервол не переносятся.
func (e *Engine) SetMode(mode string) error {
	if mode != "observe" && mode != "enforce" {
		return fmt.Errorf("режим %q: нужно observe или enforce", mode)
	}
	if mode == "enforce" && e.Banner.FW == nil {
		return fmt.Errorf("нет фаервола: баны ставить нечем")
	}
	os.MkdirAll(e.Cfg.DataDir, 0o700)
	if err := os.WriteFile(e.modeFile(), []byte(mode+"\n"), 0o600); err != nil {
		return err
	}
	if mode == "observe" {
		e.enforce.Store(false)
		if e.Banner.FW != nil {
			e.fwMu.Lock()
			defer e.fwMu.Unlock()
			return e.Banner.FW.Teardown()
		}
		return nil
	}
	// Забыть «был бы бан» из наблюдения, оставить только настоящие баны.
	e.mu.Lock()
	e.banned = map[netip.Addr]time.Time{}
	e.bannedNet = map[netip.Prefix]time.Time{}
	e.mu.Unlock()
	e.enforce.Store(true)
	return e.Setup()
}

// Setup создаёт таблицу nft и восстанавливает действующие баны.
func (e *Engine) Setup() error {
	now := e.Now()
	if e.Store != nil {
		bs, _ := e.Store.Bans(now, true, 100000)
		enf := e.enforce.Load()
		e.mu.Lock()
		for _, b := range bs {
			if enf && !b.Applied {
				continue // «был бы бан» из наблюдения в фаервол не переносим
			}
			if p, err := netip.ParsePrefix(b.IP); err == nil {
				if b.Until.After(e.bannedNet[p]) {
					e.bannedNet[p] = b.Until
				}
			} else if a, err := netip.ParseAddr(b.IP); err == nil && b.Until.After(e.banned[a]) {
				e.banned[a] = b.Until
			}
		}
		e.mu.Unlock()
	}
	if !e.Enforcing() {
		return nil
	}
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	return e.applyFW(now)
}

// Run — главный цикл до отмены ctx.
func (e *Engine) Run(ctx context.Context) {
	e.Started = e.Now()
	e.pulseStart(ctx)
	watchdog := newWatchdog()
	for i := 0; i < 4; i++ {
		go e.verifier(ctx)
	}
	go e.Notify.Run(ctx)
	e.Hooks.Start(ctx)
	go e.weeklyLoop(ctx)
	go e.guardLoop(ctx)
	flush := time.NewTicker(time.Second)
	profiles := time.NewTicker(30 * time.Second)
	hourly := time.NewTicker(time.Hour)
	learnT := time.NewTicker(time.Minute)
	defer learnT.Stop()
	defer flush.Stop()
	defer profiles.Stop()
	defer hourly.Stop()
	e.housekeep()
	for {
		select {
		case <-ctx.Done():
			e.flush()
			e.flushProfiles()
			e.pulseStop()
			return
		case ev := <-e.In:
			e.Handle(ev)
			if len(e.rows) >= 500 {
				e.flush()
			}
		case r := <-e.verified:
			e.applyVerdict(r)
		case <-flush.C:
			watchdog.kick(time.Now())
			e.flush()
		case <-profiles.C:
			e.flushProfiles()
		case <-hourly.C:
			e.housekeep()
		case <-learnT.C:
			e.pulseBeat()
			// v0.5: ночной сон опыта — в своей горутине, движок не ждёт.
			if e.Learn.Due(e.Now()) {
				go func() {
					st := e.Learn.Sleep(e.Now())
					log.Printf("опыт: сон — модель %d, меток %d (плохих %d, хороших %d), голосов %d, признаков %d, действует %d, кампаний %d, за %s",
						st.Model, st.Labels, st.Bad, st.Good, st.Voters, st.Features, st.Active, st.Campaigns, st.Took.Round(time.Millisecond))
					if st.Frozen != "" {
						log.Printf("опыт: совет и бой заморожены — %s", st.Frozen)
					}
					if st.Hold != "" {
						log.Printf("опыт: снимок закреплён — %s", st.Hold)
					}
				}()
			}
		}
	}
}

// Handle обрабатывает одно событие (вызывается из Run и из тестов).
func (e *Engine) Handle(ev event.Event) {
	e.Events.Add(1)
	// Время поступления, а не время из лога: датчик жив, если что-то несёт.
	e.sens.of(ev.Source).last.Store(time.Now().UnixMilli())
	if ev.Source == event.SourceWeb {
		e.lines.mu.Lock()
		e.lines.add(time.Now(), 1, 0)
		e.lines.mu.Unlock()
	}
	if !ev.IP.IsValid() {
		return
	}
	now := ev.Time
	if now.IsZero() {
		now = e.Now()
		ev.Time = now
	}
	own, _ := e.Allow.Allowed(ev.IP)

	e.mu.Lock()
	var st *score.State
	var sc float64
	if !own {
		st = e.Scorer.Observe(ev)
		sc = e.Scorer.Score(st, now)
	}
	e.mu.Unlock()

	if ev.Kind == event.SSHAccepted {
		e.login(ev, own)
	}
	b := bots.Bot{}
	if ev.Source == event.SourceWeb {
		if st != nil {
			b = st.Bot
		} else {
			b = bots.Identify(ev.UA)
		}
		if st != nil && b.Kind == bots.Search && st.BotOK == bots.Unknown && len(b.Domains) > 0 && !e.pending[ev.IP] {
			select {
			case e.verify <- verifyJob{ev.IP, b}:
				e.pending[ev.IP] = true
				if st.Asked.IsZero() {
					st.Asked = e.Now()
				}
			default: // очередь проверки полна — проверим при следующем запросе
			}
		}
	}

	// v0.8.3: назвавшегося поисковиком не судить по логам сайта, пока DNS не
	// ответил (секунды): ни бана, ни метки «плохой». Настоящий попадает на
	// /.env по чужой ссылке, самозванца ответ DNS забанит сам.
	// Отсрочка одна на адрес и короткая: медленный или сломанный DNS — не
	// защита от бана.
	wait := ev.Source == event.SourceWeb && e.pending[ev.IP] && e.Now().Sub(st.Asked) < verdictWait
	// Опыт: детекторы в тени только считают «добавил бы»; v0.7 — детекторы
	// в совете и бою добавляют live к счёту (не больше Cap: в одиночку не банит).
	e.Learn.Observe(ev, own, sc)
	var live float64
	if st != nil {
		if sc > 0 {
			e.Learn.Attack(ev.IP, now) // v0.7: норма часа для «осады»
		}
		live = e.Learn.Live(ev.IP)
	}
	if st != nil && sc > 0 && !wait {
		for _, k := range hardReasons {
			if st.Has(k) {
				e.Learn.Label(ev.IP, true, 1, "rule:"+k, now)
			}
		}
	}

	if e.onScore != nil && st != nil && sc > 0 {
		e.onScore(st, sc, now) // v0.9.1: повтор собирает снимки счёта для советов по весам
	}
	total := sc
	if live > 0 {
		total = min(100, sc+live)
	}
	if st != nil {
		e.dirty[ev.IP]++
		if e.Scorer.Level(total) == score.Ban && !wait {
			e.decideLive(st, now, total, live)
		}
	}
	e.record(ev, b, st, int(total+0.5))
}

// verdictWait — сколько ждать DNS о назвавшемся поисковиком.
const verdictWait = 30 * time.Second

// hardReasons — причины, которые сами по себе доказывают злой умысел:
// метки «плохой» для опыта с силой 1.
var hardReasons = []string{"ssh_root", "scan", "fake_bot", "app_signup_bot", "app_blocked"}

func (e *Engine) record(ev event.Event, b bots.Bot, st *score.State, sc int) {
	bucket := ""
	if ev.Source == event.SourceWeb {
		bucket = string(b.Kind)
		if bucket == "" {
			bucket = "human"
		}
	}
	h := ev.Time.Truncate(time.Hour)
	e.roll[store.Rollup{Hour: h, Source: string(ev.Source), Kind: string(ev.Kind), Bucket: bucket}]++
	// v0.3: боты по сайтам — для экрана «Боты» и правил nginx.
	if ev.Source == event.SourceWeb && b.Kind != bots.Human && b.Name != "" {
		e.roll[store.Rollup{Hour: h, Source: "bot", Kind: b.Name, Bucket: ev.Site}]++
	}

	// Сырьё ботов (поисковики, ИИ, превью) не пишем: их считают свёртки.
	if !e.Cfg.Store.RawBots && sc == 0 && (b.Kind == bots.Search || b.Kind == bots.AI || b.Kind == bots.Preview) {
		return
	}
	r := store.Row{TS: ev.Time, IP: ev.IP.String(), Source: string(ev.Source), Kind: string(ev.Kind),
		Site: ev.Site, Verb: ev.Verb, Path: ev.Path, Status: ev.Status, UA: ev.UA, User: ev.User,
		Bot: b.Name, BotKind: string(b.Kind), Score: sc}
	e.rows = append(e.rows, r)
	e.Feed.Publish(r)
}

func (e *Engine) login(ev event.Event, own bool) {
	if e.Store == nil {
		return
	}
	if ev.Method == "publickey" {
		e.Learn.Label(ev.IP, false, 1, "ssh_key", ev.Time)
	}
	isNew := e.Store.Login(ev.User, ev.IP.String(), ev.Time)
	if isNew {
		e.hook("ssh_login", map[string]any{"user": ev.User, "ip": ev.IP.String(), "method": ev.Method, "key": ev.Key, "own": own})
	}
	if ev.User != "root" && !(ev.Method == "password") {
		return
	}
	switch {
	case ev.Method == "password" && ev.User == "root":
		e.Notify.Now(fmt.Sprintf("⚠ Вход root по паролю с %s. Если это не ты — смени пароль (passwd) и проверь ключи.", ev.IP))
	case ev.Method == "password":
		if isNew {
			e.Notify.Now(fmt.Sprintf("Вход %s по паролю с нового адреса %s.", ev.User, ev.IP))
		}
	case isNew && !own && !e.quiet[ev.Key]:
		e.Notify.Now(fmt.Sprintf("Вход root по ключу с нового адреса %s (%s).", ev.IP, ev.Key))
	}
}

// decide — бан по правилам (или запись «был бы бан» в режиме наблюдения).
func (e *Engine) decide(st *score.State, now time.Time, sc float64) { e.decideLive(st, now, sc, 0) }

// decideLive — бан, где live баллов из sc дал опыт (v0.7). С вкладом опыта
// срок — первая ступень лестницы даже для рецидива, а если опыт решил
// больше трети, бан не станет меткой: опыт не учится на своих решениях.
func (e *Engine) decideLive(st *score.State, now time.Time, sc, live float64) {
	ip := st.IP
	e.mu.Lock()
	until, ok := e.banned[ip]
	e.mu.Unlock()
	if ok && until.After(now) {
		return
	}
	if e.Banner.InCDN(ip) && e.Scorer.Level(e.Scorer.SSHScore(st, now)) != score.Ban {
		e.spare(ip, sc)
		return
	}
	prev := 0
	if e.Store != nil {
		prev = e.Store.BanCount(ip.String(), now.Add(-e.Policy.Memory))
	}
	ttl := e.Policy.Next(prev)
	if live > 0 {
		ttl = e.Policy.Next(0)
	}
	reasons := e.Scorer.Reasons(st, now)
	var parts []string
	for _, r := range reasons {
		parts = append(parts, fmt.Sprintf("%s (+%.0f)", r.Text, r.Points))
	}
	if live > 0 {
		parts = append(parts, fmt.Sprintf("опыт (+%.0f)", live))
	}
	reason := strings.Join(parts, "; ")
	// v0.9: срок идёт от нарушения, а не от чтения лога. Дочитали старые
	// записи — бан короче на прошедшее, а давно истёкший только в истории.
	applied := false
	if left := ttl - max(0, e.Now().Sub(now)); left > 0 {
		var err error
		if applied, err = e.banIP(ip, left, now.Add(ttl-left)); err != nil {
			log.Printf("бан %s: %v", ip, err)
			return
		}
	}
	e.mu.Lock()
	e.Scorer.Reset(ip)
	e.mu.Unlock()
	if e.Store != nil {
		e.Store.AddBan(store.Ban{IP: ip.String(), At: now, Until: now.Add(ttl), Score: int(sc + 0.5), Reason: reason, Applied: applied, By: "auto"})
	}
	verb := "был бы бан"
	if applied {
		verb = "бан"
	}
	e.Learn.Banned(ip, live/sc, now)
	e.Notify.Digest(fmt.Sprintf("%s %s на %s: %s", verb, ip, human(ttl), first(parts)))
	e.hook("ban", map[string]any{"ip": ip.String(), "ttl_s": int(ttl.Seconds()), "score": int(sc + 0.5), "reason": reason, "applied": applied})
	e.crowdAdd(ip, now)
}

// crowdAdd — учёт забаненных адресов по подсетям. v0.3: в SSO нашлись боты,
// которые каждый раз приходят с нового адреса одной хостинговой /24, —
// бан по одному адресу против них бесполезен.
func (e *Engine) crowdAdd(ip netip.Addr, now time.Time) {
	n := e.Cfg.Ban.Crowd
	if n <= 0 {
		return
	}
	p, _ := ip.Prefix(netBits(ip))
	win := e.Cfg.Ban.CrowdWindow.Duration
	e.mu.Lock()
	m := e.crowd[p]
	if m == nil {
		m = map[netip.Addr]time.Time{}
		e.crowd[p] = m
	}
	m[ip] = now
	var ips []string
	for a, t := range m {
		if now.Sub(t) > win {
			delete(m, a)
			continue
		}
		ips = append(ips, a.String())
	}
	busy := e.bannedNet[p].After(now) || e.netSkip[p].After(now)
	e.mu.Unlock()
	if len(ips) < n || busy {
		return
	}
	sort.Strings(ips)
	e.decideNet(p, now, fmt.Sprintf("из подсети забанено %d адресов за %s: %s", len(ips), human(win), strings.Join(ips, ", ")))
}

func netBits(ip netip.Addr) int {
	if ip.Is4() {
		return 24
	}
	return 48
}

func (e *Engine) decideNet(p netip.Prefix, now time.Time, reason string) {
	prev := 0
	if e.Store != nil {
		prev = e.Store.BanCount(p.String(), now.Add(-e.Policy.Memory))
	}
	ttl := e.Policy.Next(prev)
	applied, err := e.banNet(p, ttl, now)
	if err != nil {
		if e.Banner.NetError(p) != nil {
			// Задевает свой адрес или CDN: не пытаться снова до конца окна.
			e.mu.Lock()
			e.netSkip[p] = now.Add(e.Cfg.Ban.CrowdWindow.Duration)
			e.mu.Unlock()
		}
		log.Printf("бан подсети %s: %v", p, err)
		return
	}
	if e.Store != nil {
		e.Store.AddBan(store.Ban{IP: p.String(), At: now, Until: now.Add(ttl), Score: 100, Reason: reason, Applied: applied, By: "auto"})
	}
	verb := "был бы бан"
	if applied {
		verb = "бан"
	}
	e.Notify.Digest(fmt.Sprintf("%s подсети %s на %s: %s", verb, p, human(ttl), reason))
	e.hook("ban_net", map[string]any{"net": p.String(), "ttl_s": int(ttl.Seconds()), "reason": reason, "applied": applied})
}

func first(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[0]
}

func human(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%d сут", d/(24*time.Hour))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d ч", d/time.Hour)
	}
	return fmt.Sprintf("%d мин", d/time.Minute)
}

func (e *Engine) verifier(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-e.verify:
			v, host := e.Verifier.Check(ctx, j.bot, j.ip)
			select {
			case e.verified <- verifyResult{j, v, host}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (e *Engine) applyVerdict(r verifyResult) {
	delete(e.pending, r.ip)
	now := e.Now()
	switch r.v {
	case bots.Genuine:
		e.mu.Lock()
		// v0.8.3: поисковик не перебирает пароли. Адрес, уже
		// пойманный на атаке или в бане, поисковиком не считаем, даже если
		// DNS сошёлся: имя могло принадлежать чужой машине в том же облаке.
		until, banned := e.banned[r.ip]
		if (banned && until.After(now)) || e.Scorer.Attacked(r.ip, now) {
			e.mu.Unlock()
			log.Printf("боты: %s назвался %s, DNS %s сошёлся, но адрес атаковал — поисковиком не считаю", r.ip, r.bot.Name, r.host)
			break // отложенное решение — ниже
		}
		e.Scorer.GenuineBot(r.ip, now)
		e.mu.Unlock()
		e.Learn.Label(r.ip, false, 0.8, "bot_ok", now)
	case bots.Fake:
		if own, _ := e.Allow.Allowed(r.ip); own {
			return
		}
		e.mu.Lock()
		st := e.Scorer.FakeBot(r.ip, now, r.bot.Name, r.host)
		sc := e.Scorer.Score(st, now)
		e.mu.Unlock()
		e.Learn.Label(r.ip, true, 1, "rule:fake_bot", now)
		if e.Scorer.Level(sc) == score.Ban {
			e.decide(st, now, sc)
		}
		return
	}
	// Решение, отложенное до ответа DNS: поисковику баллы сайтов сняты,
	// а если DNS не ответил — счёт в силе.
	if own, _ := e.Allow.Allowed(r.ip); own {
		return
	}
	e.mu.Lock()
	st := e.Scorer.Get(r.ip)
	sc := 0.0
	if st != nil {
		sc = e.Scorer.Score(st, now)
	}
	e.mu.Unlock()
	if st == nil || sc == 0 {
		return
	}
	live := e.Learn.Live(r.ip)
	if total := min(100, sc+live); e.Scorer.Level(total) == score.Ban {
		e.decideLive(st, now, total, live)
	}
}

// Pending — события, ещё не записанные в хранилище.
func (e *Engine) Pending() []store.Row { return e.rows }

// Flush пишет накопленное в хранилище (для отчёта и тестов).
func (e *Engine) Flush() { e.flush() }

func (e *Engine) flush() {
	if err := e.Learn.Flush(); err != nil {
		log.Printf("опыт: запись: %v", err)
	}
	if e.Store == nil || (len(e.rows) == 0 && len(e.roll) == 0) {
		e.rows = e.rows[:0]
		return
	}
	if err := e.Store.Batch(e.rows, e.roll); err != nil {
		log.Printf("запись событий: %v", err)
	}
	e.rows = e.rows[:0]
	e.roll = map[store.Rollup]int{}
}

func (e *Engine) flushProfiles() {
	if e.Store == nil || len(e.dirty) == 0 {
		return
	}
	now := e.Now()
	ps := make([]store.Profile, 0, len(e.dirty))
	e.mu.Lock()
	for ip, n := range e.dirty {
		st := e.Scorer.Get(ip)
		if st == nil {
			continue
		}
		var rs []string
		for _, r := range e.Scorer.Reasons(st, now) {
			rs = append(rs, r.Text)
		}
		var sites []string
		for s := range st.Sites {
			sites = append(sites, s)
		}
		sort.Strings(sites)
		if len(sites) > 10 {
			sites = sites[:10]
		}
		ps = append(ps, store.Profile{IP: ip.String(), FirstSeen: st.FirstSeen, LastSeen: st.LastSeen, Hits: n,
			MaxScore: int(e.Scorer.Score(st, now) + 0.5), Bot: st.Bot.Name, BotKind: string(st.Bot.Kind),
			BotOK: int(st.BotOK), Sites: strings.Join(sites, " "), Reasons: strings.Join(rs, "; ")})
	}
	e.mu.Unlock()
	e.dirty = map[netip.Addr]int{}
	if err := e.Store.SaveProfiles(ps); err != nil {
		log.Printf("профили: %v", err)
	}
}

// GeoDir — где лежат базы гео.
func (e *Engine) GeoDir() string { return filepath.Join(e.Cfg.DataDir, "geo") }

// geoRefresh — v0.3: свежие базы раз в месяц, в фоне; подхват файлов,
// положенных `aegis geo-update`.
func (e *Engine) geoRefresh() {
	if e.Geo == nil || !e.geoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.geoBusy.Store(false)
		if e.Cfg.Geo.Update && geo.Stale(e.GeoDir(), time.Now()) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if err := geo.Update(ctx, e.GeoDir(), e.Cfg.Geo.URL, time.Now()); err != nil {
				log.Printf("гео: обновление баз: %v", err)
				return
			}
			log.Printf("гео: базы обновлены")
		}
		if err := e.Geo.ReloadIfChanged(); err != nil {
			log.Printf("гео: %v", err)
		}
	}()
}

func (e *Engine) housekeep() {
	now := e.Now()
	e.geoRefresh()
	e.mu.Lock()
	e.Scorer.Prune(now, false)
	for ip, u := range e.banned {
		if u.Before(now) {
			delete(e.banned, ip)
		}
	}
	for p, u := range e.bannedNet {
		if u.Before(now) {
			delete(e.bannedNet, p)
		}
	}
	for p, u := range e.netSkip {
		if u.Before(now) {
			delete(e.netSkip, p)
		}
	}
	for ip, t := range e.spared {
		if now.Sub(t) > 24*time.Hour {
			delete(e.spared, ip)
		}
	}
	for p, m := range e.crowd {
		for a, t := range m {
			if now.Sub(t) > e.Cfg.Ban.CrowdWindow.Duration {
				delete(m, a)
			}
		}
		if len(m) == 0 {
			delete(e.crowd, p)
		}
	}
	e.mu.Unlock()
	if e.Store != nil {
		if err := e.Store.Retain(now, e.Cfg.Store.Events.Duration, e.Cfg.Store.Profiles.Duration, e.Cfg.Store.Rollups.Duration); err != nil {
			log.Printf("обрезка хранилища: %v", err)
		}
	}
}

// Snapshot — то, что панель показывает о живом адресе.
type Snapshot struct {
	Score   int
	Level   score.Level
	Reasons []score.Reason
	Bot     bots.Bot
	BotOK   bots.Verdict
	Hits    int
	Banned  time.Time
	Net     string // забанен вместе с подсетью
	Own     string
	Geo     geo.Info
	Learn   learn.Assessment // v0.5: что добавил бы опыт (тень)
}

func (e *Engine) IPSnapshot(ip netip.Addr) Snapshot {
	now := e.Now()
	var s Snapshot
	s.Geo = e.Geo.Lookup(ip)
	s.Learn = e.Learn.Explain(ip, now)
	if ok, why := e.Allow.Allowed(ip); ok {
		s.Own = why
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if u, ok := e.banned[ip]; ok && u.After(now) {
		s.Banned = u
	}
	for p, u := range e.bannedNet {
		if p.Contains(ip) && u.After(now) && u.After(s.Banned) {
			s.Banned, s.Net = u, p.String()
		}
	}
	st := e.Scorer.Get(ip)
	if st == nil {
		return s
	}
	sc := e.Scorer.Score(st, now)
	if s.Own == "" && s.Learn.Live > 0 {
		sc = min(100, sc+s.Learn.Live) // v0.7: совет и бой опыта — в счёте
	}
	s.Score, s.Level = int(sc+0.5), e.Scorer.Level(sc)
	s.Reasons = e.Scorer.Reasons(st, now)
	s.Bot, s.BotOK, s.Hits = st.Bot, st.BotOK, st.Hits
	return s
}

// ManualBan — бан из панели или CLI. ttl=0 — по лестнице сроков.
func (e *Engine) ManualBan(ip netip.Addr, ttl time.Duration, note string) (bool, error) {
	now := e.Now()
	if ttl <= 0 {
		ttl = e.Policy.Next(e.Store.BanCount(ip.String(), now.Add(-e.Policy.Memory)))
	}
	applied, err := e.banIP(ip, ttl, now)
	if err != nil {
		return false, err
	}
	e.Learn.Label(ip, true, 1, "manual", now)
	if note == "" {
		note = "вручную"
	}
	_, err = e.Store.AddBan(store.Ban{IP: ip.String(), At: now, Until: now.Add(ttl), Reason: note, Applied: applied, By: "manual"})
	return applied, err
}

// ManualBanNet — бан подсети вручную.
func (e *Engine) ManualBanNet(p netip.Prefix, ttl time.Duration, note string) (bool, error) {
	now := e.Now()
	p = p.Masked()
	if ttl <= 0 {
		ttl = e.Policy.Next(e.Store.BanCount(p.String(), now.Add(-e.Policy.Memory)))
	}
	applied, err := e.banNet(p, ttl, now)
	if err != nil {
		return false, err
	}
	if note == "" {
		note = "вручную"
	}
	_, err = e.Store.AddBan(store.Ban{IP: p.String(), At: now, Until: now.Add(ttl), Reason: note, Applied: applied, By: "manual"})
	return applied, err
}

// Lift снимает бан адреса или подсети по записи из списка банов.
func (e *Engine) Lift(target string) error {
	if p, err := netip.ParsePrefix(target); err == nil {
		e.fwMu.Lock()
		defer e.fwMu.Unlock()
		e.mu.Lock()
		delete(e.bannedNet, p)
		e.mu.Unlock()
		if err := e.Banner.UnbanNet(p); err != nil && e.Enforcing() {
			return err
		}
		return e.Store.LiftBan(p.String(), e.Now())
	}
	a, err := netip.ParseAddr(target)
	if err != nil {
		return fmt.Errorf("%q — не адрес и не подсеть", target)
	}
	return e.Unban(a.Unmap())
}

// Unban снимает бан и сбрасывает счёт.
func (e *Engine) Unban(ip netip.Addr) error {
	now := e.Now()
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	e.mu.Lock()
	delete(e.banned, ip)
	e.Scorer.Reset(ip)
	e.mu.Unlock()
	// Снятый руками бан — ошибка правил или опыта: адрес свой.
	e.Learn.Label(ip, false, 1, "unban", now)
	if err := e.Banner.Unban(ip); err != nil && e.Enforcing() {
		return err
	}
	return e.Store.LiftBan(ip.String(), now)
}

// AddAllow — в белый список навсегда: снимает бан и обновляет nft.
func (e *Engine) AddAllow(cidr, note string) error {
	p, err := allow.ParseNarrow(cidr)
	if err != nil {
		return err
	}
	if note == "" {
		note = "вручную"
	}
	if err := e.Store.AddAllow(p.String(), note, e.Now()); err != nil {
		return err
	}
	e.Allow.Add(p.String(), note, allow.Panel)
	if p.IsSingleIP() {
		e.Learn.Label(p.Addr(), false, 1, "allow", e.Now())
		e.Unban(p.Addr())
	}
	if e.Enforcing() {
		return e.Setup()
	}
	return nil
}

// RemoveAllow убирает из белого списка запись, сделанную в панели или
// командой (v0.8.4). Встроенные, конфиг и общий список отсюда не правятся.
func (e *Engine) RemoveAllow(cidr string) error {
	p, err := allow.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	mine := false
	where := ""
	for _, x := range e.Allow.Entries() {
		if x.Prefix != p {
			continue
		}
		switch x.Source {
		case allow.Panel:
			mine = true
		case allow.Config:
			where = "она в /etc/aegis/aegis.toml"
		case allow.Main:
			where = "она из общего списка, уберите её на основном сервере"
		case allow.Fail2ban:
			where = "она из ignoreip fail2ban"
		default:
			where = "она встроенная"
		}
	}
	if !mine {
		if where == "" {
			where = "такой записи нет"
		}
		return fmt.Errorf("%s не убрать отсюда: %s", p, where)
	}
	if err := e.Store.DelAllow(p.String()); err != nil {
		return err
	}
	e.Allow.Remove(p, allow.Panel)
	if own, _ := e.Allow.Allowed(p.Addr()); p.IsSingleIP() && !own {
		if err := e.Learn.Unallow(p.Addr()); err != nil {
			log.Printf("опыт: %v", err)
		}
	}
	if e.Enforcing() {
		return e.Setup()
	}
	return nil
}

// Panic снимает все правила Aegis и ставит паузу до `aegis resume`.
func Panic(cfg config.Config, fw ban.Firewall) error {
	os.MkdirAll(cfg.DataDir, 0o700)
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "panic"), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		log.Printf("флаг паузы: %v", err)
	}
	if fw == nil {
		return nil
	}
	return fw.Teardown()
}

// Resume снимает паузу и заново ставит таблицу и баны.
// hook — событие во вебхуки, если они настроены.
func (e *Engine) hook(typ string, data map[string]any) {
	if e.Hooks != nil {
		e.Hooks.Send(typ, data)
	}
}

// Audit — v0.3: что сделал человек (панель, командная строка). Журнал
// действий не чистится по сроку событий: он маленький и нужен для разбора.
func (e *Engine) Audit(who, action, target, note string) {
	if who == "" {
		who = "?"
	}
	log.Printf("действие: %s — %s %s: %s", who, action, target, note)
	if err := e.Store.AddAudit(store.AuditRow{At: time.Now(), Who: who, Action: action, Target: target, Note: note}); err != nil {
		log.Printf("журнал действий: %v", err)
	}
	e.hook("audit", map[string]any{"who": who, "action": action, "target": target, "note": note})
}

func (e *Engine) Resume() error {
	os.Remove(e.PanicFile())
	return e.Setup()
}

// ActiveBans — число действующих банов в памяти.
func (e *Engine) ActiveBans() int {
	now := e.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, u := range e.banned {
		if u.After(now) {
			n++
		}
	}
	for _, u := range e.bannedNet {
		if u.After(now) {
			n++
		}
	}
	return n
}

// Tracked — адресов в памяти оценщика.
func (e *Engine) Tracked() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Scorer.Len()
}

// warmLearn — v0.8: память дня из базы событий после перезапуска.
func (e *Engine) warmLearn(st *store.Store, now time.Time) {
	t0, n := time.Now(), 0
	err := st.EachEvent(e.Learn.WarmSince(now), func(r store.Row) error {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil || r.TS.After(now) {
			return nil
		}
		n++
		e.Learn.Warm(event.Event{Time: r.TS, Source: event.Source(r.Source), Kind: event.Kind(r.Kind), IP: ip,
			Site: r.Site, Verb: r.Verb, Path: r.Path, Status: r.Status, UA: r.UA})
		return nil
	})
	if err != nil {
		log.Printf("опыт: память дня: %v", err)
		return
	}
	log.Printf("опыт: память дня восстановлена — %d событий за %s", n, time.Since(t0).Round(time.Millisecond))
}
