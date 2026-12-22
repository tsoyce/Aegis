// Package learn — слой «Опыт» (v0.5 «Память»): Aegis запоминает схемы
// прошлых атак — пути, сети, клиентов, повторные визиты — и считает, на
// сколько поднял бы счёт нового адреса, похожего на прошлых нападавших.
//
// Три правила (docs/LEARNING.md):
//  1. Опыт не банит в одиночку: вклад слоя не больше Cap (ниже «ограничить»).
//  2. Опыт не учится на своих решениях: метки — только из правил, сайтов и
//     рук человека; бан, где опыт решил больше трети, в учёбу не идёт.
//  3. Сначала тень: в v0.5 детекторы только считают и пишут «добавил бы»,
//     в счёт и баны это не идёт.
//
// Днём модель заморожена: на лету — O(1) на событие по снимку, а снимок
// меняет только ночной «сон», не больше чем на MaxStep баллов за ночь.
package learn

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

// Детекторы v0.5 и v0.7 «Схемы» (кампании, осада). Ритм из проекта
// отложен: замер 20.12 на живом сервере — у ровного ритма 54% плохих, у
// рваного 33%, признак почти не разделяет гостей.
const (
	DetPaths    = "paths"
	DetNets     = "nets"
	DetClient   = "client"
	DetRecidive = "recidive"
	DetCampaign = "campaign"
	DetSiege    = "siege"
)

// Detectors — порядок показа.
var Detectors = []string{DetPaths, DetNets, DetClient, DetRecidive, DetCampaign, DetSiege}

// Режимы детектора: выкл → тень → совет → бой (docs/LEARNING.md).
// v0.7: совет — вклад детектора не больше половины его потолка, а всего
// слоя в совете — не больше половины Cap; бой — полный потолок. Опыт всё
// равно не банит в одиночку: Cap ниже порога «ограничить».
const (
	ModeOff    = "off"
	ModeShadow = "shadow"
	ModeAdvise = "advise"
	ModeActive = "active"
)

// RaiseAt — с этой добавки адрес считается «поднятым» (теневой журнал, метрики).
const RaiseAt = 10

// Пределы: потолки баллов детектора и одного признака, период остывания.
var (
	detCap = map[string]float64{DetPaths: 20, DetNets: 15, DetClient: 10, DetRecidive: 15,
		DetCampaign: 25, DetSiege: 0}
	keyCap   = map[string]float64{kPath: 15, kNet: 12, kASN: 10, kClient: 10}
	halfLife = map[string]time.Duration{kPath: 30 * 24 * time.Hour, kNet: 14 * 24 * time.Hour,
		kASN: 14 * 24 * time.Hour, kClient: 30 * 24 * time.Hour}
)

const (
	maxPaths    = 24      // путей на адрес за сутки
	maxFeatures = 300_000 // признаков в памяти
	votesPerNet = 5       // голосов одной /24 (/48) за признак за ночь
	votesPerASN = 20      // голосов одного ASN за признак за ночь
	banMature   = 24 * time.Hour
	memory      = 90 * 24 * time.Hour
	gain        = 5.0 // баллы = gain · logit(p)
)

// Config — секция [learn].
type Config struct {
	Enabled   bool              `toml:"enabled"`
	Cap       float64           `toml:"cap"`      // потолок вклада слоя в счёт
	SleepAt   string            `toml:"sleep_at"` // ночной пересчёт, ЧЧ:ММ по времени сервера
	NMin      float64           `toml:"n_min"`    // меньше плохих адресов — признак молчит
	MaxStep   float64           `toml:"max_step"` // насколько признак меняется за ночь
	MaxIPs    int               `toml:"max_ips"`  // адресов в памяти слоя
	Detectors map[string]string `toml:"detectors"`
	// SharedASNs — v0.7: общие сети (CDN, облака-прокси, частные релеи), где
	// рядом живут и боты, и обычные гости: ASN целиком баллов не получает,
	// работают /24 и пути. Замер 20.12: AS13335 набрал +5 за 38 плохих из 40.
	SharedASNs []uint `toml:"shared_asns"`
	// GuardMin — v0.8.3: меньше поднятых за 14 дней — страж держит заморозку
	// (о точности почти пустой модели судить рано).
	GuardMin int `toml:"guard_min"`
	// ProxyASNs — v0.8.3: сети-посредники (Cloudflare WARP, iCloud Private
	// Relay, Fastly, Akamai): за одной /24 там тысячи чужих людей, поэтому у
	// их адресов нет голоса ни за ASN, ни за /24 (замер VPN 22.12: 172.64.x,
	// 104.23.x, 172.71.x попали в «атакующие сети»). Облака (AWS, Google,
	// Azure) сюда не входят: /24 виртуальных машин — честный признак.
	ProxyASNs []uint `toml:"proxy_asns"`
}

// DefaultProxyASNs — Cloudflare, Apple Private Relay, Fastly, Akamai.
var DefaultProxyASNs = []uint{13335, 36183, 54113, 20940, 16625}

// DefaultSharedASNs — Cloudflare, Google, Amazon, Microsoft, Akamai, Fastly,
// Apple Private Relay, Meta.
var DefaultSharedASNs = []uint{13335, 15169, 396982, 16509, 14618, 8075, 20940, 16625, 54113, 714, 36183, 32934}

func DefaultConfig() Config {
	return Config{Cap: 35, SleepAt: "04:00", NMin: 5, MaxStep: 5, MaxIPs: 50_000,
		Detectors: map[string]string{DetPaths: ModeShadow, DetNets: ModeShadow, DetClient: ModeShadow, DetRecidive: ModeShadow,
			DetCampaign: ModeShadow, DetSiege: ModeShadow},
		SharedASNs: DefaultSharedASNs, GuardMin: 50, ProxyASNs: DefaultProxyASNs}
}

// Validate; limit — порог «ограничить»: опыт должен быть ниже него на 5.
func (c Config) Validate(limit float64) error {
	if c.Cap <= 0 || c.Cap > limit-5 {
		return fmt.Errorf("learn.cap: нужно 0 < cap ≤ %.0f (порог «ограничить» минус 5)", limit-5)
	}
	if _, _, err := hm(c.SleepAt); err != nil {
		return fmt.Errorf("learn.sleep_at: %q — нужно ЧЧ:ММ", c.SleepAt)
	}
	if c.NMin < 1 || c.MaxStep <= 0 || c.MaxIPs < 100 || c.GuardMin < 0 {
		return fmt.Errorf("learn: n_min ≥ 1, max_step > 0, max_ips ≥ 100, guard_min ≥ 0")
	}
	return c.validModes()
}

// validModes — детекторы и их режимы.
func (c Config) validModes() error {
	for d, m := range c.Detectors {
		if _, ok := detCap[d]; !ok {
			return fmt.Errorf("learn.detectors: неизвестный детектор %q (есть %s)", d, strings.Join(Detectors, ", "))
		}
		switch {
		case d == DetSiege && m != ModeOff && m != ModeShadow && m != ModeActive:
			return fmt.Errorf("learn.detectors.siege: %q — нужно off, shadow или active", m)
		case m != ModeOff && m != ModeShadow && m != ModeAdvise && m != ModeActive:
			return fmt.Errorf("learn.detectors.%s: %q — нужно off, shadow, advise или active", d, m)
		}
	}
	return nil
}

// Mode детектора; не указан — тень.
func (c Config) Mode(det string) string {
	if m, ok := c.Detectors[det]; ok {
		return m
	}
	return ModeShadow
}

func hm(s string) (int, int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0, err
	}
	return t.Hour(), t.Minute(), nil
}

// Point — признак в снимке модели: баллы и счётчики для объяснения.
type Point struct {
	P    float64 `json:"p"`
	Bad  float64 `json:"b"`
	Seen float64 `json:"s"`
	Good float64 `json:"g,omitempty"`
}

// Model — замороженный снимок, по которому считаются баллы днём.
type Model struct {
	Version int              `json:"version"`
	At      time.Time        `json:"at"`
	Points  map[string]Point `json:"points"`
	// v0.7: кампании — группы адресов с одним набором путей.
	Campaigns []Campaign `json:"campaigns,omitempty"`
	NextCamp  int        `json:"next_campaign,omitempty"`
	// Frozen — v0.7: страж качества остановил совет и бой (тень идёт).
	Frozen string `json:"frozen,omitempty"`
	// Hold — v0.8: снимок закреплён (откат человеком или резкий сдвиг):
	// ночи копят счётчики, но баллы не меняются, пока закрепление не снимут.
	Hold   string    `json:"hold,omitempty"`
	HoldAt time.Time `json:"hold_at,omitempty"`
	// Accepted — закрепление снял человек: следующая ночь сдвиг не судит,
	// иначе снимок закреплялся бы снова от того же прежнего.
	Accepted bool `json:"accepted,omitempty"`

	campIdx map[string][]int // путь → индексы кампаний; строится по снимку
}

type feature struct {
	bad, seen, good float64
	pts             float64
	hosting, dirty  bool
}

type visitor struct {
	last    time.Time
	paths   []string
	net     string
	asn     string
	hosting bool
	client  string
	hits    int
	raised  int64 // день, когда записан в теневой журнал
	extra   float64
	live    float64 // v0.7: часть добавки, которая идёт в счёт (совет и бой)
	miss    []bool  // v0.7: paths[i] ответил 4xx — для кампаний без меток
}

func (v *visitor) keys() []string {
	out := make([]string, 0, len(v.paths)+4)
	out = append(out, v.paths...)
	for _, k := range []string{v.net, v.asn, v.client} {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

// Reason — одна причина добавки.
type Reason struct {
	Det    string  `json:"detector"`
	Key    string  `json:"key"`
	Text   string  `json:"text"`
	Points float64 `json:"points"`
	Mode   string  `json:"mode"` // режим детектора: shadow — только «добавил бы»
}

// Assessment — что опыт думает об адресе.
type Assessment struct {
	Extra   float64  `json:"extra"` // добавил бы к счёту (с потолками), все режимы
	Live    float64  `json:"live"`  // v0.7: из них идёт в счёт (совет и бой)
	Reasons []Reason `json:"reasons"`
	Safe    string   `json:"safe,omitempty"` // неприкасаемый и почему
	Mode    string   `json:"mode"`           // shadow — в счёт не идёт ничего; live — что-то идёт
	Frozen  string   `json:"frozen,omitempty"`
	Model   int      `json:"model"`
}

// Learner — слой опыта. Потокобезопасен.
type Learner struct {
	Cfg   Config
	Store *store.Store // nil — журналы только в памяти (повтор, тесты)
	// Geo — ASN и «хостинг ли»; nil — без гео (детектор сетей видит только /24).
	Geo func(netip.Addr) (asn uint, hosting bool)
	// Safe — белый список и свои сети (снаружи слоя).
	Safe func(netip.Addr) (bool, string)
	// Tenured — адреса со стажем на момент сна (≥7 дней, ни одной причины).
	Tenured func(now time.Time) map[string]bool
	// Keep — хранить все метки и теневые записи в памяти (повтор на истории).
	Keep bool

	mu        sync.Mutex
	ips       map[netip.Addr]*visitor
	feats     map[string]*feature
	model     Model
	gone      []string
	pend      []store.LearnLabel
	outL      []store.LearnLabel
	outS      []store.LearnShadow
	KeptL     []store.LearnLabel
	KeptS     []store.LearnShadow
	labeled   map[string]int64 // ip|источник → день
	safe      map[netip.Addr]string
	bans      map[netip.Addr][]time.Time
	lastSleep time.Time
	pruned    time.Time
	sleeping  bool
	siege     siege
	intelQ    []Sighting              // v0.7: свои свежие улики для моста
	sighted   map[netip.Addr]Sighting // v0.7: улики других серверов
	attacked  map[netip.Addr]bool     // v0.8.3: есть метка правил rule:* (за память слоя)
	// OnDrift — v0.8: ночь дала резкий сдвиг, снимок закреплён.
	OnDrift func(text string)
	// ModesFile — v0.8: файл режимов, выбранных в панели ("" — не хранить).
	ModesFile string
	modes     atomic.Pointer[map[string]string]
	// OnSiege — v0.7: осада началась (on) или кончилась; для Telegram и журнала.
	OnSiege func(on bool, k int, norm float64, active bool)
}

func New(cfg Config) *Learner {
	return &Learner{Cfg: cfg, ips: map[netip.Addr]*visitor{}, feats: map[string]*feature{},
		model: Model{Points: map[string]Point{}}, labeled: map[string]int64{},
		safe: map[netip.Addr]string{}, bans: map[netip.Addr][]time.Time{},
		siege: siege{hist: map[int64]int{}, cur: map[netip.Addr]struct{}{}}, sighted: map[netip.Addr]Sighting{}, attacked: map[netip.Addr]bool{}}
}

func day(t time.Time) int64 { return t.Unix() / 86400 }

func netOf(ip netip.Addr) string {
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	p, _ := ip.Prefix(bits)
	return kNet + p.String()
}

func (l *Learner) visit(ip netip.Addr, t time.Time) *visitor {
	v := l.ips[ip]
	if v != nil {
		if t.After(v.last) {
			v.last = t
		}
		return v
	}
	if len(l.ips) >= l.Cfg.MaxIPs {
		// Чистка не чаще раза в 10 минут: иначе полный обход на каждого нового гостя.
		if t.Sub(l.pruned) >= 10*time.Minute {
			l.pruned = t
			l.pruneVisitors(t.Add(-time.Hour))
		}
		if len(l.ips) >= l.Cfg.MaxIPs {
			return nil // бюджет: новых не берём, пока старые не остынут
		}
	}
	v = &visitor{last: t, net: netOf(ip), raised: -1}
	if l.Geo != nil {
		if asn, h := l.Geo(ip); asn > 0 {
			v.asn, v.hosting = kASN+"AS"+strconv.FormatUint(uint64(asn), 10), h
			if l.proxy(v.asn) {
				v.net = "" // посредник: /24 не голосует
			}
		} else {
			v.hosting = h
		}
	}
	l.ips[ip] = v
	return v
}

func (l *Learner) pruneVisitors(before time.Time) {
	for ip, v := range l.ips {
		if v.last.Before(before) {
			delete(l.ips, ip)
		}
	}
}

// Observe учитывает событие и возвращает, сколько опыт добавил бы к счёту.
// rule — счёт по правилам (для теневого журнала).
func (l *Learner) Observe(ev event.Event, own bool, rule float64) float64 {
	if !l.Cfg.Enabled || !ev.IP.IsValid() {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v := l.visit(ev.IP, ev.Time)
	if v == nil {
		return 0
	}
	v.hits++
	v.see(ev)
	if own {
		l.label(ev.IP, false, 1, "own", ev.Time)
	}
	ex, live, rs := l.eval(v, ev.IP, ev.Time)
	v.extra, v.live = ex, live
	if d := day(ev.Time); ex >= RaiseAt && v.raised != d {
		v.raised = d
		sh := store.LearnShadow{At: ev.Time, IP: ev.IP.String(), Extra: int(ex + 0.5), Rule: int(rule + 0.5), Hits: v.hits, Reasons: short(rs)}
		l.outS = append(l.outS, sh)
		if l.Keep {
			l.KeptS = append(l.KeptS, sh)
		}
	}
	return ex
}

func short(rs []Reason) string {
	var p []string
	for _, r := range rs {
		p = append(p, fmt.Sprintf("%s (+%.0f)", r.Text, r.Points))
	}
	return strings.Join(p, "; ")
}

func (l *Learner) isSafe(ip netip.Addr) string {
	if s := l.safe[ip]; s != "" {
		return s
	}
	if l.Safe != nil {
		if ok, why := l.Safe(ip); ok {
			if why == "" {
				why = "белый список"
			}
			return why
		}
	}
	return ""
}

var safeText = map[string]string{"own": "свой адрес", "ssh_key": "входил по ключу SSH",
	"bot_ok": "подтверждённый поисковик", "unban": "бан снимали руками", "allow": "в белом списке"}

// Live — v0.7: сколько опыт добавляет к счёту адреса по последнему событию
// (только детекторы в совете и бою; тень — 0).
func (l *Learner) Live(ip netip.Addr) float64 {
	if !l.Cfg.Enabled {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.ips[ip]; v != nil {
		return v.live
	}
	return 0
}

// eval — баллы опыта по замороженному снимку: всего (все режимы, кроме выкл)
// и вживую (совет и бой). Без блокировки: зовущий держит mu.
func (l *Learner) eval(v *visitor, ip netip.Addr, now time.Time) (float64, float64, []Reason) {
	if l.isSafe(ip) != "" {
		return 0, 0, nil
	}
	sum := map[string]float64{}
	var rs []Reason
	for _, k := range v.keys() {
		pt, ok := l.model.Points[k]
		if !ok || pt.P <= 0 {
			continue
		}
		d := detector(k)
		if l.mode(d) == ModeOff {
			continue
		}
		rs = append(rs, Reason{Det: d, Key: k, Text: text(k, pt), Points: pt.P})
	}
	if l.mode(DetCampaign) != ModeOff {
		if c, n := l.model.match(v.paths); c != nil {
			rs = append(rs, Reason{Det: DetCampaign, Key: kCamp + strconv.Itoa(c.ID), Points: c.P,
				Text: fmt.Sprintf("похож на кампанию К-%d: %d путей из её набора, %d адресов, %d сетей", c.ID, n, int(c.Size+0.5), c.Nets)})
		}
	}
	if l.mode(DetRecidive) != ModeOff {
		if s, ok := l.sighted[ip]; ok && now.Sub(s.At) <= sightedFor && !s.At.After(now.Add(5*time.Minute)) {
			rs = append(rs, Reason{Det: DetRecidive, Key: "peer:" + s.Server, Points: sightedPts,
				Text: fmt.Sprintf("замечен на сервере %s: %s, %s назад", s.Server, sourceText(s.Source), ago(now.Sub(s.At)))})
		}
		if n := l.pastBans(ip, now); n > 0 {
			p := 8.0
			if n == 2 {
				p = 12
			} else if n > 2 {
				p = 15
			}
			rs = append(rs, Reason{Det: DetRecidive, Key: "recidive", Points: p,
				Text: fmt.Sprintf("уже был в бане %d раз за 90 дней", n)})
		}
	}
	// Сети: /24 и ASN — один детектор, считаем больший из двух.
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Points > rs[j].Points })
	var out []Reason
	netTaken := false
	var adv, act float64
	liveSum := map[string]float64{}
	for _, r := range rs {
		if r.Det == DetNets {
			if netTaken {
				continue
			}
			netTaken = true
		}
		room := detCap[r.Det] - sum[r.Det]
		if room <= 0.5 {
			continue
		}
		if r.Points > room {
			r.Points = room
		}
		sum[r.Det] += r.Points
		r.Mode = l.mode(r.Det)
		if l.model.Frozen == "" {
			switch r.Mode {
			case ModeActive:
				act += r.Points
			case ModeAdvise:
				// Совет: детектор отдаёт в счёт не больше половины своего потолка.
				if x := math.Min(r.Points, detCap[r.Det]/2-liveSum[r.Det]); x > 0 {
					liveSum[r.Det] += x
					adv += x
				}
			}
		}
		out = append(out, r)
	}
	var total float64
	for _, s := range sum {
		total += s
	}
	total = math.Min(total, l.Cfg.Cap)
	live := math.Min(act+math.Min(adv, l.Cfg.Cap/2), l.Cfg.Cap)
	return total, math.Min(live, total), out
}

func (l *Learner) pastBans(ip netip.Addr, now time.Time) int {
	n := 0
	for _, t := range l.bans[ip] {
		if !t.After(now) && now.Sub(t) <= memory {
			n++
		}
	}
	return n
}

func text(k string, p Point) string {
	b, s := int(p.Bad+0.5), int(p.Seen+0.5)
	if b > s {
		s = b
	}
	name := k[2:]
	switch k[:2] {
	case kPath:
		return fmt.Sprintf("путь %s: %d из %d посетителей были атакующими", name, b, s)
	case kNet:
		return fmt.Sprintf("сеть %s: %d из %d посетителей атакующие", name, b, s)
	case kASN:
		return fmt.Sprintf("сеть %s: %d из %d посетителей атакующие", name, b, s)
	case kClient:
		return fmt.Sprintf("клиент %s: %d из %d таких посетителей были атакующими", name, b, s)
	}
	return k
}

// Label — метка из независимого источника. bad — плохой; w — сила (0..1).
// Одна метка на адрес и источник в сутки.
func (l *Learner) Label(ip netip.Addr, bad bool, w float64, source string, now time.Time) {
	if !l.Cfg.Enabled || !ip.IsValid() {
		return
	}
	l.mu.Lock()
	l.label(ip, bad, w, source, now)
	l.mu.Unlock()
}

// Unallow — v0.8.4: адрес убрали из белого списка: забыть метку «свой»,
// поставленную при добавлении.
func (l *Learner) Unallow(ip netip.Addr) error {
	l.mu.Lock()
	if l.safe[ip] == "allow" {
		delete(l.safe, ip)
	}
	delete(l.labeled, ip.String()+"|allow")
	drop := func(xs []store.LearnLabel) []store.LearnLabel {
		out := xs[:0:0]
		for _, x := range xs {
			if x.IP != ip.String() || x.Source != "allow" {
				out = append(out, x)
			}
		}
		return out
	}
	l.pend, l.outL = drop(l.pend), drop(l.outL)
	l.mu.Unlock()
	if l.Store == nil {
		return nil
	}
	return l.Store.DropAllowLabels(ip.String())
}

// Banned — бан правилами. share — доля опыта в счёте на момент бана:
// больше трети — метки нет (опыт не учится на своих решениях).
func (l *Learner) Banned(ip netip.Addr, share float64, now time.Time) {
	if share > 1.0/3 {
		return
	}
	l.Label(ip, true, 0.8, "ban", now)
}

func (l *Learner) label(ip netip.Addr, bad bool, w float64, source string, now time.Time) {
	k := ip.String() + "|" + source
	if l.labeled[k] == day(now)+1 { // +1: нулевой день отличим от «не было»
		return
	}
	l.labeled[k] = day(now) + 1
	if bad && (source == "ban" || source == "manual") {
		l.bans[ip] = append(l.bans[ip], now)
	}
	if !bad && w >= 0.8 && !(source == "bot_ok" && l.attacked[ip]) {
		l.safe[ip] = source
	}
	// v0.8.3: «подтверждённый поисковик», пойманный на атаке, — не свой.
	if bad && strings.HasPrefix(source, "rule:") {
		l.attacked[ip] = true
		if l.safe[ip] == "bot_ok" {
			delete(l.safe, ip)
		}
	}
	// v0.7: жёсткие и ручные улики уходят по мосту на другие серверы.
	if bad && (strings.HasPrefix(source, "rule:") || source == "manual") && len(l.intelQ) < maxIntelQ {
		l.intelQ = append(l.intelQ, Sighting{IP: ip.String(), Source: source, At: now})
	}
	lb := store.LearnLabel{At: now, IP: ip.String(), Bad: bad, Weight: w, Source: source}
	if v := l.ips[ip]; v != nil {
		lb.Hits = v.hits
		lb.Feats = strings.Join(v.keys(), " ")
	}
	l.pend = append(l.pend, lb)
	l.outL = append(l.outL, lb)
	if l.Keep {
		l.KeptL = append(l.KeptL, lb)
	}
}

// Flush пишет накопленные метки и теневые записи в хранилище.
func (l *Learner) Flush() error {
	l.mu.Lock()
	ls, sh, hs := l.outL, l.outS, l.siege.outH
	l.outL, l.outS, l.siege.outH = nil, nil, nil
	l.mu.Unlock()
	if l.Store == nil {
		return nil
	}
	if err := l.Store.LearnWriteHours(hs); err != nil {
		return err
	}
	return l.Store.LearnWrite(ls, sh)
}

// Explain — оценка адреса сейчас (для карточки и `aegis learn explain`).
func (l *Learner) Explain(ip netip.Addr, now time.Time) Assessment {
	a := Assessment{Mode: ModeShadow}
	if !l.Cfg.Enabled {
		a.Mode = ModeOff
		return a
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	a.Model, a.Frozen = l.model.Version, l.model.Frozen
	if a.Safe = l.isSafe(ip); a.Safe != "" {
		if t := safeText[a.Safe]; t != "" {
			a.Safe = t
		}
		return a
	}
	v := l.ips[ip]
	if v == nil {
		// Адрес не был: оценим по сети, ASN и прошлым банам.
		tmp := &visitor{net: netOf(ip)}
		if l.Geo != nil {
			if asn, _ := l.Geo(ip); asn > 0 {
				tmp.asn = kASN + "AS" + strconv.FormatUint(uint64(asn), 10)
				if l.proxy(tmp.asn) {
					tmp.net = ""
				}
			}
		}
		v = tmp
	}
	a.Extra, a.Live, a.Reasons = l.eval(v, ip, now)
	if a.Live > 0 {
		a.Mode = "live"
	}
	return a
}

// Warm — v0.8: восстановить память дня после перезапуска. Посетители живут
// только в памяти, и выкладка перед сном стирала день: кампании и голоса
// считались по минутам. Событие из базы кладёт путь и клиента, но не ставит
// меток, не пишет тень и не трогает волну атак — они уже записаны.
func (l *Learner) Warm(ev event.Event) {
	if !l.Cfg.Enabled || !ev.IP.IsValid() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	v := l.visit(ev.IP, ev.Time)
	if v == nil {
		return
	}
	v.hits++
	v.see(ev)
}

// see — путь и клиент посетителя из веб-события.
func (v *visitor) see(ev event.Event) {
	if ev.Source != event.SourceWeb {
		return
	}
	if len(v.paths) < maxPaths {
		k := PathKey(ev.Path)
		dup := false
		for _, p := range v.paths {
			if p == k {
				dup = true
				break
			}
		}
		if !dup {
			v.paths = append(v.paths, k)
			v.miss = append(v.miss, ev.Status >= 400 && ev.Status < 500)
		}
	}
	if v.client == "" {
		v.client = ClientKey(ev.UA)
	}
}

// WarmSince — с какого момента восстанавливать день: с прошлого сна, но не
// дальше суток назад.
func (l *Learner) WarmSince(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	from := now.Add(-24 * time.Hour)
	if l.lastSleep.After(from) {
		from = l.lastSleep
	}
	return from
}

// PathsOf — сколько разных путей помнит слой у адреса (для проверок).
func (l *Learner) PathsOf(ip netip.Addr) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.ips[ip]; v != nil {
		return len(v.paths)
	}
	return 0
}

// proxy — ASN-ключ сети-посредника (proxy_asns).
func (l *Learner) proxy(asnKey string) bool {
	for _, n := range l.Cfg.ProxyASNs {
		if asnKey == kASN+"AS"+itoa(n) {
			return true
		}
	}
	return false
}
