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
	"time"

	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

// Детекторы v0.5.
const (
	DetPaths    = "paths"
	DetNets     = "nets"
	DetClient   = "client"
	DetRecidive = "recidive"
)

// Detectors — порядок показа.
var Detectors = []string{DetPaths, DetNets, DetClient, DetRecidive}

// Режимы детектора. В v0.5 — только выкл и тень; совет и бой — v0.7.
const (
	ModeOff    = "off"
	ModeShadow = "shadow"
)

// RaiseAt — с этой добавки адрес считается «поднятым» (теневой журнал, метрики).
const RaiseAt = 10

// Пределы: потолки баллов детектора и одного признака, период остывания.
var (
	detCap   = map[string]float64{DetPaths: 20, DetNets: 15, DetClient: 10, DetRecidive: 15}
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
}

func DefaultConfig() Config {
	return Config{Cap: 35, SleepAt: "04:00", NMin: 5, MaxStep: 5, MaxIPs: 50_000,
		Detectors: map[string]string{DetPaths: ModeShadow, DetNets: ModeShadow, DetClient: ModeShadow, DetRecidive: ModeShadow}}
}

// Validate; limit — порог «ограничить»: опыт должен быть ниже него на 5.
func (c Config) Validate(limit float64) error {
	if c.Cap <= 0 || c.Cap > limit-5 {
		return fmt.Errorf("learn.cap: нужно 0 < cap ≤ %.0f (порог «ограничить» минус 5)", limit-5)
	}
	if _, _, err := hm(c.SleepAt); err != nil {
		return fmt.Errorf("learn.sleep_at: %q — нужно ЧЧ:ММ", c.SleepAt)
	}
	if c.NMin < 1 || c.MaxStep <= 0 || c.MaxIPs < 100 {
		return fmt.Errorf("learn: n_min ≥ 1, max_step > 0, max_ips ≥ 100")
	}
	for d, m := range c.Detectors {
		if detCap[d] == 0 {
			return fmt.Errorf("learn.detectors: неизвестный детектор %q (есть paths, nets, client, recidive)", d)
		}
		if m != ModeOff && m != ModeShadow {
			return fmt.Errorf("learn.detectors.%s: %q — в v0.5 только off или shadow", d, m)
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
}

func (v *visitor) keys() []string {
	out := make([]string, 0, len(v.paths)+3)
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
}

// Assessment — что опыт думает об адресе.
type Assessment struct {
	Extra   float64  `json:"extra"` // добавил бы к счёту (с потолками)
	Reasons []Reason `json:"reasons"`
	Safe    string   `json:"safe,omitempty"` // неприкасаемый и почему
	Mode    string   `json:"mode"`           // shadow — в счёт не идёт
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
}

func New(cfg Config) *Learner {
	return &Learner{Cfg: cfg, ips: map[netip.Addr]*visitor{}, feats: map[string]*feature{},
		model: Model{Points: map[string]Point{}}, labeled: map[string]int64{},
		safe: map[netip.Addr]string{}, bans: map[netip.Addr][]time.Time{}}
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
	if ev.Source == event.SourceWeb {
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
			}
		}
		if v.client == "" {
			v.client = ClientKey(ev.UA)
		}
	}
	if own {
		l.label(ev.IP, false, 1, "own", ev.Time)
	}
	ex, rs := l.eval(v, ev.IP, ev.Time)
	v.extra = ex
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

// eval — баллы опыта по замороженному снимку. Без блокировки: зовущий держит mu.
func (l *Learner) eval(v *visitor, ip netip.Addr, now time.Time) (float64, []Reason) {
	if l.isSafe(ip) != "" {
		return 0, nil
	}
	sum := map[string]float64{}
	var rs []Reason
	for _, k := range v.keys() {
		pt, ok := l.model.Points[k]
		if !ok || pt.P <= 0 {
			continue
		}
		d := detector(k)
		if l.Cfg.Mode(d) == ModeOff {
			continue
		}
		rs = append(rs, Reason{Det: d, Key: k, Text: text(k, pt), Points: pt.P})
	}
	if l.Cfg.Mode(DetRecidive) != ModeOff {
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
		out = append(out, r)
	}
	var total float64
	for _, s := range sum {
		total += s
	}
	return math.Min(total, l.Cfg.Cap), out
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
		return fmt.Sprintf("путь %s: %d из %d гостей были плохими", name, b, s)
	case kNet:
		return fmt.Sprintf("сеть %s: %d из %d гостей плохие", name, b, s)
	case kASN:
		return fmt.Sprintf("сеть %s: %d из %d гостей плохие", name, b, s)
	case kClient:
		return fmt.Sprintf("клиент %s: %d из %d таких гостей были плохими", name, b, s)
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
	if !bad && w >= 0.8 {
		l.safe[ip] = source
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
	ls, sh := l.outL, l.outS
	l.outL, l.outS = nil, nil
	l.mu.Unlock()
	if l.Store == nil {
		return nil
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
	a.Model = l.model.Version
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
			}
		}
		v = tmp
	}
	a.Extra, a.Reasons = l.eval(v, ip, now)
	return a
}
