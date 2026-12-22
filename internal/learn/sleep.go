package learn

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

// Load поднимает счётчики, снимок модели и невыученные метки из хранилища.
// Повреждённый снимок — не ошибка: слой стартует пустым, правила не страдают.
func (l *Learner) Load(now time.Time) error {
	if l.Store == nil {
		return nil
	}
	fs, ver, at, body, err := l.Store.LearnLoad()
	if err != nil {
		return err
	}
	pend, err := l.Store.LearnLabels(now.Add(-memory), true)
	if err != nil {
		return err
	}
	hist, err := l.Store.LearnLabels(now.Add(-memory), false)
	if err != nil {
		return err
	}
	hours, err := l.Store.LearnHours(now.Add(-siegeKeep * time.Hour))
	if err != nil {
		return err
	}
	var seeded []store.LearnHour
	if len(hours) == 0 {
		// v0.7, первый запуск: норму осады берём из сырых событий, чтобы не
		// ждать трое суток. Часы без событий в базе — тоже часы (ноль).
		hours, _ = l.Store.AttackHours(now.Add(-siegeKeep*time.Hour), now)
		if len(hours) > 0 {
			var full []store.LearnHour
			at := map[int64]int{}
			for _, h := range hours {
				at[h.Hour] = h.N
			}
			for h := hours[0].Hour; h < hourOf(now); h++ {
				full = append(full, store.LearnHour{Hour: h, N: at[h]})
			}
			hours, seeded = full, full
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.siege.load(hours, now)
	l.siege.outH = append(l.siege.outH, seeded...)
	for _, f := range fs {
		l.feats[f.Key] = &feature{bad: f.Bad, seen: f.Seen, good: f.Good, hosting: f.Hosting, pts: f.Pts}
	}
	if body != nil {
		var m Model
		if err := json.Unmarshal(body, &m); err != nil || m.Points == nil {
			log.Printf("опыт: снимок модели %d не читается (%v) — старт с пустой", ver, err)
		} else {
			l.model = m
		}
	}
	l.model.Version, l.lastSleep = ver, at
	if ver > 0 {
		// v0.8.3: страж судит и при запуске — снимок мог быть сделан прежней
		// версией с прежними правилами (VPN 20.12: пусто при 1 поднятом).
		l.model.Frozen = l.guard(now)
	}
	l.pend = pend
	for _, lb := range append(append([]store.LearnLabel{}, hist...), pend...) {
		if lb.Bad && strings.HasPrefix(lb.Source, "rule:") {
			if ip, err := netip.ParseAddr(lb.IP); err == nil {
				l.attacked[ip] = true
			}
		}
	}
	for _, lb := range hist {
		ip, err := netip.ParseAddr(lb.IP)
		if err != nil {
			continue
		}
		switch {
		case lb.Bad && (lb.Source == "ban" || lb.Source == "manual"):
			l.bans[ip] = append(l.bans[ip], lb.At)
		case !lb.Bad && lb.Weight >= 0.8 && !(lb.Source == "bot_ok" && l.attacked[ip]):
			l.safe[ip] = lb.Source
		case lb.Bad && strings.HasPrefix(lb.Source, "peer:") && now.Sub(lb.At) <= sightedFor:
			if old, ok := l.sighted[ip]; !ok || lb.At.After(old.At) {
				l.sighted[ip] = Sighting{IP: lb.IP, At: lb.At, Server: strings.TrimPrefix(lb.Source, "peer:")}
			}
		}
	}
	return nil
}

// SleepTime — ближайший момент сна не позже now (сегодня в sleep_at).
func (l *Learner) sleepTime(now time.Time) time.Time {
	h, m, _ := hm(l.Cfg.SleepAt)
	y, mo, d := now.Date()
	return time.Date(y, mo, d, h, m, 0, 0, now.Location())
}

// Due — пора спать: сегодняшний sleep_at прошёл, а сна после него не было.
func (l *Learner) Due(now time.Time) bool {
	if !l.Cfg.Enabled {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sleeping {
		return false
	}
	st := l.sleepTime(now)
	return !now.Before(st) && l.lastSleep.Before(st)
}

// NextSleep — когда следующий сон.
func (l *Learner) NextSleep(now time.Time) time.Time {
	st := l.sleepTime(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(st) && !l.lastSleep.Before(st) {
		st = st.Add(24 * time.Hour)
	}
	return st
}

// SleepStats — итог одной ночи.
type SleepStats struct {
	Model    int `json:"model"`
	Labels   int `json:"labels"`
	Bad      int `json:"bad"`
	Good     int `json:"good"`
	Voters   int `json:"voters"`
	Features int `json:"features"`
	Active   int `json:"active_keys"`
	// v0.7
	Campaigns int           `json:"campaigns"`
	Frozen    string        `json:"frozen,omitempty"`
	Hold      string        `json:"hold,omitempty"` // v0.8
	Took      time.Duration `json:"took"`
}

type lab struct {
	bad   bool
	w     float64
	feats []string
}

// Sleep — ночная консолидация: остудить счётчики, раздать голоса меток и
// всех гостей суток, пересчитать баллы (не больше MaxStep за ночь),
// заморозить новый снимок и сохранить.
func (l *Learner) Sleep(now time.Time) SleepStats {
	start := time.Now()
	l.mu.Lock()
	if l.sleeping {
		l.mu.Unlock()
		return SleepStats{}
	}
	l.sleeping = true
	l.mu.Unlock()
	// Метки, лежащие в памяти, должны попасть в базу раньше, чем их отметят выученными.
	if err := l.Flush(); err != nil {
		log.Printf("опыт: запись меток: %v", err)
	}
	var tenured map[string]bool
	if l.Tenured != nil {
		tenured = l.Tenured(now)
	}

	l.mu.Lock()
	var st SleepStats
	// 1. Остывание.
	if !l.lastSleep.IsZero() && now.After(l.lastSleep) {
		dt := now.Sub(l.lastSleep)
		for k, f := range l.feats {
			hl := halfLife[k[:2]]
			if hl == 0 {
				continue
			}
			x := math.Pow(0.5, float64(dt)/float64(hl))
			f.bad, f.seen, f.good = f.bad*x, f.seen*x, f.good*x
			f.dirty = true
		}
	}
	// 2. Созревшие метки, по адресу: хорошая сильная побеждает.
	banCut := now.Add(-banMature)
	labs := map[string]*lab{}
	var keep []store.LearnLabel
	for _, lb := range l.pend {
		if lb.At.After(now) || (lb.Source == "ban" && lb.At.After(banCut)) {
			keep = append(keep, lb)
			continue
		}
		st.Labels++
		a := labs[lb.IP]
		if a == nil {
			a = &lab{bad: lb.Bad, w: lb.Weight}
			labs[lb.IP] = a
		} else {
			switch {
			case !lb.Bad && lb.Weight >= 0.8 && (a.bad || lb.Weight > a.w):
				a.bad, a.w = false, lb.Weight
			case lb.Bad && a.bad && lb.Weight > a.w:
				a.w = lb.Weight
			case lb.Bad && !a.bad && a.w < 0.8:
				a.bad, a.w = true, lb.Weight
			}
		}
		if lb.Feats != "" {
			a.feats = append(a.feats, strings.Fields(lb.Feats)...)
		}
	}
	l.pend = keep
	// Стаж: свой гость без единой причины, ≥7 дней — слабая хорошая метка.
	for ip, v := range l.ips {
		s := ip.String()
		if tenured[s] && labs[s] == nil && v.last.After(l.lastSleep) {
			labs[s] = &lab{bad: false, w: 0.5}
			lb := store.LearnLabel{At: now, IP: s, Weight: 0.5, Source: "tenure", Hits: v.hits, Feats: strings.Join(v.keys(), " ")}
			l.outL = append(l.outL, lb)
			if l.Keep {
				l.KeptL = append(l.KeptL, lb)
			}
		}
	}
	// 3. Голоса: сначала размеченные, потом все остальные гости суток.
	capN, capA := map[string]int{}, map[string]int{}
	vote := func(ip netip.Addr, keys []string, a *lab) {
		net, asn, hosting := netOf(ip), "", false
		if v := l.ips[ip]; v != nil {
			asn, hosting = v.asn, v.hosting
		} else if l.Geo != nil {
			var n uint
			n, hosting = l.Geo(ip)
			if n > 0 {
				asn = kASN + "AS" + itoa(n)
			}
		}
		done := map[string]bool{}
		for _, k := range keys {
			if done[k] || detector(k) == "" || (k == net && l.proxy(asn)) {
				continue
			}
			done[k] = true
			if capN[k+"|"+net] >= votesPerNet || (asn != "" && capA[k+"|"+asn] >= votesPerASN) {
				continue // одна сеть не перекричит остальных
			}
			capN[k+"|"+net]++
			if asn != "" {
				capA[k+"|"+asn]++
			}
			f := l.feats[k]
			if f == nil {
				f = &feature{}
				l.feats[k] = f
			}
			f.seen++
			if a != nil {
				if a.bad {
					f.bad += a.w
				} else {
					f.good += a.w
				}
			}
			if hosting {
				f.hosting = true
			}
			f.dirty = true
		}
	}
	ipsL := make([]string, 0, len(labs))
	for s := range labs {
		ipsL = append(ipsL, s)
	}
	sort.Strings(ipsL)
	voted := map[netip.Addr]bool{}
	for _, s := range ipsL {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a := labs[s]
		keys := append([]string{}, a.feats...)
		if v := l.ips[ip]; v != nil {
			keys = append(keys, v.keys()...)
		}
		keys = append(keys, netOf(ip))
		vote(ip, keys, a)
		voted[ip] = true
		if a.bad {
			st.Bad++
		} else {
			st.Good++
		}
	}
	rest := make([]netip.Addr, 0, len(l.ips))
	for ip, v := range l.ips {
		if !voted[ip] && v.last.After(l.lastSleep) && l.isSafe(ip) == "" {
			rest = append(rest, ip)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].Less(rest[j]) })
	for _, ip := range rest {
		vote(ip, l.ips[ip].keys(), nil)
	}
	st.Voters = len(ipsL) + len(rest)
	// 3а. v0.7: кампании — по гостям суток, до уборки памяти.
	var camps []Campaign
	if l.mode(DetCampaign) != ModeOff {
		camps = l.campaigns(labs, now)
	}
	st.Campaigns = 0
	for _, c := range camps {
		if c.P > 0 {
			st.Campaigns++
		}
	}
	// 4. Баллы: не больше MaxStep за ночь в любую сторону.
	shared := map[string]bool{}
	for _, n := range l.Cfg.SharedASNs {
		shared[kASN+"AS"+itoa(n)] = true
	}
	for k, f := range l.feats {
		if f.bad > f.seen {
			f.bad = f.seen
		}
		t := target(k, f, l.Cfg.NMin)
		if shared[k] {
			t = 0 // общая сеть (CDN, облако-прокси): ASN целиком не чернеет
		}
		n := math.Max(f.pts-l.Cfg.MaxStep, math.Min(f.pts+l.Cfg.MaxStep, t))
		if n < 0.05 {
			n = 0
		}
		if n != f.pts {
			f.pts, f.dirty = n, true
		}
		if f.seen < 0.2 && f.pts == 0 {
			delete(l.feats, k)
			l.gone = append(l.gone, k)
		}
	}
	if len(l.feats) > maxFeatures {
		type kv struct {
			k string
			s float64
		}
		all := make([]kv, 0, len(l.feats))
		for k, f := range l.feats {
			all = append(all, kv{k, f.seen + f.pts*1000})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].s < all[j].s })
		for _, x := range all[:len(all)-maxFeatures] {
			delete(l.feats, x.k)
			l.gone = append(l.gone, x.k)
		}
	}
	// 5. Новый снимок.
	m := Model{Version: l.model.Version + 1, At: now, Points: map[string]Point{}, Campaigns: camps,
		NextCamp: l.model.NextCamp, Frozen: l.guard(now)}
	for k, f := range l.feats {
		if f.pts >= 0.5 {
			m.Points[k] = Point{P: round1(f.pts), Bad: round1(f.bad), Seen: round1(f.seen), Good: round1(f.good)}
		}
	}
	// 5а. v0.8: закреплённый снимок держит баллы; резкий сдвиг закрепляет сам.
	var drift string
	if l.model.Hold == "" && !l.model.Accepted {
		drift = driftOf(l.model, m)
		if drift != "" {
			m.Hold, m.HoldAt = "резкий сдвиг: "+drift, now
		}
	} else {
		m.Hold, m.HoldAt = l.model.Hold, l.model.HoldAt
	}
	if m.Hold != "" {
		m.Points, m.Campaigns = l.model.Points, l.model.Campaigns
		l.pinPoints(m.Points)
	}
	l.model = m
	st.Model, st.Features, st.Active, st.Frozen, st.Hold = m.Version, len(l.feats), len(m.Points), m.Frozen, m.Hold
	// 6. Уборка памяти.
	l.pruneVisitors(now.Add(-24 * time.Hour))
	l.pruneSighted(now)
	for ip, ts := range l.bans {
		var k []time.Time
		for _, t := range ts {
			if now.Sub(t) <= memory {
				k = append(k, t)
			}
		}
		if len(k) == 0 {
			delete(l.bans, ip)
		} else {
			l.bans[ip] = k
		}
	}
	today := day(now) + 1
	for k, d := range l.labeled {
		if d < today-1 {
			delete(l.labeled, k)
		}
	}
	var dirty []store.LearnFeature
	if l.Store != nil {
		for k, f := range l.feats {
			if f.dirty {
				dirty = append(dirty, store.LearnFeature{Key: k, Bad: f.bad, Seen: f.seen, Good: f.good, Hosting: f.hosting, Pts: f.pts})
				f.dirty = false
			}
		}
	}
	gone := l.gone
	l.gone = nil
	l.lastSleep = now
	l.mu.Unlock()

	if l.Store != nil {
		body, _ := json.Marshal(m)
		if err := l.Flush(); err != nil {
			log.Printf("опыт: запись меток: %v", err)
		}
		if err := l.Store.LearnSave(dirty, gone, m.Version, now, body); err != nil {
			log.Printf("опыт: сохранение модели: %v", err)
		}
		if err := l.Store.LearnDoneBefore(now, banCut); err != nil {
			log.Printf("опыт: метки: %v", err)
		}
		if err := l.Store.LearnRetain(now); err != nil {
			log.Printf("опыт: обрезка: %v", err)
		}
	}
	l.mu.Lock()
	l.sleeping = false
	cb := l.OnDrift
	l.mu.Unlock()
	if drift != "" && cb != nil {
		cb(drift)
	}
	st.Took = time.Since(start)
	return st
}

// guard — v0.7: страж качества. Совет и бой допустимы, только пока опыт
// держит пороги «совета» из docs/LEARNING.md: ни одного своего среди
// поднятых и подтверждённость ≥95% (когда поднятых ≥50). Иначе — заморозка:
// в счёт опыт не идёт, тень работает. Зовущий держит mu.
func (l *Learner) guard(now time.Time) string {
	from := now.Add(-14 * 24 * time.Hour)
	var sh []store.LearnShadow
	var ls []store.LearnLabel
	switch {
	case l.Store != nil:
		var err1, err2 error
		sh, err1 = l.Store.LearnShadows(from)
		ls, err2 = l.Store.LearnLabels(from.Add(-24*time.Hour), false)
		if err1 != nil || err2 != nil {
			return "метрики не читаются"
		}
		ls = append(ls, l.outL...)
		sh = append(sh, l.outS...)
	case l.Keep:
		sh, ls = l.KeptS, l.KeptL
	default:
		return ""
	}
	return Verdict(Compute(sh, ls, from, now), l.Cfg.GuardMin)
}

// Verdict — почему совет и бой заморожены ("" — можно).
// Verdict; minRaised — меньше поднятых за 14 дней — о точности судить рано.
func Verdict(m Metrics, minRaised int) string {
	switch {
	case m.FalseSafe > 0:
		return fmt.Sprintf("поднят свой адрес (%d за 14 дней)", m.FalseSafe)
	case m.Raised < minRaised:
		// v0.8.3: почти пустая модель (новый сервер) не судима — замер на
		// VPN 20.12: 1 поднятый из 1, «100%», и совет открывался.
		return fmt.Sprintf("мало данных: опыт поднял %d адресов за 14 дней, для решения нужно %d", m.Raised, minRaised)
	case m.Raised > 0 && m.Precision < 0.95:
		return fmt.Sprintf("подтверждённость %.0f%% ниже 95%%", m.Precision*100)
	}
	return ""
}

// target — баллы признака по счётчикам.
//
// p — доля плохих среди всех гостей признака со скептичным приором
// (в среднем каждый пятый — плохой): неразмеченные считаются «не плохими»,
// поэтому оценка осторожная. Баллы — gain · logit(p), только при p > 0,5 и
// не меньше NMin плохих адресов. Для сетей: делим на «население» (хорошие
// гости), а сети не-хостинга (домашние, мобильные) — не выше 5.
func target(k string, f *feature, nmin float64) float64 {
	if f.bad < nmin {
		return 0
	}
	p := (f.bad + 1) / (f.seen + 5)
	if p <= 0.5 {
		return 0
	}
	pts := math.Min(gain*math.Log(p/(1-p)), keyCap[k[:2]])
	if k[:2] == kNet || k[:2] == kASN {
		pts /= 1 + f.good/10
		if !f.hosting {
			pts = math.Min(pts, 5)
		}
	}
	return pts
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }

func itoa(n uint) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
