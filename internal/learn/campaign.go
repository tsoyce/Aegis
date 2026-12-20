package learn

// v0.7 «Схемы»: кампании. Ботнет обходит сервер с сотен адресов, и каждый
// адрес делает лишь несколько запросов — правила успевают поймать только
// тех, кто дошёл до /.env. Но набор путей у всех один. Ночью Aegis ищет
// группы адресов с похожими наборами (MinHash + LSH), и если среди группы
// много плохих, запоминает её набор как кампанию. Днём новый адрес, чьи
// первые пути совпали с набором, получает добавку раньше, чем дойдёт до
// жёсткой причины.
//
// Замер 20.12 на живом сервере: 49 адресов из 49 разных /24 за сутки с одним
// набором из 10 путей (/backup /bk /old /wp …), меток на них ноль — правила
// их не видят. Поэтому кампания бывает двух видов:
//   - с метками: доля плохих по той же формуле, что у признаков;
//   - без меток («слепая»): ≥20 адресов, ≥10 сетей, ≥5 путей в ядре, и ≥80%
//     ответов на эти пути — 4xx (ищут то, чего нет). Баллы — не больше 10, и
//     такую кампанию человек подтверждает или отклоняет на экране «Опыт».
// Группы своих (/favicon.ico /static/… с ответом 200) не проходят ни так, ни так.

import (
	"encoding/json"
	"hash/fnv"
	"log"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Campaign — сигнатура кампании в снимке модели.
type Campaign struct {
	ID    int       `json:"id"`
	Paths []string  `json:"paths"` // ядро: пути, которые есть у половины группы
	Size  float64   `json:"size"`  // различных адресов (остывает)
	Bad   float64   `json:"bad"`   // из них плохих
	Nets  int       `json:"nets"`  // различных /24 (/48)
	NetL  []string  `json:"net_list,omitempty"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	P     float64   `json:"p"`               // баллы
	Miss  float64   `json:"miss"`            // доля ответов 4xx на пути ядра
	Blind bool      `json:"blind,omitempty"` // без меток: баллы по форме, не по учителю
	// Verdict — решение человека: bad — сканеры, good — свои (баллов нет).
	Verdict string `json:"verdict,omitempty"`
}

const (
	mhN        = 32 // хешей MinHash
	mhBand     = 4  // строк в полосе LSH: 8 полос
	campMin    = 10 // адресов в группе
	campNets   = 3  // сетей: одна сеть — это уже «толпа» у бана подсетей
	campCore   = 3  // путей в ядре и в совпадении
	campMatch  = 0.8
	campHL     = 14 * 24 * time.Hour
	campForget = 30 * 24 * time.Hour
	campMax    = 200
	campNetL   = 64
	// Слепые кампании.
	blindMin  = 20
	blindNets = 10
	blindCore = 5
	blindMiss = 0.8
	blindCap  = 10
)

var mhSeeds = func() [mhN]uint64 {
	var s [mhN]uint64
	x := uint64(0x9e3779b97f4a7c15)
	for i := range s {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		s[i] = x
	}
	return s
}()

func mix(h uint64) uint64 {
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

func minhash(paths []string) [mhN]uint64 {
	var sig [mhN]uint64
	for i := range sig {
		sig[i] = math.MaxUint64
	}
	for _, p := range paths {
		f := fnv.New64a()
		f.Write([]byte(p))
		h := f.Sum64()
		for i := range sig {
			if x := mix(h ^ mhSeeds[i]); x < sig[i] {
				sig[i] = x
			}
		}
	}
	return sig
}

// index — путь → кампании; строится лениво по снимку.
func (m *Model) index() {
	m.campIdx = map[string][]int{}
	for i, c := range m.Campaigns {
		if c.P <= 0 {
			continue
		}
		for _, p := range c.Paths {
			m.campIdx[p] = append(m.campIdx[p], i)
		}
	}
}

// match — кампания, на которую похож набор путей адреса: ≥3 общих пути и
// ≥80% путей адреса из её ядра. Из подходящих — с большими баллами.
func (m *Model) match(paths []string) (*Campaign, int) {
	if len(paths) < campCore || len(m.Campaigns) == 0 {
		return nil, 0
	}
	if m.campIdx == nil {
		m.index()
	}
	hits := map[int]int{}
	for _, p := range paths {
		for _, i := range m.campIdx[p] {
			hits[i]++
		}
	}
	var best *Campaign
	bn := 0
	for i, n := range hits {
		if n < campCore || float64(n) < campMatch*float64(len(paths)) {
			continue
		}
		c := &m.Campaigns[i]
		if best == nil || c.P > best.P || (c.P == best.P && c.ID < best.ID) {
			best, bn = c, n
		}
	}
	return best, bn
}

type member struct {
	ip    netip.Addr
	paths []string
	miss  []bool
	bad   bool
}

// campaigns — ночной поиск кампаний среди гостей суток. Зовущий держит mu.
// labs — созревшие метки ночи по адресу. Возвращает новый список кампаний.
func (l *Learner) campaigns(labs map[string]*lab, now time.Time) []Campaign {
	var ms []member
	for ip, v := range l.ips {
		if !v.last.After(l.lastSleep) || l.isSafe(ip) != "" {
			continue
		}
		if len(v.paths) < campCore {
			continue
		}
		a := labs[ip.String()]
		ms = append(ms, member{ip: ip, paths: v.paths, miss: v.miss, bad: a != nil && a.bad})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].ip.Less(ms[j].ip) })
	// LSH: похожие наборы попадают в одну корзину хотя бы одной полосы.
	parent := make([]int, len(ms))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	buckets := map[[2]uint64]int{}
	for i, m := range ms {
		sig := minhash(m.paths)
		for b := 0; b < mhN/mhBand; b++ {
			h := uint64(b) + 1
			for r := 0; r < mhBand; r++ {
				h = mix(h ^ sig[b*mhBand+r])
			}
			k := [2]uint64{uint64(b), h}
			if j, ok := buckets[k]; ok {
				if a, c := find(i), find(j); a != c {
					parent[a] = c
				}
			} else {
				buckets[k] = i
			}
		}
	}
	groups := map[int][]int{}
	for i := range ms {
		r := find(i)
		groups[r] = append(groups[r], i)
	}
	// Старые кампании остывают.
	old := append([]Campaign(nil), l.model.Campaigns...)
	if !l.lastSleep.IsZero() && now.After(l.lastSleep) {
		x := math.Pow(0.5, float64(now.Sub(l.lastSleep))/float64(campHL))
		for i := range old {
			old[i].Size *= x
			old[i].Bad *= x
		}
	}
	next := l.model.NextCamp
	if next == 0 {
		next = 1
	}
	roots := make([]int, 0, len(groups))
	for r := range groups {
		roots = append(roots, r)
	}
	sort.Ints(roots)
	for _, r := range roots {
		g := groups[r]
		if len(g) < campMin {
			continue
		}
		freq, miss := map[string]int{}, map[string]int{}
		nets := map[string]bool{}
		bad := 0
		for _, i := range g {
			for k, p := range ms[i].paths {
				freq[p]++
				if k < len(ms[i].miss) && ms[i].miss[k] {
					miss[p]++
				}
			}
			nets[strings.TrimPrefix(netOf(ms[i].ip), kNet)] = true
			if ms[i].bad {
				bad++
			}
		}
		if len(nets) < campNets {
			continue
		}
		var core []string
		for p, n := range freq {
			if 2*n >= len(g) {
				core = append(core, p)
			}
		}
		if len(core) < campCore {
			continue
		}
		sort.Strings(core)
		var hitN, missN int
		for _, p := range core {
			hitN += freq[p]
			missN += miss[p]
		}
		var nl []string
		for n := range nets {
			nl = append(nl, n)
		}
		sort.Strings(nl)
		if len(nl) > campNetL {
			nl = nl[:campNetL]
		}
		// Та же кампания, что вчера? — ядра пересекаются хотя бы наполовину.
		j := -1
		for k := range old {
			if jaccard(core, old[k].Paths) >= 0.5 {
				j = k
				break
			}
		}
		if j < 0 {
			old = append(old, Campaign{ID: next, First: now})
			next++
			j = len(old) - 1
		}
		c := &old[j]
		c.Paths, c.Last = core, now
		c.Miss = round1(float64(missN) / float64(hitN))
		c.Blind = len(g) >= blindMin && len(nets) >= blindNets && len(core) >= blindCore && c.Miss >= blindMiss
		c.Size += float64(len(g))
		c.Bad += float64(bad)
		if len(nets) > c.Nets {
			c.Nets = len(nets)
		}
		c.NetL = mergeNets(c.NetL, nl)
	}
	// Баллы — та же формула, что у признаков, с тем же шагом за ночь.
	out := old[:0]
	for _, c := range old {
		if now.Sub(c.Last) > campForget || c.Size < 1 {
			continue
		}
		t := 0.0
		if c.Bad >= l.Cfg.NMin {
			if p := (c.Bad + 1) / (c.Size + 5); p > 0.5 {
				t = math.Min(gain*math.Log(p/(1-p)), detCap[DetCampaign])
			}
		}
		if t == 0 && c.Blind {
			t = blindCap
		} else if t > 0 {
			c.Blind = false
		}
		switch c.Verdict {
		case "good":
			t = 0
		case "bad":
			t = math.Max(t, blindCap)
		}
		c.P = round1(math.Max(c.P-l.Cfg.MaxStep, math.Min(c.P+l.Cfg.MaxStep, t)))
		c.Size, c.Bad = round1(c.Size), round1(c.Bad)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].P != out[j].P {
			return out[i].P > out[j].P
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > campMax {
		out = out[:campMax]
	}
	l.model.NextCamp = next
	return out
}

func jaccard(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	in := 0
	for _, x := range b {
		if m[x] {
			in++
		}
	}
	return float64(in) / float64(len(a)+len(b)-in)
}

func mergeNets(a, b []string) []string {
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		m[x] = true
	}
	out := make([]string, 0, len(m))
	for x := range m {
		out = append(out, x)
	}
	sort.Strings(out)
	if len(out) > campNetL {
		out = out[:campNetL]
	}
	return out
}

// SetVerdict — решение человека о кампании: bad — сканеры, good — свои,
// "" — снять решение. Баллы меняются сразу в действующем снимке: это
// независимое свидетельство (рука человека), не самообучение.
func (l *Learner) SetVerdict(id int, verdict string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.model.Campaigns {
		c := &l.model.Campaigns[i]
		if c.ID != id {
			continue
		}
		c.Verdict = verdict
		switch verdict {
		case "good":
			c.P = 0
		case "bad":
			c.P = math.Max(c.P, blindCap)
		}
		l.model.campIdx = nil
		// Решение человека переживает перезапуск: снимок пишется сразу.
		if l.Store != nil {
			if body, err := json.Marshal(l.model); err == nil {
				if err := l.Store.LearnSave(nil, nil, l.model.Version, l.model.At, body); err != nil {
					log.Printf("опыт: сохранение решения о К-%d: %v", id, err)
				}
			}
		}
		return true
	}
	return false
}

// Frozen — почему совет и бой заморожены ("" — нет).
func (l *Learner) Frozen() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.model.Frozen
}

// Campaigns — кампании действующего снимка (для панели).
func (l *Learner) Campaigns() []Campaign {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Campaign(nil), l.model.Campaigns...)
}

// Campaign — кампания действующей модели по номеру.
func (l *Learner) Campaign(id int) (Campaign, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.model.Campaigns {
		if c.ID == id {
			return c, true
		}
	}
	return Campaign{}, false
}

// SafeIn — v0.8: в сети есть адрес со стажем, свой или снятый с бана руками.
// Такую сеть бан кампании обходит: там живут люди.
func (l *Learner) SafeIn(p netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip := range l.safe {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
