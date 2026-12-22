package engine

// v0.9.1: замер последовательностей путей. Гипотеза: порядок запросов
// («сначала /.env, потом /.git/config») отличает сканеры лучше, чем пути
// по отдельности. Проверяем до того, как строить детектор, — как ритм в
// v0.7 (замер его отбросил). Учим доли на первой половине повтора,
// проверяем на второй: сколько адресов пары путей узнают сверх одиночных
// путей и сколько из них подтверждены.

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/learn"
)

const (
	seqMaxPaths = 24  // путей на адрес, как у «Опыта»
	seqMinSeen  = 10  // адресов у признака, чтобы судить о доле
	seqStrong   = 0.9 // доля подтверждённых: признак «сильный»
	seqWeak     = 0.6 // оба одиночных пути не сильнее этого — пара даёт новое
)

type seqVisitor struct {
	first time.Time
	paths []string
}

type seqProbe struct {
	ips      map[netip.Addr]*seqVisitor
	from, to time.Time
}

func newSeqProbe() *seqProbe { return &seqProbe{ips: map[netip.Addr]*seqVisitor{}} }

func (p *seqProbe) see(ip netip.Addr, path string, t time.Time) {
	if p.from.IsZero() || t.Before(p.from) {
		p.from = t
	}
	if t.After(p.to) {
		p.to = t
	}
	v := p.ips[ip]
	if v == nil {
		v = &seqVisitor{first: t}
		p.ips[ip] = v
	}
	if len(v.paths) >= seqMaxPaths {
		return
	}
	k := learn.PathKey(path)
	if n := len(v.paths); n > 0 && v.paths[n-1] == k {
		return
	}
	for _, x := range v.paths {
		if x == k {
			return // путь уже был: пара — только первое появление
		}
	}
	v.paths = append(v.paths, k)
}

// SeqReport — итог замера.
type SeqReport struct {
	Train, Test int // адресов в половинах
	Pairs       int // пар путей с ≥ seqMinSeen адресов в обучении
	Informative int // сильных пар при слабых одиночных путях
	// На проверке: адресов, которых узнала только пара (одиночные пути — нет).
	ExtraBad, ExtraOther int
	TestBad              int // подтверждённых адресов на проверке
	Verdict              string
}

type cnt struct{ bad, seen int }

func (p *seqProbe) measure(out map[netip.Addr]outcome) SeqReport {
	var r SeqReport
	if len(p.ips) == 0 {
		r.Verdict = "нет веб-событий"
		return r
	}
	mid := p.from.Add(p.to.Sub(p.from) / 2)
	uni, bi := map[string]*cnt{}, map[string]*cnt{}
	add := func(m map[string]*cnt, k string, b bool) {
		c := m[k]
		if c == nil {
			c = &cnt{}
			m[k] = c
		}
		c.seen++
		if b {
			c.bad++
		}
	}
	for ip, v := range p.ips {
		if !v.first.Before(mid) {
			continue
		}
		r.Train++
		b := out[ip] == bad
		for i, k := range v.paths {
			add(uni, k, b)
			if i > 0 {
				add(bi, v.paths[i-1]+"\x00"+k, b)
			}
		}
	}
	share := func(c *cnt) float64 {
		if c == nil || c.seen < seqMinSeen {
			return 0
		}
		return float64(c.bad) / float64(c.seen)
	}
	strongPair := map[string]bool{}
	for k, c := range bi {
		if c.seen < seqMinSeen {
			continue
		}
		r.Pairs++
		if share(c) >= seqStrong {
			strongPair[k] = true
		}
	}
	for ip, v := range p.ips {
		if v.first.Before(mid) {
			continue
		}
		r.Test++
		b := out[ip] == bad
		if b {
			r.TestBad++
		}
		uniHit := false
		for _, k := range v.paths {
			if share(uni[k]) >= seqStrong {
				uniHit = true
				break
			}
		}
		if uniHit {
			continue
		}
		for i := 1; i < len(v.paths); i++ {
			k := v.paths[i-1] + "\x00" + v.paths[i]
			if strongPair[k] && share(uni[v.paths[i-1]]) <= seqWeak && share(uni[v.paths[i]]) <= seqWeak {
				if b {
					r.ExtraBad++
				} else {
					r.ExtraOther++
				}
				break
			}
		}
	}
	for k := range strongPair {
		a, b, _ := strings.Cut(k, "\x00")
		if share(uni[a]) <= seqWeak && share(uni[b]) <= seqWeak {
			r.Informative++
		}
	}
	r.Verdict = seqVerdict(r)
	return r
}

// seqVerdict — стоит ли строить детектор: пары должны узнать хотя бы 2%
// подтверждённых сверх одиночных путей, и среди узнанных подтверждённых
// не меньше 95% (порог «совета»).
func seqVerdict(r SeqReport) string {
	n := r.ExtraBad + r.ExtraOther
	switch {
	case r.TestBad == 0:
		return "мало подтверждённых на проверке — судить рано"
	case float64(r.ExtraBad) < 0.02*float64(r.TestBad):
		return "пары почти ничего не добавляют к одиночным путям — детектор не нужен"
	case float64(r.ExtraBad) < 0.95*float64(n):
		return "пары узнают новых, но подтверждённых среди них меньше 95% — детектор не нужен"
	}
	return "пары узнают новых сканеров с точностью ≥95% — детектор стоит строить"
}

func (r SeqReport) Print(w io.Writer) {
	fmt.Fprintf(w, "Последовательности путей (обучение на первой половине, проверка на второй)\n")
	fmt.Fprintf(w, "  адресов: обучение %d, проверка %d (подтверждённых %d)\n", r.Train, r.Test, r.TestBad)
	fmt.Fprintf(w, "  пар путей с ≥%d адресов: %d, сильных при слабых одиночных: %d\n", seqMinSeen, r.Pairs, r.Informative)
	fmt.Fprintf(w, "  узнали бы только пары: подтверждённых %d, прочих %d\n", r.ExtraBad, r.ExtraOther)
	fmt.Fprintf(w, "  вывод: %s\n", r.Verdict)
}
