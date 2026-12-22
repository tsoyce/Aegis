package engine

// v0.9.1: советы по весам и замер последовательностей.

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/score"
	"github.com/tsoyce/aegis/internal/store"
)

func shots(n int, base int, pts map[string]float64) map[netip.Addr]*shot {
	m := map[netip.Addr]*shot{}
	for i := 0; i < n; i++ {
		sum := 0.0
		for _, p := range pts {
			sum += p
		}
		m[netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", base, i+1))] = &shot{sc: sum, pts: pts}
	}
	return m
}

func merge(ms ...map[netip.Addr]*shot) map[netip.Addr]*shot {
	out := map[netip.Addr]*shot{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func mark(ss map[netip.Addr]*shot, o outcome, out map[netip.Addr]outcome) {
	for ip := range ss {
		out[ip] = o
	}
}

func adviceFor(r WeightReport, key string) WeightAdvice {
	for _, a := range r.Advice {
		if a.Key == key {
			return a
		}
	}
	return WeightAdvice{}
}

// Частота банит своих (бан снимали руками) — совет снизить; сканеры не
// мешают совету, пока их подтверждённые баны стоят меньше ошибок.
func TestAdviseLower(t *testing.T) {
	w := weightsOf(score.DefaultWeights())
	goods := shots(5, 1, map[string]float64{"rate": 60, "404": 35})
	bads := shots(2, 2, map[string]float64{"scan": 64, "rate": 30})
	out := map[netip.Addr]outcome{}
	mark(goods, good, out)
	mark(bads, bad, out)
	r := advise(merge(goods, bads), out, w, 90)
	if r.BanGood != 5 || r.BanBad != 2 {
		t.Fatalf("сейчас: %+v", r)
	}
	a := adviceFor(r, "rate")
	if a.Suggest >= a.Weight || a.NewGood != 0 {
		t.Fatalf("rate: %+v", a)
	}
	if !strings.Contains(a.Text, "снизить rate") {
		t.Fatalf("текст: %s", a.Text)
	}
}

// Сканеры не добирают до бана — подъём выгоден. Советуем его, только когда
// в истории хватает своих, чтобы проверить ошибки; и не ценой новой ошибки.
func TestAdviseRaiseNoNewMistakes(t *testing.T) {
	w := weightsOf(score.DefaultWeights())
	bads := shots(10, 1, map[string]float64{"scan": 32, "dc": 10, "404": 20})
	out := map[netip.Addr]outcome{}
	mark(bads, bad, out)
	// Своих нет — только сведение (замер 22.12: «ошибок 0 → 0» при 0 своих).
	a := adviceFor(advise(bads, out, w, 90), "scan")
	if a.Suggest != a.Weight || a.Raise <= a.Weight || !strings.Contains(a.Text, "своих в истории мало") {
		t.Fatalf("подъём без своих: %+v", a)
	}
	// Свои есть (вход по ключу, счёт от частоты) — подъём советуется.
	calm := shots(adviseMinGood, 4, map[string]float64{"rate": 20})
	mark(calm, good, out)
	a = adviceFor(advise(merge(bads, calm), out, w, 90), "scan")
	if a.Suggest <= a.Weight || a.NewBad != 10 || a.BanBad != 0 {
		t.Fatalf("scan: %+v", a)
	}
	// Тот же подъём забанил бы своего — совета нет.
	goods := shots(1, 2, map[string]float64{"scan": 32, "dc": 10, "404": 20})
	mark(goods, good, out)
	r := advise(merge(bads, calm, goods), out, w, 90)
	if a := adviceFor(r, "scan"); a.NewGood > a.BanGood || a.Suggest > a.Weight {
		t.Fatalf("подъём ценой ошибки: %+v", a)
	}
	// Подъём банит больше адресов без исхода, чем находит подтверждённых, — нет.
	unk := shots(15, 5, map[string]float64{"scan": 32, "dc": 10, "404": 20})
	r = advise(merge(bads, calm, unk), out, w, 90)
	if a := adviceFor(r, "scan"); a.Suggest > a.Weight || a.Raise > 0 {
		t.Fatalf("подъём ценой незнакомых: %+v", a)
	}
	// Мелкая разница (меньше трёх банов) — не повод.
	few := shots(2, 3, map[string]float64{"scan": 32, "dc": 10, "404": 20})
	out2 := map[netip.Addr]outcome{}
	mark(few, bad, out2)
	mark(calm, good, out2)
	if a := adviceFor(advise(merge(few, calm), out2, w, 90), "scan"); a.Suggest != a.Weight || a.Raise != 0 {
		t.Fatalf("совет из-за двух адресов: %+v", a)
	}
}

// Исход: «свой» побеждает правило; bot_ok против правила — не свой.
func TestOutcomes(t *testing.T) {
	at := time.Now()
	ls := []store.LearnLabel{
		{IP: "192.0.2.1", Bad: true, Source: "rule:scan", At: at}, {IP: "192.0.2.1", Source: "unban", At: at, Weight: 1},
		{IP: "192.0.2.2", Bad: true, Source: "rule:scan", At: at}, {IP: "192.0.2.2", Source: "bot_ok", At: at, Weight: 0.8},
		{IP: "192.0.2.3", Source: "bot_ok", At: at, Weight: 0.8},
		{IP: "192.0.2.4", Bad: true, Source: "ban", At: at, Weight: 0.8}, // бан — следствие счёта, не улика
		{IP: "192.0.2.5", Bad: true, Source: "peer:vpn", At: at},
	}
	o := outcomes(ls)
	want := map[string]outcome{"192.0.2.1": good, "192.0.2.2": bad, "192.0.2.3": good, "192.0.2.4": unknown, "192.0.2.5": bad}
	for ip, w := range want {
		if got := o[netip.MustParseAddr(ip)]; got != w {
			t.Errorf("%s: %v, ждали %v", ip, got, w)
		}
	}
}

// Пара путей, которую одиночные пути не узнают, находится на проверке.
func TestSeqProbe(t *testing.T) {
	p := newSeqProbe()
	out := map[netip.Addr]outcome{}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n := 0
	visit := func(day int, paths []string, b bool) {
		n++
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", n/250, n%250+1))
		for i, x := range paths {
			p.see(ip, x, t0.Add(time.Duration(day)*24*time.Hour+time.Duration(i)*time.Second))
		}
		if b {
			out[ip] = bad
		}
	}
	for day := 0; day < 4; day++ {
		for i := 0; i < 20; i++ {
			visit(day, []string{"/a", "/b"}, true)  // сканер: /a, потом /b
			visit(day, []string{"/b", "/a"}, false) // человек: наоборот
			visit(day, []string{"/a"}, false)
			visit(day, []string{"/b"}, false)
		}
	}
	r := p.measure(out)
	if r.Informative == 0 || r.ExtraBad != 40 || r.ExtraOther != 0 {
		t.Fatalf("пары: %+v", r)
	}
	if !strings.Contains(r.Verdict, "стоит строить") {
		t.Fatalf("вывод: %s", r.Verdict)
	}
}

// Учимся только на первой половине: пара, которой не было в обучении, на
// проверке ничего не узнаёт (иначе замер подглядывал бы в ответы).
func TestSeqNoLeak(t *testing.T) {
	p := newSeqProbe()
	out := map[netip.Addr]outcome{}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p.see(netip.MustParseAddr("192.0.2.1"), "/", t0)
	for i := 0; i < 20; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.9.%d", i+1))
		p.see(ip, "/c", t0.Add(72*time.Hour))
		p.see(ip, "/d", t0.Add(72*time.Hour+time.Second))
		out[ip] = bad
		other := netip.MustParseAddr(fmt.Sprintf("198.18.10.%d", i+1))
		p.see(other, "/c", t0.Add(72*time.Hour))
		p.see(other, "/d", t0.Add(72*time.Hour+time.Second))
	}
	if r := p.measure(out); r.ExtraBad != 0 || r.Pairs != 0 {
		t.Fatalf("подглядывание: %+v", r)
	}
}

func TestSeqVerdict(t *testing.T) {
	cases := []struct {
		r    SeqReport
		want string
	}{
		{SeqReport{TestBad: 0}, "рано"},
		{SeqReport{TestBad: 1000, ExtraBad: 10}, "почти ничего"},
		{SeqReport{TestBad: 1000, ExtraBad: 50, ExtraOther: 10}, "меньше 95%"},
		{SeqReport{TestBad: 1000, ExtraBad: 50, ExtraOther: 1}, "стоит строить"},
	}
	for _, c := range cases {
		if v := seqVerdict(c.r); !strings.Contains(v, c.want) {
			t.Errorf("%+v: %q", c.r, v)
		}
	}
}

// В шапке повтора — начало истории в базе, а не запрошенное «-since».
func TestReplayFrom(t *testing.T) {
	asked := time.Date(2026, 12, 8, 17, 53, 0, 0, time.UTC)
	first := time.Date(2026, 12, 15, 21, 2, 0, 0, time.UTC)
	var b strings.Builder
	ReplayResult{From: asked, To: first.Add(7 * 24 * time.Hour), Weights: WeightReport{First: first}}.Print(&b)
	if !strings.Contains(b.String(), "Повтор на истории: 15.12 21:02") {
		t.Fatalf("шапка: %.120s", b.String())
	}
}
