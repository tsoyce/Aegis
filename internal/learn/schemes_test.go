package learn

// v0.7 «Схемы»: кампании, осада, совет и бой, общий опыт серверов, общие сети.

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

// onlyCampaign — все детекторы, кроме кампаний, выключены: так видно,
// что добавку дала именно кампания.
func onlyCampaign() *Learner {
	l := newL()
	for _, d := range Detectors {
		l.Cfg.Detectors[d] = ModeOff
	}
	l.Cfg.Detectors[DetCampaign] = ModeShadow
	return l
}

func webHit(l *Learner, ip netip.Addr, path string, status int, t time.Time) float64 {
	return l.Observe(event.Event{Time: t, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: path, UA: chrome, Status: status}, false, 0)
}

var probe = []string{"/backup", "/bc", "/bk", "/old", "/new", "/wp", "/wordpress", "/home"}

// crowd — n адресов из n разных /24, каждый обходит paths с ответом status;
// bad из них размечены правилами.
func crowd(l *Learner, n, bad, status int, paths []string, start time.Time) {
	for i := 0; i < n; i++ {
		ip := ip4(198, 51, i, 20)
		for j, p := range paths {
			webHit(l, ip, p, status, start.Add(time.Duration(i*10+j)*time.Second))
		}
		if i < bad {
			l.Label(ip, true, 1, "rule:scan", start.Add(time.Hour))
		}
	}
}

func TestCampaignWithLabels(t *testing.T) {
	l := onlyCampaign()
	crowd(l, 60, 58, 404, probe, t0)
	st := l.Sleep(t0.Add(23 * time.Hour))
	cs := l.Campaigns()
	if st.Campaigns != 1 || len(cs) != 1 || cs[0].P <= 0 || cs[0].Blind {
		t.Fatalf("кампания не найдена: %+v %+v", st, cs)
	}
	if cs[0].Nets != 60 || len(cs[0].Paths) != len(probe) {
		t.Fatalf("кампания: %+v", cs[0])
	}
	// Новый адрес, три пути из набора — поднят с третьего запроса.
	d2 := t0.Add(25 * time.Hour)
	nb := ip4(203, 0, 113, 77)
	webHit(l, nb, "/old", 404, d2)
	if ex := webHit(l, nb, "/bk", 404, d2); ex != 0 {
		t.Fatalf("два пути — рано: +%.1f", ex)
	}
	ex := webHit(l, nb, "/wp", 404, d2)
	a := l.Explain(nb, d2)
	if ex < RaiseAt || len(a.Reasons) != 1 || a.Reasons[0].Det != DetCampaign || !strings.Contains(a.Reasons[0].Text, "К-1") {
		t.Fatalf("кампания не узнана: +%.1f %+v", ex, a)
	}
	// Обычный гость с одним путём из набора и своими — не похож.
	g := ip4(51, 1, 1, 1)
	for _, p := range []string{"/", "/about", "/old", "/contacts"} {
		webHit(l, g, p, 200, d2)
	}
	if a := l.Explain(g, d2); a.Extra != 0 {
		t.Fatalf("обычный гость поднят: %+v", a)
	}
	// Три пути из набора среди многих своих — меньше 80%, не похож.
	g2 := ip4(51, 1, 1, 2)
	for _, p := range []string{"/old", "/bk", "/wp", "/", "/about", "/blog", "/contacts", "/price"} {
		webHit(l, g2, p, 200, d2)
	}
	if a := l.Explain(g2, d2); a.Extra != 0 {
		t.Fatalf("гость с тремя путями из восьми поднят: %+v", a)
	}
}

// Замер 20.12: 49 адресов из 49 сетей с одним набором путей и без единой
// метки. Ответы 4xx — слепая кампания; те же пути с ответом 200 (свои
// страницы) — не кампания.
func TestBlindCampaign(t *testing.T) {
	l := onlyCampaign()
	crowd(l, 25, 0, 404, probe, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	cs := l.Campaigns()
	if len(cs) != 1 || !cs[0].Blind || cs[0].P != blindCap {
		t.Fatalf("слепая кампания: %+v", cs)
	}

	own := onlyCampaign()
	crowd(own, 25, 0, 200, probe, t0)
	own.Sleep(t0.Add(23 * time.Hour))
	if cs := own.Campaigns(); len(cs) != 1 || cs[0].Blind || cs[0].P != 0 {
		t.Fatalf("свои страницы стали кампанией: %+v", cs)
	}
	// Мало сетей — тоже не слепая.
	few := onlyCampaign()
	crowd(few, 9, 0, 404, probe, t0)
	few.Sleep(t0.Add(23 * time.Hour))
	if cs := few.Campaigns(); len(cs) > 0 {
		t.Fatalf("девять адресов — не кампания: %+v", cs)
	}
}

func TestCampaignVerdict(t *testing.T) {
	l := onlyCampaign()
	crowd(l, 25, 0, 404, probe, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	id := l.Campaigns()[0].ID
	if !l.SetVerdict(id, "good") {
		t.Fatal("решение не принято")
	}
	d2 := t0.Add(25 * time.Hour)
	nb := ip4(203, 0, 113, 78)
	for _, p := range probe[:4] {
		webHit(l, nb, p, 404, d2)
	}
	if a := l.Explain(nb, d2); a.Extra != 0 {
		t.Fatalf("«свои» дают баллы: %+v", a)
	}
	// Решение переживает ночь.
	crowd(l, 25, 0, 404, probe, d2)
	l.Sleep(d2.Add(22 * time.Hour))
	if c := l.Campaigns()[0]; c.Verdict != "good" || c.P != 0 {
		t.Fatalf("решение потерялось: %+v", c)
	}
}

// Одна /24 — не кампания: для неё есть бан подсетей.
func TestCampaignNeedsNets(t *testing.T) {
	l := onlyCampaign()
	for i := 0; i < 30; i++ {
		ip := ip4(198, 51, 7, i+1)
		for j, p := range probe {
			webHit(l, ip, p, 404, t0.Add(time.Duration(i*10+j)*time.Second))
		}
		l.Label(ip, true, 1, "rule:scan", t0.Add(time.Hour))
	}
	l.Sleep(t0.Add(23 * time.Hour))
	if cs := l.Campaigns(); len(cs) != 0 {
		t.Fatalf("одна сеть — кампания: %+v", cs)
	}
}

// Неприкасаемый с набором кампании — ноль.
func TestCampaignSafe(t *testing.T) {
	l := onlyCampaign()
	crowd(l, 30, 28, 404, probe, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	me := ip4(192, 0, 2, 1)
	l.Label(me, false, 1, "ssh_key", t0.Add(24*time.Hour))
	for _, p := range probe {
		webHit(l, me, p, 404, t0.Add(25*time.Hour))
	}
	if a := l.Explain(me, t0.Add(25*time.Hour)); a.Extra != 0 || a.Safe == "" {
		t.Fatalf("свой поднят: %+v", a)
	}
}

func TestSiege(t *testing.T) {
	l := newL()
	var fired []bool
	l.OnSiege = func(on bool, k int, norm float64, active bool) { fired = append(fired, active) }
	start := time.Unix(1_765_000_000/3600*3600, 0)
	// 4 дня по 5 атакующих в час.
	for h := 0; h < 96; h++ {
		for i := 0; i < 5; i++ {
			l.Attack(ip4(203, 0, h%250, i+1), start.Add(time.Duration(h)*time.Hour+time.Duration(i)*time.Minute))
		}
	}
	now := start.Add(96 * time.Hour)
	// 12 при норме 5 — вдвое, но случайность ещё возможна (p ≈ 0,005).
	for i := 0; i < 12; i++ {
		l.Attack(ip4(198, 18, 0, i+1), now.Add(time.Duration(i)*time.Second))
	}
	if on, _ := l.Siege(now.Add(time.Minute)); on || len(fired) != 0 {
		t.Fatal("12 при норме 5 — не осада")
	}
	for i := 12; i < 30; i++ {
		l.Attack(ip4(198, 18, 0, i+1), now.Add(time.Duration(i)*time.Second))
	}
	on, active := l.Siege(now.Add(time.Minute))
	if !on || active || len(fired) != 1 || fired[0] {
		t.Fatalf("осада в тени: on=%v active=%v fired=%v", on, active, fired)
	}
	if s := l.SiegeInfo(now.Add(time.Minute)); !s.On || s.Norm != 5 || !s.Ready {
		t.Fatalf("состояние: %+v", s)
	}
	l.Cfg.Detectors[DetSiege] = ModeActive
	if _, active := l.Siege(now.Add(time.Minute)); !active {
		t.Fatal("в бою осада действует")
	}
	// До конца следующего часа — и всё.
	if on, _ := l.Siege(now.Add(2*time.Hour + time.Minute)); on {
		t.Fatal("осада не кончилась")
	}
}

// Без истории (меньше трёх суток) осады не бывает: норма неизвестна.
func TestSiegeNeedsHistory(t *testing.T) {
	l := newL()
	now := t0
	for i := 0; i < 200; i++ {
		l.Attack(ip4(198, 18, i/250, i%250), now)
	}
	if on, _ := l.Siege(now); on {
		t.Fatal("осада без истории")
	}
}

// modeled — модель с одним сильным путём (+15) и сетью (+12).
func modeled(t *testing.T, paths, nets string) (*Learner, netip.Addr) {
	l := newL()
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	l.Cfg.Detectors[DetPaths], l.Cfg.Detectors[DetNets] = paths, nets
	ip := ip4(198, 18, 3, 99) // сеть кампании из teach
	return l, ip
}

func TestLiveModes(t *testing.T) {
	d2 := t0.Add(25 * time.Hour)
	l, ip := modeled(t, ModeShadow, ModeShadow)
	hit(l, ip, "/old/a.php", "python-requests/2.31", d2)
	if lv := l.Live(ip); lv != 0 {
		t.Fatalf("тень пошла в счёт: %.1f", lv)
	}
	l, ip = modeled(t, ModeAdvise, ModeOff)
	ex := hit(l, ip, "/old/a.php", "python-requests/2.31", d2)
	hit(l, ip, "/old/b.php", "python-requests/2.31", d2)
	lv := l.Live(ip)
	if lv <= 0 || lv > detCap[DetPaths]/2 || ex < lv {
		t.Fatalf("совет: live %.1f (потолок %.0f), всего %.1f", lv, detCap[DetPaths]/2, ex)
	}
	l, ip = modeled(t, ModeActive, ModeOff)
	hit(l, ip, "/old/a.php", "python-requests/2.31", d2)
	ex = hit(l, ip, "/old/b.php", "python-requests/2.31", d2)
	if lv := l.Live(ip); lv <= detCap[DetPaths]/2 || lv > detCap[DetPaths] || ex <= lv {
		t.Fatalf("бой: live %.1f всего %.1f (клиент в тени — не в счёте)", lv, ex)
	}
	// Страж качества заморозил — в счёт ничего, тень видна.
	l.model.Frozen = "проверка"
	ex = hit(l, ip, "/old/c.php", "python-requests/2.31", d2)
	if lv := l.Live(ip); lv != 0 || ex == 0 {
		t.Fatalf("заморозка: live %.1f всего %.1f", lv, ex)
	}
}

func TestVerdictGuard(t *testing.T) {
	if v := Verdict(Metrics{Raised: 10, Confirmed: 3, Precision: 0.3}, 50); !strings.Contains(v, "мало данных") {
		t.Fatalf("мало поднятых — заморозка «мало данных»: %q", v)
	}
	if v := Verdict(Metrics{Raised: 100, Confirmed: 94, Precision: 0.94}, 50); v == "" {
		t.Fatal("94% — заморозка")
	}
	if v := Verdict(Metrics{Raised: 100, Confirmed: 96, Precision: 0.96}, 50); v != "" {
		t.Fatalf("96%% — можно: %q", v)
	}
	if v := Verdict(Metrics{Raised: 3, Confirmed: 3, Precision: 1, FalseSafe: 1}, 0); v == "" {
		t.Fatal("свой среди поднятых — заморозка всегда")
	}
	// Сон ставит заморозку по метрикам: свой адрес, поднятый опытом.
	l := newL()
	l.Keep = true
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	ip := ip4(198, 18, 4, 50)
	d2 := t0.Add(25 * time.Hour)
	for _, p := range campaign {
		hit(l, ip, p, "python-requests/2.31", d2)
	}
	l.Label(ip, false, 1, "unban", d2.Add(time.Hour))
	l.Sleep(d2.Add(22 * time.Hour))
	if l.Frozen() == "" {
		t.Fatal("ложный на своём — нет заморозки")
	}
}

func TestIntelOut(t *testing.T) {
	l := newL()
	l.Label(ip4(203, 0, 113, 1), true, 1, "rule:ssh_root", t0)
	l.Label(ip4(203, 0, 113, 2), true, 1, "manual", t0)
	l.Label(ip4(203, 0, 113, 3), true, 0.8, "ban", t0) // бан ещё может оказаться ошибкой
	l.Label(ip4(203, 0, 113, 4), false, 1, "ssh_key", t0)
	got := l.TakeIntel(10)
	if len(got) != 2 || got[0].Source != "rule:ssh_root" || got[1].Source != "manual" {
		t.Fatalf("улики: %+v", got)
	}
	l.IntelBack(got[:1])
	if again := l.TakeIntel(10); len(again) != 1 {
		t.Fatalf("возврат: %+v", again)
	}
	// Чужая улика назад не уходит (не эхо).
	l.Sighted([]Sighting{{IP: "203.0.113.9", Source: "rule:scan", At: t0, Server: "vpn"}})
	if x := l.TakeIntel(10); len(x) != 0 {
		t.Fatalf("эхо: %+v", x)
	}
}

func TestIntelIn(t *testing.T) {
	l := newL()
	me := ip4(192, 0, 2, 1)
	l.Label(me, false, 1, "own", t0)
	n := l.Sighted([]Sighting{
		{IP: "203.0.113.9", Source: "rule:ssh_root", At: t0, Server: "vpn"},
		{IP: me.String(), Source: "rule:scan", At: t0, Server: "vpn"}, // свой — не берём
		{IP: "bad", Source: "rule:scan", At: t0, Server: "vpn"},
	})
	if n != 1 {
		t.Fatalf("принято %d", n)
	}
	a := l.Explain(ip4(203, 0, 113, 9), t0.Add(time.Hour))
	if len(a.Reasons) != 1 || a.Reasons[0].Det != DetRecidive || !strings.Contains(a.Reasons[0].Text, "сервере vpn: перебор root") {
		t.Fatalf("причина: %+v", a)
	}
	if a.Extra != sightedPts {
		t.Fatalf("баллы: %+v", a)
	}
	// Метка peer:vpn — в журнале, силой ниже собственных жёстких.
	var found bool
	for _, lb := range l.pend {
		if lb.Source == "peer:vpn" && lb.Bad && lb.Weight == peerWeight {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет метки: %+v", l.pend)
	}
	// Через неделю улика остывает.
	if a := l.Explain(ip4(203, 0, 113, 9), t0.Add(8*24*time.Hour)); a.Extra != 0 {
		t.Fatalf("старая улика: %+v", a)
	}
}

// Замер 20.12: AS13335 (Cloudflare) набрал +5 «плохой сети». Общие сети по
// ASN не оцениваются, обычные — как прежде.
func TestSharedASN(t *testing.T) {
	for _, asn := range []uint{13335, 64500} {
		l := newL()
		l.Geo = func(netip.Addr) (uint, bool) { return asn, true }
		for i := 0; i < 60; i++ {
			ip := ip4(198, 18, i, 1)
			hit(l, ip, "/x", chrome, t0)
			l.Label(ip, true, 1, "rule:scan", t0)
		}
		l.Sleep(t0.Add(23 * time.Hour))
		p := l.model.Points[kASN+"AS"+itoa(asn)].P
		if asn == 13335 && p != 0 {
			t.Fatalf("общая сеть получила +%.1f", p)
		}
		if asn == 64500 && p == 0 {
			t.Fatal("обычный ASN не учится")
		}
	}
}

// v0.8.2: страж на почти пустой модели держит заморозку, и панель не пускает совет.
func TestGuardFewData(t *testing.T) {
	if v := Verdict(Metrics{Raised: 1, Confirmed: 1, Precision: 1}, 50); v == "" {
		t.Fatal("1 из 1 — не повод открывать совет")
	}
	if v := Verdict(Metrics{Raised: 60, Confirmed: 60, Precision: 1}, 50); v != "" {
		t.Fatalf("60 из 60: %q", v)
	}
	if DefaultConfig().GuardMin != 50 {
		t.Fatal("по умолчанию guard_min = 50")
	}
}
