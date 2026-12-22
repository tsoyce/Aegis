package learn

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

var t0 = time.Date(2026, 12, 1, 5, 0, 0, 0, time.Local)

func newL() *Learner {
	c := DefaultConfig()
	c.Enabled = true
	c.MaxStep = 100 // в большинстве тестов шаг не ограничиваем
	return New(c)
}

func hit(l *Learner, ip netip.Addr, path, ua string, t time.Time) float64 {
	return l.Observe(event.Event{Time: t, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: path, UA: ua, Status: 404}, false, 0)
}

const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

func ip4(a, b, c, d int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)})
}

var campaign = []string{"/old/a.php", "/old/b.php", "/old/c.php", "/old/d.php", "/bk/x.zip", "/adm/cfg.inc"}

// teach — сутки: 50 сканеров из разных сетей и 500 обычных гостей.
func teach(l *Learner, start time.Time) {
	for i := 0; i < 50; i++ {
		ip := ip4(198, 18, i, 7)
		for j, p := range campaign {
			hit(l, ip, p, "python-requests/2.31", start.Add(time.Duration(i*10+j)*time.Second))
		}
		l.Label(ip, true, 1, "rule:scan", start.Add(time.Hour))
	}
	for i := 0; i < 500; i++ {
		ip := ip4(51, i/250, i%250, 1) // разные /24
		for _, p := range []string{"/", "/about", "/css/site.css"} {
			hit(l, ip, p, chrome, start.Add(2*time.Hour))
		}
	}
}

func TestCampaignLearned(t *testing.T) {
	l := newL()
	teach(l, t0)
	st := l.Sleep(t0.Add(23 * time.Hour))
	if st.Model != 1 || st.Bad != 50 || st.Active == 0 {
		t.Fatalf("сон: %+v", st)
	}
	day2 := t0.Add(25 * time.Hour)
	// Новый адрес с двумя путями кампании — поднят ещё до /.env.
	newBad := ip4(203, 0, 113, 9)
	hit(l, newBad, "/old/c.php", "python-requests/2.31", day2)
	ex := hit(l, newBad, "/old/d.php", "python-requests/2.31", day2.Add(time.Second))
	if ex < RaiseAt {
		t.Fatalf("опыт не узнал кампанию: +%.1f", ex)
	}
	if ex > l.Cfg.Cap {
		t.Fatalf("выше потолка: %.1f", ex)
	}
	a := l.Explain(newBad, day2)
	if len(a.Reasons) == 0 || a.Reasons[0].Text == "" {
		t.Fatalf("нет причин: %+v", a)
	}
	// Обычный гость — ноль.
	good := ip4(51, 9, 9, 9)
	hit(l, good, "/", chrome, day2)
	if ex := hit(l, good, "/about", chrome, day2); ex != 0 {
		t.Fatalf("обычный гость поднят: +%.1f %+v", ex, l.Explain(good, day2))
	}
	if len(l.outS) == 0 || l.outS[len(l.outS)-1].IP != newBad.String() {
		t.Fatal("нет записи в теневом журнале")
	}
}

// Отравление в опасную сторону: нападающий подставляет свои адреса под
// метки «плохой», заходя на обычную страницу, чтобы её «очернить» и
// подставить своих гостей. Одна сеть даёт признаку не больше 5 голосов за ночь.
func TestPoisonBlackenOneNet(t *testing.T) {
	l := newL()
	teach(l, t0)
	d2 := t0.Add(1 * time.Hour)
	for i := 1; i <= 250; i++ {
		ip := ip4(77, 1, 2, i)
		hit(l, ip, "/about", chrome, d2)
		l.Label(ip, true, 1, "rule:scan", d2)
	}
	l.Sleep(t0.Add(23 * time.Hour))
	f := l.feats[PathKey("/about")]
	if f.bad > votesPerNet {
		t.Fatalf("одна сеть дала %.0f плохих голосов", f.bad)
	}
	if p := l.model.Points[PathKey("/about")].P; p != 0 {
		t.Fatalf("обычная страница очернена: +%.1f", p)
	}
	if ex := hit(l, ip4(51, 7, 7, 7), "/about", chrome, t0.Add(25*time.Hour)); ex != 0 {
		t.Fatalf("гость обычной страницы поднят: +%.1f", ex)
	}
}

// В обратную сторону (обелить путь сканеров) одна сеть тоже весит 5 голосов;
// худшее, чего так можно добиться, — опыт промолчит, и работают правила.
func TestPoisonWhitenOneNet(t *testing.T) {
	l := newL()
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	k := PathKey("/old/a.php")
	seen := l.feats[k].seen
	d2 := t0.Add(25 * time.Hour)
	for i := 1; i <= 250; i++ {
		hit(l, ip4(77, 1, 2, i), "/old/a.php", chrome, d2)
	}
	l.Sleep(d2.Add(23 * time.Hour))
	if d := l.feats[k].seen - seen; d > votesPerNet+0.5 {
		t.Fatalf("одна сеть дала %.1f голосов", d)
	}
}

// Мобильная (не хостинг) сеть с ботами не «чернеет» выше 5.
func TestNetPopulationCap(t *testing.T) {
	l := newL()
	start := t0
	for n := 0; n < 4; n++ {
		for i := 0; i < 100; i++ {
			ip := ip4(31, 173, 5, i+1)
			hit(l, ip, "/x", chrome, start)
			l.Label(ip, true, 1, "rule:scan", start)
		}
		l.Sleep(start.Add(23 * time.Hour))
		start = start.Add(24 * time.Hour)
	}
	if p := l.model.Points[kNet+"31.173.5.0/24"].P; p > 5 {
		t.Fatalf("сеть не-хостинга: +%.1f", p)
	}
	if f := l.feats[kNet+"31.173.5.0/24"]; f == nil || f.seen > 4*votesPerNet+0.01 {
		t.Fatalf("голосов сети больше предела: %+v", f)
	}
}

// Неприкасаемые: свой адрес с почерком кампании — ноль.
func TestUntouchable(t *testing.T) {
	l := newL()
	own := ip4(203, 0, 113, 50)
	l.Safe = func(ip netip.Addr) (bool, string) { return ip == own, "белый список" }
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	d2 := t0.Add(25 * time.Hour)
	for _, p := range campaign {
		if ex := hit(l, own, p, "python-requests/2.31", d2); ex != 0 {
			t.Fatalf("свой адрес поднят: +%.1f", ex)
		}
	}
	key := ip4(203, 0, 113, 51)
	l.Label(key, false, 1, "ssh_key", d2)
	for _, p := range campaign {
		if ex := hit(l, key, p, "python-requests/2.31", d2); ex != 0 {
			t.Fatalf("вход по ключу, а поднят: +%.1f", ex)
		}
	}
	if a := l.Explain(key, d2); a.Safe == "" {
		t.Fatal("нет пометки «свой»")
	}
}

// Петля: бан, где опыт решил больше трети, в метки не идёт.
func TestNoSelfLearning(t *testing.T) {
	l := newL()
	ip := ip4(198, 51, 100, 1)
	l.Banned(ip, 0.5, t0)
	if len(l.pend) != 0 {
		t.Fatal("бан опыта стал меткой")
	}
	l.Banned(ip, 0.2, t0)
	if len(l.pend) != 1 || !l.pend[0].Bad || l.pend[0].Weight != 0.8 {
		t.Fatalf("бан правил не стал меткой: %+v", l.pend)
	}
}

// Бан учится через сутки; снятый руками — учит «хороший».
func TestBanMaturesAndUnbanWins(t *testing.T) {
	l := newL()
	ip := ip4(198, 51, 100, 2)
	hit(l, ip, "/only-here", chrome, t0)
	l.Banned(ip, 0, t0)
	l.Sleep(t0.Add(time.Hour))
	if len(l.pend) != 1 {
		t.Fatalf("незрелый бан выучен: %d", len(l.pend))
	}
	l.Label(ip, false, 1, "unban", t0.Add(2*time.Hour))
	l.Sleep(t0.Add(25 * time.Hour))
	f := l.feats[PathKey("/only-here")]
	if len(l.pend) != 0 || f == nil || f.bad != 0 || f.good == 0 {
		t.Fatalf("снятие бана не победило: pend=%d f=%+v", len(l.pend), f)
	}
}

// Скорость: признак за ночь меняется не больше чем на MaxStep.
func TestMaxStep(t *testing.T) {
	l := newL()
	l.Cfg.MaxStep = 5
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	k := PathKey("/old/a.php")
	if p := l.model.Points[k].P; p > 5 {
		t.Fatalf("за одну ночь +%.1f", p)
	}
	teach(l, t0.Add(24*time.Hour))
	l.Sleep(t0.Add(47 * time.Hour))
	if p := l.model.Points[k].P; p <= 5 || p > 10 {
		t.Fatalf("за две ночи +%.1f", p)
	}
}

// Детектор «выкл» не даёт баллов, рецидив считает прошлые баны.
func TestModesAndRecidive(t *testing.T) {
	l := newL()
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	l.Cfg.Detectors = map[string]string{DetPaths: ModeOff, DetClient: ModeOff, DetNets: ModeOff}
	ip := ip4(203, 0, 113, 77)
	d2 := t0.Add(25 * time.Hour)
	if ex := hit(l, ip, "/old/a.php", "python-requests/2.31", d2); ex != 0 {
		t.Fatalf("выключенные детекторы дали +%.1f", ex)
	}
	l.Banned(ip, 0, d2)
	if a := l.Explain(ip, d2.Add(time.Hour)); a.Extra != 8 || a.Reasons[0].Det != DetRecidive {
		t.Fatalf("рецидив: %+v", a)
	}
}

func TestPersist(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := newL()
	l.Store = st
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	d2 := t0.Add(25 * time.Hour)
	ip := ip4(203, 0, 113, 9)
	hit(l, ip, "/old/c.php", "", d2)
	want := l.Explain(ip, d2).Extra
	l.Flush()

	l2 := newL()
	l2.Store = st
	if err := l2.Load(d2); err != nil {
		t.Fatal(err)
	}
	if l2.model.Version != 1 || len(l2.feats) != len(l.feats) {
		t.Fatalf("загрузка: модель %d, признаков %d из %d", l2.model.Version, len(l2.feats), len(l.feats))
	}
	hit(l2, ip, "/old/c.php", "", d2)
	if got := l2.Explain(ip, d2).Extra; got != want {
		t.Fatalf("после загрузки %.1f, было %.1f", got, want)
	}
	if ls, _ := st.LearnLabels(t0.Add(-time.Hour), true); len(ls) != 0 {
		t.Fatalf("выученные метки остались невыученными: %d", len(ls))
	}
	// Повреждённый снимок: старт пустым, без паники.
	st.DB.Exec(`UPDATE learn_models SET body='{не json'`)
	l3 := newL()
	l3.Store = st
	if err := l3.Load(d2); err != nil || len(l3.model.Points) != 0 {
		t.Fatalf("повреждённый снимок: %v, %d", err, len(l3.model.Points))
	}
}

func TestDue(t *testing.T) {
	l := newL()
	if !l.Due(time.Date(2026, 12, 2, 4, 1, 0, 0, time.Local)) {
		t.Fatal("в 04:01 пора спать")
	}
	l.Sleep(time.Date(2026, 12, 2, 4, 1, 0, 0, time.Local))
	if l.Due(time.Date(2026, 12, 2, 12, 0, 0, 0, time.Local)) {
		t.Fatal("второй сон за сутки")
	}
	if l.Due(time.Date(2026, 12, 3, 3, 59, 0, 0, time.Local)) || !l.Due(time.Date(2026, 12, 3, 4, 0, 0, 0, time.Local)) {
		t.Fatal("следующая ночь")
	}
}

func TestMetrics(t *testing.T) {
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	sh := []store.LearnShadow{
		{At: at(1), IP: "a", Hits: 2}, // потом бан — опережение 8
		{At: at(1), IP: "b", Hits: 1}, // правила раньше
		{At: at(1), IP: "c", Hits: 1}, // свой — ложный
		{At: at(1), IP: "d", Hits: 1}, // никто не подтвердил
	}
	ls := []store.LearnLabel{
		{At: at(2), IP: "a", Bad: true, Weight: 0.8, Source: "ban", Hits: 10},
		{At: at(0), IP: "b", Bad: true, Weight: 1, Source: "rule:scan", Hits: 1},
		{At: at(3), IP: "c", Weight: 1, Source: "unban"},
		{At: at(5), IP: "e", Bad: true, Weight: 0.8, Source: "ban"},
	}
	m := Compute(sh, ls, t0, at(48))
	if m.Raised != 4 || m.Confirmed != 2 || m.Early != 1 || m.LeadMedian != 8 || m.FalseSafe != 1 || m.Banned != 2 || m.Covered != 1 {
		t.Fatalf("%+v", m)
	}
}

func TestKeys(t *testing.T) {
	for in, want := range map[string]string{
		"/post/123?x=1":         "p:/post/{n}",
		"/a/0f3c9e2b7d1a44aa/b": "p:/a/{h}/b",
		"/.ENV":                 "p:/.env",
		"//wp-admin//x":         "p:/wp-admin/x",
		"/u/550e8400-e29b-41d4-a716-446655440000": "p:/u/{h}",
	} {
		if got := PathKey(in); got != want {
			t.Errorf("PathKey(%q) = %q, нужно %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"":                       "u:(пусто)",
		"python-requests/2.31.0": "u:python-requests/2",
		"Go-http-client/1.1":     "u:go-http-client/1",
		chrome:                   "u:Chrome/120",
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Edg/120.0":                               "u:Edg/120",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1": "u:Safari/17",
		"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0":                                                                  "u:Firefox/121",
		"curl/8.4.0": "u:curl/8",
	} {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q) = %q, нужно %q", in, got, want)
		}
	}
}

// Бюджет: время на событие и память слоя на 200 тысячах событий.
func TestBudget(t *testing.T) {
	if testing.Short() || raceOn {
		t.Skip("бюджет меряем в полном прогоне без -race")
	}
	l := newL()
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	d2 := t0.Add(25 * time.Hour)
	const n = 200_000
	start := time.Now()
	for i := 0; i < n; i++ {
		ip := ip4(10+i%200, (i/200)%250, (i/50000)%250, i%251)
		hit(l, ip, fmt.Sprintf("/p/%c/%d", 'a'+i%26, i), chrome, d2.Add(time.Duration(i)*time.Millisecond))
	}
	per := time.Since(start) / n
	runtime.GC()
	runtime.ReadMemStats(&m1)
	mb := (float64(m1.HeapAlloc) - float64(m0.HeapAlloc)) / (1 << 20)
	t.Logf("на событие %s, адресов %d, память слоя +%.1f МБ", per, len(l.ips), mb)
	if per > 50*time.Microsecond {
		t.Fatalf("медленно: %s на событие", per)
	}
	if mb > 60 {
		t.Fatalf("память: %.1f МБ", mb)
	}
	st := l.Sleep(d2.Add(23 * time.Hour))
	t.Logf("сон: %+v", st)
}

// n_min: пока плохих адресов меньше порога, признак молчит.
func TestNMin(t *testing.T) {
	l := newL()
	for i := 0; i < 4; i++ {
		ip := ip4(198, 18, i, 1)
		hit(l, ip, "/rare.php", chrome, t0)
		l.Label(ip, true, 1, "rule:scan", t0)
	}
	l.Sleep(t0.Add(23 * time.Hour))
	if f := l.feats[PathKey("/rare.php")]; f == nil || f.bad != 4 || l.model.Points[PathKey("/rare.php")].P != 0 {
		t.Fatalf("4 плохих из 4 — уже баллы: %+v", l.model.Points[PathKey("/rare.php")])
	}
}

// Скорость вниз: даже если признак резко «обелили», он падает не больше чем
// на MaxStep за ночь — рывок виден, а не мгновенен.
func TestMaxStepDown(t *testing.T) {
	l := newL()
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	k := PathKey("/old/a.php")
	was := l.model.Points[k].P
	l.Cfg.MaxStep = 5
	d2 := t0.Add(25 * time.Hour)
	for i := 0; i < 300; i++ {
		hit(l, ip4(60, i/250, i%250, 1), "/old/a.php", chrome, d2)
	}
	l.Sleep(d2.Add(23 * time.Hour))
	if p := l.model.Points[k].P; p < was-5-0.05 {
		t.Fatalf("упал за ночь %.1f → %.1f", was, p)
	}
}

// v0.8.4: убрали из белого списка — метка «свой» уходит вместе с записью.
func TestUnallow(t *testing.T) {
	c := DefaultConfig()
	c.Enabled = true
	l := New(c)
	ip, now := netip.MustParseAddr("203.0.113.1"), time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	l.Label(ip, false, 1, "allow", now)
	if l.isSafe(ip) == "" {
		t.Fatal("метка не поставлена")
	}
	if err := l.Unallow(ip); err != nil || l.isSafe(ip) != "" || len(l.pend) != 0 {
		t.Fatalf("%v %q %v", err, l.isSafe(ip), l.pend)
	}
}
