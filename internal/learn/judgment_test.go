package learn

// v0.8 «Суждение»: режимы детекторов из панели.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

func TestSetModeGuardAndPersist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "learn-modes.json")
	l := New(DefaultConfig())
	l.ModesFile = file
	l.model.Frozen = "подтверждённость 63% ниже 95%"
	if _, err := l.SetMode(DetPaths, ModeAdvise); !errors.Is(err, ErrFrozen) {
		t.Fatalf("совет при заморозке: %v", err)
	}
	if l.Mode(DetPaths) != ModeShadow {
		t.Fatal("режим сменился несмотря на заморозку")
	}
	// Волна атак от модели не зависит; siege=advise не бывает.
	if _, err := l.SetMode(DetSiege, ModeActive); err != nil {
		t.Fatalf("волна атак в бой: %v", err)
	}
	if _, err := l.SetMode(DetSiege, ModeAdvise); err == nil {
		t.Fatal("siege=advise принят")
	}
	if _, err := l.SetMode("rhythm", ModeOff); err == nil {
		t.Fatal("неизвестный детектор принят")
	}
	// Выключить и вернуть в тень можно всегда.
	if _, err := l.SetMode(DetClient, ModeOff); err != nil {
		t.Fatal(err)
	}
	l.model.Frozen = ""
	ch, err := l.SetMode(DetPaths, ModeAdvise)
	if err != nil || ch.From != ModeShadow || ch.To != ModeAdvise || !l.Overridden(DetPaths) {
		t.Fatalf("совет без заморозки: %+v %v", ch, err)
	}
	// Перезапуск: выбор панели возвращается из файла.
	l2 := New(DefaultConfig())
	l2.ModesFile = file
	if err := l2.LoadModes(); err != nil {
		t.Fatal(err)
	}
	if l2.Mode(DetPaths) != ModeAdvise || l2.Mode(DetSiege) != ModeActive || l2.Mode(DetClient) != ModeOff || l2.Mode(DetNets) != ModeShadow {
		t.Fatalf("после перезапуска: paths=%s siege=%s client=%s nets=%s", l2.Mode(DetPaths), l2.Mode(DetSiege), l2.Mode(DetClient), l2.Mode(DetNets))
	}
	// Пустой режим — снова как в aegis.toml, и это переживает перезапуск.
	if _, err := l2.SetMode(DetPaths, ""); err != nil || l2.Overridden(DetPaths) {
		t.Fatalf("сброс: %v", err)
	}
	l3 := New(DefaultConfig())
	l3.ModesFile = file
	l3.LoadModes()
	if l3.Mode(DetPaths) != ModeShadow {
		t.Fatalf("сброс не сохранился: %s", l3.Mode(DetPaths))
	}
	// Битый файл и чужой режим запуск не валят.
	os.WriteFile(file, []byte(`{"modes":{"paths":"boom","nets":"advise"}}`), 0o600)
	l4 := New(DefaultConfig())
	l4.ModesFile = file
	if err := l4.LoadModes(); err != nil || l4.Mode(DetPaths) != ModeShadow || l4.Mode(DetNets) != ModeAdvise {
		t.Fatalf("чтение с ошибкой: %v paths=%s nets=%s", err, l4.Mode(DetPaths), l4.Mode(DetNets))
	}
}

func TestDriftOf(t *testing.T) {
	pts := func(n int, p float64) map[string]Point {
		m := map[string]Point{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("p:/k%d", i)] = Point{P: p}
		}
		return m
	}
	cases := []struct {
		prev, next map[string]Point
		drift      bool
	}{
		{pts(10, 5), pts(200, 5), false}, // молодая модель: рано судить
		{pts(50, 5), pts(110, 5), false}, // 110 ≤ 2·50+20
		{pts(50, 5), pts(121, 4), true},  // ключей больше чем вдвое (сумма 484 — в норме)
		{pts(50, 5), pts(50, 7), false},  // 350 ≤ 2·250+100
		{pts(50, 5), pts(50, 13), true},  // 650 > 600
		{pts(50, 5), pts(20, 5), false},  // убыль — не сдвиг
	}
	for i, c := range cases {
		if got := driftOf(Model{Points: c.prev}, Model{Points: c.next}) != ""; got != c.drift {
			t.Errorf("случай %d: сдвиг %v, ждали %v", i, got, c.drift)
		}
	}
}

// Ночь с резким сдвигом не меняет баллы, зовёт человека и держит закрепление
// до его решения; после снятия баллы идут обычным шагом.
func TestDriftHoldsAndRelease(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := newL()
	l.Store = st
	prev := map[string]Point{}
	for i := 0; i < 20; i++ {
		prev[fmt.Sprintf("p:/quiet%d", i)] = Point{P: 1}
	}
	l.model = Model{Version: 1, Points: prev}
	var called string
	l.OnDrift = func(why string) { called = why }
	teach(l, t0)
	// Волна: 60 сканеров перебирают 72 новых пути — за ночь +70 признаков.
	for i := 0; i < 60; i++ {
		ip := ip4(198, 20, i, 7)
		for j := 0; j < 24; j++ {
			hit(l, ip, func(k int) string { return fmt.Sprintf("/wave/%c%c.php", 'a'+k/26, 'a'+k%26) }((i%3)*24+j), "", t0.Add(time.Duration(i*30+j)*time.Second))
		}
		l.Label(ip, true, 1, "rule:scan", t0.Add(time.Hour))
	}
	s := l.Sleep(t0.Add(23 * time.Hour))
	if called == "" || s.Hold == "" {
		t.Fatalf("сдвиг не замечен: %+v", s)
	}
	probe := ip4(203, 0, 113, 9)
	d2 := t0.Add(25 * time.Hour)
	hit(l, probe, "/old/c.php", "", d2)
	if x := l.Explain(probe, d2).Extra; x != 0 {
		t.Fatalf("при закреплении новый путь дал +%.1f", x)
	}
	pinned(t, l)
	// Закрепление переживает перезапуск.
	l2 := newL()
	l2.Store = st
	if err := l2.Load(d2); err != nil {
		t.Fatal(err)
	}
	if h, _ := l2.HoldInfo(); h == "" {
		t.Fatal("закрепление потерялось при перезапуске")
	}
	// Вторая ночь при закреплении — опять без новых баллов и без нового зова.
	called = ""
	l.Sleep(t0.Add(47 * time.Hour))
	if called != "" || l.Explain(probe, t0.Add(48*time.Hour)).Extra != 0 {
		t.Fatal("закреплённый снимок изменился ночью")
	}
	if err := l.SetHold("", t0.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	teach(l, t0.Add(48*time.Hour))
	l.Sleep(t0.Add(71 * time.Hour))
	d4 := t0.Add(72 * time.Hour)
	hit(l, probe, "/old/c.php", "", d4)
	if x := l.Explain(probe, d4).Extra; x == 0 {
		t.Fatal("после снятия закрепления баллы не обновились")
	}
}

// Откат: баллы снимка 1 возвращаются и держатся следующей ночью.
func TestRollback(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := newL()
	l.Store = st
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour)) // снимок 1: только /old и /bk
	probe := ip4(203, 0, 113, 9)
	d2 := t0.Add(25 * time.Hour)
	for i := 0; i < 50; i++ {
		ip := ip4(198, 19, i, 7)
		for j, p := range []string{"/new/a", "/new/b", "/new/c"} {
			hit(l, ip, p, "", d2.Add(time.Duration(i*5+j)*time.Second))
		}
		l.Label(ip, true, 1, "rule:scan", d2.Add(time.Hour))
	}
	l.Sleep(t0.Add(47 * time.Hour)) // снимок 2: и /new
	d3 := t0.Add(49 * time.Hour)
	hit(l, probe, "/new/a", "", d3)
	if l.Explain(probe, d3).Extra == 0 {
		t.Fatal("снимок 2 не выучил /new")
	}
	vs, _ := l.Versions()
	if len(vs) != 2 || !vs[0].Current || vs[0].Version != 2 {
		t.Fatalf("снимки: %+v", vs)
	}
	nv, err := l.Rollback(1, "tester", d3)
	if err != nil || nv != 3 {
		t.Fatalf("откат: %d %v", nv, err)
	}
	pinned(t, l)
	probe2 := ip4(203, 0, 113, 10)
	hit(l, probe2, "/new/a", "", d3)
	if x := l.Explain(probe2, d3).Extra; x != 0 {
		t.Fatalf("после отката /new дал +%.1f", x)
	}
	hit(l, probe2, "/old/c.php", "", d3)
	if l.Explain(probe2, d3).Extra == 0 {
		t.Fatal("после отката пропал /old")
	}
	if _, err := l.Rollback(42, "tester", d3); err == nil {
		t.Fatal("откат к несуществующему снимку")
	}
	l.Sleep(t0.Add(71 * time.Hour))
	probe3 := ip4(203, 0, 113, 11)
	hit(l, probe3, "/new/a", "", t0.Add(72*time.Hour))
	if x := l.Explain(probe3, t0.Add(72*time.Hour)).Extra; x != 0 {
		t.Fatalf("ночь переписала откат: +%.1f", x)
	}
}

// pinned — баллы признаков совпадают с закреплённым снимком: после снятия
// закрепления шаг MaxStep пойдёт от них, а не от накопленного за ночи.
func pinned(t *testing.T, l *Learner) {
	t.Helper()
	for k, f := range l.feats {
		if f.pts != l.model.Points[k].P {
			t.Fatalf("признак %s: баллы %.1f, в снимке %.1f", k, f.pts, l.model.Points[k].P)
		}
	}
}

// v0.8.3: снимок прежней версии без заморозки — при запуске страж судит заново.
func TestGuardOnLoad(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := DefaultConfig()
	c.Enabled, c.MaxStep = true, 100
	l := New(c)
	l.Store = st
	teach(l, t0)
	l.Sleep(t0.Add(23 * time.Hour))
	l.model.Frozen = "" // как у снимка 0.7: мало данных тогда не замораживало
	l.SetHold("", t0.Add(23*time.Hour))
	l2 := New(c)
	l2.Store = st
	if err := l2.Load(t0.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if l2.Frozen() == "" {
		t.Fatal("после запуска почти пустая модель не заморожена")
	}
	if _, err := l2.SetMode(DetPaths, ModeAdvise); !errors.Is(err, ErrFrozen) {
		t.Fatalf("совет на почти пустой модели: %v", err)
	}
}

// v0.8.3: /24 сетей-посредников (Cloudflare WARP и т. п.) не голосует, облака — голосуют.
func TestProxyASNNoNetVote(t *testing.T) {
	l := newL()
	l.Geo = func(ip netip.Addr) (uint, bool) {
		if ip.As4()[0] == 172 {
			return 13335, true
		}
		return 16509, true
	}
	for i := 0; i < 20; i++ {
		for _, ip := range []netip.Addr{ip4(172, 64, 5, i+1), ip4(203, 0, 113, i+1)} {
			hit(l, ip, "/.env", "", t0)
			l.Label(ip, true, 1, "rule:scan", t0.Add(time.Hour))
		}
	}
	l.Sleep(t0.Add(23 * time.Hour))
	if _, ok := l.feats[kNet+"172.64.5.0/24"]; ok {
		t.Fatal("сеть посредника получила голоса")
	}
	if _, ok := l.feats[kNet+"203.0.113.0/24"]; !ok {
		t.Fatal("облачная /24 без голосов")
	}
	// Баллы, набранные сетью посредника до 0.8.3, в счёт тоже не идут.
	l.model.Points[kNet+"172.64.5.0/24"] = Point{P: 12, Bad: 30, Seen: 30}
	d := t0.Add(24 * time.Hour)
	hit(l, ip4(172, 64, 5, 98), "/", "", d)
	for _, ip := range []netip.Addr{ip4(172, 64, 5, 98), ip4(172, 64, 5, 99)} {
		for _, r := range l.Explain(ip, d).Reasons {
			if r.Det == DetNets {
				t.Fatalf("у адреса посредника %s причина сети: %+v", ip, r)
			}
		}
	}
	for _, r := range l.Explain(ip4(172, 64, 5, 99), t0.Add(24*time.Hour)).Reasons {
		if r.Det == DetNets {
			t.Fatalf("у адреса посредника причина сети: %+v", r)
		}
	}
}

// v0.8.3: «поисковик», пойманный правилами на атаке, своим не считается —
// ни в памяти слоя, ни после перезапуска, ни в метриках стража.
func TestBotOKContradicted(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := newL()
	l.Store = st
	scan, real := ip4(34, 53, 164, 103), ip4(66, 249, 66, 1)
	hit(l, scan, "/.env", "", t0)
	l.Label(scan, true, 1, "rule:scan", t0)
	l.Label(scan, false, 0.8, "bot_ok", t0.Add(time.Minute))
	l.Label(real, false, 0.8, "bot_ok", t0)
	if l.isSafe(scan) != "" || l.isSafe(real) != "bot_ok" {
		t.Fatalf("в памяти: сканер %q, поисковик %q", l.isSafe(scan), l.isSafe(real))
	}
	// Метка правил после bot_ok тоже снимает «свой».
	late := ip4(34, 156, 210, 95)
	l.Label(late, false, 0.8, "bot_ok", t0)
	l.Label(late, true, 1, "rule:scan", t0.Add(time.Minute))
	if l.isSafe(late) != "" {
		t.Fatal("bot_ok пережил метку правил")
	}
	l.Flush()
	l2 := newL()
	l2.Store = st
	if err := l2.Load(t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if l2.isSafe(scan) != "" || l2.isSafe(late) != "" || l2.isSafe(real) != "bot_ok" {
		t.Fatalf("после перезапуска: %q %q %q", l2.isSafe(scan), l2.isSafe(late), l2.isSafe(real))
	}
	sh := []store.LearnShadow{{At: t0, IP: scan.String(), Extra: 30}}
	ls, _ := st.LearnLabels(t0.Add(-time.Hour), false)
	pend, _ := st.LearnLabels(t0.Add(-time.Hour), true)
	if m := Compute(sh, append(ls, pend...), t0.Add(-time.Hour), t0.Add(time.Hour)); m.FalseSafe != 0 {
		t.Fatalf("страж считает сканер своим: %+v", m)
	}
}
