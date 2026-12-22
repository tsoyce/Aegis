package engine

// v0.9.1: советы по весам правил. Веса в [score.weights] подобраны руками в
// v0.1–v0.3. Повтор на истории знает, чем кончилось для каждого адреса:
// бан сняли руками или адрес свой (ошибка правил), или его подтвердили
// другие улики (правило сканера, человек, другой сервер). По снимкам счёта
// видно, какая причина решила исход. Совет — только совет: веса меняет
// человек в aegis.toml, а повтор с новыми весами показывает итог до правки.
//
// Метки берутся из повтора, то есть из правил текущей версии: подделанные
// до v0.8.3 «поисковики» и пропущенные тогда сканеры размечены заново.

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/score"
	"github.com/tsoyce/aegis/internal/store"
)

// weightKeys — причина правил → поле [score.weights]. Причины без поля
// (ssh_slow — сразу порог бана, repeat — от «Рецидива») не советуются.
var weightKeys = map[string]string{
	"ssh_root": "ssh_fail_root", "ssh_fail": "ssh_fail", "ssh_invalid": "ssh_invalid_user",
	"ssh_preauth": "ssh_preauth", "scan": "scanner", "fake_bot": "fake_bot", "rate": "rate",
	"404": "many_404", "xmlrpc": "xmlrpc_post", "wp_login": "wp_login_post",
	"app_login": "app_login_fail", "app_signup_bot": "app_signup_bot", "app_blocked": "app_blocked",
	"dc": "data_center",
}

// shot — самый высокий счёт адреса за повтор и из чего он сложен.
type shot struct {
	sc   float64
	pts  map[string]float64
	bans int
}

// Outcome — чем кончилось для адреса.
type outcome int

const (
	unknown outcome = iota
	good            // свой: бан снимали руками, белый список, ключ SSH, поисковик
	bad             // подтверждён: правило-улика, человек, другой сервер
)

// WeightAdvice — совет по одной причине.
type WeightAdvice struct {
	Key, Field string
	Weight     float64 // сейчас
	Suggest    float64 // совет (= Weight, если менять не нужно)
	// Адресов с этой причиной: подтверждённых, своих, без исхода.
	Bad, Good, Unknown int
	// Сейчас и с советом: банов подтверждённых, своих и без исхода.
	BanBad, BanGood, BanUnknown, NewBad, NewGood, NewUnknown int
	// Raise — подъём выгоден, но своих в истории мало: проверить его на
	// ошибки нельзя, поэтому это только сведение, не совет (v0.9.1, замер 22.12).
	Raise float64
	Text  string
}

// WeightReport — итог советов.
type WeightReport struct {
	Ban      float64
	Bad      int // адресов с подтверждённым исходом
	Good     int
	BanBad   int // сейчас забанено подтверждённых
	BanGood  int // сейчас забанено своих (ошибки)
	Advice   []WeightAdvice
	Computed time.Time
	First    time.Time // самое раннее событие повтора: истории может быть меньше запрошенного
}

// collector собирает снимки во время повтора.
type collector struct {
	shots map[netip.Addr]*shot
	sc    *score.Scorer
}

func newCollector(sc *score.Scorer) *collector {
	return &collector{shots: map[netip.Addr]*shot{}, sc: sc}
}

func (c *collector) observe(st *score.State, sc float64, now time.Time) {
	s := c.shots[st.IP]
	if s == nil {
		s = &shot{}
		c.shots[st.IP] = s
	}
	if c.sc.Level(sc) == score.Ban {
		s.bans++
	}
	if sc <= s.sc {
		return
	}
	s.sc, s.pts = sc, map[string]float64{}
	for _, r := range c.sc.Reasons(st, now) {
		s.pts[r.Key] = r.Points
	}
}

// outcomes — исход по меткам повтора. «Свой» побеждает: снятый руками бан —
// ошибка, даже если правило его раньше назвало сканером. Метка bot_ok,
// противоречащая правилу, не делает адрес своим (v0.8.3).
func outcomes(ls []store.LearnLabel) map[netip.Addr]outcome {
	type acc struct{ good, bad, botOK bool }
	by := map[netip.Addr]*acc{}
	for _, l := range ls {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil {
			continue
		}
		a := by[ip]
		if a == nil {
			a = &acc{}
			by[ip] = a
		}
		switch {
		case l.Bad && (strings.HasPrefix(l.Source, "rule:") || l.Source == "manual" || strings.HasPrefix(l.Source, "peer:")):
			a.bad = true
		case !l.Bad && l.Source == "bot_ok":
			a.botOK = true
		case !l.Bad && (l.Source == "unban" || l.Source == "allow" || l.Source == "own" || l.Source == "ssh_key" || l.Source == "tenure"):
			a.good = true
		}
	}
	out := map[netip.Addr]outcome{}
	for ip, a := range by {
		switch {
		case a.good, a.botOK && !a.bad:
			out[ip] = good
		case a.bad:
			out[ip] = bad
		}
	}
	return out
}

// multipliers — какие веса пробуем: от половины до двойного.
var multipliers = []float64{0.5, 0.75, 1, 1.25, 1.5, 2}

// advise — по снимкам и исходам: для каждой причины множитель, при котором
// банов подтверждённых больше, а своих не больше, чем сейчас (или своих
// меньше при тех же подтверждённых). Счёт после множителя — сумма
// остывших баллов, как в Scorer.Score: оценка, а не точный повтор.
func advise(shots map[netip.Addr]*shot, out map[netip.Addr]outcome, w map[string]float64, ban float64) WeightReport {
	r := WeightReport{Ban: ban}
	banned := func(s *shot, key string, m float64) bool {
		sum := 0.0
		for k, p := range s.pts {
			if k == key {
				p *= m
			}
			sum += p
		}
		return math.Round(math.Min(100, sum)) >= ban
	}
	for ip, s := range shots {
		switch out[ip] {
		case bad:
			r.Bad++
			if banned(s, "", 1) {
				r.BanBad++
			}
		case good:
			r.Good++
			if banned(s, "", 1) {
				r.BanGood++
			}
		}
	}
	keys := make([]string, 0, len(weightKeys))
	for k := range weightKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := WeightAdvice{Key: k, Field: weightKeys[k], Weight: w[k], Suggest: w[k]}
		for ip, s := range shots {
			if _, ok := s.pts[k]; !ok {
				continue
			}
			switch out[ip] {
			case bad:
				a.Bad++
			case good:
				a.Good++
			default:
				a.Unknown++
			}
		}
		if a.Bad+a.Good == 0 {
			continue
		}
		count := func(m float64) (bb, bg, bu int) {
			for ip, s := range shots {
				if banned(s, k, m) { // без причины k множитель ничего не меняет
					switch out[ip] {
					case bad:
						bb++
					case good:
						bg++
					default:
						bu++
					}
				}
			}
			return
		}
		a.BanBad, a.BanGood, a.BanUnknown = count(1)
		// Цель: больше подтверждённых банов, меньше своих; ошибка на своём
		// стоит adviseTrade подтверждённых. Новых ошибок на своих — никогда.
		// Адрес без исхода, которого правка начинает банить, — риск: среди
		// них бывают люди (замер 22.12: у ssh_preauth 276 без исхода). Он
		// стоит одного подтверждённого бана.
		best, bb, bg, bu := 1.0, a.BanBad, a.BanGood, a.BanUnknown
		gain := func(nb, ng, nu int) int { return nb - adviseTrade*ng - max(0, nu-a.BanUnknown) }
		for _, m := range multipliers {
			nb, ng, nu := count(m)
			if ng > a.BanGood {
				continue
			}
			g, cur := gain(nb, ng, nu), gain(bb, bg, bu)
			if g > cur || (g == cur && math.Abs(m-1) < math.Abs(best-1)) {
				best, bb, bg, bu = m, nb, ng, nu
			}
		}
		a.NewBad, a.NewGood, a.NewUnknown = bb, bg, bu
		if best != 1 && (a.BanGood-bg >= adviseMinGain || bb-a.BanBad >= adviseMinGain) {
			// Поднять вес можно советовать, только если в истории хватает своих:
			// иначе «ошибок на своих 0 → 0» ничего не доказывает.
			if best > 1 && r.Good < adviseMinGood {
				a.Raise = math.Round(a.Weight * best)
			} else {
				a.Suggest = math.Round(a.Weight * best)
			}
		}
		a.Text = adviceText(a)
		r.Advice = append(r.Advice, a)
	}
	sort.SliceStable(r.Advice, func(i, j int) bool {
		gi := (r.Advice[i].BanGood - r.Advice[i].NewGood) + (r.Advice[i].NewBad - r.Advice[i].BanBad)
		gj := (r.Advice[j].BanGood - r.Advice[j].NewGood) + (r.Advice[j].NewBad - r.Advice[j].BanBad)
		return gi > gj
	})
	return r
}

const (
	adviseMinGain = 3 // меньше трёх банов разницы — не повод трогать вес
	// adviseTrade — сколько подтверждённых банов можно отдать за одну
	// снятую ошибку на своих: ошибка на своём дороже пропуска сканера.
	adviseTrade = 3
	// adviseMinGood — своих адресов с исходом, чтобы советовать подъём.
	adviseMinGood = 20
)

func adviceText(a WeightAdvice) string {
	switch {
	case a.Raise > 0:
		return fmt.Sprintf("подъём %s с %.0f до %.0f дал бы подтверждённых банов %d → %d (без исхода %d → %d), но своих в истории мало — проверить на ошибки нельзя",
			a.Field, a.Weight, a.Raise, a.BanBad, a.NewBad, a.BanUnknown, a.NewUnknown)
	case a.Suggest < a.Weight:
		return fmt.Sprintf("снизить %s с %.0f до %.0f: ошибок на своих %d → %d, подтверждённых банов %d → %d",
			a.Field, a.Weight, a.Suggest, a.BanGood, a.NewGood, a.BanBad, a.NewBad)
	case a.Suggest > a.Weight:
		return fmt.Sprintf("поднять %s с %.0f до %.0f: подтверждённых банов %d → %d, ошибок на своих %d → %d, без исхода %d → %d",
			a.Field, a.Weight, a.Suggest, a.BanBad, a.NewBad, a.BanGood, a.NewGood, a.BanUnknown, a.NewUnknown)
	}
	return fmt.Sprintf("%s = %.0f — менять не нужно", a.Field, a.Weight)
}

// weightsOf — нынешние веса по причинам.
func weightsOf(w score.Weights) map[string]float64 {
	return map[string]float64{
		"ssh_root": w.SSHFailRoot, "ssh_fail": w.SSHFail, "ssh_invalid": w.SSHInvalidUser, "ssh_preauth": w.SSHPreauth,
		"scan": w.Scanner, "fake_bot": w.FakeBot, "rate": w.Rate, "404": w.Many404, "xmlrpc": w.XMLRPC,
		"wp_login": w.WPLogin, "app_login": w.AppLoginFail, "app_signup_bot": w.AppSignupBot,
		"app_blocked": w.AppBlocked, "dc": w.DataCenter,
	}
}

// Print — отчёт для `aegis learn weights`.
func (r WeightReport) Print(w io.Writer) {
	fmt.Fprintf(w, "Советы по весам правил (порог бана %.0f)\n", r.Ban)
	if !r.First.IsZero() {
		fmt.Fprintf(w, "  история в базе с %s\n", r.First.Format("02.01 15:04"))
	}
	if r.Good < adviseMinGood {
		fmt.Fprintf(w, "  своих адресов с исходом %d (нужно %d): подъём весов не советую — проверить его на ошибки нечем\n", r.Good, adviseMinGood)
	}
	fmt.Fprintf(w, "  адресов с исходом: подтверждённых %d, своих %d\n", r.Bad, r.Good)
	fmt.Fprintf(w, "  сейчас забанено: подтверждённых %d, своих %d\n\n", r.BanBad, r.BanGood)
	changed := 0
	for _, a := range r.Advice {
		mark := " "
		switch {
		case a.Suggest != a.Weight:
			mark, changed = "→", changed+1
		case a.Raise > 0:
			mark = "?"
		}
		fmt.Fprintf(w, "%s %-16s подтв. %d, своих %d, без исхода %d — %s\n", mark, a.Key, a.Bad, a.Good, a.Unknown, a.Text)
	}
	if changed == 0 {
		fmt.Fprintf(w, "\nСоветов нет: ни одна правка не даёт хотя бы %d банов разницы без новых ошибок.\n", adviseMinGain)
	} else {
		fmt.Fprintf(w, "\nОценка по снимкам счёта; перед правкой aegis.toml проверьте повтором с новыми весами.\n")
	}
}
