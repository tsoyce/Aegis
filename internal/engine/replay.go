package engine

// v0.5: повтор на истории — `aegis learn replay`. Прогоняет сырые события из
// базы через правила и слой «Опыт» в памяти (ничего не пишет, фаервол не
// трогает), засыпая каждую ночь в sleep_at, и считает метрики качества.
// Даёт первую оценку детекторов ещё до того, как их включили.

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/store"
)

// ReplayResult — итог повтора.
type ReplayResult struct {
	From, To time.Time
	Events   int
	IPs      int
	Nights   int
	Last     learn.SleepStats
	Metrics  learn.Metrics
	Top      []learn.TopFeature
	Bad      int
	Good     int
	// v0.7
	Campaigns []learn.Campaign
	Sieges    int
	Proposals []Proposal
	// WithProposals — тот же повтор, как если бы все предложения приняли.
	WithProposals *learn.Metrics
	// v0.9.1: советы по весам правил и замер последовательностей путей.
	Weights WeightReport
	Seq     SeqReport
}

// Replay прогоняет события с since по now. v0.7: с правилами сканеров из
// конфига и принятыми в панели; whatIf — ещё раз, будто приняты и все
// предложения опыта: так видно, сколько точности они дадут, до щелчка.
func Replay(cfg config.Config, st *store.Store, since, now time.Time, whatIf bool) (ReplayResult, error) {
	if rs, err := st.RulePaths(); err == nil {
		for _, r := range rs {
			if r.State == "accept" {
				cfg.Web.Scanner = append(append([]string{}, cfg.Web.Scanner...), r.Path)
			}
		}
	}
	r, err := replay(cfg, st, since, now)
	if err != nil || !whatIf || len(r.Proposals) == 0 {
		return r, err
	}
	c2 := cfg
	c2.Web.Scanner = append([]string{}, cfg.Web.Scanner...)
	for _, p := range r.Proposals {
		c2.Web.Scanner = append(c2.Web.Scanner, p.Rule)
	}
	r2, err := replay(c2, st, since, now)
	if err != nil {
		return r, err
	}
	r.WithProposals = &r2.Metrics
	return r, nil
}

func replay(cfg config.Config, st *store.Store, since, now time.Time) (ReplayResult, error) {
	c := cfg
	c.Learn.Enabled = true
	c.Telegram.Token = ""
	c.Webhook = nil
	c.Mode = "observe"
	e, err := New(c, nil, nil)
	if err != nil {
		return ReplayResult{}, err
	}
	if extra, err := st.Allows(); err == nil {
		for _, a := range extra {
			e.Allow.Add(a[0], a[1], allow.Panel)
		}
	}
	e.Learn.Keep = true
	r := ReplayResult{From: since, To: now}
	col := newCollector(e.Scorer)
	e.onScore = col.observe
	seq := newSeqProbe()
	var first time.Time
	e.Learn.OnSiege = func(bool, int, float64, bool) { r.Sieges++ }
	// Ручные снятия банов — метки «ошибка», расставим по времени.
	type lift struct {
		at time.Time
		ip netip.Addr
	}
	var lifts []lift
	if bs, err := st.Bans(now, false, 1_000_000); err == nil {
		for _, b := range bs {
			if a, err := netip.ParseAddr(b.IP); err == nil && !b.Lifted.IsZero() && !b.Lifted.Before(since) {
				lifts = append(lifts, lift{b.Lifted, a})
			}
		}
	}
	sort.Slice(lifts, func(i, j int) bool { return lifts[i].at.Before(lifts[j].at) })

	var cur time.Time
	e.Now = func() time.Time { return cur }
	ips := map[string]bool{}
	lastHour := time.Time{}
	err = st.EachEvent(since, func(row store.Row) error {
		cur = row.TS
		if first.IsZero() {
			first = row.TS
		}
		if row.TS.After(now) {
			return nil
		}
		for len(lifts) > 0 && !lifts[0].at.After(cur) {
			e.Learn.Label(lifts[0].ip, false, 1, "unban", lifts[0].at)
			lifts = lifts[1:]
		}
		if e.Learn.Due(cur) {
			r.Last = e.Learn.Sleep(cur)
			r.Nights++
		}
		ip, err := netip.ParseAddr(row.IP)
		if err != nil {
			return nil
		}
		r.Events++
		ips[row.IP] = true
		if event.Source(row.Source) == event.SourceWeb {
			seq.see(ip, row.Path, row.TS)
		}
		e.Handle(event.Event{Time: row.TS, Source: event.Source(row.Source), Kind: event.Kind(row.Kind), IP: ip,
			User: row.User, Site: row.Site, Verb: row.Verb, Path: row.Path, Status: row.Status, UA: row.UA})
		if len(e.rows) >= 1000 {
			e.flush()
		}
		if h := cur.Truncate(time.Hour); !h.Equal(lastHour) {
			lastHour = h
			e.mu.Lock()
			e.Scorer.Prune(cur, false)
			e.mu.Unlock()
			e.dirty = map[netip.Addr]int{}
		}
		return nil
	})
	if err != nil {
		return r, err
	}
	r.IPs = len(ips)
	r.Metrics = learn.Compute(e.Learn.KeptS, e.Learn.KeptL, since, now)
	r.Top = e.Learn.Top(15)
	r.Campaigns = e.Learn.Campaigns()
	r.Proposals = e.Proposals()
	out := outcomes(e.Learn.KeptL)
	r.Weights = advise(col.shots, out, weightsOf(cfg.Score.Weights), cfg.Score.Thresholds.Ban)
	r.Weights.Computed = now
	r.Weights.First = first
	r.Seq = seq.measure(out)
	seen := map[string]bool{}
	for _, l := range e.Learn.KeptL {
		if seen[l.IP] {
			continue
		}
		seen[l.IP] = true
		if l.Bad {
			r.Bad++
		} else {
			r.Good++
		}
	}
	return r, nil
}

// Print — отчёт повтора по-человечески.
func (r ReplayResult) Print(w io.Writer) {
	pct := func(x float64) string { return fmt.Sprintf("%.0f%%", x*100) }
	m := r.Metrics
	from := r.From
	if f := r.Weights.First; !f.IsZero() && f.After(from) {
		from = f // v0.9.1: истории меньше запрошенного — показываем, сколько есть
	}
	fmt.Fprintf(w, "Повтор на истории: %s — %s\n", from.Format("02.01 15:04"), r.To.Format("02.01 15:04"))
	fmt.Fprintf(w, "  событий %d, адресов %d, ночей %d\n", r.Events, r.IPs, r.Nights)
	fmt.Fprintf(w, "  модель %d: признаков %d, действуют %d\n", r.Last.Model, r.Last.Features, r.Last.Active)
	fmt.Fprintf(w, "  метки: плохих адресов %d, хороших %d (стаж в повторе не считается)\n\n", r.Bad, r.Good)
	fmt.Fprintf(w, "Опыт поднял бы (≥ +%d): %d адресов\n", learn.RaiseAt, m.Raised)
	fmt.Fprintf(w, "  подтверждены правилами, сайтом или человеком: %d (%s)\n", m.Confirmed, pct(m.Precision))
	fmt.Fprintf(w, "  узнаны раньше правил: %d; опережение, медиана запросов: %d\n", m.Early, m.LeadMedian)
	fmt.Fprintf(w, "  ложные: на своих %d, на стаже %d\n", m.FalseSafe, m.FalseTenure)
	fmt.Fprintf(w, "Забанено правилами: %d; опыт поднял раньше бана: %d (%s)\n", m.Banned, m.Covered, pct(m.Coverage))
	if len(r.Top) > 0 {
		fmt.Fprintf(w, "\nСильнейшие признаки:\n")
		for _, t := range r.Top {
			fmt.Fprintf(w, "  +%-4.0f %s\n", t.P, t.Text)
		}
	}
	fmt.Fprintf(w, "\nКампании: %d, осад: %d\n", len(r.Campaigns), r.Sieges)
	for i, c := range r.Campaigns {
		if i == 8 {
			break
		}
		kind := fmt.Sprintf("+%.0f", c.P)
		if c.Blind {
			kind = "без меток"
		}
		fmt.Fprintf(w, "  К-%d %s: %.0f адресов, %d сетей, плохих %.0f, 4xx %.0f%%, путей %d\n", c.ID, kind, c.Size, c.Nets, c.Bad, c.Miss*100, len(c.Paths))
	}
	if len(r.Proposals) > 0 {
		fmt.Fprintf(w, "\nПредложения правил: %d\n", len(r.Proposals))
		for _, p := range r.Proposals {
			fmt.Fprintf(w, "  %-32s %s\n", p.Rule, p.Text)
		}
	}
	if m2 := r.WithProposals; m2 != nil {
		fmt.Fprintf(w, "Если принять все: подтверждённость %s (сейчас %s), ложные на своих %d\n", pct(m2.Precision), pct(m.Precision), m2.FalseSafe)
	}
	fmt.Fprintln(w)
	r.Weights.Print(w)
	fmt.Fprintln(w)
	r.Seq.Print(w)
	fmt.Fprintf(w, "\nПороги для «совета»: подтверждённость ≥95%%, ложных на своих 0, на стаже ≤0,5%%.\n")
}
