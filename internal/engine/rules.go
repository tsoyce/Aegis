package engine

// v0.7: предложения правил. Опыт находит пути, которые ищут почти одни
// плохие гости, а в правилах сканеров их нет (замер 20.12: /.bzr, /.hg,
// /_darcs, /.git-credentials — 30 из 32 гостей плохие, правила молчат).
// Человек принимает предложение одним щелчком — путь становится правилом;
// отклонённое больше не предлагается. Решение — рука человека, поэтому
// метки, которые потом даст это правило, независимы от опыта.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/store"
)

const (
	proposeMinPts = 8  // баллы пути в снимке опыта
	proposeMinBad = 10 // различных плохих адресов
)

// Proposal — предложение правила.
type Proposal struct {
	Rule  string   // шаблон для правил: «/.hg/» (точечный каталог) или «=/путь»
	Paths []string // пути опыта, которые он накроет
	Bad   float64
	Seen  float64
	Pts   float64
	Text  string
}

// ruleFor — шаблон правила для пути опыта: у точечного каталога — сам
// каталог (/.hg/hgrc → /.hg/), иначе точный путь. Шаблоны с {n} и {h} и
// слишком короткие пути не предлагаются.
func ruleFor(path string) string {
	if strings.ContainsAny(path, "{}") || len(path) < 4 || !strings.HasPrefix(path, "/") {
		return ""
	}
	if strings.HasPrefix(path, "/.") || strings.HasPrefix(path, "/_") {
		if i := strings.Index(path[1:], "/"); i > 0 {
			return path[:i+2]
		}
		if strings.HasPrefix(path, "/.") {
			return path // точечный файл: Contains и так требует точку
		}
	}
	return "=" + path
}

// Proposals — что опыт предлагает добавить в правила сейчас.
func (e *Engine) Proposals() []Proposal {
	decided := map[string]bool{}
	if e.Store != nil {
		rs, _ := e.Store.RulePaths()
		for _, r := range rs {
			decided[r.Path] = true
		}
	}
	by := map[string]*Proposal{}
	for _, f := range e.Learn.Top(100000) {
		if f.Det != learn.DetPaths || f.P < proposeMinPts || f.Bad < proposeMinBad || f.Good >= 1 {
			continue
		}
		path := strings.TrimPrefix(f.Key, "p:")
		e.mu.Lock()
		covered := e.Scorer.Covers(path)
		e.mu.Unlock()
		rule := ruleFor(path)
		if covered || rule == "" || decided[rule] {
			continue
		}
		p := by[rule]
		if p == nil {
			p = &Proposal{Rule: rule}
			by[rule] = p
		}
		p.Paths = append(p.Paths, path)
		p.Bad += f.Bad
		p.Seen += f.Seen
		if f.P > p.Pts {
			p.Pts = f.P
		}
	}
	out := make([]Proposal, 0, len(by))
	for _, p := range by {
		sort.Strings(p.Paths)
		p.Text = fmt.Sprintf("%.0f из %.0f гостей были плохими", p.Bad, p.Seen)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bad != out[j].Bad {
			return out[i].Bad > out[j].Bad
		}
		return out[i].Rule < out[j].Rule
	})
	return out
}

// DecideRule — принять (accept) или отклонить (reject) шаблон; "" — забыть
// решение (принятый шаблон уходит из правил).
func (e *Engine) DecideRule(rule, state, who string) error {
	rule = strings.TrimSpace(rule)
	if state != "" && state != "accept" && state != "reject" {
		return fmt.Errorf("решение %q: accept, reject или пусто", state)
	}
	if !strings.HasPrefix(strings.TrimPrefix(rule, "="), "/") || len(rule) > 200 || strings.ContainsAny(rule, " \t\n{}") {
		return fmt.Errorf("шаблон %q: нужен путь от /", rule)
	}
	if err := e.Store.SetRulePath(store.RulePath{Path: rule, State: state, At: e.Now(), Who: who}); err != nil {
		return err
	}
	e.applyRulePaths()
	return nil
}

// RulePaths — решения о предложениях (для экрана «Опыт»).
func (e *Engine) RulePaths() []store.RulePath {
	rs, _ := e.Store.RulePaths()
	return rs
}

// applyRulePaths — правила сканеров = конфиг + принятые шаблоны.
func (e *Engine) applyRulePaths() {
	list := append([]string{}, e.Cfg.Web.Scanner...)
	if rs, err := e.Store.RulePaths(); err == nil {
		for _, r := range rs {
			if r.State == "accept" {
				list = append(list, r.Path)
			}
		}
	}
	e.mu.Lock()
	e.Scorer.Scanner = list
	e.mu.Unlock()
}
