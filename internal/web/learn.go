package web

// v0.7 «Схемы»: экран «Опыт» — детекторы и их режимы, метрики, осада,
// общий опыт серверов, предложения правил и кампании с решением человека.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/learn"
)

// learnStepUp — с такой добавки опыта (совет и бой) /v1/check советует капчу.
const learnStepUp = 20

type detRow struct {
	Det, Mode, Name, ModeText, Class, What string
	Over                                   bool // v0.8: режим выбран в панели
	Opts                                   []modeOpt
}

// modeOpt — пункт выбора режима; Off — страж качества его не пускает.
type modeOpt struct {
	V, T string
	Off  bool
}

var detNames = map[string][2]string{
	learn.DetPaths:    {"Пути", "какие адреса страниц запрашивают атакующие"},
	learn.DetNets:     {"Сети", "/24, /48 и ASN; общие сети (CDN, облака-прокси) по ASN не оцениваются"},
	learn.DetClient:   {"Клиент", "программа посетителя и её версия"},
	learn.DetRecidive: {"Рецидив", "прошлые баны адреса и сведения с других серверов"},
	learn.DetCampaign: {"Кампании", "много адресов запрашивают одни и те же страницы"},
	learn.DetSiege:    {"Волна атак", "атак за час заметно больше обычного: вес «сеть хостинга» ×2"},
}

var modeText = map[string][2]string{
	learn.ModeOff: {"выключен", "c-h"}, learn.ModeShadow: {"наблюдает", "c-w"},
	learn.ModeAdvise: {"вполсилы", "c-ai"}, learn.ModeActive: {"в полную силу", "c-ban"},
}

func (s *Server) learnPage(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	l := s.E.Learn
	st := l.Status(now)
	var dets []detRow
	live := false
	frozen := l.Frozen()
	for _, d := range learn.Detectors {
		m := l.Mode(d)
		if d != learn.DetSiege && (m == learn.ModeAdvise || m == learn.ModeActive) {
			live = true // волна атак баллов не добавляет: баннер «влияет на счёт» не про неё
		}
		row := detRow{Det: d, Mode: m, Name: detNames[d][0], What: detNames[d][1], ModeText: modeText[m][0], Class: modeText[m][1], Over: l.Overridden(d)}
		for _, o := range []string{learn.ModeOff, learn.ModeShadow, learn.ModeAdvise, learn.ModeActive} {
			if d == learn.DetSiege && o == learn.ModeAdvise {
				continue
			}
			live := o == learn.ModeAdvise || o == learn.ModeActive
			row.Opts = append(row.Opts, modeOpt{V: o, T: modeText[o][0], Off: live && d != learn.DetSiege && frozen != "" && o != m})
		}
		dets = append(dets, row)
	}
	data := map[string]any{"Title": "Опыт", "St": st, "Dets": dets, "Live": live, "Frozen": frozen,
		"Siege": l.SiegeInfo(now), "Top": l.Top(15), "Camps": l.Campaigns(), "Msg": r.URL.Query().Get("m")}
	data["Hold"], data["HoldAt"] = l.HoldInfo()
	if st.Enabled {
		data["Versions"], _ = l.Versions()
		data["Props"] = s.E.Proposals()
		data["Rules"] = s.E.RulePaths()
	}
	var intel []map[string]string
	if s.Relay != nil {
		got := s.Relay.Got()
		for _, p := range s.E.Cfg.Bridge.Peers {
			intel = append(intel, map[string]string{"K": p.Name, "V": fmt.Sprintf("прислал сведений с запуска агента: %d", got[p.Name])})
		}
		intel = append(intel, map[string]string{"K": s.E.Cfg.BridgeName(), "V": fmt.Sprintf("этот сервер передал своих сведений: %d", got[s.E.Cfg.BridgeName()])})
	}
	if s.Sender != nil && s.Sender.OnIntel != nil {
		intel = append(intel, map[string]string{"K": "от основной панели", "V": fmt.Sprintf("принято сведений других серверов с запуска: %d", s.Sender.IntelIn())})
	}
	data["Intel"] = intel
	s.render(w, r, "learn", data)
}

func (s *Server) learnAction(w http.ResponseWriter, r *http.Request) {
	who := s.session(r).Sub
	do := r.FormValue("do")
	var msg string
	var err error
	switch do {
	case "accept", "reject", "forget":
		rule := r.FormValue("rule")
		state := map[string]string{"accept": "accept", "reject": "reject", "forget": ""}[do]
		if err = s.E.DecideRule(rule, state, who); err == nil {
			msg = map[string]string{"accept": "В правилах: ", "reject": "Отклонено: ", "forget": "Решение снято: "}[do] + rule
			s.E.Audit(who, "rule_"+do, rule, "предложение опыта")
		}
	case "camp_bad", "camp_good", "camp_clear":
		id, _ := strconv.Atoi(r.FormValue("camp"))
		v := map[string]string{"camp_bad": "bad", "camp_good": "good", "camp_clear": ""}[do]
		if !s.E.Learn.SetVerdict(id, v) {
			err = fmt.Errorf("кампании К-%d нет в действующей модели", id)
		} else {
			msg = fmt.Sprintf("К-%d: %s", id, map[string]string{"bad": "сканеры", "good": "свои", "": "решение снято"}[v])
			s.E.Audit(who, do, "К-"+strconv.Itoa(id), "")
		}
	case "camp_ban":
		// v0.8: «это сканеры» → бан сетей кампании по лестнице.
		id, _ := strconv.Atoi(r.FormValue("camp"))
		var res engine.CampaignBan
		if res, err = s.E.BanCampaign(id, who); err == nil {
			msg = fmt.Sprintf("К-%d: в бане сетей %d", id, len(res.Banned))
			if len(res.Skipped) > 0 {
				sk := res.Skipped
				if len(sk) > 3 {
					sk = append(sk[:3:3], "…")
				}
				msg += fmt.Sprintf(", пропущено %d (%s)", len(res.Skipped), strings.Join(sk, "; "))
			}
			s.E.Audit(who, "camp_ban", "К-"+strconv.Itoa(id), strings.Join(res.Banned, " "))
		}
	case "mode":
		// v0.8: режим детектора из панели; совет и бой — под стражем качества.
		var ch learn.ModeChange
		if ch, err = s.E.Learn.SetMode(r.FormValue("det"), r.FormValue("mode")); err == nil {
			msg = fmt.Sprintf("%s: %s", detNames[ch.Det][0], modeText[ch.To][0])
			s.E.Audit(who, "learn_mode", ch.Det, ch.From+" → "+ch.To)
		}
	case "rollback":
		// v0.8: откат к хранимому снимку, он же закрепляется.
		v, _ := strconv.Atoi(r.FormValue("version"))
		var nv int
		if nv, err = s.E.Learn.Rollback(v, who, time.Now()); err == nil {
			msg = fmt.Sprintf("Действует снимок %d (копия %d), закреплён", nv, v)
			s.E.Audit(who, "learn_rollback", strconv.Itoa(v), fmt.Sprintf("новая версия %d", nv))
		}
	case "hold", "release":
		why := ""
		if do == "hold" {
			why = "закреплён вручную (" + who + ")"
		}
		if err = s.E.Learn.SetHold(why, time.Now()); err == nil {
			msg = map[string]string{"hold": "Снимок закреплён: ночи копят счёт, баллы не меняются", "release": "Закрепление снято: со следующей ночи баллы снова обновляются"}[do]
			s.E.Audit(who, "learn_"+do, "", "")
		}
	default:
		err = fmt.Errorf("неизвестное действие")
	}
	if err != nil {
		msg = err.Error()
	}
	http.Redirect(w, r, "/learn?m="+urlq(msg), http.StatusSeeOther)
}

// hold — закрепление снимка для /api/learn ("" — нет).
func hold(l *learn.Learner) string {
	h, _ := l.HoldInfo()
	return h
}
