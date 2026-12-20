package web

// v0.7 «Схемы»: экран «Опыт» — детекторы и их режимы, метрики, осада,
// общий опыт серверов, предложения правил и кампании с решением человека.

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/tsoyce/aegis/internal/learn"
)

// learnStepUp — с такой добавки опыта (совет и бой) /v1/check советует капчу.
const learnStepUp = 20

type detRow struct {
	Name, ModeText, Class, What string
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
	for _, d := range learn.Detectors {
		m := l.Cfg.Mode(d)
		if m == learn.ModeAdvise || m == learn.ModeActive {
			live = true
		}
		dets = append(dets, detRow{Name: detNames[d][0], What: detNames[d][1], ModeText: modeText[m][0], Class: modeText[m][1]})
	}
	data := map[string]any{"Title": "Опыт", "St": st, "Dets": dets, "Live": live, "Frozen": l.Frozen(),
		"Siege": l.SiegeInfo(now), "Top": l.Top(15), "Camps": l.Campaigns(), "Msg": r.URL.Query().Get("m")}
	if st.Enabled {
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
	default:
		err = fmt.Errorf("неизвестное действие")
	}
	if err != nil {
		msg = err.Error()
	}
	http.Redirect(w, r, "/learn?m="+urlq(msg), http.StatusSeeOther)
}
