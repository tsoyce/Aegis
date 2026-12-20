package bridge

// v0.6.2 «Пульт»: управление вторым сервером из основной панели.
//
// Основная панель ставит команду в очередь, второй сервер забирает её в
// ответе на свой снимок, выполняет и сообщает итог в следующем снимке.
// Входящий порт на втором сервере по-прежнему не нужен.
//
// Границы:
//   - набор команд закрытый: режим, бан, снятие бана, белый список.
//     Выполнить произвольную команду или войти по SSH через мост нельзя;
//   - второй сервер сам решает, какие команды принимать
//     ([bridge] control = [...]); пусто — никаких;
//   - каждая команда подписана общим секретом, живёт 15 минут и
//     выполняется не больше одного раза (и после перезапуска);
//   - включить защиту можно, только если адрес того, кто нажал кнопку,
//     есть в белом списке самого второго сервера: иначе владелец может
//     оказаться за дверью.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	cmdDomain = "aegis-cmd-v1"
	// CmdTTL — столько команда ждёт второй сервер и годна к выполнению.
	CmdTTL = 15 * time.Minute
	// keepHistory — столько последних команд помнит журнал.
	keepHistory = 50
	// maxPending — больше команд в очереди одного сервера не ставится.
	maxPending = 20
)

// Kinds — команды, которые вообще бывают.
var Kinds = map[string]string{
	"mode":  "режим защиты",
	"ban":   "бан",
	"unban": "снять бан",
	"allow": "в белый список",
}

// Command — одна команда второму серверу.
type Command struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Arg    string    `json:"arg"`           // адрес, сеть или режим
	TTL    string    `json:"ttl,omitempty"` // срок бана, пусто — по лестнице
	From   string    `json:"from"`          // адрес того, кто нажал кнопку
	By     string    `json:"by"`            // кто нажал (вход панели)
	Issued time.Time `json:"issued"`
	Sig    string    `json:"sig"`
}

func (c Command) payload(peer string) string {
	return fmt.Sprintf("%s\n%s\n%s\n%d\n%s\n%s\n%s\n%s\n%s", cmdDomain, peer, c.ID, c.Issued.Unix(), c.Kind, c.Arg, c.TTL, c.From, c.By)
}

// SignCommand — подпись команды для сервера peer.
func SignCommand(secret, peer string, c Command) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(c.payload(peer)))
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Ack — итог команды, едет обратно в снимке.
type Ack struct {
	ID  string    `json:"id"`
	OK  bool      `json:"ok"`
	Msg string    `json:"msg"`
	At  time.Time `json:"at"`
}

// CmdState — строка журнала команд на основной панели.
type CmdState struct {
	Command
	Status string    `json:"status"` // wait | ok | fail | expired
	Msg    string    `json:"msg"`
	Done   time.Time `json:"done"`
}

func (c CmdState) StatusText() string {
	switch c.Status {
	case "ok":
		return "выполнено"
	case "fail":
		return "ошибка"
	case "expired":
		return "просрочено"
	}
	return "отправлено, ждёт сервер"
}

func (c CmdState) KindText() string { return Kinds[c.Kind] }

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------- основная панель ----------

func (r *Receiver) peer(name string) *Peer {
	for i := range r.Peers {
		if r.Peers[i].Name == name {
			return &r.Peers[i]
		}
	}
	return nil
}

func (r *Receiver) cmdPath(name string) string { return filepath.Join(r.Dir, name+".cmds.json") }

// loadCmds — под r.mu.
func (r *Receiver) loadCmds(name string) []CmdState {
	if l, ok := r.cmds[name]; ok {
		return l
	}
	var l []CmdState
	if r.Dir != "" {
		if b, err := os.ReadFile(r.cmdPath(name)); err == nil {
			json.Unmarshal(b, &l)
		}
	}
	r.cmds[name] = l
	return l
}

// saveCmds — под r.mu.
func (r *Receiver) saveCmds(name string, l []CmdState) {
	if len(l) > keepHistory {
		l = l[len(l)-keepHistory:]
	}
	r.cmds[name] = l
	if r.Dir == "" {
		return
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return
	}
	b, _ := json.Marshal(l)
	tmp := r.cmdPath(name) + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, r.cmdPath(name))
	}
}

var (
	ErrNoControl = errors.New("этот сервер не принимает такую команду: [bridge] control на нём")
	ErrQueue     = errors.New("в очереди уже много команд: подождите, пока сервер их заберёт")
)

// Enqueue ставит команду в очередь сервера. Проверка, что сервер такую
// команду принимает, — по его последнему снимку.
func (r *Receiver) Enqueue(name, kind, arg, ttl, from, by string) (CmdState, error) {
	p := r.peer(name)
	if p == nil {
		return CmdState{}, ErrUnknown
	}
	if _, ok := Kinds[kind]; !ok {
		return CmdState{}, fmt.Errorf("неизвестная команда %q", kind)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.seen[name]
	if !ok || !contains(s.Snap.Control, kind) {
		return CmdState{}, ErrNoControl
	}
	l := r.loadCmds(name)
	r.expire(l)
	wait := 0
	for _, c := range l {
		if c.Status == "wait" {
			wait++
		}
	}
	if wait >= maxPending {
		return CmdState{}, ErrQueue
	}
	c := Command{ID: newID(), Kind: kind, Arg: arg, TTL: ttl, From: from, By: by, Issued: r.Now().UTC().Truncate(time.Second)}
	c.Sig = SignCommand(p.Secret, name, c)
	st := CmdState{Command: c, Status: "wait"}
	r.saveCmds(name, append(l, st))
	return st, nil
}

// expire помечает просроченные — под r.mu.
func (r *Receiver) expire(l []CmdState) {
	now := r.Now()
	for i := range l {
		if l[i].Status == "wait" && now.Sub(l[i].Issued) > CmdTTL {
			l[i].Status, l[i].Msg, l[i].Done = "expired", "сервер не забрал команду за 15 минут", now
		}
	}
}

// Pending — команды, которые надо отдать серверу в ответ на снимок.
func (r *Receiver) Pending(name string) []Command {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.loadCmds(name)
	r.expire(l)
	var out []Command
	for _, c := range l {
		if c.Status == "wait" {
			out = append(out, c.Command)
		}
	}
	return out
}

// acks — итоги из снимка — под r.mu.
func (r *Receiver) acks(name string, acks []Ack) {
	if len(acks) == 0 {
		return
	}
	l := r.loadCmds(name)
	changed := false
	for _, a := range acks {
		for i := range l {
			if l[i].ID == a.ID && l[i].Status == "wait" {
				l[i].Status, l[i].Done = "fail", a.At
				if a.OK {
					l[i].Status = "ok"
				}
				l[i].Msg = cut(a.Msg, 200)
				changed = true
			}
		}
	}
	if changed {
		r.saveCmds(name, l)
	}
}

// History — журнал команд сервера, новые сверху.
func (r *Receiver) History(name string) []CmdState {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.loadCmds(name)
	r.expire(l)
	out := make([]CmdState, len(l))
	for i := range l {
		out[len(l)-1-i] = l[i]
	}
	return out
}

// ---------- подписи серверов ----------

func (r *Receiver) labelPath() string { return filepath.Join(r.Dir, "labels.json") }

// Labels — названия серверов, данные в основной панели (имя в конфиге не меняется).
func (r *Receiver) Labels() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]string{}
	for k, v := range r.labels {
		out[k] = v
	}
	return out
}

func (r *Receiver) SetLabel(name, label string) error {
	label = cut(label, 40)
	r.mu.Lock()
	defer r.mu.Unlock()
	if label == "" {
		delete(r.labels, name)
	} else {
		r.labels[name] = label
	}
	if r.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(r.labels)
	tmp := r.labelPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.labelPath())
}

func (r *Receiver) loadLabels() {
	r.labels = map[string]string{}
	if r.Dir == "" {
		return
	}
	if b, err := os.ReadFile(r.labelPath()); err == nil {
		json.Unmarshal(b, &r.labels)
	}
}

// ---------- второй сервер ----------

// Executor — то, что второй сервер умеет сделать по команде.
type Executor func(c Command) (msg string, err error)

// doneLog — какие команды уже выполнены: повтор не выполняется даже после
// перезапуска агента.
type doneLog struct {
	path string
	mu   sync.Mutex
	ids  map[string]time.Time
	acks []Ack
}

func (d *doneLog) load() {
	d.ids = map[string]time.Time{}
	if d.path == "" {
		return
	}
	if b, err := os.ReadFile(d.path); err == nil {
		json.Unmarshal(b, &d.ids)
	}
}

func (d *doneLog) save() {
	if d.path == "" {
		return
	}
	cut := time.Now().Add(-2 * CmdTTL)
	for id, t := range d.ids {
		if t.Before(cut) {
			delete(d.ids, id)
		}
	}
	b, _ := json.Marshal(d.ids)
	tmp := d.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, d.path)
	}
}

// handle проверяет и выполняет команды из ответа основной панели.
// Возвращает, выполнено ли что-нибудь (тогда стоит сразу отправить итог).
func (s *Sender) handle(cmds []Command) bool {
	if len(cmds) == 0 {
		return false
	}
	s.done.mu.Lock()
	if s.done.ids == nil {
		s.done.path = s.DonePath
		s.done.load()
	}
	s.done.mu.Unlock()
	ran := false
	for _, c := range cmds {
		ack := Ack{ID: c.ID, At: time.Now().UTC()}
		want := SignCommand(s.Secret, s.Name, c)
		s.done.mu.Lock()
		_, seen := s.done.ids[c.ID]
		s.done.mu.Unlock()
		switch {
		case c.ID == "" || subtle.ConstantTimeCompare([]byte(want), []byte(c.Sig)) != 1:
			log.Printf("мост: команда %q отклонена: подпись", c.ID)
			continue // без ответа: это не наша основная панель
		case seen:
			continue
		case time.Since(c.Issued) > CmdTTL || time.Until(c.Issued) > Skew:
			ack.Msg = "команда просрочена или часы разошлись"
		case !s.Control[c.Kind]:
			ack.Msg = "этот сервер не принимает команду «" + Kinds[c.Kind] + "»: [bridge] control"
		case s.Exec == nil:
			ack.Msg = "управление не подключено"
		default:
			msg, err := s.Exec(c)
			ack.OK, ack.Msg = err == nil, msg
			if err != nil {
				ack.Msg = err.Error()
			}
			log.Printf("мост: команда %s %s от %s (%s): %s", c.Kind, c.Arg, c.By, c.From, ack.Msg)
		}
		s.done.mu.Lock()
		s.done.ids[c.ID] = c.Issued
		s.done.acks = append(s.done.acks, ack)
		s.done.save()
		s.done.mu.Unlock()
		ran = true
	}
	return ran
}

// takeAcks — итоги для следующего снимка. Не дошли — уйдут в следующем.
func (s *Sender) takeAcks() []Ack {
	s.done.mu.Lock()
	defer s.done.mu.Unlock()
	out := append([]Ack(nil), s.done.acks...)
	return out
}

func (s *Sender) ackSent(n int) {
	s.done.mu.Lock()
	defer s.done.mu.Unlock()
	if n > len(s.done.acks) {
		n = len(s.done.acks)
	}
	s.done.acks = s.done.acks[n:]
}

// ControlKinds — принимаемые команды списком (для снимка).
func (s *Sender) ControlKinds() []string {
	var out []string
	for k, ok := range s.Control {
		if ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func cut(v string, n int) string {
	if r := []rune(v); len(r) > n {
		return string(r[:n]) + "…"
	}
	return v
}
