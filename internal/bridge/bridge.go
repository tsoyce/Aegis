// Package bridge — v0.6.1 «Мост»: несколько серверов в одной панели.
//
// Агент на втором сервере раз в минуту отправляет снимок своего состояния
// (счётчики, баны, здоровье датчиков, fail2ban) на основную панель:
//
//	POST https://основная-панель/v1/bridge
//	X-Aegis-Peer: имя
//	X-Aegis-Time: unix-секунды
//	X-Aegis-Signature: sha256=<hex>  — HMAC-SHA256(secret, "aegis-bridge-v1\n"+имя+"\n"+время+"\n"+тело)
//
// Мост только показывает: основная панель не может ничего приказать второму
// серверу, а второй — основному. Взлом одной стороны не даёт банить на
// другой. Соединение исходящее, второму серверу не нужен открытый порт.
// Снимок — данные чужой машины: панель их только экранирует и показывает.
package bridge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	domain = "aegis-bridge-v1"
	// MaxBody — снимок больше не принимается.
	MaxBody = 64 << 10
	// Skew — насколько часы сторон могут расходиться.
	Skew = 5 * time.Minute
	// MinGap — чаще снимки одного сервера не принимаются.
	MinGap = 10 * time.Second
	// Stale — без снимков дольше этого сервер считается без связи.
	Stale = 5 * time.Minute
	// MinSecret — короче общий секрет не принимается конфигом.
	MinSecret = 32
)

// NameRe — допустимое имя сервера: оно же имя файла снимка.
var NameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Snapshot — что сервер рассказывает о себе. Все поля — только счётчики и
// уже видимое в его собственной панели; паролей, токенов и логов нет.
type Snapshot struct {
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Version   string    `json:"version"`
	At        time.Time `json:"at"`
	Started   time.Time `json:"started"`
	Mode      string    `json:"mode"` // observe | enforce | paused
	Enforcing bool      `json:"enforcing"`

	Load1     float64 `json:"load1"`
	MemTotal  uint64  `json:"mem_total"`
	MemAvail  uint64  `json:"mem_avail"`
	DiskFree  uint64  `json:"disk_free"`
	DiskTotal uint64  `json:"disk_total"`

	SSHFail24h    int   `json:"ssh_fail_24h"`
	SSHFailIPs24h int   `json:"ssh_fail_ips_24h"`
	SSHInvalid24h int   `json:"ssh_invalid_24h"`
	SSHHourly     []int `json:"ssh_hourly"` // 24 часа, последний — текущий
	Web24h        int   `json:"web_24h"`
	Tracked       int   `json:"tracked"`
	ActiveBans    int   `json:"active_bans"`
	AppliedBans   int   `json:"applied_bans"`

	Sensors  []Sensor  `json:"sensors"`
	Bans     []Ban     `json:"bans"`   // последние, не больше 10
	Logins   []Login   `json:"logins"` // последние входы по SSH, не больше 10
	Fail2ban *Fail2ban `json:"fail2ban,omitempty"`

	// v0.6.2 «Пульт»: какие команды сервер принимает и итоги выполненных.
	Control []string `json:"control,omitempty"`
	Acks    []Ack    `json:"acks,omitempty"`

	// v0.8.2: общие настройки — принимает ли их сервер, какая версия
	// применена и ошибка последней попытки.
	Follow          bool   `json:"follow,omitempty"`
	SettingsVersion string `json:"settings_version,omitempty"`
	SettingsErr     string `json:"settings_err,omitempty"`

	// v0.7 «Общий опыт»: свежие улики этого сервера (intel.go).
	Intel []Intel `json:"intel,omitempty"`
}

type Sensor struct {
	Name     string    `json:"name"`
	Last     time.Time `json:"last"`
	Restarts int64     `json:"restarts"`
	Err      string    `json:"err,omitempty"`
	Bad      bool      `json:"bad"`
}

type Ban struct {
	IP      string    `json:"ip"`
	At      time.Time `json:"at"`
	Until   time.Time `json:"until"`
	Score   int       `json:"score"`
	Reason  string    `json:"reason"`
	Applied bool      `json:"applied"`
}

type Login struct {
	At   time.Time `json:"at"`
	User string    `json:"user"`
	IP   string    `json:"ip"`
	Own  bool      `json:"own"` // адрес из белого списка того сервера
}

type Fail2ban struct {
	Running bool   `json:"running"`
	Err     string `json:"err,omitempty"`
	Jails   []Jail `json:"jails"`
}

type Jail struct {
	Name        string `json:"name"`
	Failed      int    `json:"failed"`
	Banned      int    `json:"banned"`
	TotalBanned int    `json:"total_banned"`
}

// trim — снимок с чужой машины не раздувает память и экран.
func (s *Snapshot) trim() {
	cut := func(v string, n int) string {
		if r := []rune(v); len(r) > n {
			return string(r[:n]) + "…"
		}
		return v
	}
	s.Host, s.Version, s.Mode = cut(s.Host, 80), cut(s.Version, 40), cut(s.Mode, 20)
	if len(s.SSHHourly) > 24 {
		s.SSHHourly = s.SSHHourly[len(s.SSHHourly)-24:]
	}
	if len(s.Sensors) > 8 {
		s.Sensors = s.Sensors[:8]
	}
	for i := range s.Sensors {
		s.Sensors[i].Name, s.Sensors[i].Err = cut(s.Sensors[i].Name, 40), cut(s.Sensors[i].Err, 200)
	}
	if len(s.Bans) > 10 {
		s.Bans = s.Bans[:10]
	}
	for i := range s.Bans {
		s.Bans[i].IP, s.Bans[i].Reason = cut(s.Bans[i].IP, 50), cut(s.Bans[i].Reason, 200)
	}
	if len(s.Logins) > 10 {
		s.Logins = s.Logins[:10]
	}
	for i := range s.Logins {
		l := &s.Logins[i]
		l.User, l.IP = cut(l.User, 40), cut(l.IP, 50)
	}
	if len(s.Control) > 8 {
		s.Control = s.Control[:8]
	}
	if len(s.Acks) > keepHistory {
		s.Acks = s.Acks[:keepHistory]
	}
	if f := s.Fail2ban; f != nil {
		f.Err = cut(f.Err, 200)
		if len(f.Jails) > 20 {
			f.Jails = f.Jails[:20]
		}
		for i := range f.Jails {
			f.Jails[i].Name = cut(f.Jails[i].Name, 40)
		}
	}
}

// Sign — подпись тела для заголовка X-Aegis-Signature.
func Sign(secret, name string, ts int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "%s\n%s\n%d\n", domain, name, ts)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// ---------- отправитель (второй сервер) ----------

type Sender struct {
	URL, Name, Secret string
	Every             time.Duration
	Client            *http.Client
	Build             func() Snapshot

	// v0.6.2 «Пульт»: принимаемые команды и их исполнитель; DonePath —
	// файл уже выполненных команд (защита от повтора после перезапуска).
	Control  map[string]bool
	Exec     Executor
	DonePath string
	done     doneLog
	again    bool

	// v0.8.2: общие настройки с основной панели.
	Follow        bool
	ApplySettings func(Settings) error
	SharedPath    string
	shared        SharedState

	// v0.7 «Общий опыт»: TakeIntel — свежие улики этого сервера для снимка;
	// IntelBack — вернуть их в очередь, если снимок не дошёл; OnIntel —
	// улики других серверов из подписанного ответа основной панели.
	TakeIntel func() []Intel
	IntelBack func([]Intel)
	OnIntel   func([]Intel)
	intelIn   int

	mu      sync.Mutex
	lastOK  time.Time
	lastErr string

	// v0.9: Say — сообщить людям, что основная панель пропала. Если упал весь
	// основной сервер, сказать об этом больше некому.
	Say     func(string)
	started time.Time
	gone    bool
}

// watch — после каждой попытки: не пропала ли основная панель.
func (s *Sender) watch(now time.Time) {
	s.mu.Lock()
	since := s.lastOK
	if since.IsZero() {
		since = s.started
	}
	msg := ""
	switch bad := now.Sub(since) > Stale; {
	case bad && !s.gone:
		s.gone = true
		msg = fmt.Sprintf("⚠ Основной сервер не принимает данные с %s (%s). Проверьте, жив ли он и Aegis на нём.",
			since.Local().Format("02.01 15:04"), cut(s.lastErr, 200))
	case !bad && s.gone:
		s.gone = false
		msg = "Основной сервер снова на связи."
	}
	s.mu.Unlock()
	if msg != "" && s.Say != nil {
		s.Say(msg)
	}
}

// Push отправляет один снимок.
func (s *Sender) Push(ctx context.Context) error {
	snap := s.Build()
	snap.Name = s.Name
	snap.At = time.Now().UTC()
	snap.Control = s.ControlKinds()
	snap.Acks = s.takeAcks()
	if sh := s.Shared(); s.Follow {
		snap.Follow, snap.SettingsVersion = true, sh.Settings.Version
		snap.SettingsErr = cut(sh.Err, 200)
	}
	if s.TakeIntel != nil {
		snap.Intel = s.TakeIntel()
	}
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	ts := snap.At.Unix()
	req, err := http.NewRequestWithContext(ctx, "POST", s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aegis-Peer", s.Name)
	req.Header.Set("X-Aegis-Time", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Aegis-Signature", Sign(s.Secret, s.Name, ts, body))
	c := s.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	var reply struct {
		Commands []Command `json:"commands"`
		Settings *Settings `json:"settings"`
		Intel    []Intel   `json:"intel"`
		IntelSig string    `json:"intel_sig"`
	}
	if err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			err = fmt.Errorf("основная панель ответила %d", resp.StatusCode)
		} else {
			json.Unmarshal(b, &reply)
		}
	}
	if err == nil {
		// Итоги дошли — больше их не шлём; новые команды выполняем.
		s.ackSent(len(snap.Acks))
		if len(reply.Commands) > maxPending {
			reply.Commands = reply.Commands[:maxPending]
		}
		s.takeSettings(reply.Settings)
		if s.handle(reply.Commands) {
			s.mu.Lock()
			s.again = true
			s.mu.Unlock()
		}
		// Улики принимаются только с верной подписью: подменить их по пути
		// или подсунуть старый ответ к новому снимку нельзя.
		if len(reply.Intel) > 0 && s.OnIntel != nil {
			if VerifyIntel(s.Secret, s.Name, ts, reply.Intel, reply.IntelSig) {
				in := CleanIntel(reply.Intel, time.Now())
				s.OnIntel(in)
				s.mu.Lock()
				s.intelIn += len(in)
				s.mu.Unlock()
			} else {
				log.Printf("мост: улики в ответе с неверной подписью — отброшены")
			}
		}
	} else if len(snap.Intel) > 0 && s.IntelBack != nil {
		s.IntelBack(snap.Intel)
	}
	s.mu.Lock()
	if err == nil {
		s.lastOK, s.lastErr = time.Now(), ""
	} else {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	return err
}

// Run шлёт снимки до отмены ctx. Ошибки только в журнал: мост не мешает
// работе стража.
func (s *Sender) Run(ctx context.Context) {
	every := s.Every
	if every < MinGap {
		every = time.Minute
	}
	// Первый снимок — когда агент уже поднялся и датчики начали читать.
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}
	t := time.NewTicker(every)
	defer t.Stop()
	failing := false
	s.mu.Lock()
	s.started = time.Now()
	s.mu.Unlock()
	for {
		if err := s.Push(ctx); err != nil && ctx.Err() == nil {
			if !failing {
				log.Printf("мост: %v", err)
			}
			failing = true
		} else if failing {
			log.Printf("мост: связь с основной панелью восстановлена")
			failing = false
		}
		if ctx.Err() == nil {
			s.watch(time.Now())
		}
		// Выполнили команду — итог уходит почти сразу, а не через минуту.
		s.mu.Lock()
		again := s.again
		s.again = false
		s.mu.Unlock()
		wait := t.C
		if again {
			wait = time.After(MinGap + time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-wait:
		}
	}
}

// IntelIn — сколько улик других серверов принято с запуска.
func (s *Sender) IntelIn() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.intelIn
}

// State — для экрана «Здоровье» отправителя.
func (s *Sender) State() (lastOK time.Time, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastOK, s.lastErr
}

// ---------- приёмник (основная панель) ----------

// Peer — сервер, которому основная панель верит.
type Peer struct {
	Name, Secret string
}

// Seen — последний снимок сервера и когда он пришёл.
type Seen struct {
	Snap     Snapshot  `json:"snap"`
	Received time.Time `json:"received"`
	From     string    `json:"from"`
}

func (s Seen) Stale(now time.Time) bool { return now.Sub(s.Received) > Stale }

type Receiver struct {
	Dir   string // data_dir/peers: последний снимок каждого сервера
	Peers []Peer
	Now   func() time.Time

	mu     sync.Mutex
	seen   map[string]Seen
	lost   map[string]bool
	cmds   map[string][]CmdState // v0.6.2: очередь и журнал команд
	labels map[string]string     // v0.6.2: названия серверов
}

var (
	ErrUnknown = errors.New("неизвестный сервер или неверная подпись")
	ErrTime    = errors.New("время снимка не сходится: проверьте часы сервера")
	ErrReplay  = errors.New("снимок не новее прошлого")
	ErrSize    = errors.New("снимок слишком большой")
)

func NewReceiver(dir string, peers []Peer) *Receiver {
	r := &Receiver{Dir: dir, Peers: peers, Now: time.Now, seen: map[string]Seen{}, lost: map[string]bool{}, cmds: map[string][]CmdState{}}
	r.loadLabels()
	for _, p := range peers {
		b, err := os.ReadFile(filepath.Join(dir, p.Name+".json"))
		if err != nil {
			continue
		}
		var s Seen
		if json.Unmarshal(b, &s) == nil && s.Snap.Name == p.Name {
			r.seen[p.Name] = s
		}
	}
	return r
}

func (r *Receiver) Enabled() bool { return r != nil && len(r.Peers) > 0 }

// Accept проверяет подпись, время и свежесть и запоминает снимок.
func (r *Receiver) Accept(name, tsHdr, sig string, body []byte, from string) error {
	if len(body) > MaxBody {
		return ErrSize
	}
	var peer *Peer
	for i := range r.Peers {
		if r.Peers[i].Name == name {
			peer = &r.Peers[i]
		}
	}
	ts, err := strconv.ParseInt(tsHdr, 10, 64)
	if peer == nil || err != nil {
		return ErrUnknown
	}
	want := Sign(peer.Secret, name, ts, body)
	if subtle.ConstantTimeCompare([]byte(want), []byte(sig)) != 1 {
		return ErrUnknown
	}
	now := r.Now()
	at := time.Unix(ts, 0)
	if d := now.Sub(at); d > Skew || d < -Skew {
		return ErrTime
	}
	var snap Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return fmt.Errorf("снимок: %w", err)
	}
	// Имя и время внутри снимка — те же, что подписаны в заголовках.
	if snap.Name != name || snap.At.Unix() != ts {
		return ErrUnknown
	}
	snap.trim()
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.seen[name]; ok {
		if !snap.At.After(prev.Snap.At) {
			return ErrReplay
		}
		if snap.At.Sub(prev.Snap.At) < MinGap {
			return ErrReplay
		}
	}
	s := Seen{Snap: snap, Received: now, From: from}
	r.seen[name] = s
	r.acks(name, snap.Acks)
	if r.Dir != "" {
		if err := os.MkdirAll(r.Dir, 0o700); err == nil {
			b, _ := json.Marshal(s)
			tmp := filepath.Join(r.Dir, name+".json.tmp")
			if os.WriteFile(tmp, b, 0o600) == nil {
				os.Rename(tmp, filepath.Join(r.Dir, name+".json"))
			}
		}
	}
	return nil
}

// PeerView — строка экрана «Серверы».
type PeerView struct {
	Name  string
	Seen  *Seen
	Stale bool
}

// List — все известные серверы по имени; Seen=nil — снимков ещё не было.
func (r *Receiver) List() []PeerView {
	now := r.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PeerView, 0, len(r.Peers))
	for _, p := range r.Peers {
		v := PeerView{Name: p.Name, Stale: true}
		if s, ok := r.seen[p.Name]; ok {
			s := s
			v.Seen, v.Stale = &s, s.Stale(now)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get — снимок одного сервера.
func (r *Receiver) Get(name string) (Seen, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.seen[name]
	return s, ok
}

// Watch раз в минуту сообщает о сервере, пропавшем дольше чем на Stale,
// и о возвращении связи. Сервер, который ни разу не присылал снимков, молчит.
func (r *Receiver) Watch(ctx context.Context, say func(string)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.check(say)
	}
}

func (r *Receiver) check(say func(string)) {
	now := r.Now()
	r.mu.Lock()
	var msgs []string
	for _, p := range r.Peers {
		s, ok := r.seen[p.Name]
		if !ok {
			continue
		}
		stale := s.Stale(now)
		switch {
		case stale && !r.lost[p.Name]:
			r.lost[p.Name] = true
			msgs = append(msgs, fmt.Sprintf("⚠ Сервер %s молчит с %s: нет снимков по мосту. Проверь, жив ли он и агент Aegis на нём.",
				p.Name, s.Received.Local().Format("02.01 15:04")))
		case !stale && r.lost[p.Name]:
			delete(r.lost, p.Name)
			msgs = append(msgs, fmt.Sprintf("Сервер %s снова на связи.", p.Name))
		}
	}
	r.mu.Unlock()
	for _, m := range msgs {
		say(m)
	}
}

// Shift сдвигает время последнего снимка сервера (для тестов: снимки
// чаще MinGap не принимаются).
func (r *Receiver) Shift(name string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.seen[name]; ok {
		s.Snap.At = s.Snap.At.Add(d)
		r.seen[name] = s
	}
}
