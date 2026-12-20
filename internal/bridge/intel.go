package bridge

// v0.7 «Общий опыт»: серверы учатся друг у друга. Каждый сервер кладёт в
// снимок свежие улики — адреса, которые его правила или человек признали
// плохими (перебор root, сканер, поддельный поисковик, ручной бан). Основная
// панель запоминает их и раздаёт остальным в ответе на снимок; так адрес,
// который ломился на один сервер, известен всем.
//
// Улика — не команда: на принимающей стороне она становится меткой опыта
// (сила 0,8, ниже собственных жёстких причин) и причиной «замечен на другом
// сервере». Банить по ней сразу нельзя: опыт не банит в одиночку, а свои
// адреса (белый список принимающего сервера) улик не получают вовсе.
// Ответ основной панели подписан тем же секретом, что и снимок.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

const (
	intelDomain = "aegis-intel-v1"
	// MaxIntel — улик в одном снимке и в одном ответе.
	MaxIntel = 100
	// IntelRing — сколько последних улик помнит основная панель для раздачи.
	IntelRing = 2000
	// IntelFresh — старше этого улики не раздаются (и не принимаются).
	IntelFresh = 6 * time.Hour
)

// Intel — одна улика.
type Intel struct {
	IP     string    `json:"ip"`
	Source string    `json:"src"` // rule:ssh_root, rule:scan, rule:fake_bot, manual …
	At     time.Time `json:"at"`
	Server string    `json:"server,omitempty"` // где замечен (заполняет основная панель)
}

// IntelSources — какие улики вообще едут: только жёсткие и ручные.
var IntelSources = map[string]bool{"rule:ssh_root": true, "rule:scan": true, "rule:fake_bot": true,
	"rule:app_signup_bot": true, "rule:app_blocked": true, "manual": true}

// CleanIntel — улики с чужой машины: правильный адрес, известный источник,
// свежее время, не больше MaxIntel.
func CleanIntel(in []Intel, now time.Time) []Intel {
	var out []Intel
	for _, x := range in {
		a, err := netip.ParseAddr(x.IP)
		if err != nil || !IntelSources[x.Source] || now.Sub(x.At) > IntelFresh || x.At.Sub(now) > Skew {
			continue
		}
		if a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			continue
		}
		x.IP = a.Unmap().String()
		if !NameRe.MatchString(x.Server) {
			x.Server = ""
		}
		out = append(out, x)
		if len(out) == MaxIntel {
			break
		}
	}
	return out
}

// SignIntel — подпись улик в ответе основной панели серверу peer; ts — время
// его снимка, поэтому старый ответ к новому снимку не подходит.
func SignIntel(secret, peer string, ts int64, items []Intel) string {
	b, _ := json.Marshal(items)
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "%s\n%s\n%d\n", intelDomain, peer, ts)
	m.Write(b)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// VerifyIntel — подпись сходится.
func VerifyIntel(secret, peer string, ts int64, items []Intel, sig string) bool {
	return subtle.ConstantTimeCompare([]byte(SignIntel(secret, peer, ts, items)), []byte(sig)) == 1
}

// Relay — улики на основной панели: кольцо последних и курсор каждого
// сервера. Сервер не получает свои же улики.
type Relay struct {
	mu   sync.Mutex
	seq  uint64
	ring []relayed
	cur  map[string]uint64
	// Got — сколько улик пришло от сервера за всё время работы агента.
	got map[string]int
}

type relayed struct {
	seq uint64
	Intel
}

func NewRelay() *Relay { return &Relay{cur: map[string]uint64{}, got: map[string]int{}} }

// Add — улики от сервера from (или от самой основной панели).
func (r *Relay) Add(from string, items []Intel) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range items {
		r.seq++
		x.Server = from
		r.ring = append(r.ring, relayed{r.seq, x})
	}
	r.got[from] += len(items)
	if len(r.ring) > IntelRing {
		r.ring = append([]relayed(nil), r.ring[len(r.ring)-IntelRing:]...)
	}
}

// For — свежие улики для сервера peer, не больше MaxIntel; курсор сдвигается.
func (r *Relay) For(peer string, now time.Time) []Intel {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Intel
	c := r.cur[peer]
	for _, x := range r.ring {
		if x.seq <= c {
			continue
		}
		c = x.seq
		if x.Server == peer || now.Sub(x.At) > IntelFresh {
			continue
		}
		out = append(out, x.Intel)
		if len(out) == MaxIntel {
			break
		}
	}
	r.cur[peer] = c
	return out
}

// Got — сколько улик пришло от каждого сервера.
func (r *Relay) Got() map[string]int {
	out := map[string]int{}
	if r == nil {
		return out
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range r.got {
		out[k] = v
	}
	return out
}
