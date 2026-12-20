package bridge

// v0.8.2 «Общие настройки»: основная панель раздаёт вторым серверам свой
// белый список, правила путей, пороги и веса счёта и лестницу банов.
//
// Как идёт: второй сервер в снимке сообщает версию применённых настроек;
// если у основной другая — она кладёт свои в ответ, подписанные общим
// секретом. Второй сервер принимает их только с [bridge] follow = true,
// проверяет, применяет и запоминает в data_dir/shared.json.
//
// Что НЕ раздаётся: режим защиты (он — кнопкой, командой), режимы
// детекторов «Опыта» (у каждого сервера свой страж качества), Telegram,
// пароли, SSO. Свой белый список второго сервера остаётся: общий только
// добавляется к нему.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/tsoyce/aegis/internal/score"
)

// Settings — общие настройки основной панели.
type Settings struct {
	Version string    `json:"version"` // хеш содержимого
	At      time.Time `json:"at"`

	Allow []string   `json:"allow"`
	Rules []RuleSync `json:"rules"`

	Thresholds score.Thresholds `json:"thresholds"`
	Weights    score.Weights    `json:"weights"`
	HalfLife   string           `json:"half_life"`
	BanSteps   []string         `json:"ban_steps"`

	Sig string `json:"sig,omitempty"`
}

type RuleSync struct {
	Path  string `json:"path"`
	State string `json:"state"` // accept | reject
}

func (s Settings) body() []byte {
	s.Sig, s.Version, s.At = "", "", time.Time{}
	b, _ := json.Marshal(s)
	return b
}

// Seal считает версию и подпись для сервера peer.
func (s *Settings) Seal(secret, peer string) {
	h := sha256.Sum256(s.body())
	s.Version = hex.EncodeToString(h[:8])
	s.Sig = settingsSig(secret, peer, s.Version, s.body())
}

func settingsSig(secret, peer, version string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "aegis-settings-v1\n%s\n%s\n", peer, version)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Verify — подпись и версия сходятся, значения в разумных пределах.
func (s Settings) Verify(secret, peer string) error {
	h := sha256.Sum256(s.body())
	if s.Version != hex.EncodeToString(h[:8]) || !hmac.Equal([]byte(s.Sig), []byte(settingsSig(secret, peer, s.Version, s.body()))) {
		return fmt.Errorf("подпись настроек не сошлась")
	}
	t := s.Thresholds
	if !(t.Watch > 0 && t.Watch < t.Limit && t.Limit <= t.Ban && t.Ban <= 100) {
		return fmt.Errorf("пороги: нужно 0 < watch < limit ≤ ban ≤ 100")
	}
	hl, err := time.ParseDuration(s.HalfLife)
	if err != nil || hl < time.Minute || hl > 7*24*time.Hour {
		return fmt.Errorf("half_life %q: от минуты до недели", s.HalfLife)
	}
	if len(s.BanSteps) == 0 || len(s.BanSteps) > 10 {
		return fmt.Errorf("лестница банов: от 1 до 10 ступеней")
	}
	for _, st := range s.BanSteps {
		d, err := time.ParseDuration(st)
		if err != nil || d < time.Minute || d > 30*24*time.Hour {
			return fmt.Errorf("ступень бана %q: от минуты до 30 суток", st)
		}
	}
	if len(s.Allow) > 500 || len(s.Rules) > 500 {
		return fmt.Errorf("слишком много записей")
	}
	return nil
}

// ---------- второй сервер ----------

// SharedState — что применено и когда.
type SharedState struct {
	Settings Settings  `json:"settings"`
	Applied  time.Time `json:"applied"`
	Err      string    `json:"err,omitempty"`
}

// LoadShared — последние применённые общие настройки (после перезапуска).
func LoadShared(path string) (SharedState, bool) {
	var st SharedState
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &st) != nil || st.Settings.Version == "" {
		return SharedState{}, false
	}
	return st, true
}

func saveShared(path string, st SharedState) {
	if path == "" {
		return
	}
	b, _ := json.Marshal(st)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

// takeSettings — проверить и применить настройки из ответа основной.
func (s *Sender) takeSettings(st *Settings) {
	if st == nil || !s.Follow || s.ApplySettings == nil {
		return
	}
	s.mu.Lock()
	same := st.Version == s.shared.Settings.Version && s.shared.Err == ""
	s.mu.Unlock()
	if same {
		return
	}
	state := SharedState{Settings: *st, Applied: time.Now().UTC()}
	if err := st.Verify(s.Secret, s.Name); err != nil {
		state.Err = err.Error()
	} else if err := s.ApplySettings(*st); err != nil {
		state.Err = err.Error()
	}
	if state.Err == "" {
		saveShared(s.SharedPath, state)
	}
	s.mu.Lock()
	if state.Err == "" || s.shared.Settings.Version == "" {
		s.shared = state
	} else {
		// Ошибка новых настроек не отменяет старые: помним ошибку рядом.
		s.shared.Err = state.Err
	}
	s.mu.Unlock()
}

// Shared — применённые общие настройки (для снимка и экрана).
func (s *Sender) Shared() SharedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shared
}

// SetShared — восстановить после перезапуска (уже применённые).
func (s *Sender) SetShared(st SharedState) {
	s.mu.Lock()
	s.shared = st
	s.mu.Unlock()
}
