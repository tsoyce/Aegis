package bridge

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/score"
)

func sealed(t *testing.T) []byte {
	s := Settings{Allow: []string{"192.0.2.0/24"}, Thresholds: score.DefaultThresholds(), Weights: score.DefaultWeights(),
		HalfLife: "1h", BanSteps: []string{"10m"}, At: time.Now()}
	s.Weights.Scanner = 31
	s.Seal(secret, "vpn")
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, b []byte) Settings {
	var s Settings
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// v0.9: серверы разных версий понимают друг друга; подделка — нет.
func TestSettingsAcrossVersions(t *testing.T) {
	b := sealed(t)
	if err := parse(t, b).Verify(secret, "vpn"); err != nil {
		t.Fatal(err)
	}
	if parse(t, b).Verify(secret, "other") == nil || parse(t, b).Verify("x"+secret, "vpn") == nil {
		t.Fatal("чужая подпись")
	}
	for _, c := range [][2]string{{`"scanner":31`, `"scanner":1`}, {`192.0.2.0/24`, `0.0.0.0/0`}, {`"half_life":"1h"`, `"half_life":"2h"`}, {`"weights":{`, `"new":1,"weights":{`}} {
		x := strings.Replace(strings.Replace(string(b), c[0], c[1], 1), "Scanner\":31", "Scanner\":1", 1)
		if x == string(b) {
			t.Fatalf("нечего подделывать: %s в %s", c[0], b)
		}
		if parse(t, []byte(x)).Verify(secret, "vpn") == nil {
			t.Errorf("подделка принята: %s", c[1])
		}
	}
	// Основная новее: прислала поле, которого мы не знаем, и подписала его.
	var m map[string]any
	json.Unmarshal(b, &m)
	m["weights"].(map[string]any)["future"] = 7
	ver := m["version"].(string)
	m["sig"] = "sha256=по полям, которых второй сервер не знает"
	raw, _ := json.Marshal(m)
	m["sig2"] = settingsSig("aegis-settings-v2", secret, "vpn", ver, canon(raw))
	raw, _ = json.Marshal(m)
	if err := parse(t, raw).Verify(secret, "vpn"); err != nil {
		t.Fatalf("новое поле основной: %v", err)
	}
	// Основная старше: веса, которого она не знает, в настройках нет.
	w := m["weights"].(map[string]any)
	for k := range w {
		if strings.EqualFold(k, "datacenter") || k == "data_center" {
			delete(w, k)
		}
	}
	raw, _ = json.Marshal(m)
	if got := parse(t, raw).Weights.DataCenter; got != score.DefaultWeights().DataCenter {
		t.Fatalf("неизвестный основной вес стал %v", got)
	}
	// Основная до v0.9 подписывает по-старому.
	s := parse(t, b)
	s.Sig2 = ""
	if err := s.Verify(secret, "vpn"); err != nil {
		t.Fatalf("старая подпись: %v", err)
	}
}

// v0.9: пропал весь основной сервер — говорит второй, и один раз.
func TestMainServerGone(t *testing.T) {
	var said []string
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := &Sender{Say: func(m string) { said = append(said, m) }, started: t0}
	s.lastErr = "connection refused"
	s.watch(t0.Add(4 * time.Minute))
	if len(said) != 0 {
		t.Fatal("тревога раньше пяти минут")
	}
	s.watch(t0.Add(6 * time.Minute))
	s.watch(t0.Add(7 * time.Minute))
	if len(said) != 1 || !strings.Contains(said[0], "connection refused") {
		t.Fatalf("%v", said)
	}
	s.lastOK = t0.Add(8 * time.Minute)
	s.watch(t0.Add(8 * time.Minute))
	s.watch(t0.Add(9 * time.Minute))
	if len(said) != 2 || !strings.Contains(said[1], "снова") {
		t.Fatalf("%v", said)
	}
}
