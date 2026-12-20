package bridge

import (
	"path/filepath"
	"testing"

	"github.com/tsoyce/aegis/internal/score"
)

func goodSettings() Settings {
	return Settings{Allow: []string{"192.0.2.0/24"}, Rules: []RuleSync{{"/.hg/", "accept"}},
		Thresholds: score.Thresholds{Watch: 40, Limit: 70, Ban: 90}, HalfLife: "1h", BanSteps: []string{"10m", "1h"}}
}

func TestSettingsSeal(t *testing.T) {
	st := goodSettings()
	st.Seal(secret, "vpn")
	if err := st.Verify(secret, "vpn"); err != nil {
		t.Fatal(err)
	}
	if st.Verify(secret, "main") == nil || st.Verify("x"+secret, "vpn") == nil {
		t.Fatal("подпись для другого сервера или секрета принята")
	}
	evil := st
	evil.Allow = []string{"0.0.0.0/0"}
	if evil.Verify(secret, "vpn") == nil {
		t.Fatal("подменённый белый список принят")
	}
	// Версия не зависит от секрета и сервера: основная сравнивает её без подписи.
	other := goodSettings()
	other.Seal("", "")
	if other.Version != st.Version {
		t.Fatal("версия зависит от подписи")
	}
	bad := map[string]func(*Settings){
		"пороги":    func(s *Settings) { s.Thresholds.Ban = 30 },
		"остывание": func(s *Settings) { s.HalfLife = "1s" },
		"лестница":  func(s *Settings) { s.BanSteps = nil },
		"ступень":   func(s *Settings) { s.BanSteps = []string{"9999h"} },
	}
	for name, f := range bad {
		s := goodSettings()
		f(&s)
		s.Seal(secret, "vpn")
		if s.Verify(secret, "vpn") == nil {
			t.Errorf("%s: принято", name)
		}
	}
}

func TestTakeSettings(t *testing.T) {
	applied := 0
	path := filepath.Join(t.TempDir(), "shared.json")
	s := &Sender{Name: "vpn", Secret: secret, Follow: true, SharedPath: path,
		ApplySettings: func(Settings) error { applied++; return nil }}
	st := goodSettings()
	st.Seal(secret, "vpn")
	s.takeSettings(&st)
	s.takeSettings(&st) // та же версия — не применяется второй раз
	if applied != 1 || s.Shared().Settings.Version != st.Version {
		t.Fatalf("применено %d", applied)
	}
	if got, ok := LoadShared(path); !ok || got.Settings.Version != st.Version {
		t.Fatal("не сохранено")
	}
	forged := goodSettings()
	forged.BanSteps = []string{"1m"}
	forged.Seal("x"+secret, "vpn")
	s.takeSettings(&forged)
	if applied != 1 || s.Shared().Settings.Version != st.Version || s.Shared().Err == "" {
		t.Fatal("поддельные настройки применены или ошибка не видна")
	}
	off := &Sender{Name: "vpn", Secret: secret, ApplySettings: func(Settings) error { applied++; return nil }}
	off.takeSettings(&st)
	if applied != 1 {
		t.Fatal("без follow настройки применены")
	}
}
