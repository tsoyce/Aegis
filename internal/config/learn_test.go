package config

import (
	"os"
	"path/filepath"
	"testing"
)

// v0.5: частичная секция [learn.detectors] не стирает остальные детекторы.
// v0.7: совет и бой допустимы, неизвестные режимы и детекторы — нет; у осады
// совета не бывает.
func TestLearnSection(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.toml")
	os.WriteFile(p, []byte("[learn]\nenabled = true\n[learn.detectors]\nclient = \"off\"\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Learn.Enabled || c.Learn.Mode("client") != "off" || c.Learn.Mode("paths") != "shadow" || c.Learn.Cap != 35 {
		t.Fatalf("learn: %+v", c.Learn)
	}
	os.WriteFile(p, []byte("[learn.detectors]\npaths = \"active\"\nnets = \"advise\"\nsiege = \"active\"\n"), 0o600)
	if c, err := Load(p); err != nil || c.Learn.Mode("paths") != "active" || c.Learn.Mode("campaign") != "shadow" {
		t.Fatalf("совет и бой: %v %+v", err, c.Learn)
	}
	for _, bad := range []string{"paths = \"boom\"", "siege = \"advise\"", "rhythm = \"shadow\""} {
		os.WriteFile(p, []byte("[learn.detectors]\n"+bad+"\n"), 0o600)
		if _, err := Load(p); err == nil {
			t.Fatalf("%s должен отклоняться", bad)
		}
	}
	os.WriteFile(p, []byte("[learn]\ncap = 80\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("cap выше «ограничить» должен отклоняться")
	}
}
