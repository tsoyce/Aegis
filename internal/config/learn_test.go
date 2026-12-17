package config

import (
	"os"
	"path/filepath"
	"testing"
)

// v0.5: частичная секция [learn.detectors] не стирает остальные детекторы,
// а режимы совета и боя в v0.5 отклоняются.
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
	os.WriteFile(p, []byte("[learn.detectors]\npaths = \"active\"\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("active в v0.5 должен отклоняться")
	}
	os.WriteFile(p, []byte("[learn]\ncap = 80\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("cap выше «ограничить» должен отклоняться")
	}
}
