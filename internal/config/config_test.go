package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load("../../deploy/aegis.toml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Enforce() {
		t.Fatal("пример конфига должен начинаться с режима наблюдения")
	}
	if c.Ban.Steps[0].Duration != 10*time.Minute {
		t.Fatalf("первый срок бана %v", c.Ban.Steps[0])
	}
}

func TestMissingFileIsDefault(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "нет.toml"))
	if err != nil || c.Mode != "observe" {
		t.Fatalf("%v %q", err, c.Mode)
	}
}

func TestBadAllowStops(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.toml")
	os.WriteFile(p, []byte("[allow]\ncidrs = [\"300.1.1.1\"]\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("кривой белый список принят")
	}
}
