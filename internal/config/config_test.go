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

func TestBridgeValidate(t *testing.T) {
	const sec = "0123456789abcdef0123456789abcdef"
	ok := Default()
	ok.Bridge.Name, ok.Bridge.URL, ok.Bridge.Secret = "vpn", "https://aegis.example.com/v1/bridge", sec
	if err := ok.Validate(); err != nil {
		t.Fatalf("верный мост: %v", err)
	}
	cases := map[string]func(c *Config){
		"http наружу":     func(c *Config) { c.Bridge.URL = "http://aegis.example.com/v1/bridge" },
		"короткий секрет": func(c *Config) { c.Bridge.Secret = "short" },
		"без имени":       func(c *Config) { c.Bridge.Name = "" },
		"плохое имя":      func(c *Config) { c.Bridge.Name = "../etc" },
		"пир без секрета": func(c *Config) { c.Bridge.Peers = []BridgePeer{{Name: "de", Secret: "x"}} },
		"пир = я":         func(c *Config) { c.Bridge.Peers = []BridgePeer{{Name: "vpn", Secret: sec}} },
		"пир дважды":      func(c *Config) { c.Bridge.Peers = []BridgePeer{{Name: "de", Secret: sec}, {Name: "de", Secret: sec}} },
		"пир плохое имя":  func(c *Config) { c.Bridge.Peers = []BridgePeer{{Name: "De/1", Secret: sec}} },
	}
	for name, f := range cases {
		c := ok
		c.Bridge.Peers = nil
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: принято", name)
		}
	}
	if Default().BridgeName() != "main" {
		t.Error("имя по умолчанию")
	}
}
