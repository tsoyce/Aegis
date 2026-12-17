package nginx

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bots = []string{"GPTBot", "ClaudeBot", "meta-externalagent"}

func TestRenderOrderAndSafety(t *testing.T) {
	h, err := Render([]Rule{
		{Any, Any, Allow},
		{Any, "meta-externalagent", Block},
		{"example.com", Any, Slow},
		{"example.com", "GPTBot", Allow},
	}, bots)
	if err != nil {
		t.Fatal(err)
	}
	i1 := strings.Index(h, `example\.com\|GPTBot$" allow`)
	i2 := strings.Index(h, `example\.com\|.+$" slow`)
	i3 := strings.Index(h, `\|meta-externalagent$" block`)
	i4 := strings.Index(h, `[^|]*\|.+$" allow`)
	if !(i1 > 0 && i1 < i2 && i2 < i3 && i3 < i4) {
		t.Fatalf("порядок правил: %d %d %d %d\n%s", i1, i2, i3, i4, h)
	}
	for _, want := range []string{"limit_req zone=aegis_block;", "limit_req zone=aegis_slow burst=10 nodelay;", `block "$host|$aegis_bot"`, "limit_req_status 429;"} {
		if !strings.Contains(h, want) {
			t.Fatalf("нет %q:\n%s", want, h)
		}
	}
	for _, bad := range []Rule{{"x.com; }", Any, Block}, {"example.com", `a"b`, Block}, {"example.com", Any, "return 200"}} {
		if _, err := Render([]Rule{bad}, bots); err == nil {
			t.Errorf("принято опасное правило %+v", bad)
		}
	}
}

// Настоящий nginx, если он есть: конфиг с картами и сайтом проходит -t.
func TestRenderWithRealNginx(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("нет nginx")
	}
	dir := t.TempDir()
	h, _ := Render([]Rule{{Any, "meta-externalagent", Block}, {"example.com", Any, Slow}}, bots)
	os.WriteFile(filepath.Join(dir, "http.conf"), []byte(h), 0o644)
	conf := "pid " + dir + "/nginx.pid; error_log " + dir + "/e.log; events {} http { access_log off; include " + dir +
		"/http.conf; server { listen 127.0.0.1:18999; server_name example.com; } }"
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
	out, err := exec.Command("nginx", "-t", "-p", dir, "-c", filepath.Join(dir, "nginx.conf")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestApplyRollsBack(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Stage: filepath.Join(dir, "stage"), Target: filepath.Join(dir, "etc/aegis"),
		Include: filepath.Join(dir, "etc/conf.d/aegis-bots.conf"), Sites: filepath.Join(dir, "sites/*.conf")}
	os.MkdirAll(filepath.Join(dir, "etc/conf.d"), 0o755)
	os.MkdirAll(filepath.Join(dir, "sites"), 0o755)
	os.WriteFile(filepath.Join(dir, "sites/a.conf"), []byte("server {\n\t# limit_req zone=x; — комментарий не считается\n}"), 0o644)
	os.WriteFile(filepath.Join(dir, "sites/b.conf"), []byte("server {\n\tlimit_req zone=own burst=5;\n}"), 0o644)

	Stage(p, "first")
	var calls []string
	ok := func(a ...string) (string, error) { calls = append(calls, strings.Join(a, " ")); return "", nil }
	if r := Apply(p, ok); !r.OK || r.Sites != 2 || r.Covered != 1 {
		t.Fatalf("первое применение: %+v", r)
	}
	if strings.Join(calls, ",") != "-t,-s reload" {
		t.Fatalf("вызовы nginx: %v", calls)
	}
	Stage(p, "broken")
	bad := func(a ...string) (string, error) {
		if a[0] == "-t" {
			return "unknown directive", errors.New("exit 1")
		}
		t.Fatal("перезагрузка после проваленного -t")
		return "", nil
	}
	r := Apply(p, bad)
	if r.OK || !strings.Contains(r.Error, "возвращены") {
		t.Fatalf("откат: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(p.Target, "http.conf")); string(b) != "first" {
		t.Fatalf("после отката в nginx: %q", b)
	}
	if got, ok := ReadResult(p); !ok || got.OK {
		t.Fatal("итог не записан")
	}
}
