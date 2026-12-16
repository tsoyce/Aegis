package nginx

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Живой nginx (return в location обходит limit_req, поэтому отдаём файл): Meta получает 403, замедленный бот — 429 после всплеска,
// человек и бот на другом сайте — 200. AEGIS_NGINX_LIVE=1.
func TestLiveNginx(t *testing.T) {
	if os.Getenv("AEGIS_NGINX_LIVE") != "1" {
		t.Skip("AEGIS_NGINX_LIVE=1")
	}
	dir := t.TempDir()
	os.Chmod(filepath.Dir(dir), 0o755) // рабочий процесс nginx читает файл не от root
	os.Chmod(dir, 0o755)
	h, _ := Render([]Rule{{Any, "meta-externalagent", Block}, {"slow.example", Any, Slow}}, bots)
	os.WriteFile(filepath.Join(dir, "http.conf"), []byte(h), 0o644)
	conf := fmt.Sprintf(`pid %[1]s/nginx.pid; error_log %[1]s/e.log; daemon on; events {}
http { access_log off; client_body_temp_path %[1]s; proxy_temp_path %[1]s; fastcgi_temp_path %[1]s; uwsgi_temp_path %[1]s; scgi_temp_path %[1]s;
include %[1]s/http.conf;
server { listen 127.0.0.1:18998; server_name example.com slow.example; root %[1]s; location / { try_files /index.html =404; } } }`, dir)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0o644)
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644)
	if out, err := exec.Command("nginx", "-p", dir, "-c", filepath.Join(dir, "nginx.conf")).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer func() {
		exec.Command("nginx", "-p", dir, "-c", filepath.Join(dir, "nginx.conf"), "-s", "stop").Run()
		b, _ := os.ReadFile(filepath.Join(dir, "e.log"))
		t.Log(string(b))
	}()
	time.Sleep(200 * time.Millisecond)
	get := func(host, ua string) int {
		r, _ := http.NewRequest("GET", "http://127.0.0.1:18998/", nil)
		r.Host = host
		r.Header.Set("User-Agent", ua)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get("example.com", "meta-externalagent/1.1"); c != 200 {
		t.Errorf("Meta, первый запрос: %d", c)
	}
	if c := get("example.com", "meta-externalagent/1.1"); c != 429 {
		t.Errorf("Meta, второй запрос: %d", c)
	}
	if c := get("www.example.com", "Mozilla/5.0 Safari"); c != 200 {
		t.Errorf("человек: %d", c)
	}
	if c := get("example.com", "GPTBot/1.2"); c != 200 {
		t.Errorf("GPTBot на обычном сайте: %d", c)
	}
	last := 0
	for i := 0; i < 15; i++ {
		last = get("slow.example", "GPTBot/1.2")
	}
	if last != 429 {
		t.Errorf("замедление: последний ответ %d", last)
	}
	if c := get("slow.example", "Mozilla/5.0 Safari"); c != 200 {
		t.Errorf("человека замедлили: %d", c)
	}
}
