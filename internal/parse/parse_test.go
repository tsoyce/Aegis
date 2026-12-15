package parse

import (
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

func TestSSHD(t *testing.T) {
	now := time.Now()
	cases := []struct {
		msg  string
		ok   bool
		kind event.Kind
		user string
		ip   string
	}{
		{"Failed password for root from 192.0.2.7 port 51234 ssh2", true, event.SSHFail, "root", "192.0.2.7"},
		{"Failed password for invalid user admin from 192.0.2.8 port 1 ssh2", true, event.SSHFail, "?admin", "192.0.2.8"},
		{"Failed password for invalid user from me from 192.0.2.9 port 1 ssh2", true, event.SSHFail, "?from me", "192.0.2.9"},
		{"Invalid user oracle from 2001:db8::5 port 40000", true, event.SSHInvalidUser, "oracle", "2001:db8::5"},
		{"Accepted publickey for root from 198.51.100.1 port 5000 ssh2: ED25519 SHA256:xx", true, event.SSHAccepted, "root", "198.51.100.1"},
		{"Accepted password for deploy from 198.51.100.2 port 5000 ssh2", true, event.SSHAccepted, "deploy", "198.51.100.2"},
		{"Connection closed by authenticating user root 203.0.113.4 port 33 [preauth]", true, event.SSHPreauth, "", "203.0.113.4"},
		{"Connection closed by 203.0.113.5 port 33 [preauth]", true, event.SSHPreauth, "", "203.0.113.5"},
		{"Unable to negotiate with 203.0.113.6 port 33: no matching key exchange method found.", true, event.SSHPreauth, "", "203.0.113.6"},
		{"Received disconnect from 203.0.113.4 port 33:11: Bye Bye [preauth]", false, "", "", ""},
		{"pam_unix(sshd:session): session opened for user root", false, "", "", ""},
		{"Server listening on 0.0.0.0 port 22.", false, "", "", ""},
	}
	for _, c := range cases {
		ev, ok := SSHD(now, c.msg)
		if ok != c.ok {
			t.Errorf("%q: ok=%v, ждали %v", c.msg, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if ev.Kind == event.SSHAccepted && ev.Method == "publickey" && ev.Key != "SHA256:xx" {
			t.Errorf("отпечаток ключа: %q", ev.Key)
		}
		if ev.Kind != c.kind || ev.User != c.user || ev.IP.String() != c.ip {
			t.Errorf("%q: %s %q %s", c.msg, ev.Kind, ev.User, ev.IP)
		}
	}
}

func TestWeb(t *testing.T) {
	l := `203.0.113.74 - - [15/Dec/2026:20:41:00 +0300] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5.0"`
	ev, ok := Web(l, "example.com")
	if !ok || ev.IP.String() != "203.0.113.74" || ev.Path != "/.env" || ev.Status != 404 || ev.UA != "curl/8.5.0" || ev.Site != "example.com" || ev.Verb != "GET" {
		t.Fatalf("combined: %+v", ev)
	}
	if ev.Time.UTC().Format(time.RFC3339) != "2026-12-15T17:41:00Z" {
		t.Fatalf("время: %s", ev.Time.UTC())
	}

	l = `shop.example:443 2001:db8::1 - - [15/Dec/2026:20:41:00 +0000] "POST /login HTTP/2.0" 200 10 "https://shop.example/" "Mozilla/5.0 \"quoted\""`
	ev, ok = Web(l, "")
	if !ok || ev.Site != "shop.example" || ev.IP.String() != "2001:db8::1" || ev.UA != `Mozilla/5.0 "quoted"` {
		t.Fatalf("vhost: %+v", ev)
	}

	l = `192.0.2.1 - - [15/Dec/2026:20:41:00 +0000] "\x16\x03\x01" 400 0 "-" "-"`
	ev, ok = Web(l, "x")
	if !ok || ev.Status != 400 || ev.Verb != "" {
		t.Fatalf("мусор: %+v", ev)
	}

	if _, ok := Web("not a log line", ""); ok {
		t.Fatal("разобрали мусор")
	}
}
