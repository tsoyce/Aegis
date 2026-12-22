package sensor

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

func TestJournalJSON(t *testing.T) {
	in := `{"MESSAGE":"Failed password for root from 192.0.2.1 port 1 ssh2","__REALTIME_TIMESTAMP":"1765830000000000"}
{"MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114,32,120,32,102,114,111,109,32,49,57,50,46,48,46,50,46,50,32,112,111,114,116,32,49],"__REALTIME_TIMESTAMP":"1765830001000000"}
{"MESSAGE":"pam_unix(sshd:session): session opened for user root","__REALTIME_TIMESTAMP":"1765830002000000"}
не json
`
	out := make(chan event.Event, 10)
	if err := ReadJournalJSON(context.Background(), strings.NewReader(in), out); err != nil {
		t.Fatal(err)
	}
	close(out)
	var got []event.Event
	for e := range out {
		got = append(got, e)
	}
	if len(got) != 2 || got[0].Kind != event.SSHFail || got[1].Kind != event.SSHInvalidUser || got[1].IP.String() != "192.0.2.2" {
		t.Fatalf("%+v", got)
	}
	if got[0].Time.Unix() != 1765830000 {
		t.Fatalf("время %v", got[0].Time)
	}
}

func TestSyslogLine(t *testing.T) {
	now := time.Date(2026, 12, 15, 21, 0, 0, 0, time.Local)
	ev, ok := SyslogLine("Dec 15 20:22:43 host sshd[571866]: Accepted publickey for root from 198.51.100.1 port 59090 ssh2: ED25519 SHA256:abc", now)
	if !ok || ev.Kind != event.SSHAccepted || ev.Time.Year() != 2026 || ev.Key != "SHA256:abc" {
		t.Fatalf("%+v %v", ev, ok)
	}
	ev, _ = SyslogLine("Dec 31 23:59:00 host sshd[1]: Invalid user x from 192.0.2.3 port 1", time.Date(2027, 1, 1, 0, 1, 0, 0, time.Local))
	if ev.Time.Year() != 2026 {
		t.Fatalf("запись прошлого года: %v", ev.Time)
	}
	if _, ok := SyslogLine("Dec 15 20:22:43 host CRON[1]: x", now); ok {
		t.Fatal("чужая строка")
	}
}

func TestWebFilesAndSite(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"example.com_access", "example.com_error", "shop.example_access", "!!default_access", "example.com_access.1"} {
		os.WriteFile(filepath.Join(dir, n), []byte(`192.0.2.1 - - [15/Dec/2026:20:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`+"\n"), 0o644)
	}
	w := &Web{Globs: []string{filepath.Join(dir, "*_access")}, Exclude: []string{"shop.*"},
		SiteFrom: regexp.MustCompile(`([^/]+?)[._-](?:ssl[._-])?access(?:\.log)?$`)}
	fs := w.Files()
	if len(fs) != 2 {
		t.Fatalf("файлы: %v", fs)
	}
	if s := w.SiteOf(fs[1]); s != "example.com" {
		t.Fatalf("сайт: %q (%v)", s, fs)
	}
	if s := w.SiteOf("/var/log/nginx/example.org-ssl-access.log"); s != "example.org" {
		t.Fatalf("сайт: %q", s)
	}
	out := make(chan event.Event, 10)
	w.ReadAll(context.Background(), time.Time{}, true, out)
	close(out)
	n := 0
	for range out {
		n++
	}
	if n != 3 {
		t.Fatalf("прочитано %d событий, ждали 3 (с ротированной копией)", n)
	}
}

// v0.8.3: метку «sshd» в журнал может поставить любой процесс; верим root.
func TestJournalOnlyRoot(t *testing.T) {
	in := `{"MESSAGE":"Failed password for root from 192.0.2.1 port 1 ssh2","_UID":"1000","__REALTIME_TIMESTAMP":"1765830000000000"}
{"MESSAGE":"Failed password for root from 192.0.2.2 port 1 ssh2","_UID":"0","__REALTIME_TIMESTAMP":"1765830000000000"}
`
	out := make(chan event.Event, 10)
	ReadJournalJSON(context.Background(), strings.NewReader(in), out)
	close(out)
	var got []string
	for e := range out {
		got = append(got, e.IP.String())
	}
	if len(got) != 1 || got[0] != "192.0.2.2" {
		t.Fatalf("%v", got)
	}
	for _, f := range []bool{true, false} {
		if a := journalArgs(f, time.Now()); a[len(a)-1] != "_UID=0" {
			t.Fatalf("journalctl %v", a)
		}
	}
}

// v0.8.3: « sshd[1]: …» внутри чужой записи — это не запись sshd.
func TestSyslogForeignTag(t *testing.T) {
	now := time.Date(2026, 12, 15, 21, 0, 0, 0, time.Local)
	for _, head := range []string{"Dec 15 20:22:43 host ", "2026-12-15T20:22:43.123456+00:00 host "} {
		if _, ok := SyslogLine(head+"auth: failed user= sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2", now); ok {
			t.Errorf("%q: подделка принята", head)
		}
		if _, ok := SyslogLine(head+"sshd-session[1]: Failed password for root from 192.0.2.1 port 1 ssh2", now); !ok {
			t.Errorf("%q: своя запись не принята", head)
		}
	}
}

func TestBadLinesReported(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "example.com_access"), []byte("мусор\n\n"+`192.0.2.1 - - [15/Dec/2026:20:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`+"\n"), 0o644)
	var bad []string
	w := &Web{Globs: []string{filepath.Join(dir, "*_access")}, OnBad: func(_, l string) { bad = append(bad, l) }}
	w.ReadAll(context.Background(), time.Time{}, false, make(chan event.Event, 10))
	if len(bad) != 1 || bad[0] != "мусор" {
		t.Fatalf("%q", bad)
	}
}
