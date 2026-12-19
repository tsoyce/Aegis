package fail2ban

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const statusAll = `Status
|- Number of jail:	2
` + "`" + `- Jail list:	sshd, recidive
`

const statusSSHD = `Status for the jail: sshd
|- Filter
|  |- Currently failed:	3
|  |- Total failed:	14
|  ` + "`" + `- Journal matches:	_SYSTEMD_UNIT=sshd.service + _COMM=sshd
` + "`" + `- Actions
   |- Currently banned:	1
   |- Total banned:	2
   ` + "`" + `- Banned IP list:	92.118.39.64
`

func TestStatus(t *testing.T) {
	old := Run
	defer func() { Run = old }()
	Run = func(ctx context.Context, args ...string) (string, error) {
		switch strings.Join(args, " ") {
		case "status":
			return statusAll, nil
		case "status sshd":
			return statusSSHD, nil
		}
		return "", errors.New("нет такой тюрьмы")
	}
	j, err := Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Jail{{"sshd", 3, 1, 2}, {"recidive", 0, 0, 0}}
	if !reflect.DeepEqual(j, want) {
		t.Fatalf("тюрьмы: %+v", j)
	}
	Run = func(ctx context.Context, args ...string) (string, error) { return "", ErrAbsent }
	if _, err := Status(context.Background()); !errors.Is(err, ErrAbsent) {
		t.Fatalf("без fail2ban: %v", err)
	}
}

func TestIgnoreIPs(t *testing.T) {
	old := Dir
	defer func() { Dir = old }()
	Dir = t.TempDir()
	os.MkdirAll(filepath.Join(Dir, "jail.d"), 0o755)
	os.WriteFile(filepath.Join(Dir, "jail.conf"), []byte("[DEFAULT]\n#ignoreip = 203.0.113.9\nignoreself = true\nbantime = 1h\n"), 0o644)
	os.WriteFile(filepath.Join(Dir, "jail.local"), []byte(`[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 90.150.254.99 ; дом
           198.51.100.0/24,example.com %(known/ignoreip)s
bantime = 1h
[sshd]
enabled = true
`), 0o644)
	os.WriteFile(filepath.Join(Dir, "jail.d", "x.local"), []byte("[sshd]\nignoreip = 0.0.0.0/0 2001:db8::/32 90.150.254.99\n"), 0o644)
	got := IgnoreIPs()
	want := []string{"127.0.0.0/8", "::1/128", "90.150.254.99/32", "198.51.100.0/24", "2001:db8::/32"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ignoreip: %v", got)
	}
}
