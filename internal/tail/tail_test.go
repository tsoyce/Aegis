package tail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func next(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("строка не пришла")
	}
	return ""
}

func TestFollowRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	os.WriteFile(p, []byte("старое\n"), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan string, 10)
	go Follow(ctx, p, false, 20*time.Millisecond, ch)
	time.Sleep(60 * time.Millisecond)

	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("один\nдв")
	f.Sync()
	if s := next(t, ch); s != "один" {
		t.Fatalf("получили %q", s)
	}
	f.WriteString("а\n")
	f.Close()
	if s := next(t, ch); s != "два" {
		t.Fatalf("склейка неполной строки: %q", s)
	}

	// Ротация переименованием (logrotate по умолчанию).
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte("три\n"), 0o644)
	if s := next(t, ch); s != "три" {
		t.Fatalf("после ротации: %q", s)
	}
	// copytruncate: файл усекли на месте.
	os.WriteFile(p, []byte("4\n"), 0o644)
	if s := next(t, ch); s != "4" {
		t.Fatalf("после усечения: %q", s)
	}
}
