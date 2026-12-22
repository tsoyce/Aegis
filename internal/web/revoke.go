package web

// v0.8.4: погашенные входы переживают перезапуск. Раньше список жил только в
// памяти, и после перезапуска агента сессия, которую провайдер уже закрыл,
// снова действовала до конца своих 12 часов.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

// revokeKeep — дольше любой сессии: помнить выход дальше незачем.
const revokeKeep = nodeSession + time.Hour

func revokedPath(dir string) string { return filepath.Join(dir, "panel_revoked.json") }

func loadRevoked(dir string) map[string]time.Time {
	m := map[string]time.Time{}
	if b, err := os.ReadFile(revokedPath(dir)); err == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			log.Printf("панель: %s: %v", revokedPath(dir), err)
		}
	}
	if m == nil {
		m = map[string]time.Time{}
	}
	return m
}

// revoke — всё, что key выдал до этой минуты, больше не действует.
func (s *Server) revoke(key string) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[key] = now
	for k, t := range s.revoked {
		if now.Sub(t) > revokeKeep {
			delete(s.revoked, k)
		}
	}
	b, _ := json.Marshal(s.revoked)
	p := revokedPath(s.E.Cfg.DataDir)
	err := os.WriteFile(p+".tmp", b, 0o600)
	if err == nil {
		err = os.Rename(p+".tmp", p)
	}
	if err != nil {
		log.Printf("панель: выход не записан: %v", err)
	}
}

func (s *Server) isRevoked(key string, issued time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.revoked[key]
	return ok && !issued.After(t)
}

// sid — короткий след сессии: сама кука в файл не попадает.
func sid(raw string) string {
	h := sha256.Sum256([]byte("aegis-sid|" + raw))
	return hex.EncodeToString(h[:8])
}
