// Package store — хранилище на SQLite (WAL): события, баны, профили
// адресов и почасовые свёртки.
package store

import (
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY,
	ts INTEGER NOT NULL,          -- unix ms
	ip TEXT NOT NULL,
	source TEXT NOT NULL,
	kind TEXT NOT NULL,
	site TEXT NOT NULL DEFAULT '',
	verb TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	status INTEGER NOT NULL DEFAULT 0,
	ua TEXT NOT NULL DEFAULT '',
	user TEXT NOT NULL DEFAULT '',
	bot TEXT NOT NULL DEFAULT '',
	bot_kind TEXT NOT NULL DEFAULT '',
	score INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_ip ON events(ip, ts);

CREATE TABLE IF NOT EXISTS bans (
	id INTEGER PRIMARY KEY,
	ip TEXT NOT NULL,
	at INTEGER NOT NULL,
	until INTEGER NOT NULL,
	score INTEGER NOT NULL,
	reason TEXT NOT NULL,
	applied INTEGER NOT NULL,     -- 0: режим наблюдения, бан только записан
	by TEXT NOT NULL DEFAULT 'auto',
	lifted INTEGER                -- когда снят руками
);
CREATE INDEX IF NOT EXISTS bans_ip ON bans(ip, at);
CREATE INDEX IF NOT EXISTS bans_until ON bans(until);

CREATE TABLE IF NOT EXISTS profiles (
	ip TEXT PRIMARY KEY,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	hits INTEGER NOT NULL,
	max_score INTEGER NOT NULL,
	bot TEXT NOT NULL DEFAULT '',
	bot_kind TEXT NOT NULL DEFAULT '',
	bot_ok INTEGER NOT NULL DEFAULT 0,
	sites TEXT NOT NULL DEFAULT '',
	reasons TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS profiles_last ON profiles(last_seen);

CREATE TABLE IF NOT EXISTS rollups (
	hour INTEGER NOT NULL,
	source TEXT NOT NULL,
	kind TEXT NOT NULL,
	bucket TEXT NOT NULL,
	n INTEGER NOT NULL,
	PRIMARY KEY (hour, source, kind, bucket)
);

CREATE TABLE IF NOT EXISTS allow (
	cidr TEXT PRIMARY KEY,
	note TEXT NOT NULL,
	at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS known_logins (
	user TEXT NOT NULL,
	ip TEXT NOT NULL,
	first INTEGER NOT NULL,
	last INTEGER NOT NULL,
	PRIMARY KEY (user, ip)
);
`

type Store struct {
	DB *sql.DB
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "aegis.db") + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("схема: %w", err)
	}
	return &Store{DB: db}, nil
}

func (s *Store) Close() error { return s.DB.Close() }

func ms(t time.Time) int64 { return t.UnixMilli() }
func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v)
}

// Row — событие для записи и показа.
type Row struct {
	TS      time.Time
	IP      string
	Source  string
	Kind    string
	Site    string
	Verb    string
	Path    string
	Status  int
	UA      string
	User    string
	Bot     string
	BotKind string
	Score   int
}

// Rollup — ключ почасовой свёртки.
type Rollup struct {
	Hour         time.Time
	Source, Kind string
	Bucket       string
}

// Batch пишет события и свёртки одной транзакцией.
func (s *Store) Batch(rows []Row, roll map[Rollup]int) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT INTO events(ts,ip,source,kind,site,verb,path,status,ua,user,bot,bot_kind,score) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := st.Exec(ms(r.TS), r.IP, r.Source, r.Kind, r.Site, r.Verb, clip(r.Path, 512), r.Status, clip(r.UA, 300), r.User, r.Bot, r.BotKind, r.Score); err != nil {
			return err
		}
	}
	st.Close()
	for k, n := range roll {
		if _, err := tx.Exec(`INSERT INTO rollups(hour,source,kind,bucket,n) VALUES(?,?,?,?,?)
			ON CONFLICT(hour,source,kind,bucket) DO UPDATE SET n=n+excluded.n`,
			k.Hour.Unix(), k.Source, k.Kind, k.Bucket, n); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Profile — сохранённый профиль адреса.
type Profile struct {
	IP        string
	FirstSeen time.Time
	LastSeen  time.Time
	Hits      int
	MaxScore  int
	Bot       string
	BotKind   string
	BotOK     int
	Sites     string
	Reasons   string
}

func (s *Store) SaveProfiles(ps []Profile) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, p := range ps {
		if _, err := tx.Exec(`INSERT INTO profiles(ip,first_seen,last_seen,hits,max_score,bot,bot_kind,bot_ok,sites,reasons)
			VALUES(?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, hits=profiles.hits+excluded.hits,
			max_score=max(profiles.max_score,excluded.max_score), bot=excluded.bot, bot_kind=excluded.bot_kind,
			bot_ok=excluded.bot_ok, sites=excluded.sites, reasons=CASE WHEN excluded.reasons='' THEN profiles.reasons ELSE excluded.reasons END`,
			p.IP, ms(p.FirstSeen), ms(p.LastSeen), p.Hits, p.MaxScore, p.Bot, p.BotKind, p.BotOK, p.Sites, p.Reasons); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Profile(ip string) (Profile, bool) {
	var p Profile
	var f, l int64
	err := s.DB.QueryRow(`SELECT ip,first_seen,last_seen,hits,max_score,bot,bot_kind,bot_ok,sites,reasons FROM profiles WHERE ip=?`, ip).
		Scan(&p.IP, &f, &l, &p.Hits, &p.MaxScore, &p.Bot, &p.BotKind, &p.BotOK, &p.Sites, &p.Reasons)
	p.FirstSeen, p.LastSeen = fromMS(f), fromMS(l)
	return p, err == nil
}

// Ban — запись о бане.
type Ban struct {
	ID      int64
	IP      string
	At      time.Time
	Until   time.Time
	Score   int
	Reason  string
	Applied bool
	By      string
	Lifted  time.Time
}

func (s *Store) AddBan(b Ban) (int64, error) {
	r, err := s.DB.Exec(`INSERT INTO bans(ip,at,until,score,reason,applied,by) VALUES(?,?,?,?,?,?,?)`,
		b.IP, ms(b.At), ms(b.Until), b.Score, b.Reason, b.Applied, b.By)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// BanCount — сколько раз адрес банили (или «банили бы») с since.
func (s *Store) BanCount(ip string, since time.Time) int {
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM bans WHERE ip=? AND at>=? AND by='auto'`, ip, ms(since)).Scan(&n)
	return n
}

// LiftBan снимает действующие баны адреса.
func (s *Store) LiftBan(ip string, at time.Time) error {
	_, err := s.DB.Exec(`UPDATE bans SET lifted=? WHERE ip=? AND until>? AND lifted IS NULL`, ms(at), ip, ms(at))
	return err
}

// Bans — действующие (active=true) или последние баны.
func (s *Store) Bans(now time.Time, active bool, limit int) ([]Ban, error) {
	q := `SELECT id,ip,at,until,score,reason,applied,by,COALESCE(lifted,0) FROM bans`
	args := []any{}
	if active {
		q += ` WHERE until>? AND lifted IS NULL`
		args = append(args, ms(now))
	}
	q += ` ORDER BY at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		var b Ban
		var at, until, lifted int64
		if err := rows.Scan(&b.ID, &b.IP, &at, &until, &b.Score, &b.Reason, &b.Applied, &b.By, &lifted); err != nil {
			return nil, err
		}
		b.At, b.Until, b.Lifted = fromMS(at), fromMS(until), fromMS(lifted)
		out = append(out, b)
	}
	return out, rows.Err()
}

// IPBans — история банов адреса.
func (s *Store) IPBans(ip string) ([]Ban, error) {
	rows, err := s.DB.Query(`SELECT id,ip,at,until,score,reason,applied,by,COALESCE(lifted,0) FROM bans WHERE ip=? ORDER BY at DESC LIMIT 50`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		var b Ban
		var at, until, lifted int64
		rows.Scan(&b.ID, &b.IP, &at, &until, &b.Score, &b.Reason, &b.Applied, &b.By, &lifted)
		b.At, b.Until, b.Lifted = fromMS(at), fromMS(until), fromMS(lifted)
		out = append(out, b)
	}
	return out, rows.Err()
}

// Filter ленты «Кто приходил».
type Filter struct {
	IP       string
	Source   string
	Site     string
	BotKind  string // "", "human", "search", "ai", ...
	MinScore int
	Before   int64 // id, для «показать ещё»
	Limit    int
}

func (s *Store) Recent(f Filter) ([]Row, []int64, error) {
	var w []string
	var args []any
	if f.IP != "" {
		w, args = append(w, "ip=?"), append(args, f.IP)
	}
	if f.Source != "" {
		w, args = append(w, "source=?"), append(args, f.Source)
	}
	if f.Site != "" {
		w, args = append(w, "site=?"), append(args, f.Site)
	}
	switch f.BotKind {
	case "":
	case "human":
		w = append(w, "bot_kind=''")
	default:
		w, args = append(w, "bot_kind=?"), append(args, f.BotKind)
	}
	if f.MinScore > 0 {
		w, args = append(w, "score>=?"), append(args, f.MinScore)
	}
	if f.Before > 0 {
		w, args = append(w, "id<?"), append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := `SELECT id,ts,ip,source,kind,site,verb,path,status,ua,user,bot,bot_kind,score FROM events`
	if len(w) > 0 {
		q += " WHERE " + strings.Join(w, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []Row
	var ids []int64
	for rows.Next() {
		var r Row
		var id, ts int64
		if err := rows.Scan(&id, &ts, &r.IP, &r.Source, &r.Kind, &r.Site, &r.Verb, &r.Path, &r.Status, &r.UA, &r.User, &r.Bot, &r.BotKind, &r.Score); err != nil {
			return nil, nil, err
		}
		r.TS = fromMS(ts)
		out = append(out, r)
		ids = append(ids, id)
	}
	return out, ids, rows.Err()
}

// Count — число событий по виду с since (для сводки и сверки с journald).
func (s *Store) Count(source, kind string, since time.Time) (n, ips int) {
	s.DB.QueryRow(`SELECT count(*), count(DISTINCT ip) FROM events WHERE source=? AND (?='' OR kind=?) AND ts>=?`,
		source, kind, kind, ms(since)).Scan(&n, &ips)
	return
}

// CountBot — веб-запросы ботов вида kind с since.
func (s *Store) CountBot(kind string, since time.Time) (n, bots int) {
	s.DB.QueryRow(`SELECT count(*), count(DISTINCT bot) FROM events WHERE source='web' AND bot_kind=? AND ts>=?`,
		kind, ms(since)).Scan(&n, &bots)
	return
}

// Top — самые частые значения поля col среди событий.
func (s *Store) Top(col, where string, since time.Time, limit int, args ...any) ([][2]string, error) {
	switch col {
	case "ip", "site", "bot", "ua", "path", "user":
	default:
		return nil, fmt.Errorf("поле %q", col)
	}
	q := `SELECT ` + col + `, count(*) c FROM events WHERE ts>=?`
	if where != "" {
		q += " AND " + where
	}
	q += ` GROUP BY ` + col + ` ORDER BY c DESC LIMIT ?`
	rows, err := s.DB.Query(q, append(append([]any{ms(since)}, args...), limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var k string
		var c int
		rows.Scan(&k, &c)
		out = append(out, [2]string{k, fmt.Sprint(c)})
	}
	return out, rows.Err()
}

// Hourly — счётчик по часам (из свёрток) за последние n часов.
func (s *Store) Hourly(source, kind string, now time.Time, n int) []int {
	out := make([]int, n)
	start := now.Truncate(time.Hour).Add(-time.Duration(n-1) * time.Hour)
	rows, err := s.DB.Query(`SELECT hour, sum(n) FROM rollups WHERE source=? AND kind=? AND hour>=? GROUP BY hour`, source, kind, start.Unix())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var h int64
		var c int
		rows.Scan(&h, &c)
		i := int(time.Unix(h, 0).Sub(start) / time.Hour)
		if i >= 0 && i < n {
			out[i] = c
		}
	}
	return out
}

// Login — запомнить вход; true, если пара (пользователь, адрес) новая.
func (s *Store) Login(user, ip string, t time.Time) bool {
	r, err := s.DB.Exec(`INSERT INTO known_logins(user,ip,first,last) VALUES(?,?,?,?) ON CONFLICT(user,ip) DO NOTHING`, user, ip, ms(t), ms(t))
	if err != nil {
		return false
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		s.DB.Exec(`UPDATE known_logins SET last=? WHERE user=? AND ip=?`, ms(t), user, ip)
	}
	return n == 1
}

// KnownUser — входил ли этот пользователь хоть раз раньше.
func (s *Store) KnownUser(user string) bool {
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM known_logins WHERE user=?`, user).Scan(&n)
	return n > 0
}

// Allow — добавленное из панели или CLI в белый список.
func (s *Store) AddAllow(cidr, note string, at time.Time) error {
	_, err := s.DB.Exec(`INSERT INTO allow(cidr,note,at) VALUES(?,?,?) ON CONFLICT(cidr) DO UPDATE SET note=excluded.note`, cidr, note, ms(at))
	return err
}

func (s *Store) Allows() ([][2]string, error) {
	rows, err := s.DB.Query(`SELECT cidr, note FROM allow ORDER BY at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var c, n string
		rows.Scan(&c, &n)
		out = append(out, [2]string{c, n})
	}
	return out, rows.Err()
}

// Retain удаляет старое по срокам хранения.
func (s *Store) Retain(now time.Time, events, profiles, rollups time.Duration) error {
	for _, q := range []struct {
		sql string
		arg any
	}{
		{`DELETE FROM events WHERE ts<?`, ms(now.Add(-events))},
		{`DELETE FROM profiles WHERE last_seen<?`, ms(now.Add(-profiles))},
		{`DELETE FROM rollups WHERE hour<?`, now.Add(-rollups).Unix()},
		{`DELETE FROM bans WHERE until<?`, ms(now.Add(-profiles))},
	} {
		if _, err := s.DB.Exec(q.sql, q.arg); err != nil {
			return err
		}
	}
	return nil
}

// Truncate обрезает адрес для статистики: /24 для IPv4, /48 для IPv6.
func Truncate(a netip.Addr) string {
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String()
}
