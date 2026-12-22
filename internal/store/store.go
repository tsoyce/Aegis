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

-- v0.3: правила ботов по сайтам (site/bot могут быть «*»).
CREATE TABLE IF NOT EXISTS bot_rules (
	site TEXT NOT NULL,
	bot TEXT NOT NULL,
	action TEXT NOT NULL,
	PRIMARY KEY (site, bot)
);

-- v0.3: журнал действий людей (панель, командная строка).
CREATE TABLE IF NOT EXISTS audit (
	at INTEGER NOT NULL,
	who TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);

-- v0.4: замок панели — доверенные сети и устройства (устройство — хеш
-- случайного ключа из cookie, сам ключ в базе не хранится).
CREATE TABLE IF NOT EXISTS panel_trust (
	id INTEGER PRIMARY KEY,
	kind TEXT NOT NULL,
	value TEXT NOT NULL UNIQUE,
	note TEXT NOT NULL,
	who TEXT NOT NULL,
	at INTEGER NOT NULL,
	last_used INTEGER NOT NULL DEFAULT 0,
	last_ip TEXT NOT NULL DEFAULT ''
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
	if _, err := db.Exec(schema + learnSchema); err != nil {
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

// BanCount — сколько раз адрес банили (или «банили бы») с since. v0.8.4:
// снятый руками бан — ошибка, следующий срок он не удлиняет.
func (s *Store) BanCount(ip string, since time.Time) int {
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM bans WHERE ip=? AND at>=? AND by='auto' AND lifted IS NULL`, ip, ms(since)).Scan(&n)
	return n
}

// Offender — адрес или подсеть, которых банили не раз (v0.8.4).
type Offender struct {
	IP          string
	Bans        int
	First, Last time.Time // начало первого и последнего бана
	Until       time.Time
	Reason      string // за что последний
}

// Offenders — банили сами правила, не меньше двух раз с since; снятые руками
// баны не в счёт.
func (s *Store) Offenders(since time.Time, limit int) ([]Offender, error) {
	rows, err := s.DB.Query(`SELECT g.ip, g.n, g.a, b.at, b.until, b.reason FROM
		(SELECT ip, count(*) AS n, min(at) AS a, max(id) AS last FROM bans
			WHERE at>=? AND by='auto' AND lifted IS NULL GROUP BY ip HAVING count(*)>1) g
		JOIN bans b ON b.id=g.last ORDER BY g.n DESC, b.at DESC LIMIT ?`, ms(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Offender
	for rows.Next() {
		var o Offender
		var a, at, until int64
		if err := rows.Scan(&o.IP, &o.Bans, &a, &at, &until, &o.Reason); err != nil {
			return nil, err
		}
		o.First, o.Last, o.Until = fromMS(a), fromMS(at), fromMS(until)
		out = append(out, o)
	}
	return out, rows.Err()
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

// BanStats — v0.3: баны за период для недельного отчёта.
type BanStats struct{ All, Applied, Nets, Manual int }

func (s *Store) BanStats(since time.Time) BanStats {
	var b BanStats
	s.DB.QueryRow(`SELECT count(*), COALESCE(SUM(applied),0), COALESCE(SUM(instr(ip,'/')>0),0), COALESCE(SUM(by<>'auto'),0)
		FROM bans WHERE at>=?`, ms(since)).Scan(&b.All, &b.Applied, &b.Nets, &b.Manual)
	return b
}

// NewLogins — пары «пользователь, адрес», впервые вошедшие после since.
func (s *Store) NewLogins(since time.Time) ([][2]string, error) {
	rows, err := s.DB.Query(`SELECT user, ip FROM known_logins WHERE first>=? ORDER BY first`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var u, ip string
		rows.Scan(&u, &ip)
		out = append(out, [2]string{u, ip})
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

func (s *Store) DelAllow(cidr string) error {
	_, err := s.DB.Exec(`DELETE FROM allow WHERE cidr=?`, cidr)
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

// AuditRow — запись журнала действий (v0.3).
type AuditRow struct {
	At                        time.Time
	Who, Action, Target, Note string
}

func (s *Store) AddAudit(a AuditRow) error {
	_, err := s.DB.Exec(`INSERT INTO audit(at,who,action,target,note) VALUES(?,?,?,?,?)`,
		ms(a.At), clip(a.Who, 120), a.Action, clip(a.Target, 120), clip(a.Note, 500))
	return err
}

func (s *Store) Audit(limit int) ([]AuditRow, error) {
	rows, err := s.DB.Query(`SELECT at,who,action,target,note FROM audit ORDER BY at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var a AuditRow
		var at int64
		if err := rows.Scan(&at, &a.Who, &a.Action, &a.Target, &a.Note); err != nil {
			return nil, err
		}
		a.At = fromMS(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// Trust — доверенная сеть (kind net, value — префикс) или устройство
// (kind device, value — sha256 ключа устройства). v0.4.
type Trust struct {
	ID           int64
	Kind, Value  string
	Note, Who    string
	At, LastUsed time.Time
	LastIP       string
}

func (s *Store) AddTrust(t Trust) error {
	_, err := s.DB.Exec(`INSERT INTO panel_trust(kind,value,note,who,at) VALUES(?,?,?,?,?)
		ON CONFLICT(value) DO UPDATE SET note=excluded.note`, t.Kind, t.Value, clip(t.Note, 120), clip(t.Who, 120), ms(t.At))
	return err
}

func (s *Store) DelTrust(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM panel_trust WHERE id=?`, id)
	return err
}

func (s *Store) TouchTrust(id int64, ip string, at time.Time) {
	s.DB.Exec(`UPDATE panel_trust SET last_used=?, last_ip=? WHERE id=?`, ms(at), ip, id)
}

func (s *Store) Trusts() ([]Trust, error) {
	rows, err := s.DB.Query(`SELECT id,kind,value,note,who,at,last_used,last_ip FROM panel_trust ORDER BY kind,at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Trust
	for rows.Next() {
		var t Trust
		var at, lu int64
		if err := rows.Scan(&t.ID, &t.Kind, &t.Value, &t.Note, &t.Who, &at, &lu, &t.LastIP); err != nil {
			return nil, err
		}
		t.At, t.LastUsed = fromMS(at), fromMS(lu)
		out = append(out, t)
	}
	return out, rows.Err()
}

// BotRule — правило бота (v0.3); действие allow|slow|block.
type BotRule struct{ Site, Bot, Action string }

func (s *Store) BotRules() ([]BotRule, error) {
	rows, err := s.DB.Query(`SELECT site,bot,action FROM bot_rules ORDER BY site,bot`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BotRule
	for rows.Next() {
		var r BotRule
		if err := rows.Scan(&r.Site, &r.Bot, &r.Action); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetBotRules заменяет все правила разом: панель шлёт полный набор.
func (s *Store) SetBotRules(rs []BotRule) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM bot_rules`); err != nil {
		return err
	}
	for _, r := range rs {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO bot_rules(site,bot,action) VALUES(?,?,?)`, r.Site, r.Bot, r.Action); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BotHits — запросы ботов по сайтам из свёрток (source «bot»: kind — имя
// бота, bucket — сайт).
type BotHit struct {
	Site, Bot string
	N         int
}

func (s *Store) BotHits(since time.Time) ([]BotHit, error) {
	rows, err := s.DB.Query(`SELECT bucket,kind,SUM(n) AS c FROM rollups WHERE source='bot' AND hour>=?
		GROUP BY bucket,kind ORDER BY c DESC`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BotHit
	for rows.Next() {
		var h BotHit
		if err := rows.Scan(&h.Site, &h.Bot, &h.N); err != nil {
			return nil, err
		}
		out = append(out, h)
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
