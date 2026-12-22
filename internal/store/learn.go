package store

// v0.5 «Опыт»: журнал меток, теневой журнал, счётчики признаков и снимки
// модели. Схема создаётся вместе с основной (learnSchema в Open).

import (
	"database/sql"
	"time"
)

const learnSchema = `
CREATE TABLE IF NOT EXISTS learn_labels (
	id INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	ip TEXT NOT NULL,
	bad INTEGER NOT NULL,        -- 1 плохой, 0 хороший
	weight REAL NOT NULL,
	source TEXT NOT NULL,        -- rule:scan, ban, manual, unban, allow, own, ssh_key, bot_ok, tenure
	hits INTEGER NOT NULL DEFAULT 0,
	feats TEXT NOT NULL DEFAULT '',
	done INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS learn_labels_at ON learn_labels(at);
CREATE INDEX IF NOT EXISTS learn_labels_done ON learn_labels(done);

CREATE TABLE IF NOT EXISTS learn_shadow (
	at INTEGER NOT NULL,
	ip TEXT NOT NULL,
	extra INTEGER NOT NULL,
	rule INTEGER NOT NULL,
	hits INTEGER NOT NULL,
	reasons TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS learn_shadow_at ON learn_shadow(at);

CREATE TABLE IF NOT EXISTS learn_features (
	key TEXT PRIMARY KEY,
	bad REAL NOT NULL,
	seen REAL NOT NULL,
	good REAL NOT NULL,
	hosting INTEGER NOT NULL,
	pts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS learn_models (
	version INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	body TEXT NOT NULL
);

-- v0.7: различные атакующие адреса по часам (норма для «осады»).
CREATE TABLE IF NOT EXISTS learn_hours (
	hour INTEGER PRIMARY KEY,    -- unix/3600
	n INTEGER NOT NULL
);

-- v0.7: предложения правил — пути сканеров, которые опыт нашёл сам.
-- state: accept — путь в правилах, reject — больше не предлагать.
CREATE TABLE IF NOT EXISTS rule_paths (
	path TEXT PRIMARY KEY,
	state TEXT NOT NULL,
	at INTEGER NOT NULL,
	who TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT ''
);
`

// LearnHour — атакующих адресов за час.
type LearnHour struct {
	Hour int64
	N    int
}

// LearnWriteHours — часы истории осады.
func (s *Store) LearnWriteHours(hs []LearnHour) error {
	for _, h := range hs {
		if _, err := s.DB.Exec(`INSERT OR REPLACE INTO learn_hours(hour,n) VALUES(?,?)`, h.Hour, h.N); err != nil {
			return err
		}
	}
	if len(hs) > 0 {
		_, err := s.DB.Exec(`DELETE FROM learn_hours WHERE hour<?`, hs[len(hs)-1].Hour-30*24)
		return err
	}
	return nil
}

// LearnHours — часы истории с since.
func (s *Store) LearnHours(since time.Time) ([]LearnHour, error) {
	rows, err := s.DB.Query(`SELECT hour,n FROM learn_hours WHERE hour>=? ORDER BY hour`, since.Unix()/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LearnHour
	for rows.Next() {
		var h LearnHour
		if err := rows.Scan(&h.Hour, &h.N); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// AttackHours — история осады из сырых событий: различные адреса со счётом
// > 0 по часам. Нужна на первом запуске v0.7, пока своей истории нет.
func (s *Store) AttackHours(since, before time.Time) ([]LearnHour, error) {
	rows, err := s.DB.Query(`SELECT ts/3600000 AS h, COUNT(DISTINCT ip) FROM events WHERE ts>=? AND ts<? AND score>0 GROUP BY h ORDER BY h`,
		ms(since), ms(before.Truncate(time.Hour)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LearnHour
	for rows.Next() {
		var h LearnHour
		if err := rows.Scan(&h.Hour, &h.N); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RulePath — решение человека о предложенном пути.
type RulePath struct {
	Path  string
	State string // accept | reject
	At    time.Time
	Who   string
	Note  string
}

// SetRulePath — принять или отклонить путь; пустой state — забыть решение.
func (s *Store) SetRulePath(r RulePath) error {
	if r.State == "" {
		_, err := s.DB.Exec(`DELETE FROM rule_paths WHERE path=?`, r.Path)
		return err
	}
	_, err := s.DB.Exec(`INSERT OR REPLACE INTO rule_paths(path,state,at,who,note) VALUES(?,?,?,?,?)`,
		r.Path, r.State, ms(r.At), r.Who, clip(r.Note, 500))
	return err
}

// RulePaths — все решения о путях, новые сверху.
func (s *Store) RulePaths() ([]RulePath, error) {
	rows, err := s.DB.Query(`SELECT path,state,at,who,note FROM rule_paths ORDER BY at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RulePath
	for rows.Next() {
		var r RulePath
		var at int64
		if err := rows.Scan(&r.Path, &r.State, &at, &r.Who, &r.Note); err != nil {
			return nil, err
		}
		r.At = fromMS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LearnModel — снимок модели по версии (для отката).
func (s *Store) LearnModel(version int) ([]byte, time.Time, error) {
	var at int64
	var body string
	err := s.DB.QueryRow(`SELECT at,body FROM learn_models WHERE version=?`, version).Scan(&at, &body)
	return []byte(body), fromMS(at), err
}

// LearnVersions — сохранённые версии снимков, новые сверху.
func (s *Store) LearnVersions() ([]int, error) {
	rows, err := s.DB.Query(`SELECT version FROM learn_models ORDER BY version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if rows.Scan(&v) == nil {
			out = append(out, v)
		}
	}
	return out, rows.Err()
}

// LearnLabel — метка из независимого источника.
type LearnLabel struct {
	ID     int64
	At     time.Time
	IP     string
	Bad    bool
	Weight float64
	Source string
	Hits   int
	Feats  string // ключи признаков через пробел
}

// LearnShadow — «опыт добавил бы +Extra» в момент, когда адрес впервые за
// сутки поднялся выше порога.
type LearnShadow struct {
	At      time.Time
	IP      string
	Extra   int
	Rule    int
	Hits    int
	Reasons string
}

// LearnFeature — счётчики одного признака.
type LearnFeature struct {
	Key             string
	Bad, Seen, Good float64
	Hosting         bool
	Pts             float64
}

// LearnWrite пишет метки и теневые записи одной транзакцией.
func (s *Store) LearnWrite(ls []LearnLabel, sh []LearnShadow) error {
	if len(ls) == 0 && len(sh) == 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, l := range ls {
		if _, err := tx.Exec(`INSERT INTO learn_labels(at,ip,bad,weight,source,hits,feats) VALUES(?,?,?,?,?,?,?)`,
			ms(l.At), l.IP, b2i(l.Bad), l.Weight, l.Source, l.Hits, clip(l.Feats, 4000)); err != nil {
			return err
		}
	}
	for _, r := range sh {
		if _, err := tx.Exec(`INSERT INTO learn_shadow(at,ip,extra,rule,hits,reasons) VALUES(?,?,?,?,?,?)`,
			ms(r.At), r.IP, r.Extra, r.Rule, r.Hits, clip(r.Reasons, 1000)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// LearnLabels — метки с since; pending — только ещё не выученные.
func (s *Store) LearnLabels(since time.Time, pending bool) ([]LearnLabel, error) {
	q := `SELECT id,at,ip,bad,weight,source,hits,feats FROM learn_labels WHERE at>=?`
	if pending {
		q += ` AND done=0`
	}
	rows, err := s.DB.Query(q+` ORDER BY at`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LearnLabel
	for rows.Next() {
		var l LearnLabel
		var at int64
		var bad int
		if err := rows.Scan(&l.ID, &at, &l.IP, &bad, &l.Weight, &l.Source, &l.Hits, &l.Feats); err != nil {
			return nil, err
		}
		l.At, l.Bad = fromMS(at), bad == 1
		out = append(out, l)
	}
	return out, rows.Err()
}

// LearnDoneBefore отмечает выученными метки до cut; метки «ban» — только
// до banCut: бан учится через сутки, если его не сняли руками.
func (s *Store) LearnDoneBefore(cut, banCut time.Time) error {
	_, err := s.DB.Exec(`UPDATE learn_labels SET done=1 WHERE done=0 AND at<=? AND (source!='ban' OR at<=?)`, ms(cut), ms(banCut))
	return err
}

// LearnShadows — теневые записи с since.
func (s *Store) LearnShadows(since time.Time) ([]LearnShadow, error) {
	rows, err := s.DB.Query(`SELECT at,ip,extra,rule,hits,reasons FROM learn_shadow WHERE at>=? ORDER BY at`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LearnShadow
	for rows.Next() {
		var r LearnShadow
		var at int64
		if err := rows.Scan(&at, &r.IP, &r.Extra, &r.Rule, &r.Hits, &r.Reasons); err != nil {
			return nil, err
		}
		r.At = fromMS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LearnSave — счётчики признаков (изменённые и удалённые) и снимок модели.
func (s *Store) LearnSave(fs []LearnFeature, gone []string, version int, at time.Time, body []byte) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT INTO learn_features(key,bad,seen,good,hosting,pts) VALUES(?,?,?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET bad=excluded.bad, seen=excluded.seen, good=excluded.good, hosting=excluded.hosting, pts=excluded.pts`)
	if err != nil {
		return err
	}
	for _, f := range fs {
		if _, err := st.Exec(f.Key, f.Bad, f.Seen, f.Good, b2i(f.Hosting), f.Pts); err != nil {
			return err
		}
	}
	st.Close()
	for _, k := range gone {
		if _, err := tx.Exec(`DELETE FROM learn_features WHERE key=?`, k); err != nil {
			return err
		}
	}
	if body != nil {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO learn_models(version,at,body) VALUES(?,?,?)`, version, ms(at), string(body)); err != nil {
			return err
		}
		// Хранить пять последних снимков: откат — в v0.7.
		if _, err := tx.Exec(`DELETE FROM learn_models WHERE version<=?`, version-5); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LearnLoad — все счётчики и последний снимок модели (nil, если нет).
func (s *Store) LearnLoad() ([]LearnFeature, int, time.Time, []byte, error) {
	rows, err := s.DB.Query(`SELECT key,bad,seen,good,hosting,pts FROM learn_features`)
	if err != nil {
		return nil, 0, time.Time{}, nil, err
	}
	var fs []LearnFeature
	for rows.Next() {
		var f LearnFeature
		var h int
		if err := rows.Scan(&f.Key, &f.Bad, &f.Seen, &f.Good, &h, &f.Pts); err != nil {
			rows.Close()
			return nil, 0, time.Time{}, nil, err
		}
		f.Hosting = h == 1
		fs = append(fs, f)
	}
	rows.Close()
	var v int
	var at int64
	var body string
	err = s.DB.QueryRow(`SELECT version,at,body FROM learn_models ORDER BY version DESC LIMIT 1`).Scan(&v, &at, &body)
	if err == sql.ErrNoRows {
		return fs, 0, time.Time{}, nil, nil
	}
	if err != nil {
		return fs, 0, time.Time{}, nil, err
	}
	return fs, v, fromMS(at), []byte(body), nil
}

// Tenured — адреса со стажем: впервые не позже since, были после active,
// ни разу не набрали счёта по правилам.
func (s *Store) Tenured(since, active time.Time) (map[string]bool, error) {
	rows, err := s.DB.Query(`SELECT ip FROM profiles WHERE first_seen<=? AND last_seen>=? AND max_score=0`, ms(since), ms(active))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			out[ip] = true
		}
	}
	return out, rows.Err()
}

// LearnRetain — сроки хранения журналов опыта.
func (s *Store) LearnRetain(now time.Time) error {
	if _, err := s.DB.Exec(`DELETE FROM learn_labels WHERE at<? AND done=1`, ms(now.Add(-90*24*time.Hour))); err != nil {
		return err
	}
	_, err := s.DB.Exec(`DELETE FROM learn_shadow WHERE at<?`, ms(now.Add(-30*24*time.Hour)))
	return err
}

// EachEvent обходит события с since по времени (для повтора на истории).
func (s *Store) EachEvent(since time.Time, f func(Row) error) error {
	rows, err := s.DB.Query(`SELECT ts,ip,source,kind,site,verb,path,status,ua,user,bot,bot_kind,score FROM events WHERE ts>=? ORDER BY ts, id`, ms(since))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Row
		var ts int64
		if err := rows.Scan(&ts, &r.IP, &r.Source, &r.Kind, &r.Site, &r.Verb, &r.Path, &r.Status, &r.UA, &r.User, &r.Bot, &r.BotKind, &r.Score); err != nil {
			return err
		}
		r.TS = fromMS(ts)
		if err := f(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// DropAllowLabels — v0.8.4: адрес убран из белого списка, метка «свой»,
// поставленная при добавлении, больше не верна.
func (s *Store) DropAllowLabels(ip string) error {
	_, err := s.DB.Exec(`DELETE FROM learn_labels WHERE ip=? AND source='allow'`, ip)
	return err
}
