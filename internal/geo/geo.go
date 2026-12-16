// Package geo — страна и сеть (ASN) адреса по открытым базам DB-IP Lite
// (CC BY 4.0, «IP Geolocation by DB-IP», https://db-ip.com). v0.3.
//
// Базы — файлы MMDB в data_dir/geo; раз в месяц агент берёт свежие сам
// (geo.update = true) или их кладёт `aegis geo-update`. Нет баз — нет и
// гео: всё остальное работает как раньше.
package geo

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	CountryFile = "country.mmdb"
	ASNFile     = "asn.mmdb"
	// Источник по умолчанию: месячные файлы DB-IP Lite.
	DefaultURL = "https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz"
)

// Info — что известно об адресе.
type Info struct {
	Country string // ISO-код: RU, DE…
	ASN     uint
	Org     string
	DC      bool // сеть хостинга или облака: людей оттуда почти не бывает
}

// String — короткая подпись для экрана: «DE · AS24940 Hetzner Online GmbH».
func (i Info) String() string {
	var p []string
	if i.Country != "" {
		p = append(p, i.Country)
	}
	if i.ASN != 0 {
		p = append(p, fmt.Sprintf("AS%d %s", i.ASN, i.Org))
	}
	return strings.Join(p, " · ")
}

// DB — открытые базы; безопасна для одновременного чтения и замены.
type DB struct {
	Dir string

	mu      sync.RWMutex
	country *maxminddb.Reader
	asn     *maxminddb.Reader
	built   time.Time
	mtime   time.Time // файлов, открытых сейчас
}

// Open открывает базы из dir; отсутствие файлов — не ошибка.
func Open(dir string) *DB {
	d := &DB{Dir: dir}
	d.Reload()
	return d
}

// Reload перечитывает файлы (после обновления).
func (d *DB) Reload() error {
	var c, a *maxminddb.Reader
	var err error
	if p := filepath.Join(d.Dir, CountryFile); exists(p) {
		if c, err = maxminddb.Open(p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if p := filepath.Join(d.Dir, ASNFile); exists(p) {
		if a, err = maxminddb.Open(p); err != nil {
			if c != nil {
				c.Close()
			}
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	mt := d.filesTime()
	d.mu.Lock()
	d.mtime = mt
	oc, oa := d.country, d.asn
	d.country, d.asn = c, a
	d.built = time.Time{}
	if c != nil {
		d.built = c.Metadata.BuildTime()
	}
	d.mu.Unlock()
	if oc != nil {
		oc.Close()
	}
	if oa != nil {
		oa.Close()
	}
	return nil
}

// filesTime — время самого свежего файла баз.
func (d *DB) filesTime() time.Time {
	var t time.Time
	for _, f := range []string{CountryFile, ASNFile} {
		if st, err := os.Stat(filepath.Join(d.Dir, f)); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

// ReloadIfChanged — перечитать, если файлы подменили (aegis geo-update).
func (d *DB) ReloadIfChanged() error {
	d.mu.RLock()
	same := d.filesTime().Equal(d.mtime)
	d.mu.RUnlock()
	if same {
		return nil
	}
	return d.Reload()
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Ready — есть хоть одна база.
func (d *DB) Ready() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.country != nil || d.asn != nil
}

// Built — дата сборки базы стран (для «Здоровья»).
func (d *DB) Built() time.Time {
	if d == nil {
		return time.Time{}
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.built
}

func (d *DB) Lookup(ip netip.Addr) Info {
	var i Info
	if d == nil || !ip.IsValid() {
		return i
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.country != nil {
		var r struct {
			Country struct {
				ISO string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if d.country.Lookup(ip.Unmap()).Decode(&r) == nil {
			i.Country = r.Country.ISO
		}
	}
	if d.asn != nil {
		var r struct {
			ASN uint   `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if d.asn.Lookup(ip.Unmap()).Decode(&r) == nil {
			i.ASN, i.Org = r.ASN, r.Org
			i.DC = IsHosting(r.ASN, r.Org)
		}
	}
	return i
}

// Сети хостинга и облаков. Поисковики из облаков (Google, Microsoft)
// сюда тоже попадают, поэтому подтверждённый поисковик причину «дата-центр»
// не получает — это решает движок.
var hostingASN = map[uint]bool{
	16509: true, 14618: true, // Amazon
	15169: true, 396982: true, // Google, Google Cloud
	8075:   true,              // Microsoft
	14061:  true,              // DigitalOcean
	16276:  true,              // OVH
	24940:  true,              // Hetzner
	63949:  true,              // Akamai/Linode
	20473:  true,              // Vultr (Choopa)
	51167:  true,              // Contabo
	12876:  true,              // Scaleway
	45102:  true,              // Alibaba
	132203: true,              // Tencent
	31898:  true,              // Oracle
	9009:   true,              // M247
	60781:  true, 28753: true, // Leaseweb
	212238: true,               // Datacamp
	197540: true,               // netcup
	200019: true,               // Alexhost
	49981:  true,               // WorldStream
	36352:  true,               // ColoCrossing
	62904:  true,               // Eonix
	53667:  true,               // FranTech
	202425: true,               // IP Volume
	211252: true,               // Delis
	57523:  true,               // Chang Way
	47890:  true,               // Unmanaged
	215540: true,               // Global Connectivity Solutions
	48090:  true,               // Techoff
	213035: true,               // Serverion
	211298: true,               // Driftnet
	398324: true, 398705: true, // Censys
	13335: false, // Cloudflare: через WARP ходят люди
	16591: false, // Google Fiber — домашний провайдер
}

var hostingWords = []string{
	"hosting", "hostinger", "server", "cloud", "datacenter", "data center", "colocation", "vps",
	"dedicated", "amazon", "google", "microsoft", "digitalocean", "ovh", "hetzner", "linode",
	"akamai", "vultr", "choopa", "contabo", "scaleway", "alibaba", "tencent", "oracle",
	"leaseweb", "m247", "datacamp", "netcup", "selectel", "timeweb", "aeza", "beget",
	"firstbyte", "frantech", "buyvm", "racknerd", "hostwinds", "kamatera", "ionos",
}

// IsHosting — сеть похожа на хостинг: по номеру или по названию.
func IsHosting(asn uint, org string) bool {
	if v, ok := hostingASN[asn]; ok {
		return v
	}
	o := strings.ToLower(org)
	for _, w := range hostingWords {
		if strings.Contains(o, w) {
			return true
		}
	}
	return false
}

// Update скачивает обе базы за текущий месяц (или прошлый, если текущей
// ещё нет), проверяет, что они открываются, и подменяет файлы атомарно.
func Update(ctx context.Context, dir, urlTmpl string, now time.Time) error {
	if urlTmpl == "" {
		urlTmpl = DefaultURL
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	c := &http.Client{Timeout: 2 * time.Minute}
	for kind, file := range map[string]string{"country": CountryFile, "asn": ASNFile} {
		var err error
		for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
			if err = fetch(ctx, c, fmt.Sprintf(urlTmpl, kind, m.Format("2006-01")), filepath.Join(dir, file)); err == nil {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("база %s: %w", kind, err)
		}
	}
	return nil
}

func fetch(ctx context.Context, c *http.Client, url, dst string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "aegis-geo-update")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	var r io.Reader = resp.Body
	if strings.HasSuffix(url, ".gz") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	tmp := dst + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Предел — 512 МБ: базы Lite весят десятки мегабайт.
	if _, err := io.Copy(f, io.LimitReader(r, 512<<20)); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	if rd, err := maxminddb.Open(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("скачанный файл не читается: %w", err)
	} else {
		rd.Close()
	}
	return os.Rename(tmp, dst)
}

// Stale — базы нет или ей больше 35 дней.
func Stale(dir string, now time.Time) bool {
	st, err := os.Stat(filepath.Join(dir, CountryFile))
	return err != nil || now.Sub(st.ModTime()) > 35*24*time.Hour
}
