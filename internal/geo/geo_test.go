package geo

import (
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// mk — маленькая база в формате DB-IP Lite.
func mk(t *testing.T, kind string) []byte {
	tr, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "DBIP-" + kind + "-Lite", IPVersion: 6, RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	ins := func(cidr string, v mmdbtype.Map) {
		_, n, _ := net.ParseCIDR(cidr)
		if err := tr.Insert(n, v); err != nil {
			t.Fatal(err)
		}
	}
	if kind == "country" {
		ins("203.0.113.0/25", mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("DE")}})
		ins("203.0.113.128/25", mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("KZ")}})
	} else {
		ins("203.0.113.0/25", mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(24940), "autonomous_system_organization": mmdbtype.String("Hetzner Online GmbH")})
		ins("203.0.113.128/25", mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(65001), "autonomous_system_organization": mmdbtype.String("Home Telecom")})
	}
	var b strings.Builder
	if _, err := tr.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return []byte(b.String())
}

func TestLookupAndUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := "country"
		if strings.Contains(r.URL.Path, "-asn-") {
			kind = "asn"
		}
		// Текущего месяца «ещё нет» — Update должен взять прошлый.
		if !strings.Contains(r.URL.Path, "2026-11") {
			http.NotFound(w, r)
			return
		}
		gz := gzip.NewWriter(w)
		gz.Write(mk(t, kind))
		gz.Close()
	}))
	defer srv.Close()
	dir := t.TempDir()
	d := Open(dir)
	if d.Ready() || d.Lookup(netip.MustParseAddr("203.0.113.5")) != (Info{}) {
		t.Fatal("без баз что-то нашлось")
	}
	if !Stale(dir, time.Now()) {
		t.Fatal("нет базы — не устарела?")
	}
	if err := Update(context.Background(), dir, srv.URL+"/dbip-%s-lite-%s.mmdb.gz", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	dc := d.Lookup(netip.MustParseAddr("203.0.113.5"))
	if dc.Country != "DE" || dc.ASN != 24940 || !dc.DC || dc.String() != "DE · AS24940 Hetzner Online GmbH" {
		t.Fatalf("хостинг: %+v", dc)
	}
	home := d.Lookup(netip.MustParseAddr("203.0.113.200"))
	if home.Country != "KZ" || home.DC {
		t.Fatalf("домашний: %+v", home)
	}
	// Битый файл не подменяет рабочий.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	defer bad.Close()
	if err := Update(context.Background(), dir, bad.URL+"/%s-%s.mmdb", time.Now()); err == nil {
		t.Fatal("битая база принята")
	}
	if _, err := os.Stat(filepath.Join(dir, CountryFile)); err != nil {
		t.Fatal("рабочая база пропала")
	}
	d.Reload()
	if d.Lookup(netip.MustParseAddr("203.0.113.5")).Country != "DE" {
		t.Fatal("после неудачного обновления база сломана")
	}
}

func TestIsHosting(t *testing.T) {
	for _, c := range []struct {
		asn  uint
		org  string
		want bool
	}{
		{16509, "AMAZON-02", true}, {13335, "Cloudflare, Inc.", false}, {65000, "Colombia Movil", false},
		{65000, "Some VPS Provider LLC", true}, {65000, "Kazakhtelecom JSC", false},
	} {
		if got := IsHosting(c.asn, c.org); got != c.want {
			t.Errorf("%d %q: %v", c.asn, c.org, got)
		}
	}
}
