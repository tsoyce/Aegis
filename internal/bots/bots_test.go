package bots

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

type fakeDNS struct {
	ptr map[string][]string
	a   map[string][]string
}

func (f fakeDNS) LookupAddr(_ context.Context, a string) ([]string, error) {
	if n, ok := f.ptr[a]; ok {
		return n, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: a, IsNotFound: true}
}

func (f fakeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if n, ok := f.a[h]; ok {
		return n, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func TestIdentify(t *testing.T) {
	cases := map[string]Kind{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":   Search,
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)": AI,
		"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":          AI,
		"TelegramBot (like TwitterBot)":                                              Preview,
		"curl/8.5.0":                                                                 Tool,
		"":                                                                           Tool,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1": Human,
		"SomeRandomCrawler/1.0": Other,
	}
	for ua, k := range cases {
		if got := Identify(ua).Kind; got != k {
			t.Errorf("%q: %q, ждали %q", ua, got, k)
		}
	}
}

func TestVerify(t *testing.T) {
	v := NewVerifier()
	v.R = fakeDNS{
		ptr: map[string][]string{
			"192.0.2.10": {"crawl-192-0-2-10.googlebot.com."},
			"192.0.2.11": {"crawl.googlebot.com.evil.example."},
			"192.0.2.12": {"crawl-x.googlebot.com."},               // PTR подделан, A не сходится
			"192.0.2.14": {"14.2.0.192.bc.googleusercontent.com."}, // v0.8.3: чужая машина в Google Cloud
		},
		a: map[string][]string{
			"crawl-192-0-2-10.googlebot.com":      {"192.0.2.10"},
			"crawl-x.googlebot.com":               {"192.0.2.99"},
			"14.2.0.192.bc.googleusercontent.com": {"192.0.2.14"},
		},
	}
	g := Identify("Googlebot/2.1")
	want := map[string]Verdict{"192.0.2.10": Genuine, "192.0.2.11": Fake, "192.0.2.12": Fake, "192.0.2.13": Fake, "192.0.2.14": Fake}
	for ip, w := range want {
		if got, _ := v.Check(context.Background(), g, netip.MustParseAddr(ip)); got != w {
			t.Errorf("%s: %v, ждали %v", ip, got, w)
		}
	}
}
