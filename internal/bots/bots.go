// Package bots узнаёт ботов по User-Agent и проверяет поисковики по DNS.
package bots

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Kind string

const (
	Human   Kind = ""        // не назвался ботом
	Search  Kind = "search"  // поисковик: проверяется по rDNS
	AI      Kind = "ai"      // ИИ-краулер
	Preview Kind = "preview" // превью ссылок в мессенджерах
	Tool    Kind = "tool"    // curl, python-requests, сканеры
	Other   Kind = "bot"     // прочие честные боты
)

// Bot — кем назвался гость.
type Bot struct {
	Name string
	Kind Kind
	// Домены, которыми должен кончаться rDNS. Пусто — DNS-проверки нет.
	Domains []string
}

// Поисковики с опубликованной проверкой через reverse + forward DNS.
var search = []Bot{
	// v0.8.3: без .googleusercontent.com — это имена любых арендованных машин
	// Google Cloud (*.bc.googleusercontent.com): сканер с UA Googlebot проходил
	// проверку и получал метку «свой» (замер 22.12: три адреса AS396982).
	{"Googlebot", Search, []string{".googlebot.com", ".google.com"}},
	{"Google-InspectionTool", Search, []string{".googlebot.com", ".google.com"}},
	{"bingbot", Search, []string{".search.msn.com"}},
	{"YandexBot", Search, []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"YandexImages", Search, []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"YandexMobileBot", Search, []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"Applebot", Search, []string{".applebot.apple.com"}},
	{"Baiduspider", Search, []string{".baidu.com", ".baidu.jp"}},
	{"PetalBot", Search, []string{".petalsearch.com"}},
	{"Mail.RU_Bot", Search, []string{".mail.ru"}},
	{"SeznamBot", Search, []string{".seznam.cz"}},
	{"DuckDuckBot", Search, nil}, // проверка только по списку адресов — в v1 не проверяем
}

// ИИ-краулеры. Список сверяется с открытым github.com/ai-robots-txt/ai.robots.txt.
var ai = []string{
	"GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-User", "Claude-SearchBot",
	"anthropic-ai", "CCBot", "PerplexityBot", "Perplexity-User", "Bytespider", "Amazonbot",
	"meta-externalagent", "meta-externalfetcher", "meta-webindexer", "FacebookBot", "cohere-ai", "Diffbot",
	"ImagesiftBot", "Omgilibot", "YouBot", "Timpibot", "AI2Bot", "Ai2Bot-Dolma", "Applebot-Extended",
	"DeepSeekBot", "MistralAI-User", "PanguBot", "Kangaroo Bot", "img2dataset", "Scrapy",
	"TikTokSpider", "Google-CloudVertexBot", "GoogleOther", "QualifiedBot", "iaskspider",
}

// AINames — ИИ-краулеры для правил nginx (v0.3).
func AINames() []string { return append([]string(nil), ai...) }

var preview = []string{
	"TelegramBot", "WhatsApp", "vkShare", "Slackbot", "facebookexternalhit", "Twitterbot",
	"Discordbot", "LinkedInBot", "SkypeUriPreview", "Viber", "redditbot", "Pinterestbot",
}

var tools = []string{
	"curl/", "Wget/", "python-requests", "python-urllib", "Go-http-client", "aiohttp", "httpx",
	"libwww-perl", "Java/", "okhttp", "zgrab", "masscan", "Nuclei", "sqlmap", "Nikto", "WPScan",
	"Expanse", "CensysInspect", "Palo Alto Networks", "l9explore", "l9tcpid", "fasthttp",
}

// Identify — кем назвался гость. Пустой UA — инструмент.
func Identify(ua string) Bot {
	if ua == "" || ua == "-" {
		return Bot{Name: "без UA", Kind: Tool}
	}
	l := strings.ToLower(ua)
	for _, b := range search {
		if strings.Contains(l, strings.ToLower(b.Name)) {
			return b
		}
	}
	for _, n := range ai {
		if strings.Contains(l, strings.ToLower(n)) {
			return Bot{Name: n, Kind: AI}
		}
	}
	for _, n := range preview {
		if strings.Contains(l, strings.ToLower(n)) {
			return Bot{Name: n, Kind: Preview}
		}
	}
	for _, n := range tools {
		if strings.Contains(l, strings.ToLower(n)) {
			return Bot{Name: strings.TrimRight(n, "/"), Kind: Tool}
		}
	}
	if strings.Contains(l, "bot") || strings.Contains(l, "crawl") || strings.Contains(l, "spider") {
		return Bot{Name: "бот", Kind: Other}
	}
	return Bot{Kind: Human}
}

// Verdict проверки поисковика.
type Verdict int

const (
	Unknown Verdict = iota // DNS не ответил — не наказываем
	Genuine
	Fake
)

// Resolver — DNS; подменяется в тестах.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Verifier проверяет «я Googlebot» по reverse + forward DNS с кешем на сутки.
type Verifier struct {
	R       Resolver
	TTL     time.Duration
	Timeout time.Duration

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	v  Verdict
	at time.Time
}

func NewVerifier() *Verifier {
	return &Verifier{R: net.DefaultResolver, TTL: 24 * time.Hour, Timeout: 3 * time.Second}
}

// Check возвращает вердикт и найденное имя хоста.
func (v *Verifier) Check(ctx context.Context, b Bot, ip netip.Addr) (Verdict, string) {
	if len(b.Domains) == 0 {
		return Unknown, ""
	}
	key := b.Name + " " + ip.String()
	v.mu.Lock()
	if v.cache == nil {
		v.cache = map[string]cached{}
	}
	if c, ok := v.cache[key]; ok && time.Since(c.at) < v.TTL {
		v.mu.Unlock()
		return c.v, ""
	}
	v.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, v.Timeout)
	defer cancel()
	verdict, host := v.check(ctx, b, ip)
	if verdict != Unknown {
		v.mu.Lock()
		v.cache[key] = cached{verdict, time.Now()}
		v.mu.Unlock()
	}
	return verdict, host
}

func (v *Verifier) check(ctx context.Context, b Bot, ip netip.Addr) (Verdict, string) {
	names, err := v.R.LookupAddr(ctx, ip.String())
	if err != nil {
		var de *net.DNSError
		if asDNS(err, &de) && de.IsNotFound {
			return Fake, "" // нет PTR у адреса, назвавшегося поисковиком
		}
		return Unknown, ""
	}
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if !hasSuffix(n, b.Domains) {
			continue
		}
		addrs, err := v.R.LookupHost(ctx, n)
		if err != nil {
			return Unknown, n
		}
		for _, a := range addrs {
			if p, err := netip.ParseAddr(a); err == nil && p.Unmap() == ip.Unmap() {
				return Genuine, n
			}
		}
	}
	if len(names) == 0 {
		return Fake, ""
	}
	return Fake, strings.TrimSuffix(names[0], ".")
}

func hasSuffix(n string, ds []string) bool {
	for _, d := range ds {
		if strings.HasSuffix(n, d) || n == strings.TrimPrefix(d, ".") {
			return true
		}
	}
	return false
}

func asDNS(err error, de **net.DNSError) bool {
	e, ok := err.(*net.DNSError)
	if ok {
		*de = e
	}
	return ok
}
