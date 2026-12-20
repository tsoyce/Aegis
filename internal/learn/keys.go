package learn

import (
	"regexp"
	"strings"
)

// Ключи признаков: приставка — детектор.
//
//	p:/путь/{n}   пути (шаблон без query, по всему серверу)
//	n:198.51.100.0/24  сеть /24 или /48
//	a:AS64500     сеть по ASN (только с гео)
//	u:Chrome/89   клиент: семейство и мажорная версия
//	c:12          v0.7: кампания (только в причинах, не счётчик)
const (
	kPath   = "p:"
	kNet    = "n:"
	kASN    = "a:"
	kClient = "u:"
	kCamp   = "c:"
)

var (
	reUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reHex  = regexp.MustCompile(`[0-9a-f]{12,}`)
	reNum  = regexp.MustCompile(`[0-9]+`)
	reVer  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 ._-]*?)/v?([0-9]+)`)
	reLib  = regexp.MustCompile(`(?i)(python-requests|python-urllib|aiohttp|httpx|go-http-client|curl|wget|libwww-perl|okhttp|java|apache-httpclient|axios|node-fetch|undici|scrapy|zgrab|masscan|nmap|nuclei|httpclient|guzzle|postmanruntime|fasthttp)[/ ]?v?([0-9]+)?`)
	reBr   = regexp.MustCompile(`(Edg|OPR|YaBrowser|Firefox|Chrome|CriOS|FxiOS)/([0-9]+)`)
	reSaf  = regexp.MustCompile(`Version/([0-9]+)[^ ]* (?:Mobile/[^ ]+ )?Safari/`)
)

// PathKey — шаблон пути: нижний регистр, без query и фрагмента, uuid и
// длинный hex → {h}, числа → {n}, не длиннее 80 символов. Так /post/123 и
// /post/456 — один признак, а /.env — свой.
func PathKey(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "" {
		path = "/"
	}
	p := strings.ToLower(path)
	// Регулярные выражения — самое дорогое на событие: без цифр они не нужны.
	if strings.ContainsAny(p, "0123456789") {
		p = reUUID.ReplaceAllString(p, "{h}")
		p = reHex.ReplaceAllString(p, "{h}")
		p = reNum.ReplaceAllString(p, "{n}")
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 80 {
		p = p[:80]
	}
	return kPath + p
}

// ClientKey — семейство клиента и мажорная версия: «Chrome/89»,
// «python-requests/2», «(пусто)». Версия нужна: боты любят старые браузеры.
func ClientKey(ua string) string {
	ua = strings.TrimSpace(ua)
	switch {
	case ua == "" || ua == "-":
		return kClient + "(пусто)"
	}
	if m := reLib.FindStringSubmatch(ua); m != nil && !strings.Contains(ua, "Mozilla/") {
		k := strings.ToLower(m[1])
		if m[2] != "" {
			k += "/" + m[2]
		}
		return kClient + k
	}
	if m := reBr.FindAllStringSubmatch(ua, -1); m != nil {
		// Edge и Opera пишут и Chrome: берём первое более узкое имя.
		best := m[0]
		for _, x := range m {
			if x[1] != "Chrome" {
				best = x
				break
			}
		}
		return kClient + best[1] + "/" + best[2]
	}
	if m := reSaf.FindStringSubmatch(ua); m != nil {
		return kClient + "Safari/" + m[1]
	}
	if m := reVer.FindStringSubmatch(ua); m != nil {
		n := m[1]
		if len(n) > 30 {
			n = n[:30]
		}
		return kClient + n + "/" + m[2]
	}
	n := ua
	if i := strings.IndexAny(n, " ;("); i > 0 {
		n = n[:i]
	}
	if len(n) > 30 {
		n = n[:30]
	}
	return kClient + n
}

// detector — по приставке ключа.
func detector(key string) string {
	switch {
	case strings.HasPrefix(key, kPath):
		return DetPaths
	case strings.HasPrefix(key, kNet), strings.HasPrefix(key, kASN):
		return DetNets
	case strings.HasPrefix(key, kClient):
		return DetClient
	}
	return ""
}
