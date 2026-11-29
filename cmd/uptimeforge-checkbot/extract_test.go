package main

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// The messages below are what people paste in the topic, written the way the
// Bot API hands them over: plain text plus entities whose offsets count
// UTF-16 units. Offsets are always computed from substrings, never by hand.

const (
	testBot = "@uf_check_bot"

	uuidR  = "5f3c8a2e-1b7d-4c9e-a2f0-7d6e5b4c3a21"
	uuidWS = "b831381d-6324-4d53-ad4f-8cda48b30811"

	vlessR = "vless://" + uuidR + "@194.26.229.27:443?type=tcp&security=reality" +
		"&pbk=Zr9kQe3vW1xYtP0aLmN2bC4dF6gH8jK0lM2nO4pQ6rS&fp=chrome&sni=www.microsoft.com" +
		"&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision"
	vlessWS = "vless://" + uuidWS + "@de1.shadowq.cc:443?type=ws&security=tls&path=%2Fws" +
		"&host=de1.shadowq.cc&sni=de1.shadowq.cc"
	trojanPass = "Tr0janPa55word"
	trojanG    = "trojan://" + trojanPass + "@pl.videofinder.link:443?type=grpc&security=tls" +
		"&serviceName=tun&sni=pl.videofinder.link"
	hy2Pass   = "Hy2Secr3t"
	hy2Link   = "hy2://" + hy2Pass + "@91.108.4.10:443?sni=fin.example.net&obfs=salamander&obfs-password=0bfsPa55"
	socksPass = "S0cksPa55"
	socksLink = "socks5://user:" + socksPass + "@203.0.113.7:1080"

	mtSecret = "ee0123456789abcdef0123456789abcdef7777772e676f6f676c652e636f6d"
	tgProxy  = "tg://proxy?server=149.154.167.50&port=443&secret=" + mtSecret
	tmeProxy = "t.me/proxy?server=mt.shadowq.cc&port=8443&secret=" + mtSecret

	ssPass       = "Secr3tPa55"
	ssLegacyPass = "LegacyPa55"
	vmessID      = "0d5c7b9e-3f41-4a8e-9c2d-61b0e7f4a385"
	subToken     = "AbC123xYz789QweRty"
)

var (
	ssUser = base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:" + ssPass))
	ssLink = "ss://" + ssUser + "@45.83.180.187:8388#%F0%9F%87%AA%F0%9F%87%AA%20Estonia"
	ssBody = base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:" + ssLegacyPass + "@146.19.143.168:8388"))
	ssOld  = "ss://" + ssBody + "#Legacy"

	vmessJSON = `{"v":"2","ps":"🇳🇱 Нидерланды","add":"nl1.shadowq.cc","port":"443","id":"` + vmessID +
		`","aid":"0","scy":"auto","net":"ws","type":"none","host":"nl1.shadowq.cc","path":"/ws","tls":"tls","sni":"nl1.shadowq.cc"}`
	vmessLink   = "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	vmessBadAdd = "vmess://" + base64.StdEncoding.EncodeToString([]byte(
		`{"v":"2","add":"<b>SECRETID</b>","port":"443","id":"`+vmessID+`","net":"tcp"}`))
	vmessTCP = "vmess://" + base64.StdEncoding.EncodeToString([]byte(
		`{"v":"2","ps":"x","add":"5.6.7.8","port":8080,"id":"`+vmessID+`","net":"tcp","tls":""}`))
)

// es describes an entity by the substring it covers (must occur exactly once
// in the message); url is for text_link.
type es struct{ typ, sub, url string }

var mention = es{typ: "mention", sub: testBot}

func u16len(s string) int { return len(utf16.Encode([]rune(s))) }

func entities(t *testing.T, text string, specs []es) []Entity {
	t.Helper()
	var out []Entity
	for _, s := range specs {
		if n := strings.Count(text, s.sub); n != 1 {
			t.Fatalf("entity substring %q occurs %d times in the message", s.sub, n)
		}
		i := strings.Index(text, s.sub)
		e := Entity{Type: s.typ, Offset: u16len(text[:i]), Length: u16len(s.sub), URL: s.url}
		if got := EntityText(text, e); got != s.sub {
			t.Fatalf("helper built a wrong entity: covers %q, want %q", got, s.sub)
		}
		out = append(out, e)
	}
	return out
}

func TestExtract(t *testing.T) {
	const two = "ℹ️ Проверяю первое из сообщения"
	cases := []struct {
		name string
		text string
		ents []es
		raw  string
		kind TargetKind
		note string
		api  string // "" with raw "" means: nothing to check
	}{
		// Share links.
		{name: "key on the next line", text: testBot + " проверь пожалуйста\n" + vlessR, ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "remark with encoded spaces and emoji",
			text: testBot + " не коннектится 😢\n" + vlessR + "#🇩🇪%20Германия%20%7C%20Shadowq", ents: []es{mention},
			raw: vlessR + "#🇩🇪%20Германия%20%7C%20Shadowq", kind: KindShare, api: vlessR},
		{name: "remark with raw spaces ends at the space", text: testBot + "\n" + vlessR + "#🇫🇮 Финляндия 2", ents: []es{mention},
			raw: vlessR + "#🇫🇮", kind: KindShare, api: vlessR},
		{name: "pre block with text around", text: testBot + " вот ключ, с утра не работает:\n" + vlessWS + "\nспасибо!",
			ents: []es{mention, {typ: "pre", sub: vlessWS}}, raw: vlessWS, kind: KindShare, api: vlessWS},
		{name: "inline code glued to words is cut at the entity", text: testBot + " ключ:" + vlessWS + "работает?",
			ents: []es{mention, {typ: "code", sub: vlessWS}}, raw: vlessWS, kind: KindShare, api: vlessWS},
		{name: "angle brackets", text: testBot + " <" + vlessR + ">", ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "trailing dot", text: testBot + " проверь " + trojanG + ".", ents: []es{mention},
			raw: trojanG, kind: KindShare, api: trojanG},
		{name: "parentheses and comma", text: testBot + " ключ (" + trojanG + "), спасибо", ents: []es{mention},
			raw: trojanG, kind: KindShare, api: trojanG},
		{name: "guillemets", text: testBot + " «" + vlessR + "»", ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "two keys: the first, with a note", text: testBot + "\n1) " + vlessR + "\n2) " + trojanG, ents: []es{mention},
			raw: vlessR, kind: KindShare, note: two, api: vlessR},
		{name: "same key twice is one target", text: testBot + " " + vlessR + "\nещё раз: " + vlessR + "#дубль", ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "key behind a text_link", text: testBot + " вот ссылка: Подключиться",
			ents: []es{mention, {typ: "text_link", sub: "Подключиться", url: vlessR}}, raw: vlessR, kind: KindShare, api: vlessR},
		{name: "vmess base64", text: testBot + " " + vmessLink, ents: []es{mention},
			raw: vmessLink, kind: KindShare, api: vmessLink},
		{name: "shadowsocks SIP002 with remark", text: testBot + " ss ключ: " + ssLink, ents: []es{mention},
			raw: ssLink, kind: KindShare, api: "ss://" + ssUser + "@45.83.180.187:8388"},
		{name: "shadowsocks legacy base64", text: testBot + "\n" + ssOld, ents: []es{mention},
			raw: ssOld, kind: KindShare, api: "ss://" + ssBody},
		{name: "hy2 is still a share link (the API refuses it)", text: testBot + " " + hy2Link, ents: []es{mention},
			raw: hy2Link, kind: KindShare, api: hy2Link},
		{name: "hysteria2 long scheme", text: testBot + " hysteria2://pw@91.108.4.10:8443?sni=a.b#FI", ents: []es{mention},
			raw: "hysteria2://pw@91.108.4.10:8443?sni=a.b#FI", kind: KindShare, api: "hysteria2://pw@91.108.4.10:8443?sni=a.b"},
		{name: "socks5 link", text: testBot + " " + socksLink, ents: []es{mention},
			raw: socksLink, kind: KindShare, api: socksLink},
		{name: "uppercase scheme", text: testBot + " VLESS://" + uuidR + "@1.2.3.4:443?security=tls", ents: []es{mention},
			raw: "VLESS://" + uuidR + "@1.2.3.4:443?security=tls", kind: KindShare, api: "VLESS://" + uuidR + "@1.2.3.4:443?security=tls"},
		{name: "email entity Telegram put inside a key does not split it", text: testBot + " " + vlessWS,
			ents: []es{mention, {typ: "email", sub: uuidWS + "@de1.shadowq.cc"}}, raw: vlessWS, kind: KindShare, api: vlessWS},
		{name: "key beats an earlier site", text: testBot + " сайт https://shadowq.cc открывается, а ключ нет: " + vlessR,
			ents: []es{mention}, raw: vlessR, kind: KindShare, api: vlessR},
		{name: "channel footer after a key", text: testBot + "\n" + vlessWS + "\n\nНаш канал: https://t.me/shadowqvpn",
			ents: []es{mention, {typ: "pre", sub: vlessWS}, {typ: "url", sub: "https://t.me/shadowqvpn"}},
			raw:  vlessWS, kind: KindShare, api: vlessWS},
		{name: "photo caption with emoji before the key", text: "Скрин 📸 " + testBot + " ключ 👇\n" + vlessR,
			ents: []es{mention, {typ: "code", sub: vlessR}}, raw: vlessR, kind: KindShare, api: vlessR},

		// Telegram proxies.
		{name: "tg proxy", text: testBot + " прокси не работает " + tgProxy, ents: []es{mention},
			raw: tgProxy, kind: KindTGProxy, api: tgProxy},
		{name: "t.me proxy without a scheme", text: testBot + "\n" + tmeProxy, ents: []es{mention},
			raw: tmeProxy, kind: KindTGProxy, api: "https://" + tmeProxy},
		{name: "https t.me proxy with a url entity",
			text: testBot + " Прокси для телеги: https://t.me/proxy?server=149.154.167.50&port=443&secret=" + mtSecret,
			ents: []es{mention, {typ: "url", sub: "https://t.me/proxy?server=149.154.167.50&port=443&secret=" + mtSecret}},
			raw:  "https://t.me/proxy?server=149.154.167.50&port=443&secret=" + mtSecret, kind: KindTGProxy,
			api: "https://t.me/proxy?server=149.154.167.50&port=443&secret=" + mtSecret},
		{name: "t.me proxy with &amp; copied from HTML",
			text: testBot + " t.me/proxy?server=mt.shadowq.cc&amp;port=8443&amp;secret=" + mtSecret + ",", ents: []es{mention},
			raw: tmeProxy, kind: KindTGProxy, api: "https://" + tmeProxy},
		{name: "www.telegram.me proxy is sent as t.me",
			text: testBot + " https://www.telegram.me/proxy?server=mt.shadowq.cc&port=443&secret=" + mtSecret, ents: []es{mention},
			raw: "https://www.telegram.me/proxy?server=mt.shadowq.cc&port=443&secret=" + mtSecret, kind: KindTGProxy,
			api: "https://t.me/proxy?server=mt.shadowq.cc&port=443&secret=" + mtSecret},
		{name: "tg socks", text: testBot + " tg://socks?server=1.2.3.4&port=1080&user=u&pass=p", ents: []es{mention},
			raw: "tg://socks?server=1.2.3.4&port=1080&user=u&pass=p", kind: KindTGSocks,
			api: "tg://socks?server=1.2.3.4&port=1080&user=u&pass=p"},
		{name: "t.me socks", text: testBot + " t.me/socks?server=1.2.3.4&port=1080", ents: []es{mention},
			raw: "t.me/socks?server=1.2.3.4&port=1080", kind: KindTGSocks, api: "https://t.me/socks?server=1.2.3.4&port=1080"},

		// Sites.
		{name: "site in a question", text: testBot + " а у вас https://www.youtube.com/watch?v=dQw4w9WgXcQ, открывается?",
			ents: []es{mention}, raw: "https://www.youtube.com/watch?v=dQw4w9WgXcQ", kind: KindURL,
			api: "https://www.youtube.com/watch?v=dQw4w9WgXcQ"},
		{name: "subscription url is a site", text: testBot + " подписка не обновляется https://sub.shadowq.cc/sub/" + subToken,
			ents: []es{mention}, raw: "https://sub.shadowq.cc/sub/" + subToken, kind: KindURL,
			api: "https://sub.shadowq.cc/sub/" + subToken},
		{name: "text_link site whose text differs", text: testBot + " почему не открывается наш статус?",
			ents: []es{mention, {typ: "text_link", sub: "наш статус", url: "https://status.shadowq.cc/"}},
			raw:  "https://status.shadowq.cc/", kind: KindURL, api: "https://status.shadowq.cc/"},
		{name: "http proxy form is a site", text: testBot + " http://user:Pa55@203.0.113.7:3128", ents: []es{mention},
			raw: "http://user:Pa55@203.0.113.7:3128", kind: KindURL, api: "http://user:Pa55@203.0.113.7:3128"},
		{name: "two sites: the first, with a note", text: testBot + " https://shadowq.cc и https://cab.shadowq.cc",
			ents: []es{mention}, raw: "https://shadowq.cc", kind: KindURL, note: two, api: "https://shadowq.cc"},
		{name: "wikipedia parentheses stay", text: testBot + " (https://ru.wikipedia.org/wiki/VPN_(сеть))",
			ents: []es{mention}, raw: "https://ru.wikipedia.org/wiki/VPN_(сеть)", kind: KindURL,
			api: "https://ru.wikipedia.org/wiki/VPN_(сеть)"},

		// host:port.
		{name: "ipv4 host:port", text: testBot + " 194.26.229.27:443 порт открыт?", ents: []es{mention},
			raw: "194.26.229.27:443", kind: KindHostPort, api: "194.26.229.27"},
		{name: "ipv6 host:port", text: testBot + " [2a00:1450:4010:c0e::64]:443", ents: []es{mention},
			raw: "[2a00:1450:4010:c0e::64]:443", kind: KindHostPort, api: "2a00:1450:4010:c0e::64"},
		{name: "label glued before a domain host:port", text: testBot + " IP:msk.shadowq.cc:8443", ents: []es{mention},
			raw: "msk.shadowq.cc:8443", kind: KindHostPort, api: "msk.shadowq.cc"},
		{name: "private ip is still extracted", text: testBot + " 192.168.1.1:8080 с роутера", ents: []es{mention},
			raw: "192.168.1.1:8080", kind: KindHostPort, api: "192.168.1.1"},
		{name: "host:port beats an earlier bare domain", text: testBot + " example.org и 1.1.1.1:53", ents: []es{mention},
			raw: "1.1.1.1:53", kind: KindHostPort, api: "1.1.1.1"},
		{name: "one host on two ports: the first, with a note", text: testBot + " 1.2.3.4:22 и 1.2.3.4:8443", ents: []es{mention},
			raw: "1.2.3.4:22", kind: KindHostPort, note: two, api: "1.2.3.4"},
		{name: "port out of range", text: testBot + " 1.2.3.4:70000", ents: []es{mention}},
		{name: "port zero", text: testBot + " 1.2.3.4:0", ents: []es{mention}},

		// Bare hosts.
		{name: "domain with a trailing dot", text: testBot + " example.com.", ents: []es{mention},
			raw: "example.com", kind: KindBareHost, api: "example.com"},
		{name: "domain in a sentence", text: testBot + " не открывается rutracker.org, проверь", ents: []es{mention},
			raw: "rutracker.org", kind: KindBareHost, api: "rutracker.org"},
		{name: "domain with a path and no scheme", text: testBot + " rutracker.org/forum/index.php", ents: []es{mention},
			raw: "rutracker.org/forum/index.php", kind: KindBareHost, api: "https://rutracker.org/forum/index.php"},
		{name: "cyrillic domain", text: testBot + " госуслуги.рф не грузится", ents: []es{mention},
			raw: "госуслуги.рф", kind: KindBareHost, api: "xn--c1aapkosapc.xn--p1ai"},
		{name: "bare public ip", text: testBot + " 8.8.8.8?", ents: []es{mention},
			raw: "8.8.8.8", kind: KindBareHost, api: "8.8.8.8"},
		{name: "bare private ip", text: testBot + " 10.0.0.1", ents: []es{mention},
			raw: "10.0.0.1", kind: KindBareHost, api: "10.0.0.1"},
		{name: "bare ipv6", text: testBot + " 2a00:1450:4010:c0e::64", ents: []es{mention},
			raw: "2a00:1450:4010:c0e::64", kind: KindBareHost, api: "2a00:1450:4010:c0e::64"},
		{name: "bracketed bare ipv6", text: testBot + " [2a00:1450:4010:c0e::64]", ents: []es{mention},
			raw: "[2a00:1450:4010:c0e::64]", kind: KindBareHost, api: "2a00:1450:4010:c0e::64"},
		{name: "two bare ips separated by a comma", text: testBot + " 1.1.1.1,8.8.8.8", ents: []es{mention},
			raw: "1.1.1.1", kind: KindBareHost, note: two, api: "1.1.1.1"},
		{name: "bot command with a domain", text: "/check" + testBot + " example.com",
			ents: []es{{typ: "bot_command", sub: "/check" + testBot}}, raw: "example.com", kind: KindBareHost, api: "example.com"},

		// Nothing to check.
		{name: "asks only", text: testBot + " проверь пожалуйста", ents: []es{mention}},
		{name: "mention only", text: testBot, ents: []es{mention}},
		{name: "sticker without text", text: ""},
		{name: "versions and times are not targets", text: testBot + " обновил xray до 26.9.8 в 12:30, всё ок?", ents: []es{mention}},
		{name: "file names are not sites", text: testBot + " скинул config.json, а на Next.js всё ок", ents: []es{mention}},
		{name: "email is not a site", text: testBot + " напишите на support@shadowq.cc",
			ents: []es{mention, {typ: "email", sub: "support@shadowq.cc"}}},
		{name: "abbreviations are not sites", text: testBot + " я из г.Москва, т.е. у меня и т.д.", ents: []es{mention}},
		{name: "unknown scheme gives nothing, not its host:port", text: testBot + " tuic://uid:pw@1.2.3.4:443?congestion_control=bbr",
			ents: []es{mention}},
		{name: "a mention that looks like a domain is ignored", text: "Check.me спроси",
			ents: []es{{typ: "text_mention", sub: "Check.me"}}},

		// Fix round 1.
		{name: "Clash.Meta is an app, not a site", text: testBot + " в Clash.Meta не работает", ents: []es{mention}},
		{name: "Hiddify.next is an app, not a site", text: testBot + " через Hiddify.next тоже", ents: []es{mention}},
		{name: "ok.thanks is not a site", text: testBot + " ok.thanks", ents: []es{mention}},
		{name: "subdomain under a ccTLD", text: testBot + " vpn.shadowq.cc лежит?", ents: []es{mention},
			raw: "vpn.shadowq.cc", kind: KindBareHost, api: "vpn.shadowq.cc"},
		{name: "hy2 first: the checkable key wins, no note", text: testBot + "\n" + hy2Link + "\n" + vlessR, ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "hy2 first and two checkable keys: note", text: testBot + "\n" + hy2Link + "\n" + vlessR + "\n" + trojanG,
			ents: []es{mention}, raw: vlessR, kind: KindShare, note: two, api: vlessR},
		{name: "tg socks first: the proxy wins", text: testBot + " tg://socks?server=1.2.3.4&port=1080 или " + tgProxy,
			ents: []es{mention}, raw: tgProxy, kind: KindTGProxy, api: tgProxy},
		{name: "share link ends at glued Cyrillic", text: testBot + " " + vlessR + "работает?", ents: []es{mention},
			raw: vlessR, kind: KindShare, api: vlessR},
		{name: "key in a spoiler glued to a word", text: testBot + " " + vlessR + "thx",
			ents: []es{mention, {typ: "spoiler", sub: vlessR}}, raw: vlessR, kind: KindShare, api: vlessR},
		{name: "ip:port with a path is the port", text: testBot + " 1.2.3.4:8080/admin", ents: []es{mention},
			raw: "1.2.3.4:8080", kind: KindHostPort, api: "1.2.3.4"},
		{name: "[v6]:port with a path is the port", text: testBot + " [2a00::1]:443/path", ents: []es{mention},
			raw: "[2a00::1]:443", kind: KindHostPort, api: "2a00::1"},
		{name: "beef::dead is a word, not an address", text: testBot + " beef::dead", ents: []es{mention}},
	}
	if len(cases) < 30 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Extract(c.text, entities(t, c.text, c.ents))
			if c.raw == "" {
				if ok {
					t.Fatalf("Extract found %+v, want nothing", got)
				}
				return
			}
			if !ok {
				t.Fatalf("Extract found nothing, want %q", c.raw)
			}
			want := Target{Raw: c.raw, Kind: c.kind, Note: c.note}
			if got != want {
				t.Fatalf("Extract =\n %+v\nwant\n %+v", got, want)
			}
			if a := got.APITarget(); a != c.api {
				t.Fatalf("APITarget = %q, want %q", a, c.api)
			}
		})
	}
}

// TestHostChecks: a host without a scheme is ICMP, TCP 22/80/443 and TLS on
// 443, plus the port the message gave when it is another one.
func TestHostChecks(t *testing.T) {
	base := func(h, hp string) []HostCheck {
		return []HostCheck{{"ICMP", h}, {"22", hp + ":22"}, {"80", hp + ":80"}, {"443", hp + ":443"}, {"TLS", "tls://" + hp + ":443"}}
	}
	cases := []struct {
		raw  string
		kind TargetKind
		want []HostCheck
	}{
		{"8.8.8.8", KindBareHost, base("8.8.8.8", "8.8.8.8")},
		{"example.com", KindBareHost, base("example.com", "example.com")},
		{"2a00:1450::64", KindBareHost, base("2a00:1450::64", "[2a00:1450::64]")},
		{"[2a00:1450::64]", KindBareHost, base("2a00:1450::64", "[2a00:1450::64]")},
		{"госуслуги.рф", KindBareHost, base("xn--c1aapkosapc.xn--p1ai", "xn--c1aapkosapc.xn--p1ai")},
		{"1.2.3.4:22", KindHostPort, base("1.2.3.4", "1.2.3.4")},
		{"1.2.3.4:0443", KindHostPort, base("1.2.3.4", "1.2.3.4")},
		{"example.com:8443", KindHostPort, append(base("example.com", "example.com"), HostCheck{"8443", "example.com:8443"})},
		{"[2a00::1]:8443", KindHostPort, append(base("2a00::1", "[2a00::1]"), HostCheck{"8443", "[2a00::1]:8443"})},
		{"example.com/path", KindBareHost, nil},
		{"https://example.com/", KindURL, nil},
		{vlessR, KindShare, nil},
	}
	for _, c := range cases {
		got := hostChecks(Target{Raw: c.raw, Kind: c.kind})
		if !slices.Equal(got, c.want) {
			t.Errorf("hostChecks(%q) =\n %v\nwant\n %v", c.raw, got, c.want)
		}
	}
}

func TestExtractNoteText(t *testing.T) {
	got, _ := Extract("https://a.example.com https://b.example.com", nil)
	if got.Note != "ℹ️ Проверяю первое из сообщения" {
		t.Fatalf("Note = %q", got.Note)
	}
}

// Entities out of range (a caller mixing caption and text) must not panic.
func TestExtractBadEntities(t *testing.T) {
	text := "проверь example.com"
	got, ok := Extract(text, []Entity{{Type: "code", Offset: 500, Length: 3}, {Type: "pre", Offset: -2, Length: 9}})
	if !ok || got.Raw != "example.com" {
		t.Fatalf("Extract = %+v, %v", got, ok)
	}
}

func TestDescribe(t *testing.T) {
	cases := []struct{ raw, apiType, want string }{
		{vlessR, "xray", "VLESS · Reality · TCP"},
		{vlessR + "#🇩🇪%20Германия", "xray", "VLESS · Reality · TCP"},
		{vlessWS, "xray", "VLESS · TLS · WS"},
		{"vless://" + uuidR + "@1.2.3.4:443?type=grpc&serviceName=x", "xray", "VLESS · gRPC"},
		{"vless://" + uuidR + "@1.2.3.4:443?security=reality&type=xhttp&pbk=k", "xray", "VLESS · Reality · XHTTP"},
		{"vless://" + uuidR + "@1.2.3.4:443?security=reality&type=splithttp&pbk=k", "xray", "VLESS · Reality · XHTTP"},
		{"vless://" + uuidR + "@1.2.3.4:443?security=reality&type=raw&pbk=k", "xray", "VLESS · Reality · TCP"},
		{"vless://" + uuidR + "@1.2.3.4:443?network=ws&security=none", "xray", "VLESS · WS"},
		{"vless://" + uuidR + "@1.2.3.4:443", "xray", "VLESS"},
		{"VLESS://" + uuidR + "@1.2.3.4:443?SECURITY=TLS", "xray", "VLESS"},
		{"VLESS://" + uuidR + "@1.2.3.4:443?security=TLS&type=WS", "xray", "VLESS · TLS · WS"},
		{vmessLink, "xray", "VMess · TLS · WS"},
		{vmessTCP, "xray", "VMess · TCP"},
		{"vmess://" + uuidR + "@1.2.3.4:443?type=grpc&security=tls", "xray", "VMess · TLS · gRPC"},
		{trojanG, "xray", "Trojan · TLS · gRPC"},
		{ssLink, "xray", "Shadowsocks"},
		{ssOld, "xray", "Shadowsocks"},
		{socksLink, "xray", "SOCKS"},
		{"socks://dXNlcjpwYXNz@1.2.3.4:1080", "xray", "SOCKS"},
		{hy2Link, "xray", "Hysteria2"},
		{tgProxy, "mtproto", "MTProxy"},
		{tmeProxy, "mtproto", "MTProxy"},
		{"https://example.com/", "http", "Сайт"},
		{"example.com", "http", "Сайт"},
		{"1.2.3.4:443", "tcp", "TCP-порт"},
		{"8.8.8.8", "tcp", "TCP-порт"},
		// Without the API's type the link decides.
		{vlessR, "", "VLESS · Reality · TCP"},
		{tmeProxy, "", "MTProxy"},
		{"https://example.com/", "", "Сайт"},
		{"example.com", "", "Хост"},
		{"example.com/path", "", "Сайт"},
		{"1.2.3.4:443", "", "Хост"},
		{"8.8.8.8", "", "Хост"},
		{"8.8.8.8", "ping", "Хост"},
		{"example.com", "ping", "Хост"},
		// The API knows better than a link it could not have parsed this way.
		{"vless://broken", "xray", "VLESS"},
		{"garbage", "xray", "VPN-ключ"},
	}
	for _, c := range cases {
		if got := Describe(c.raw, c.apiType); got != c.want {
			t.Errorf("Describe(%.40q, %q) = %q, want %q", c.raw, c.apiType, got, c.want)
		}
	}
}

func TestWhere(t *testing.T) {
	cases := []struct {
		name, raw, display, want string
		secrets                  []string
	}{
		{"vless", vlessR, "VLESS · 194.26.229.27:443", "194.26.229.27:443", []string{uuidR}},
		{"vless with remark", vlessR + "#🇩🇪%20Германия", "", "194.26.229.27:443", []string{uuidR, "Германия"}},
		{"vless domain", vlessWS, "", "de1.shadowq.cc:443", []string{uuidWS}},
		{"vless ipv6", "vless://" + uuidR + "@[2a00:1450::64]:8443?security=tls", "", "[2a00:1450::64]:8443", []string{uuidR}},
		{"trojan", trojanG, "", "pl.videofinder.link:443", []string{trojanPass}},
		{"trojan password with ? and /", "trojan://Pa5?s/w0rd@de1.shadowq.cc:443?security=tls#x", "",
			"de1.shadowq.cc:443", []string{"Pa5", "w0rd"}},
		{"trojan password with @", "trojan://p@ssw0rd@de1.shadowq.cc:443?security=tls", "",
			"de1.shadowq.cc:443", []string{"ssw0rd"}},
		{"@ in the query too", "vless://" + uuidR + "@1.2.3.4:443?type=ws&path=/@ws", "", "1.2.3.4:443", []string{uuidR}},
		{"vmess base64", vmessLink, "", "nl1.shadowq.cc:443", []string{vmessID}},
		{"vmess numeric port", vmessTCP, "", "5.6.7.8:8080", []string{vmessID}},
		{"vmess url form", "vmess://" + vmessID + "@1.2.3.4:443?type=ws", "", "1.2.3.4:443", []string{vmessID}},
		{"vmess add is not a host", vmessBadAdd, "", "", []string{"SECRETID"}},
		{"vmess add is not a host: the display", vmessBadAdd, "VMess · 1.2.3.4:443", "1.2.3.4:443", []string{"SECRETID"}},
		{"vless without @", "vless://" + uuidR + ":443?security=tls", "", "", []string{uuidR}},
		{"trojan without @", "trojan://S3cretPass:443?security=tls", "", "", []string{"S3cretPass"}},
		{"hy2 without @", "hy2://Hy2Secr3t:443", "", "", []string{"Hy2Secr3t"}},
		{"vmess url form without @", "vmess://" + vmessID + ":443?type=ws", "", "", []string{vmessID}},
		{"ss legacy without @", "ss://" + base64.StdEncoding.EncodeToString([]byte("Secr3tPa55:8388")), "", "", []string{"Secr3tPa55"}},
		{"socks without auth needs no @", "socks5://1.2.3.4:1080", "", "1.2.3.4:1080", nil},
		{"ss SIP002", ssLink, "", "45.83.180.187:8388", []string{ssPass, ssUser, "chacha20"}},
		{"ss legacy", ssOld, "", "146.19.143.168:8388", []string{ssLegacyPass, ssBody, "aes-256-gcm"}},
		{"ss plain userinfo", "ss://chacha20-ietf-poly1305:" + ssPass + "@1.2.3.4:8388", "", "1.2.3.4:8388", []string{ssPass}},
		{"hy2 port hopping", "hy2://" + hy2Pass + "@1.2.3.4:443,20000-30000?sni=x", "", "1.2.3.4:443", []string{hy2Pass}},
		{"hy2", hy2Link, "", "91.108.4.10:443", []string{hy2Pass, "0bfsPa55"}},
		{"socks5", socksLink, "", "203.0.113.7:1080", []string{socksPass, "user"}},
		{"tg proxy", tgProxy, "", "149.154.167.50:443", []string{mtSecret}},
		{"t.me proxy", tmeProxy, "", "mt.shadowq.cc:8443", []string{mtSecret}},
		{"tg socks", "tg://socks?server=1.2.3.4&port=1080&user=u&pass=S0ckPa55", "", "1.2.3.4:1080", []string{"S0ckPa55"}},
		{"site", "https://example.com/", "https://example.com/", "example.com", nil},
		{"site with userinfo, port and query", "https://admin:hunter2@panel.example.com:8443/dashboard?token=abc123",
			"", "panel.example.com:8443/dashboard", []string{"admin", "hunter2", "abc123", "token"}},
		{"site long path trimmed", "https://example.com/novosti/2026/11/blokirovka-vpn-v-rossii", "",
			"example.com/novosti/2026/11/blokiro…", nil},
		{"site cyrillic path", "https://ru.wikipedia.org/wiki/%D0%92%D0%9F%D0%9D", "", "ru.wikipedia.org/wiki/ВПН", nil},
		{"subscription token hidden", "https://sub.shadowq.cc/sub/" + subToken, "", "sub.shadowq.cc", []string{subToken}},
		{"uuid in path hidden", "https://cab.shadowq.cc/api/" + uuidR, "", "cab.shadowq.cc", []string{uuidR}},
		{"at in path hidden", "https://medium.com/@someone/post", "", "medium.com", []string{"someone"}},
		{"site password with an unescaped /", "https://admin:pa/ss@panel.example.com/x", "", "panel.example.com/x",
			[]string{"admin", "pa/"}},
		{"site user with an unescaped /", "https://admin/x@panel.example.com/", "", "panel.example.com", []string{"admin"}},
		{"short token in path hidden", "https://example.com/s/aB3dE9fG", "", "example.com", []string{"aB3dE9fG"}},
		{"http proxy form", "http://user:Pa55@203.0.113.7:3128", "", "203.0.113.7:3128", []string{"Pa55", "user"}},
		{"host:port", "194.26.229.27:443", "", "194.26.229.27:443", nil},
		{"ipv6 host:port", "[2a00:1450:4010:c0e::64]:443", "", "[2a00:1450:4010:c0e::64]:443", nil},
		{"bare ip is the host", "8.8.8.8", "", "8.8.8.8", nil},
		{"bare ipv6", "2a00:1450::64", "", "2a00:1450::64", nil},
		{"bracketed bare ipv6", "[2a00:1450::64]", "", "2a00:1450::64", nil},
		{"bare domain", "example.com", "", "example.com", nil},
		{"bare domain with path", "rutracker.org/forum/index.php", "", "rutracker.org/forum/index.php", nil},
		{"raw not understood: the API's display", "vless://" + uuidR, "VLESS · 1.2.3.4:443", "1.2.3.4:443", []string{uuidR}},
		{"nothing at all", "", "", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Where(c.raw, c.display)
			if got != c.want {
				t.Errorf("Where = %q, want %q", got, c.want)
			}
			for _, s := range c.secrets {
				if strings.Contains(got, s) {
					t.Errorf("Where = %q shows the credential %q", got, s)
				}
			}
			if strings.Contains(got, "@") {
				t.Errorf("Where = %q carries userinfo", got)
			}
		})
	}
}

// Describe never echoes anything from the link but fixed labels.
func TestDescribeHasNoSecrets(t *testing.T) {
	for _, raw := range []string{vlessR, vlessWS, trojanG, vmessLink, ssLink, ssOld, socksLink, hy2Link, tgProxy, tmeProxy} {
		got := Describe(raw, "")
		for _, s := range []string{uuidR, uuidWS, trojanPass, vmessID, ssPass, ssLegacyPass, socksPass, hy2Pass, mtSecret, "@", "://"} {
			if strings.Contains(got, s) {
				t.Errorf("Describe(%.30q) = %q contains %q", raw, got, s)
			}
		}
	}
}
