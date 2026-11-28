package checks

import (
	"context"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

// echPlus is a realistic ECHConfigList (length, version 0xfe0d, ...) whose
// standard base64 contains '+', as most real ones do.
var echPlus = base64.StdEncoding.EncodeToString([]byte{0x00, 0x45, 0xfe, 0x0d, 0x00, 0x41, 0xa5, 0x00, 0x20,
	0x00, 0x20, 0x7f, 0xfb, 0xef, 0x3e, 0x12, 0x9a, 0x0c, 0x44, 0xd1, 0x5e, 0x77, 0x08, 0xb3, 0xc9, 0x61, 0x2e})

func TestPublicTargetXrayAllowlist(t *testing.T) {
	if !strings.Contains(echPlus, "+") {
		t.Fatal("echPlus has no '+'")
	}
	ctx := context.Background()
	vn := []any{map[string]any{"address": "1.1.1.1", "port": 443}}
	with := func(extra map[string]any) *Spec {
		o := map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": vn}}
		for k, v := range extra {
			o[k] = v
		}
		return &Spec{Type: "xray", Xray: &XrayParams{Outbound: o}}
	}
	tls := func(k string, v any) map[string]any {
		return map[string]any{"streamSettings": map[string]any{"security": "tls", "tlsSettings": map[string]any{"serverName": "x", k: v}}}
	}
	uuid := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?"
	bad := map[string]*Spec{
		"ech udp":            with(tls("echConfigList", "x.com+udp://10.0.0.1:53")),
		"ech h2c":            with(tls("echConfigList", "h2c://10.0.0.1:8080/p")),
		"ech domain plus":    with(tls("echConfigList", "x.com+10.0.0.1")),
		"ech not base64":     with(tls("echConfigList", "AEn/ABC")),
		"ech domain":         with(tls("echConfigList", "cloudflare-ech.com")),
		"ech not string":     with(tls("echConfigList", []any{"a"})),
		"ech force query":    with(tls("echForceQuery", "full")),
		"sockopt strategy":   with(map[string]any{"streamSettings": map[string]any{"sockopt": map[string]any{"addressPortStrategy": "SrvPortOnly"}}}),
		"sockopt empty":      with(map[string]any{"streamSettings": map[string]any{"sockopt": map[string]any{}}}),
		"masterKeyLog top":   with(map[string]any{"masterKeyLog": "/tmp/x"}),
		"masterKeyLog tls":   with(tls("masterKeyLog", "/tmp/x")),
		"lowercase stream":   with(map[string]any{"streamsettings": nil}),
		"lowercase stream2":  with(map[string]any{"streamsettings": map[string]any{"network": "tcp"}, "streamSettings": map[string]any{"network": "tcp"}}),
		"stream null":        with(map[string]any{"streamSettings": nil}),
		"unknown top":        with(map[string]any{"sendThrough": "0.0.0.0"}),
		"unknown stream key": with(map[string]any{"streamSettings": map[string]any{"network": "tcp", "futureThing": 1}}),
		"unknown tls key":    with(tls("futureThing", 1)),
		"mux wrong case":     with(map[string]any{"mux": map[string]any{"Enabled": true}}),
		"scalar as object":   with(map[string]any{"streamSettings": "x"}),
		"object as scalar":   with(tls("alpn", map[string]any{"a": 1})),
		"unknown extra":      with(map[string]any{"streamSettings": map[string]any{"xhttpSettings": map[string]any{"extra": map[string]any{"mystery": 1}}}}),
		"unknown user key": {Type: "xray", Xray: &XrayParams{Outbound: map[string]any{"protocol": "vless", "settings": map[string]any{
			"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 1, "users": []any{map[string]any{"id": "x", "mystery": 1}}}}}}}},
		"link ech udp":        {Type: "xray", Xray: &XrayParams{Link: uuid + "security=tls&ech=" + url.QueryEscape("x.com+udp://10.0.0.1:53")}},
		"link ech h2c":        {Type: "xray", Xray: &XrayParams{Link: uuid + "security=tls&ech=" + url.QueryEscape("h2c://10.0.0.1:8080/p")}},
		"link ech not base64": {Type: "xray", Xray: &XrayParams{Link: uuid + "security=tls&ech=AEn%2FABC"}},
		"finalmask other type": with(map[string]any{"streamSettings": map[string]any{"finalmask": map[string]any{"udp": []any{
			map[string]any{"type": "noise", "settings": map[string]any{"password": "p"}}}}}}),
		"link extra sockopt": {Type: "xray", Xray: &XrayParams{Link: uuid + "type=xhttp&extra=" + url.QueryEscape(`{"sockopt":{"dialerProxy":"x"}}`)}},
	}
	for name, s := range bad {
		if err := PublicTarget(ctx, s, noResolve); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	good := map[string]*Spec{
		"ech plain":             with(tls("echConfigList", "AEn/ABCDef==")),
		"ech plus":              with(tls("echConfigList", echPlus)),
		"ech plus hand-written": with(tls("echConfigList", "AEX+DQBBpQAgACB/c2VydmVyLWtleS1wbGFjZWhvbGRlci0wMTIzNDU2Nzg5")),
		"link ech plus":         {Type: "xray", Xray: &XrayParams{Link: uuid + "security=tls&ech=" + url.QueryEscape(echPlus)}},
		"finalmask salamander": with(map[string]any{"streamSettings": map[string]any{"finalmask": map[string]any{"udp": []any{
			map[string]any{"type": "salamander", "settings": map[string]any{"password": "p"}}}}}}),
		"full": with(map[string]any{"tag": "p", "mux": map[string]any{"enabled": true, "concurrency": 4},
			"streamSettings": map[string]any{"network": "ws", "security": "tls",
				"tlsSettings": map[string]any{"serverName": "x", "alpn": []any{"h2"}, "fingerprint": "chrome", "allowInsecure": true},
				"wsSettings":  map[string]any{"path": "/", "host": "h", "headers": map[string]any{"X-Any": "1"}}}}),
	}
	for name, s := range good {
		if err := PublicTarget(ctx, s, noResolve); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// Every link the product parses must keep passing the allowlist (its host
// aside), so tightening it cannot silently break supported links.
func TestXrayAllowlistAcceptsParsedLinks(t *testing.T) {
	uuid := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?"
	extra := `{"xPaddingBytes":"100-1000","noGRPCHeader":true,"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":30,` +
		`"xmux":{"maxConcurrency":"16-32","maxConnections":0,"cMaxReuseTimes":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":0},"headers":{"A":"b"}}`
	links := []string{
		uuid + "security=reality&sni=a.com&fp=chrome&pbk=KEY&sid=ab&spx=%2F&flow=xtls-rprx-vision&pqv=AAA#n",
		uuid + "security=tls&type=ws&path=%2Fw&host=h.com&alpn=h2,http/1.1&fp=firefox&allowInsecure=1&ech=AEn%2FABCDef%3D%3D&pcs=abc",
		uuid + "security=tls&type=grpc&serviceName=s&mode=multi&authority=a",
		uuid + "security=tls&type=httpupgrade&path=%2Fu&host=h",
		uuid + "security=tls&type=xhttp&path=%2Fx&mode=packet-up&extra=" + url.QueryEscape(extra),
		uuid + "type=tcp&headerType=http&path=%2Fp&host=a.com,b.com",
		uuid + "type=kcp",
		"trojan://pw@1.1.1.1:443?sni=x&type=ws&path=%2F",
		"vmess://" + b64(`{"v":"2","ps":"n","add":"1.1.1.1","port":"443","id":"11111111-1111-1111-1111-111111111111","scy":"auto","net":"ws","tls":"tls","sni":"s","host":"h","path":"/p","fp":"chrome","alpn":"h2"}`),
		"vmess://" + b64(`{"add":"1.1.1.1","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"grpc","path":"svc","type":"multi"}`),
		"vmess://" + b64(`{"add":"1.1.1.1","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"tcp","type":"http","host":"h","path":"/"}`),
		"ss://" + b64("aes-256-gcm:pw") + "@1.1.1.1:8388#n",
		"ss://" + b64("aes-256-gcm:pw@1.1.1.1:8388"),
		uuid + "security=tls&ech=" + url.QueryEscape(echPlus),
		"socks5://u:p@1.1.1.1:1080", "socks://1.1.1.1:1080", "http://u:p@1.1.1.1:8080", "https://1.1.1.1:8443",
	}
	// Links used by the xray package's own tests.
	files, _ := filepath.Glob("../xray/*_test.go")
	re := regexp.MustCompile(`"((?:vless|vmess|trojan|ss|hysteria2|hy2|socks5?|https?)://[^"\s]+)"`)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			links = append(links, m[1])
		}
	}
	parsed := 0
	for _, raw := range links {
		l, err := xray.ParseLink(raw)
		if err != nil {
			continue
		}
		parsed++
		_, err = outboundHosts(l.Outbound, true)
		switch {
		case l.Protocol == "hysteria2":
			if err == nil { // refused for public runs, see xrayProtocols
				t.Errorf("%.70s: hysteria allowed", raw)
			}
		case err != nil:
			t.Errorf("%.70s: %v", raw, err)
		}
	}
	if parsed < 20 {
		t.Errorf("only %d links parsed", parsed)
	}
}

func b64(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) }
