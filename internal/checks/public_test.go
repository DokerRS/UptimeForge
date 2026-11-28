package checks

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func noResolve(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("resolver must not be called")
}

func tcpSpec(addr string) *Spec { return &Spec{Type: "tcp", TCP: &TCPParams{Address: addr}} }

func hostSpec(typ, host string) *Spec {
	return &Spec{Type: typ, Params: map[string]string{"host": host, "port": "80"}}
}

func TestPublicTargetRefusesPrivate(t *testing.T) {
	for _, s := range []*Spec{
		tcpSpec("10.0.0.1:80"),
		tcpSpec("127.0.0.1:80"),
		tcpSpec("[::1]:443"),
		tcpSpec("100.64.1.1:80"),
		tcpSpec("169.254.1.1:80"),
		{Type: "xray", Xray: &XrayParams{Link: "vless://11111111-1111-1111-1111-111111111111@192.168.1.1:443?security=reality#x"}},
	} {
		if err := PublicTarget(context.Background(), s, noResolve); err == nil {
			t.Errorf("%s %v: allowed", s.Type, s.Target())
		}
	}
}

func TestPublicTargetAllowsPublic(t *testing.T) {
	if err := PublicTarget(context.Background(), tcpSpec("1.1.1.1:443"), noResolve); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateByDNSRefused(t *testing.T) {
	res := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "evil.example":
			return []netip.Addr{netip.MustParseAddr("10.1.1.1")}, nil
		case "mixed.example":
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("::ffff:127.0.0.1")}, nil
		case "good.example":
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111")}, nil
		case "empty.example":
			return nil, nil
		}
		return nil, errors.New("no such host")
	}
	ctx := context.Background()
	for _, h := range []string{"evil.example", "mixed.example", "empty.example", "nx.example"} {
		if err := PublicTarget(ctx, tcpSpec(h+":80"), res); err == nil {
			t.Errorf("%s allowed", h)
		}
	}
	if err := PublicTarget(ctx, tcpSpec("good.example:80"), res); err != nil {
		t.Fatal(err)
	}
}

func TestIsPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "2606:4700::1111": true, "100.63.255.255": true, "100.128.0.1": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.0.1": false, "127.0.0.1": false, "0.0.0.0": false,
		"0.1.2.3": false, "169.254.169.254": false, "100.64.0.1": false, "100.127.255.255": false,
		"224.0.0.1": false, "255.255.255.255": false, "::": false, "::1": false, "fe80::1": false,
		"fe80::1%eth0": false, "fc00::1": false, "fd12::1": false, "ff02::1": false,
		"::ffff:10.0.0.1": false, "::ffff:127.0.0.1": false, "::ffff:1.1.1.1": true,
		"64:ff9b::7f00:1": false, "2002:0101:0101::": true, "192.0.0.8": false, "192.0.2.1": false, "198.18.0.1": false, "198.19.255.255": false,
		"198.51.100.5": false, "203.0.113.9": false, "192.88.99.1": false, "2001::1": false, "2001:db8::1": false, "fec0::1": false,
		"3fff::1": false, "100::1": false, "2001:4860:4860::8888": true, "2a00:1450::1": true, "198.20.0.1": true, "203.0.114.1": true, "64:ff9b::808:808": true, "2002:7f00:1::": false,
	} {
		if got := IsPublicAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("IsPublicAddr(%s) = %v, want %v", a, got, want)
		}
	}
	if IsPublicAddr(netip.Addr{}) {
		t.Error("invalid address is public")
	}
}

func TestPublicTargetTypes(t *testing.T) {
	const priv = "10.9.9.9"
	const secretLink = "tg://proxy?server=" + priv + "&port=443&secret=00112233445566778899aabbccddeeff"
	type pair struct{ private, good *Spec }
	xo := func(addr string) *Spec {
		return &Spec{Type: "xray", Xray: &XrayParams{Outbound: map[string]any{"protocol": "vless",
			"settings": map[string]any{"address": addr, "port": 443, "id": "x"}}}}
	}
	for name, tc := range map[string]pair{
		"tcp":             {tcpSpec(priv + ":1"), tcpSpec("1.1.1.1:1")},
		"tls":             {&Spec{Type: "tls", TLS: &TLSParams{Address: priv + ":443"}}, &Spec{Type: "tls", TLS: &TLSParams{Address: "1.1.1.1:443"}}},
		"http":            {&Spec{Type: "http", HTTP: &HTTPParams{URL: "http://user:secret@" + priv + "/x?t=1"}}, &Spec{Type: "http", HTTP: &HTTPParams{URL: "https://1.1.1.1/x"}}},
		"http bracket v6": {&Spec{Type: "http", HTTP: &HTTPParams{URL: "http://[::1]:8080/"}}, &Spec{Type: "http", HTTP: &HTTPParams{URL: "http://[2606:4700::1111]:8080/"}}},
		"dns":             {&Spec{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: priv}}, &Spec{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: "1.1.1.1:53"}}},
		"dns v6 server":   {&Spec{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: "[::1]:53"}}, &Spec{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: "2606:4700::1111"}}},
		"xray link":       {&Spec{Type: "xray", Xray: &XrayParams{Link: "vless://u:pw@" + priv + ":443?security=tls"}}, &Spec{Type: "xray", Xray: &XrayParams{Link: "trojan://pw@1.1.1.1:443"}}},
		"xray outbound":   {xo(priv), xo("1.1.1.1")},
		"mtproto link":    {&Spec{Type: "mtproto", MTProto: &MTProtoParams{Link: secretLink}}, &Spec{Type: "mtproto", MTProto: &MTProtoParams{Link: strings.Replace(secretLink, priv, "1.1.1.1", 1)}}},
		"mtproto addr":    {&Spec{Type: "mtproto", MTProto: &MTProtoParams{Address: priv + ":443", Secret: "x"}}, &Spec{Type: "mtproto", MTProto: &MTProtoParams{Address: "1.1.1.1:443", Secret: "x"}}},
		"ping":            {hostSpec("ping", priv), hostSpec("ping", "1.1.1.1")},
		"postgres":        {hostSpec("postgres", priv), hostSpec("postgres", "1.1.1.1")},
		"ntp":             {hostSpec("ntp", "127.0.0.1"), hostSpec("ntp", "1.1.1.1")},
		"mqtt":            {hostSpec("mqtt", priv), hostSpec("mqtt", "1.1.1.1")},
		"grpc-keyword":    {hostSpec("grpc-keyword", priv), hostSpec("grpc-keyword", "1.1.1.1")},
		"kafka": {&Spec{Type: "kafka-producer", Params: map[string]string{"brokers": "1.1.1.1:9092\n" + priv + ":9092"}},
			&Spec{Type: "kafka-producer", Params: map[string]string{"brokers": "1.1.1.1:9092, 8.8.8.8:9092"}}},
		"rabbitmq": {&Spec{Type: "rabbitmq", Params: map[string]string{"nodes": "https://1.1.1.1:15672\nhttp://" + priv + ":15672"}},
			&Spec{Type: "rabbitmq", Params: map[string]string{"nodes": "https://1.1.1.1:15672"}}},
		"websocket-upgrade": {&Spec{Type: "websocket-upgrade", Params: map[string]string{"url": "ws://" + priv + "/s"}}, &Spec{Type: "websocket-upgrade", Params: map[string]string{"url": "wss://1.1.1.1/s"}}},
		"globalping":        {&Spec{Type: "globalping", Params: map[string]string{"subtype": "ping", "target": priv}}, &Spec{Type: "globalping", Params: map[string]string{"subtype": "ping", "target": "1.1.1.1"}}},
		"globalping http":   {&Spec{Type: "globalping", Params: map[string]string{"subtype": "http", "target": "http://" + priv}}, &Spec{Type: "globalping", Params: map[string]string{"subtype": "http", "target": "https://1.1.1.1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			err := PublicTarget(ctx, tc.private, noResolve)
			if err == nil {
				t.Fatal("private target allowed")
			}
			for _, leak := range []string{"secret", "pw", "00112233445566778899aabbccddeeff"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
			if err := PublicTarget(ctx, tc.good, noResolve); err != nil {
				t.Fatalf("public target refused: %v", err)
			}
		})
	}
}

func TestPublicTargetRefusesUnknownAndLocal(t *testing.T) {
	ctx := context.Background()
	for _, s := range []*Spec{
		{Type: "no-such-type"},
		{Type: "dns", DNS: &DNSParams{Name: "example.com"}},
		{Type: "dns", DNS: &DNSParams{Name: "example.com", RecordType: "A"}},
		{Type: "docker", Params: map[string]string{"container": "x"}},
		{Type: "system-service", Params: map[string]string{"service": "x"}},
		{Type: "pm2", Params: map[string]string{"process": "x"}},
		{Type: "tailscale-ping", Params: map[string]string{"host": "1.1.1.1"}},
		{Type: "push"}, {Type: "manual"},
		// A browser cannot be confined to public addresses at dial time.
		{Type: "real-browser", Params: map[string]string{"url": "https://1.1.1.1/"}},
		{Type: "tcp"}, {Type: "http"}, {Type: "dns"}, {Type: "xray"}, {Type: "mtproto"},
		{Type: "xray", Xray: &XrayParams{Subscription: "https://1.1.1.1/sub"}},
		{Type: "xray", Xray: &XrayParams{Link: "garbage"}},
		{Type: "mtproto", MTProto: &MTProtoParams{Address: "nonsense"}},
		{Type: "ping", Params: map[string]string{}},
		tcpSpec("noport"),
		tcpSpec(":80"),
	} {
		if err := PublicTarget(ctx, s, noResolve); err == nil {
			t.Errorf("%s %+v allowed", s.Type, s.Params)
		}
	}
	if err := PublicTarget(ctx, nil, noResolve); err == nil {
		t.Error("nil spec allowed")
	}
}

// Every type the catalog can run must be decided on purpose, so a new type
// cannot reach public runs unchecked.
func TestPublicTargetCoversCatalog(t *testing.T) {
	for _, ti := range Catalog() {
		_, ok := publicHosts[ti.Type]
		_, refused := publicRefused[ti.Type]
		if ok == refused {
			t.Errorf("type %s: want exactly one of publicHosts/publicRefused", ti.Type)
		}
	}
}

func TestPublicTargetResolvesNamesInURLs(t *testing.T) {
	res := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "internal.example" {
			return []netip.Addr{netip.MustParseAddr("192.168.0.5")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	ctx := context.Background()
	if err := PublicTarget(ctx, &Spec{Type: "http", HTTP: &HTTPParams{URL: "https://internal.example/p"}}, res); err == nil {
		t.Error("http name resolving to private allowed")
	}
	if err := PublicTarget(ctx, &Spec{Type: "http", HTTP: &HTTPParams{URL: "https://www.example/p"}}, res); err != nil {
		t.Error(err)
	}
}

func TestPublicTargetXrayOutbounds(t *testing.T) {
	ob := func(protocol string, settings map[string]any, extra map[string]any) *Spec {
		o := map[string]any{"protocol": protocol, "settings": settings}
		for k, v := range extra {
			o[k] = v
		}
		return &Spec{Type: "xray", Xray: &XrayParams{Outbound: o}}
	}
	srv := func(addr string) map[string]any { return map[string]any{"address": addr, "port": 443} }
	ctx := context.Background()
	good := []*Spec{
		ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1"), srv("8.8.8.8")}}, nil),
		ob("shadowsocks", map[string]any{"servers": []any{srv("1.1.1.1")}}, nil),
		ob("trojan", map[string]any{"servers": []any{srv("1.1.1.1")}}, map[string]any{"streamSettings": map[string]any{"network": "ws", "wsSettings": map[string]any{"path": "/x"}}}),
		ob("socks", map[string]any{"address": "1.1.1.1", "port": 1080}, nil),
	}
	for i, s := range good {
		if err := PublicTarget(ctx, s, noResolve); err != nil {
			t.Errorf("good %d refused: %v", i, err)
		}
	}
	bad := map[string]*Spec{
		"freedom redirect":   ob("freedom", map[string]any{"redirect": "127.0.0.1:80"}, nil),
		"freedom":            ob("freedom", map[string]any{}, nil),
		"blackhole":          ob("blackhole", map[string]any{}, nil),
		"loopback":           ob("loopback", map[string]any{"inboundTag": "x"}, nil),
		"dokodemo":           ob("dokodemo-door", map[string]any{"address": "1.1.1.1", "port": 1}, nil),
		"no protocol":        {Type: "xray", Xray: &XrayParams{Outbound: map[string]any{"settings": map[string]any{"address": "1.1.1.1", "port": 1}}}},
		"hysteria2":          ob("hysteria2", map[string]any{"address": "1.1.1.1", "port": 443}, nil),
		"second vnext":       ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1"), srv("10.0.0.1")}}, nil),
		"second server":      ob("trojan", map[string]any{"servers": []any{srv("1.1.1.1"), srv("127.0.0.1")}}, nil),
		"flat plus vnext":    ob("vless", map[string]any{"address": "10.0.0.1", "vnext": []any{srv("1.1.1.1")}}, nil),
		"entry not a map":    ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1"), "x"}}, nil),
		"entry no address":   ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1"), map[string]any{"port": 1}}}, nil),
		"no endpoint":        ob("vless", map[string]any{}, nil),
		"empty vnext":        ob("vless", map[string]any{"vnext": []any{}}, nil),
		"proxySettings":      ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1")}}, map[string]any{"proxySettings": map[string]any{"tag": "x"}}),
		"dialerProxy":        ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1")}}, map[string]any{"dialerProxy": "x"}),
		"sockopt dialer":     ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1")}}, map[string]any{"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "x"}}}),
		"settings redirect":  ob("vless", map[string]any{"vnext": []any{srv("1.1.1.1")}, "redirect": "127.0.0.1:1"}, nil),
		"nested redirect":    ob("vless", map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 1, "redirect": "x"}}}, nil),
		"settings not a map": ob("vless", nil, map[string]any{"settings": "x"}),
	}
	for name, s := range bad {
		if err := PublicTarget(ctx, s, noResolve); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
}

func TestPublicTargetHostForms(t *testing.T) {
	var asked []string
	res := func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		if strings.HasPrefix(host, "localhost") {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	ctx := context.Background()
	h := func(u string) *Spec { return &Spec{Type: "http", HTTP: &HTTPParams{URL: u}} }
	b := func(u string) *Spec { return &Spec{Type: "real-browser", Params: map[string]string{"url": u}} }
	for _, s := range []*Spec{
		h("http://1.1.1.1@127.0.0.1/"), b("http://1.1.1.1@127.0.0.1/"),
		h("http://localhost/"), h("http://localhost./"), b("http://localhost./"),
		h("http://[fe80::1%25eth0]/"), b("http://[fe80::1%25eth0]:80/"),
		h("http://2130706433/"), b("http://2130706433/"), h("http://0x7f.1/"), b("http://0x7f.1/"),
		h("http://127.1/"), b("http://127.1/"), h("http://0177.0.0.1/"), b("http://0177.0.0.1/"),
		h("http://0x7f000001/"), h("http://127.0.0.1./"), h("http://01.1.1.1/"),
		h("http://bücher.example/"), b("http://١٢٧.0.0.1/"),
		h("http://exa mple.com/"),
		tcpSpec("[::1]:80"), tcpSpec("[1.1.1.1:80"),
	} {
		if err := PublicTarget(ctx, s, res); err == nil {
			t.Errorf("%s %s: allowed", s.Type, s.Target())
		}
	}
	asked = nil
	if err := PublicTarget(ctx, h("https://www.example.com./x"), res); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "www.example.com." {
		t.Errorf("resolver got %q, want the exact host", asked)
	}
	for _, ok := range []string{"http://123.example.com/", "http://a1.b2.example/", "http://[2606:4700::1111]/"} {
		if err := PublicTarget(ctx, h(ok), res); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
}

func TestPublicTargetMTProtoLinkWins(t *testing.T) {
	const sec = "00112233445566778899aabbccddeeff"
	pub := "tg://proxy?server=1.1.1.1&port=443&secret=" + sec
	priv := "tg://proxy?server=10.0.0.1&port=443&secret=" + sec
	ctx := context.Background()
	// The runner uses the link and ignores Address when both are set.
	if err := PublicTarget(ctx, &Spec{Type: "mtproto", MTProto: &MTProtoParams{Link: pub, Address: "10.0.0.1:443", Secret: sec}}, noResolve); err != nil {
		t.Errorf("public link with private address refused: %v", err)
	}
	if err := PublicTarget(ctx, &Spec{Type: "mtproto", MTProto: &MTProtoParams{Link: priv, Address: "1.1.1.1:443", Secret: sec}}, noResolve); err == nil {
		t.Error("private link with public address allowed")
	}
}

func TestPublicTargetXrayKeyTricks(t *testing.T) {
	ctx := context.Background()
	vn := func(addr string) []any { return []any{map[string]any{"address": addr, "port": 443}} }
	spec := func(o map[string]any) *Spec { return &Spec{Type: "xray", Xray: &XrayParams{Outbound: o}} }
	bad := map[string]map[string]any{
		"flat Address next to vnext": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1"), "Address": "10.0.0.1"}},
		"long s settings":            {"protocol": "vless", "ſettings": map[string]any{"vnext": vn("10.0.0.1")}},
		"long s addres":              {"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"addreſſ": "10.0.0.1", "address": "1.1.1.1"}}}},
		"long s servers":             {"protocol": "trojan", "settings": map[string]any{"ſervers": vn("10.0.0.1"), "servers": vn("1.1.1.1")}},
		"Redirect":                   {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "Redirect": "127.0.0.1:80"},
		"DialerProxy":                {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "streamSettings": map[string]any{"Sockopt": map[string]any{"DialerProxy": "x"}}},
		"proxysettings":              {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "proxysettings": map[string]any{"tag": "x"}},
		"reverse":                    {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1"), "Reverse": map[string]any{}}},
		"downloadSettings private": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")},
			"streamSettings": map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"downloadSettings": map[string]any{"address": "10.0.0.1", "port": 443}}}},
		"downloadSettings public": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")},
			"streamSettings": map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"DownloadSettings": map[string]any{"address": "8.8.8.8", "port": 443}}}},
		"extra downloadSettings": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")},
			"streamSettings": map[string]any{"xhttpSettings": map[string]any{"extra": map[string]any{"downloadSettings": map[string]any{"address": "10.0.0.1"}}}}},
		"extra Address private": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")},
			"streamSettings": map[string]any{"xhttpSettings": map[string]any{"extra": []any{map[string]any{"Address": "10.0.0.1"}}}}},
		"duplicate by case":   {"protocol": "vless", "settings": map[string]any{"vnext": vn("10.0.0.1")}, "Settings": map[string]any{"vnext": vn("1.1.1.1")}},
		"mixed case spelling": {"Protocol": "Vless", "Settings": map[string]any{"VNext": []any{map[string]any{"Address": "1.1.1.1", "Port": 443}}}},
		"empty address":       {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "streamSettings": map[string]any{"x": map[string]any{"address": ""}}},
		"non-string address":  {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "streamSettings": map[string]any{"x": map[string]any{"address": 7}}},
	}
	for name, o := range bad {
		if err := PublicTarget(ctx, spec(o), noResolve); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	good := map[string]map[string]any{
		"VLESS upper":  {"protocol": "VLESS", "settings": map[string]any{"vnext": vn("1.1.1.1")}},
		"benign extra": {"protocol": "vless", "settings": map[string]any{"vnext": vn("1.1.1.1")}, "streamSettings": map[string]any{"xhttpSettings": map[string]any{"extra": map[string]any{"xPaddingBytes": "100-1000"}}}},
	}
	for name, o := range good {
		if err := PublicTarget(ctx, spec(o), noResolve); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	link := func(extra string) *Spec {
		return &Spec{Type: "xray", Xray: &XrayParams{Link: "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?type=xhttp&security=tls&extra=" + url.QueryEscape(extra)}}
	}
	for _, extra := range []string{
		`{"downloadSettings":{"address":"10.0.0.1","port":443}}`,
		`{"DownloadSettings":{"address":"8.8.8.8","port":443}}`,
		`{"headers":{"a":"b"},"Address":"127.0.0.1"}`,
	} {
		if err := PublicTarget(ctx, link(extra), noResolve); err == nil {
			t.Errorf("link extra %s: allowed", extra)
		}
	}
	if err := PublicTarget(ctx, link(`{"xPaddingBytes":"100-1000"}`), noResolve); err != nil {
		t.Errorf("benign link extra refused: %v", err)
	}
	// Hysteria is refused whatever it looks like (TestPublicTargetRefusesHysteria).
	if err := PublicTarget(ctx, &Spec{Type: "xray", Xray: &XrayParams{Link: "hysteria2://pw@1.1.1.1:443?sni=x"}}, noResolve); err == nil {
		t.Error("hysteria2 link allowed")
	}
}
