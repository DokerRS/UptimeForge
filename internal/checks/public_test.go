package checks

import (
	"context"
	"errors"
	"net/netip"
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
		"64:ff9b::7f00:1": false, "64:ff9b::808:808": true, "2002:7f00:1::": false,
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
		"dns default":     {&Spec{Type: "dns", DNS: &DNSParams{Name: "example.com", Server: "[::1]:53"}}, &Spec{Type: "dns", DNS: &DNSParams{Name: "example.com"}}},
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
		"real-browser":      {&Spec{Type: "real-browser", Params: map[string]string{"url": "http://" + priv}}, &Spec{Type: "real-browser", Params: map[string]string{"url": "https://1.1.1.1"}}},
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
		{Type: "docker", Params: map[string]string{"container": "x"}},
		{Type: "system-service", Params: map[string]string{"service": "x"}},
		{Type: "pm2", Params: map[string]string{"process": "x"}},
		{Type: "tailscale-ping", Params: map[string]string{"host": "1.1.1.1"}},
		{Type: "push"}, {Type: "manual"},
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
