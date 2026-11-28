package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/wh3r3ar3you/uptimeforge/internal/xray"
)

// Public runs (the Checks API) may only reach public addresses: a caller must
// not be able to use a check point to probe the network around it. The
// refusals here carry no part of the target, which may hold credentials.

var (
	errNotPublic    = errors.New("target is not a public address")
	errNoTarget     = errors.New("target host could not be determined")
	errUnresolvable = errors.New("target host could not be resolved")
)

var nonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
}

var (
	globalV6    = netip.MustParsePrefix("2000::/3")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	nonPublicV6 = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),     // Teredo
		netip.MustParsePrefix("2001:db8::/32"), // documentation
		netip.MustParsePrefix("3fff::/20"),     // documentation
	}
)

// IsPublicAddr says whether a is a global unicast address a public check may
// connect to. IPv4-mapped, NAT64 (64:ff9b::/96) and 6to4 (2002::/16)
// addresses are judged by the IPv4 address they embed; any other IPv6
// address outside 2000::/3 is not public.
func IsPublicAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.WithZone("").Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.Is4() {
		return !slices.ContainsFunc(nonPublicV4, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return IsPublicAddr(netip.AddrFrom4([4]byte(b[12:16])))
	case b[0] == 0x20 && b[1] == 0x02:
		return IsPublicAddr(netip.AddrFrom4([4]byte(b[2:6])))
	case !globalV6.Contains(a):
		return false
	}
	return !slices.ContainsFunc(nonPublicV6, func(p netip.Prefix) bool { return p.Contains(a) })
}

// publicHosts lists the types whose target is an address, with a func that
// extracts every host (name or IP) the check would connect to. publicRefused
// lists the types a public run never takes: they act on the machine running
// the check or on nothing at all. A type in neither is refused as well.
var publicHosts = map[string]func(*Spec) ([]string, error){
	"tcp": func(s *Spec) ([]string, error) {
		if s.TCP == nil {
			return nil, errNoTarget
		}
		return addrHost(s.TCP.Address)
	},
	"tls": func(s *Spec) ([]string, error) {
		if s.TLS == nil {
			return nil, errNoTarget
		}
		return addrHost(s.TLS.Address)
	},
	"http": func(s *Spec) ([]string, error) {
		if s.HTTP == nil {
			return nil, errNoTarget
		}
		return urlHosts(s.HTTP.URL)
	},
	"dns": func(s *Spec) ([]string, error) {
		if s.DNS == nil {
			return nil, errNoTarget
		}
		// The name is only a question; the server is what gets contacted.
		// Without a server (and a record type) the check asks the system
		// resolver of the machine it runs on, so a public run must name one.
		if strings.TrimSpace(s.DNS.Server) == "" {
			return nil, errNoTarget
		}
		return bareHost(s.DNS.Server)
	},
	"xray": func(s *Spec) ([]string, error) {
		p := s.Xray
		if p == nil || p.Subscription != "" || (p.Link == "" && p.Outbound == nil) {
			return nil, errNoTarget
		}
		var out []string
		if p.Link != "" {
			l, err := xray.ParseLink(p.Link)
			if err != nil {
				return nil, errNoTarget
			}
			out = append(out, l.Host)
		}
		if p.Outbound != nil {
			h, err := outboundHosts(p.Outbound)
			if err != nil {
				return nil, err
			}
			out = append(out, h...)
		}
		return out, nil
	},
	"mtproto": func(s *Spec) ([]string, error) {
		p := s.MTProto
		if p == nil {
			return nil, errNoTarget
		}
		addr := p.Address
		if p.Link != "" {
			var err error
			if addr, _, err = parseMTProxyLink(p.Link); err != nil {
				return nil, errNoTarget
			}
		}
		return addrHost(addr)
	},
	"kafka-producer":    func(s *Spec) ([]string, error) { return listHosts(s, "brokers", addrHost) },
	"rabbitmq":          func(s *Spec) ([]string, error) { return listHosts(s, "nodes", urlOrHostPort) },
	"websocket-upgrade": func(s *Spec) ([]string, error) { return urlHosts(paramsOf(s)["url"]) },
	"real-browser":      func(s *Spec) ([]string, error) { return urlHosts(paramsOf(s)["url"]) },
	"globalping": func(s *Spec) ([]string, error) {
		p := paramsOf(s)
		if p["subtype"] == "http" {
			return listHosts(s, "target", urlHosts)
		}
		return bareHost(p["target"])
	},
}

func init() {
	for _, t := range []string{"gamedig", "grpc-keyword", "mongodb", "mqtt", "mysql", "ntp", "oracledb", "ping",
		"postgres", "radius", "redis", "sftp", "sip-options", "smtp", "snmp", "sqlserver", "steam"} {
		publicHosts[t] = func(s *Spec) ([]string, error) { return bareHost(paramsOf(s)["host"]) }
	}
}

var publicRefused = map[string]struct{}{
	"docker": {}, "system-service": {}, "pm2": {}, "tailscale-ping": {}, // the checker's own machine or tailnet
	"push": {}, "manual": {}, // no target
}

// PublicTarget refuses a spec that would make a check point connect to a
// non-public address. Names are resolved with resolve and every answer must
// be public; a name that does not resolve, or a spec whose host cannot be
// told, is refused too.
func PublicTarget(ctx context.Context, spec *Spec, resolve func(ctx context.Context, host string) ([]netip.Addr, error)) error {
	if spec == nil {
		return errNoTarget
	}
	hostsOf, ok := publicHosts[spec.Type]
	if !ok {
		return errors.New("check type is not available for public runs")
	}
	hosts, err := hostsOf(spec)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if err := publicHost(ctx, h, resolve); err != nil {
			return err
		}
	}
	return nil
}

// numericLabel matches the labels of the legacy IPv4 spellings (decimal,
// octal and hex, as in 2130706433, 0177.0.0.1, 0x7f.1, 127.1) that other
// stacks read as addresses although Go does not.
var numericLabel = regexp.MustCompile(`^(?:[0-9]+|0[xX][0-9a-fA-F]*)$`)

func numericHost(host string) bool {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	return !slices.ContainsFunc(labels, func(l string) bool { return !numericLabel.MatchString(l) })
}

// publicHost checks host exactly as given: what is validated is what the
// resolver is asked, so no trimming happens here.
func publicHost(ctx context.Context, host string, resolve func(context.Context, string) ([]netip.Addr, error)) error {
	if host == "" || strings.ContainsAny(host, "[]/@ \t\r\n") {
		return errNoTarget
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !IsPublicAddr(a) {
			return errNotPublic
		}
		return nil
	}
	// A name that is not an address by Go's rules must not be one by anyone
	// else's: numeric spellings and non-ASCII names are refused.
	if numericHost(host) || slices.ContainsFunc([]byte(host), func(c byte) bool { return c >= 0x80 }) {
		return errNotPublic
	}
	addrs, err := resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		return errUnresolvable
	}
	for _, a := range addrs {
		if !IsPublicAddr(a) {
			return errNotPublic
		}
	}
	return nil
}

// xrayProtocols are the outbounds a public run may build: they connect to the
// server they name and nowhere else. freedom, blackhole, loopback, dokodemo
// and the UDP ones whose server is not read here (hysteria, wireguard) are
// refused, as is every outbound without a server endpoint.
var xrayProtocols = []string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}

// outboundHosts returns every server address of a hand-written outbound.
func outboundHosts(o map[string]any) ([]string, error) {
	if proto, _ := o["protocol"].(string); !slices.Contains(xrayProtocols, proto) {
		return nil, errNoTarget
	}
	// Anything that chains or redirects the connection elsewhere.
	if hasKey(o, "redirect", "proxySettings", "dialerProxy") {
		return nil, errNoTarget
	}
	s, ok := o["settings"].(map[string]any)
	if !ok {
		return nil, errNoTarget
	}
	var hosts []string
	add := func(m map[string]any) error {
		h, _ := m["address"].(string)
		if h == "" {
			return errNoTarget
		}
		hosts = append(hosts, h)
		return nil
	}
	if _, flat := s["address"]; flat {
		if err := add(s); err != nil {
			return nil, err
		}
	}
	for _, list := range []string{"vnext", "servers"} {
		raw, present := s[list]
		if !present {
			continue
		}
		l, _ := raw.([]any)
		if len(l) == 0 {
			return nil, errNoTarget
		}
		for _, e := range l {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, errNoTarget
			}
			if err := add(m); err != nil {
				return nil, err
			}
		}
	}
	if len(hosts) == 0 {
		return nil, errNoTarget
	}
	return hosts, nil
}

// hasKey reports whether any of keys appears anywhere in v.
func hasKey(v any, keys ...string) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if slices.Contains(keys, k) || hasKey(e, keys...) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(e any) bool { return hasKey(e, keys...) })
	}
	return false
}

// addrHost takes host:port, the port being required.
func addrHost(addr string) ([]string, error) {
	h, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || h == "" || port == "" {
		return nil, errNoTarget
	}
	return []string{h}, nil
}

// bareHost takes host or host:port.
func bareHost(addr string) ([]string, error) {
	addr = strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(addr); err == nil {
		addr = h
	}
	addr = strings.Trim(addr, "[]")
	if addr == "" || strings.ContainsAny(addr, "/@ \t\r\n") {
		return nil, errNoTarget
	}
	return []string{addr}, nil
}

func urlHosts(raw string) ([]string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return nil, errNoTarget
	}
	return []string{u.Hostname()}, nil
}

func urlOrHostPort(s string) ([]string, error) {
	if strings.Contains(s, "://") {
		return urlHosts(s)
	}
	return addrHost(s)
}

// listHosts applies one to every entry of a list parameter; an empty list has
// no target and is refused.
func listHosts(s *Spec, name string, one func(string) ([]string, error)) ([]string, error) {
	entries := paramsOf(s).lines(name)
	if len(entries) == 0 {
		return nil, errNoTarget
	}
	var out []string
	for _, e := range entries {
		h, err := one(e)
		if err != nil {
			return nil, err
		}
		out = append(out, h...)
	}
	return out, nil
}
