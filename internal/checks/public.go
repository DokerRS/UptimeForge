package checks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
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

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
	netip.MustParsePrefix("::/96"),          // IPv4-compatible, includes :: and ::1
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
}

// IsPublicAddr says whether a is a global unicast address a public check may
// connect to. Forms that embed an IPv4 address (IPv4-mapped, NAT64, 6to4) are
// judged by the embedded address.
func IsPublicAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.WithZone("").Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	if a.Is6() {
		b := a.As16()
		switch {
		case netip.MustParsePrefix("64:ff9b::/96").Contains(a):
			return IsPublicAddr(netip.AddrFrom4([4]byte(b[12:16])))
		case b[0] == 0x20 && b[1] == 0x02:
			return IsPublicAddr(netip.AddrFrom4([4]byte(b[2:6])))
		}
	}
	return true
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
		// The name is only a question; the server is what gets contacted. An
		// empty server means the built-in public default.
		if strings.TrimSpace(s.DNS.Server) == "" {
			return nil, nil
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
			h, err := addrHost(xray.Outbound(p.Outbound).TCPEndpoint())
			if err != nil {
				return nil, errNoTarget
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

func publicHost(ctx context.Context, host string, resolve func(context.Context, string) ([]netip.Addr, error)) error {
	host = strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), ".")
	if host == "" {
		return errNoTarget
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !IsPublicAddr(a) {
			return errNotPublic
		}
		return nil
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
