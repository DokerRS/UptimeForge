package xray

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strings"
)

// Entry is one proxy config taken from a subscription.
type Entry struct {
	Name     string
	Endpoint string
	Outbound Outbound
	// Config is the name of the config the entry came from (an Xray JSON
	// config's remarks, a link's name); Tag its outbound tag; Member its place
	// among the config's proxy outbounds (0 for the first, the main server).
	Config   string `json:",omitempty"`
	Tag      string `json:",omitempty"`
	Member   int    `json:",omitempty"`
	Protocol string `json:",omitempty"`
}

// FetchOptions shape the subscription request like a given client's.
type FetchOptions struct {
	UserAgent string
	// HWID is the device id sent as x-hwid: empty derives one from the URL,
	// "off" sends none.
	HWID string
	// Headers are set after the defaults; an empty value drops a default one.
	Headers map[string]string
}

// StubEndpoint tells a host that points nowhere: loopback, 0.0.0.0, no host
// or port 0. Panels serve those as notice lines ("update the app"), not as
// servers.
func StubEndpoint(ep string) bool {
	host, port, err := net.SplitHostPort(ep)
	if err != nil || host == "" || port == "0" || strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// withoutURL strips the URL Go puts into its errors: a subscription URL and a
// share link are secrets, and this text reaches alerts and viewers.
func withoutURL(err error) error {
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// FetchSubscription downloads a subscription and decodes every config in it.
// Panels (Remnawave, Marzban, 3x-ui) pick the response format by User-Agent,
// so it is configurable.
func FetchSubscription(ctx context.Context, client *http.Client, url, userAgent string) ([]Entry, error) {
	return FetchSubscriptionWith(ctx, client, url, FetchOptions{UserAgent: userAgent})
}

// FetchSubscriptionWith is FetchSubscription with the request shaped by opts.
func FetchSubscriptionWith(ctx context.Context, client *http.Client, url string, opts FetchOptions) ([]Entry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, withoutURL(err)
	}
	if opts.UserAgent != "" {
		req.Header.Set("User-Agent", opts.UserAgent)
	}
	// A panel with a device limit (Remnawave HWID) answers a request without
	// a device id with a single stub host instead of the subscription.
	switch opts.HWID {
	case "":
		req.Header.Set("x-hwid", subscriptionHWID(url))
	case "off":
	default:
		req.Header.Set("x-hwid", opts.HWID)
	}
	req.Header.Set("x-device-os", "Linux")
	req.Header.Set("x-device-model", "UptimeForge")
	for k, v := range opts.Headers {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, withoutURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return DecodeSubscription(body)
}

// subscriptionHWID is the device id the hub fetches a subscription as. It
// follows from the URL, so every fetch of one subscription (the check, its
// refreshes, a test run) is one device in the panel, not one per fetch; and
// it is a hash, so it does not give the URL away.
func subscriptionHWID(url string) string {
	sum := sha256.Sum256([]byte("uptimeforge-hwid\x00" + strings.TrimSpace(url)))
	return "uptimeforge-" + hex.EncodeToString(sum[:8])
}

// DecodeSubscription accepts a base64 or plain list of share links, or Xray
// JSON (a single config or an array of configs, as served for Xray clients).
func DecodeSubscription(body []byte) ([]Entry, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, fmt.Errorf("subscription is empty")
	}
	if body[0] == '[' || body[0] == '{' {
		return decodeXrayJSON(body)
	}
	text := string(body)
	if !strings.Contains(text, "://") {
		dec, err := decodeB64(strings.Join(strings.Fields(text), ""))
		if err != nil {
			return nil, fmt.Errorf("subscription: neither links, base64 nor JSON")
		}
		text = string(dec)
	}
	var out []Entry
	var errs []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		l, err := ParseLink(line)
		if err != nil {
			errs = append(errs, withoutURL(err).Error())
			continue
		}
		out = append(out, Entry{Name: l.Name, Endpoint: l.Endpoint(), Outbound: l.Outbound, Config: l.Name, Protocol: strings.ToLower(l.Protocol)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription has no usable configs: %s", strings.Join(errs, "; "))
	}
	return out, nil
}

var nonProxyProtocols = map[string]bool{"freedom": true, "blackhole": true, "dns": true, "loopback": true}

func decodeXrayJSON(body []byte) ([]Entry, error) {
	var configs []map[string]any
	if body[0] == '{' {
		var one map[string]any
		if err := json.Unmarshal(body, &one); err != nil {
			return nil, err
		}
		configs = append(configs, one)
	} else if err := json.Unmarshal(body, &configs); err != nil {
		return nil, err
	}
	// A config is one server, or a balancer over several: every proxy outbound
	// in it is a server to check. One that several configs share (its own and
	// a balancer's) is checked once, under the name it came first with.
	var out []Entry
	seen := map[string]bool{}
	for i, c := range configs {
		remarks, _ := c["remarks"].(string)
		if remarks == "" {
			remarks = fmt.Sprintf("config-%d", i+1)
		}
		obs, _ := c["outbounds"].([]any)
		var proxies []map[string]any
		for _, o := range obs {
			ob, _ := o.(map[string]any)
			proto, _ := ob["protocol"].(string)
			if ob != nil && !nonProxyProtocols[proto] {
				proxies = append(proxies, ob)
			}
		}
		for member, ob := range proxies {
			name := remarks
			tag, _ := ob["tag"].(string)
			proto, _ := ob["protocol"].(string)
			delete(ob, "tag")
			delete(ob, "mux")
			key, _ := json.Marshal(ob) // map keys are sorted: equal outbounds, equal keys
			if seen[string(key)] {
				continue
			}
			seen[string(key)] = true
			end := outboundEndpoint(ob)
			if len(proxies) > 1 {
				name += " · " + cmp.Or(tag, end)
			}
			out = append(out, Entry{Name: name, Endpoint: end, Outbound: Outbound(ob), Config: remarks, Tag: tag, Member: member, Protocol: strings.ToLower(proto)})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("subscription JSON has no proxy outbounds")
	}
	return out, nil
}

// outboundEndpoint extracts host:port from flat or vnext/servers settings.
func outboundEndpoint(ob map[string]any) string {
	s, _ := ob["settings"].(map[string]any)
	if s == nil {
		return ""
	}
	pick := func(m map[string]any) string {
		addr, _ := m["address"].(string)
		port, _ := m["port"].(float64)
		if addr == "" {
			return ""
		}
		return fmt.Sprintf("%s:%d", addr, int(port))
	}
	if e := pick(s); e != "" {
		return e
	}
	for _, k := range []string{"vnext", "servers"} {
		if list, _ := s[k].([]any); len(list) > 0 {
			if m, _ := list[0].(map[string]any); m != nil {
				return pick(m)
			}
		}
	}
	return ""
}
