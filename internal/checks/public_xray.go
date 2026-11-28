package checks

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
)

// xrayProtocols are the outbounds a public run may build: they connect to the
// server they name and nowhere else. freedom, blackhole, loopback, dokodemo
// and wireguard are refused, as is every outbound without a server
// endpoint. Hysteria (the protocol, hy2:// links, or the transport under
// another protocol) is refused too: xray-core keeps one QUIC client per
// server address for the whole process, built from the first instance's
// settings, so a public run could ride the owner's authenticated session or
// set one up that the owner's own checks then use.
var xrayProtocols = []string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}

// Schema nodes of the outbound allowlist: obj lists the keys an object may
// have, arr is a list of one kind of element, leaf is a scalar or a list of
// scalars, opaque is a map of free-form names (HTTP headers) whose contents
// are never read by xray as settings.
type (
	obj    map[string]any
	arr    struct{ of any }
	leafT  struct{}
	opaqT  struct{}
	leafEx struct{} // the ECH config: a string that cannot name a server
	exact  string   // a string that must equal this value
)

var (
	leaf   = leafT{}
	opaque = opaqT{}
)

var (
	userSchema = obj{"id": leaf, "encryption": leaf, "flow": leaf, "level": leaf, "security": leaf,
		"alterId": leaf, "email": leaf, "user": leaf, "pass": leaf}
	serverSchema = obj{"address": leaf, "port": leaf, "id": leaf, "encryption": leaf, "flow": leaf,
		"password": leaf, "method": leaf, "email": leaf, "level": leaf, "ota": leaf, "security": leaf,
		"user": leaf, "pass": leaf, "users": arr{userSchema}}
	xmuxSchema = obj{"maxConcurrency": leaf, "maxConnections": leaf, "cMaxReuseTimes": leaf,
		"hMaxRequestTimes": leaf, "hMaxReusableSecs": leaf, "hKeepAlivePeriod": leaf}
	// xhttp extra comes from a share link parameter. No downloadSettings:
	// it is a second stream config with an address of its own.
	xhttpExtraSchema = obj{"xPaddingBytes": leaf, "noGRPCHeader": leaf, "noSSEHeader": leaf,
		"scMaxEachPostBytes": leaf, "scMinPostsIntervalMs": leaf, "scMaxBufferedPosts": leaf,
		"scStreamUpServerSecs": leaf, "headers": opaque, "xmux": xmuxSchema}
	outboundSchema = obj{
		"protocol": leaf, "tag": leaf,
		"settings": obj{"vnext": arr{serverSchema}, "servers": arr{serverSchema}, "users": arr{userSchema},
			"address": leaf, "port": leaf, "id": leaf, "encryption": leaf, "flow": leaf, "password": leaf,
			"method": leaf, "level": leaf, "security": leaf, "user": leaf, "pass": leaf, "version": leaf},
		"streamSettings": obj{
			"network": leaf, "security": leaf,
			"tlsSettings": obj{"serverName": leaf, "allowInsecure": leaf, "alpn": leaf, "fingerprint": leaf,
				"echConfigList": leafEx{}, "minVersion": leaf, "maxVersion": leaf, "disableSystemRoot": leaf,
				"pinnedPeerCertSha256": leaf},
			"realitySettings": obj{"serverName": leaf, "fingerprint": leaf, "publicKey": leaf, "shortId": leaf,
				"spiderX": leaf, "mldsa65Verify": leaf},
			"wsSettings":          obj{"path": leaf, "host": leaf, "headers": opaque},
			"httpupgradeSettings": obj{"path": leaf, "host": leaf, "headers": opaque},
			"grpcSettings": obj{"serviceName": leaf, "authority": leaf, "multiMode": leaf, "idle_timeout": leaf,
				"health_check_timeout": leaf, "permit_without_stream": leaf, "initial_windows_size": leaf, "user_agent": leaf},
			"xhttpSettings": obj{"path": leaf, "host": leaf, "mode": leaf, "headers": opaque, "extra": xhttpExtraSchema},
			"tcpSettings": obj{"header": obj{"type": leaf, "request": obj{"version": leaf, "method": leaf,
				"path": leaf, "headers": opaque}}},
			"finalmask": obj{"udp": arr{obj{"type": exact("salamander"), "settings": obj{"password": leaf}}}},
		},
		// The dial-time guard relies on mux being removed from the outbound
		// (buildConfig deletes it) and on "testpre" never being allowed here:
		// either would multiplex or pre-connect around the dial hook.
		"mux": obj{"enabled": leaf, "concurrency": leaf, "xudpConcurrency": leaf, "xudpProxyUDP443": leaf},
	}
)

// outboundHosts returns every server address of an outbound for a public run.
//
// Xray decodes outbounds with encoding/json (keys match case-insensitively,
// with Unicode folding) and then merges its own keys in, and many keys can
// make it dial or write somewhere (sockopt, echConfigList, masterKeyLog,
// downloadSettings, ...). So instead of looking for bad keys, every key must
// be spelled exactly as outboundSchema has it; anything else is refused,
// which also covers features added to xray later. Every "address" found is a
// host the caller must check. link only waives the endpoint requirement: the
// host of a ParseLink outbound is added by the caller.
func outboundHosts(raw any, link bool) ([]string, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, errNoTarget
	}
	var o map[string]any
	if json.Unmarshal(b, &o) != nil || o == nil {
		return nil, errNoTarget
	}
	var hosts []string
	if err := checkSchema(o, outboundSchema, "", &hosts); err != nil {
		return nil, err
	}
	proto, _ := o["protocol"].(string)
	if !slices.Contains(xrayProtocols, strings.ToLower(proto)) {
		return nil, errNoTarget
	}
	if ss, ok := o["streamSettings"].(map[string]any); ok {
		if n, _ := ss["network"].(string); strings.EqualFold(strings.TrimSpace(n), "hysteria") {
			return nil, errNoTarget
		}
	}
	if s, ok := o["settings"].(map[string]any); ok {
		for _, list := range []string{"vnext", "servers"} {
			v, present := s[list]
			if !present {
				continue
			}
			l, _ := v.([]any)
			if len(l) == 0 {
				return nil, errNoTarget
			}
			for _, e := range l {
				if m, ok := e.(map[string]any); !ok || m["address"] == nil {
					return nil, errNoTarget
				}
			}
		}
	}
	if len(hosts) == 0 && !link {
		return nil, errNoTarget
	}
	return hosts, nil
}

func scalar(v any) bool {
	switch v.(type) {
	case string, float64, bool:
		return true
	}
	return false
}

func checkSchema(v, s any, key string, hosts *[]string) error {
	switch s := s.(type) {
	case leafT:
		if l, ok := v.([]any); ok {
			if slices.ContainsFunc(l, func(e any) bool { return !scalar(e) }) {
				return errNoTarget
			}
			return nil
		}
		if !scalar(v) {
			return errNoTarget
		}
	case leafEx:
		// xray treats a value containing "://" as "[domain+]server" to query
		// for the config (a server of the config's choosing); anything else
		// is decoded as standard base64. Only such a literal config passes.
		str, ok := v.(string)
		if !ok || strings.Contains(str, "://") {
			return errNoTarget
		}
		if _, err := base64.StdEncoding.DecodeString(str); err != nil {
			return errNoTarget
		}
	case exact:
		if str, ok := v.(string); !ok || str != string(s) {
			return errNoTarget
		}
	case opaqT:
		if _, ok := v.(map[string]any); !ok {
			return errNoTarget
		}
	case arr:
		l, ok := v.([]any)
		if !ok {
			return errNoTarget
		}
		for _, e := range l {
			if err := checkSchema(e, s.of, key, hosts); err != nil {
				return err
			}
		}
	case obj:
		m, ok := v.(map[string]any)
		if !ok {
			return errNoTarget
		}
		for k, e := range m {
			sub, known := s[k]
			if !known {
				return errNoTarget
			}
			if k == "address" {
				h, ok := e.(string)
				if !ok || h == "" {
					return errNoTarget
				}
				*hosts = append(*hosts, h)
				continue
			}
			if err := checkSchema(e, sub, k, hosts); err != nil {
				return err
			}
		}
	}
	return nil
}
