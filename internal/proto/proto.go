// Package proto is the agent <-> hub wire protocol: JSON envelopes over a
// WebSocket that the agent opens, so probes behind NAT need no open ports.
package proto

import (
	"encoding/json"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

const Version = 1

const (
	TypeHello     = "hello"      // agent -> hub, first message
	TypeAssign    = "assign"     // hub -> agent, full set of checks (replaces the previous one)
	TypeResults   = "results"    // agent -> hub, batch of results
	TypeSysInfo   = "sysinfo"    // agent -> hub, static host facts, after hello
	TypeMetrics   = "metrics"    // agent -> hub, host metrics every few seconds
	TypeRun       = "run"        // hub -> agent, run one check now (UI tools)
	TypeRunResult = "run_result" // agent -> hub
	TypeLive      = "live"       // hub -> agent, send host metrics fast for a while
	// TypeUpdate asks an agent under the launcher to install another release;
	// on success it restarts into it and reports nothing.
	TypeUpdate       = "update"        // hub -> agent
	TypeUpdateResult = "update_result" // agent -> hub, only when an update failed
	TypePublicAddrs  = "public_addrs"  // agent -> hub, PublicAddrs once the hub asked for the domestic ones
)

// Update names the release the agent should install.
type Update struct {
	Version string `json:"version"`
}

// UpdateResult says why an update was not installed.
type UpdateResult struct {
	Version string `json:"version"`
	Error   string `json:"error"`
}

// Live asks for host metrics every IntervalMS for TTLMS; each new Live
// restarts the TTL, and when it runs out the agent returns to its own
// interval. Ignored by an agent whose metrics are switched off.
type Live struct {
	IntervalMS int `json:"interval_ms"`
	TTLMS      int `json:"ttl_ms"`
}

type Envelope struct {
	Type string          `json:"t"`
	Data json.RawMessage `json:"d,omitempty"`
}

func Encode(typ string, v any) ([]byte, error) {
	d, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Type: typ, Data: d})
}

type Hello struct {
	Proto    int    `json:"proto"`
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	// Launcher says the agent runs under `uptimeforge-agent launch`, which
	// installs updates and rolls bad ones back; only such agents can update.
	Launcher bool `json:"launcher,omitempty"`
	// PublicIP is the address the agent's traffic leaves from, as public
	// "what is my address" services see it. The hub takes it only when the
	// connection itself comes from a private address (a hub behind NAT or a
	// proxy that hides the client); an address the hub sees always wins.
	PublicIP string `json:"public_ip,omitempty"`
	// PublicIPs is every distinct answer of the agent's "what is my address"
	// services, by group: a router that sends foreign traffic through a VPN
	// shows domestic services the home network and global ones the VPN exit.
	PublicIPs []PublicIP `json:"public_ips,omitempty"`
	// Caps lists what this agent can do beyond protocol Version (agents
	// older than the field send none).
	Caps []string `json:"caps,omitempty"`
}

// PublicIP is one address a group of public services saw the agent at.
type PublicIP struct {
	IP    string `json:"ip"`
	Group string `json:"group"` // PublicIPLocal or PublicIPGlobal
}

// Public address groups: domestic services (RU-CENTER and the like, reached
// the way the agent's country's sites are) and global ones (Cloudflare…).
const (
	PublicIPLocal  = "local"
	PublicIPGlobal = "global"
)

// MaxPublicIPs is how many answers the hub takes from one agent.
const MaxPublicIPs = 8

// PublicAddrs is every answer of the agent's "what is my address" services,
// sent after the hello when the assignment asked for the domestic ones
// (Assign.LocalIP) and the hello went out without them.
type PublicAddrs struct {
	IPs []PublicIP `json:"ips"`
}

// CapPublicDial: the agent confines a Run with Public set to public
// addresses at dial time. The hub sends public runs to such agents only.
const CapPublicDial = "public-dial"

type Assign struct {
	Probe       string          `json:"probe"`
	Via         json.RawMessage `json:"via,omitempty"` // upstream proxy (Xray outbound) for every check
	Concurrency int             `json:"concurrency,omitempty"`
	Checks      []checks.Spec   `json:"checks"`
	// Metrics false tells the agent to send no host metrics or sysinfo; nil
	// (older hubs) means send them.
	Metrics *bool `json:"metrics,omitempty"`
	// LocalIP asks the agent to ask its domestic "what is my address"
	// services too: it is a checker. Our servers never ask them.
	LocalIP bool `json:"local_ip,omitempty"`
}

type Results struct {
	Results []checks.Result `json:"results"`
}

// SysInfo describes the host an agent runs on.
type SysInfo struct {
	Hostname       string   `json:"hostname"`
	OS             string   `json:"os"`
	Platform       string   `json:"platform,omitempty"` // ubuntu 24.04, openwrt, ...
	Kernel         string   `json:"kernel,omitempty"`
	Arch           string   `json:"arch"`
	CPUModel       string   `json:"cpu_model,omitempty"`
	Cores          int      `json:"cores,omitempty"`
	MemTotal       uint64   `json:"mem_total,omitempty"`
	BootTime       int64    `json:"boot_time,omitempty"`
	NICs           []string `json:"nics,omitempty"`      // interfaces counted in rx/tx
	LinkMbps       int      `json:"link_mbps,omitempty"` // fastest of NICs, 0 if unknown
	Virtualization string   `json:"virtualization,omitempty"`
}

// Metrics is a host snapshot; rates are averaged since the previous one.
type Metrics struct {
	CPU       float64 `json:"cpu"` // percent of all cores
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	SwapUsed  uint64  `json:"swap_used,omitempty"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	RX        float64 `json:"rx"` // bytes per second
	TX        float64 `json:"tx"`
	Load1     float64 `json:"load1"`
	Load5     float64 `json:"load5"`
	Load15    float64 `json:"load15"`
	Uptime    uint64  `json:"uptime"`        // seconds
	TCP       int     `json:"tcp,omitempty"` // sockets in use (VPN nodes: tracks user load)
	Age       float64 `json:"age,omitempty"`
	// Ext is absent from agents older than the field, so "missing" stays
	// distinguishable from a real zero steal or iowait.
	Ext *HostExt `json:"ext,omitempty"`
}

// HostExt is the detail behind CPU, memory, disk and network: the breakdown
// that tells a noisy neighbour (steal) from a slow disk (iowait) from load.
type HostExt struct {
	CPUUser   float64 `json:"cpu_user"` // percent of all cores, nice included
	CPUSystem float64 `json:"cpu_system"`
	CPUIowait float64 `json:"cpu_iowait"`
	CPUSteal  float64 `json:"cpu_steal"`
	CPUIRQ    float64 `json:"cpu_irq"`   // hard and soft interrupts
	MemCache  uint64  `json:"mem_cache"` // buffers and page cache
	SwapTotal uint64  `json:"swap_total"`
	DiskRead  float64 `json:"disk_read"` // bytes per second over whole disks
	DiskWrite float64 `json:"disk_write"`
	DiskROps  float64 `json:"disk_rops"` // operations per second
	DiskWOps  float64 `json:"disk_wops"`
	DiskUtil  float64 `json:"disk_util"` // percent of time the busiest disk had I/O in flight
	RXPkts    float64 `json:"rx_pkts"`   // packets per second
	TXPkts    float64 `json:"tx_pkts"`
	NetErr    float64 `json:"net_err"` // errors and drops per second, both directions
	Procs     int     `json:"procs"`
	ProcsD    int     `json:"procs_blocked"` // waiting on I/O: the queue behind iowait
}

type Run struct {
	ID   string      `json:"id"`
	Spec checks.Spec `json:"spec"`
	// Public marks a run for the public Checks API: every connection it makes
	// must go to a public address (see CapPublicDial).
	Public bool `json:"public,omitempty"`
	// Deny is what a public run must not reach beyond the agent's own
	// interfaces and public addresses (CIDRs): the agent's address as the hub
	// sees it, where the hub's public URL leads and, for a trusted checker
	// only, the operator's deny list.
	Deny []string `json:"deny,omitempty"`
}

type RunResult struct {
	ID     string        `json:"id"`
	Result checks.Result `json:"result"`
}
