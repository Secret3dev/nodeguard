package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	maxBodyBytes = 16 << 20 // 16 MiB body read limit
	maxBackends  = 256
	maxPools     = 64
	maxHosts     = 256

	defaultWSPerIP               = 16
	defaultWSMax                 = 1024
	defaultWSMsgsPerSec          = 60.0
	defaultWSMsgsBurst           = 120
	defaultWSAppIdleTimeoutMS    = 15 * 60 * 1000 // 15 minutes without application frames
	maxWSAppIdleTimeoutMS        = 24 * 60 * 60 * 1000
	defaultMaxInflightBodyBytes  = int64(512 << 20) // 512 MiB global in-flight body budget (64 MiB/IP = 4 x 16 MiB)
	maxMaxInflightBodyBytes      = int64(16 << 30)  // 16 GiB upper bound
	defaultMaxInflightReplyBytes = int64(512 << 20) // 512 MiB global in-flight reply budget (64 MiB/IP = 4 x 16 MiB)
	maxMaxInflightReplyBytes     = int64(16 << 30)  // 16 GiB upper bound
	defaultRPCListen             = "127.0.0.1:18657"
	defaultLCDListen             = "127.0.0.1:18317"

	HardPerNodeCap          = 6
	defaultPerNodeMax       = 5
	HardABCIPerNodeCap      = 32
	defaultABCIPerNodeMax   = 4
	HardSimulatePerNodeCap  = 64
	defaultSimulatePerNode  = 16
	defaultSimulateQueueMax = 128
	defaultSimulatePerIPRPS = 5.0
	defaultSimulatePerIPBst = 15
	defaultSimulatePerIPMax = 4
	maxSimulateGlobalMax    = 10000
	defaultQueueMax         = 64
	defaultQueueTimeoutMS   = 12000
	defaultBackendTimeoutMS = 30000
	defaultHealthIntervalMS = 10000
	defaultHealthTimeoutMS  = 3000
	maxQueueMax             = 10000
	maxTimeoutMS            = 600000

	defaultCacheMaxBytes      = int64(64 << 20) // 64 MiB bounded micro-cache
	maxCacheMaxBytes          = int64(2 << 30)  // 2 GiB upper bound
	defaultCacheMaxEntryBytes = int64(2 << 20)  // 2 MiB max cached response
	maxCacheMaxEntryBytes     = int64(8 << 20)  // 8 MiB upper bound
	defaultCacheShortTTLMS    = 1500            // 1.5s
	defaultCacheMediumTTLMS   = 8000            // 8s
	defaultCacheImmutableMS   = 600000          // 10m
	maxCacheImmutableMS       = 3600000         // 1h

	defaultHealthFailThreshold = 3
	minHealthFailThreshold     = 1
	maxHealthFailThreshold     = 10

	maxPerContractMax    = 1000
	maxRateLimitRPS      = 100000.0
	maxRateLimitBurst    = 100000
	maxUARateLimitRules  = 64
	maxUAPatternsPerRule = 64
	maxUAHostsPerRule    = 64
)

// BackendEntry is one backend in the config file.
type BackendEntry struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	HealthURL string `json:"health_url"`
}

// ComputeConfig holds the bounded concurrency and per-contract gate settings
// for compute queries on the LCD listener.
type ComputeConfig struct {
	PerNodeMax       int     `json:"per_node_max"`
	QueueMax         *int    `json:"queue_max,omitempty"`
	QueueTimeoutMS   int     `json:"queue_timeout_ms"`
	BackendTimeoutMS int     `json:"backend_timeout_ms"`
	PerContractMax   int     `json:"per_contract_max,omitempty"`
	PerContractRPS   float64 `json:"per_contract_rps,omitempty"`
	PerContractBurst int     `json:"per_contract_burst,omitempty"`
}

// ABCIConfig holds the bounded concurrency gate settings for abci_query calls
// on the RPC listener (both GET /abci_query and JSON-RPC POST /).
type ABCIConfig struct {
	PerNodeMax       int  `json:"per_node_max"`
	QueueMax         *int `json:"queue_max,omitempty"`
	QueueTimeoutMS   int  `json:"queue_timeout_ms"`
	BackendTimeoutMS int  `json:"backend_timeout_ms"`
}

// SimulateConfig holds dedicated concurrency and per-IP token-bucket settings
// for transaction simulation endpoints (/cosmos/tx/v1beta1/simulate,
// /cosmos.tx.v1beta1.Service/Simulate, and /app/simulate), decoupled from
// compute per-contract limits.
type SimulateConfig struct {
	PerNodeMax       int      `json:"per_node_max"`
	QueueMax         *int     `json:"queue_max,omitempty"`
	QueueTimeoutMS   int      `json:"queue_timeout_ms"`
	BackendTimeoutMS int      `json:"backend_timeout_ms"`
	PerIPRPS         *float64 `json:"per_ip_rps,omitempty"`
	PerIPBurst       int      `json:"per_ip_burst,omitempty"`
	PerIPMax         *int     `json:"per_ip_max,omitempty"`
	GlobalMax        int      `json:"global_max,omitempty"`
}

// CacheConfig holds bounded singleflight micro-cache settings for read-only
// RPC and LCD routes.
type CacheConfig struct {
	Enabled        *bool `json:"enabled,omitempty"`
	MaxBytes       int64 `json:"max_bytes,omitempty"`
	MaxEntryBytes  int64 `json:"max_entry_bytes,omitempty"`
	ShortTTLMS     int   `json:"short_ttl_ms,omitempty"`
	MediumTTLMS    int   `json:"medium_ttl_ms,omitempty"`
	ImmutableTTLMS int   `json:"immutable_ttl_ms,omitempty"`
}

// PoolConfig defines one named backend pool for host-routed multi-pool setups.
type PoolConfig struct {
	RPCBackends []BackendEntry  `json:"rpc_backends"`
	LCDBackends []BackendEntry  `json:"lcd_backends"`
	Compute     *ComputeConfig  `json:"compute,omitempty"`
	ABCI        *ABCIConfig     `json:"abci,omitempty"`
	Simulate    *SimulateConfig `json:"simulate,omitempty"`
	WSMax       int             `json:"ws_max,omitempty"`
	WSPerIP     int             `json:"ws_per_ip,omitempty"`
}

// HostConfig maps a public Host header to a named pool and per-host options.
// Unmarshals from either a JSON string ("pool-name") or an object
// ({"pool": "pool-name", "exempt_ws_per_ip": true, "ws_per_ip": 128}).
type HostConfig struct {
	Pool          string `json:"pool"`
	ExemptWSPerIP bool   `json:"exempt_ws_per_ip"`
	WSPerIP       int    `json:"ws_per_ip,omitempty"`
}

func (h *HostConfig) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var pool string
		if err := json.Unmarshal(data, &pool); err != nil {
			return err
		}
		if strings.TrimSpace(pool) == "" {
			return errors.New("empty pool name")
		}
		*h = HostConfig{Pool: strings.TrimSpace(pool)}
		return nil
	}
	var raw struct {
		Pool          string `json:"pool"`
		ExemptWSPerIP bool   `json:"exempt_ws_per_ip"`
		WSPerIP       int    `json:"ws_per_ip,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	*h = HostConfig{
		Pool:          strings.TrimSpace(raw.Pool),
		ExemptWSPerIP: raw.ExemptWSPerIP,
		WSPerIP:       raw.WSPerIP,
	}
	return nil
}

// UARateLimitRule is one config-driven User-Agent token-bucket rate-limit rule.
// Matchers (prefixes, exact, contains) are case-insensitive.
type UARateLimitRule struct {
	Name     string   `json:"name"`
	Hosts    []string `json:"hosts,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
	Exact    []string `json:"exact,omitempty"`
	Contains []string `json:"contains,omitempty"`
	RPS      float64  `json:"rps"`
	Burst    int      `json:"burst"`
}

// Config is the JSON config file.
type Config struct {
	RPCListen             string                `json:"rpc_listen"`
	LCDListen             string                `json:"lcd_listen"`
	RPCBackends           []BackendEntry        `json:"rpc_backends"`
	LCDBackends           []BackendEntry        `json:"lcd_backends"`
	Pools                 map[string]PoolConfig `json:"pools,omitempty"`
	Hosts                 map[string]HostConfig `json:"hosts,omitempty"`
	TrustedProxies        []string              `json:"trusted_proxies"`
	WSPerIP               int                   `json:"ws_per_ip"`
	WSMax                 int                   `json:"ws_max"`
	WSMsgsPerSec          float64               `json:"ws_msgs_per_sec,omitempty"`
	WSMsgsBurst           int                   `json:"ws_msgs_burst,omitempty"`
	WSAppIdleTimeoutMS    int                   `json:"ws_app_idle_timeout_ms,omitempty"`
	MaxInflightBodyBytes  int64                 `json:"max_inflight_body_bytes,omitempty"`
	MaxInflightReplyBytes int64                 `json:"max_inflight_reply_bytes,omitempty"`
	Compute               ComputeConfig         `json:"compute"`
	ABCI                  ABCIConfig            `json:"abci"`
	Simulate              SimulateConfig        `json:"simulate"`
	Cache                 CacheConfig           `json:"cache"`
	UARateLimits          []UARateLimitRule     `json:"ua_rate_limits,omitempty"`

	HealthIntervalMS    int  `json:"health_interval_ms"`
	HealthTimeoutMS     int  `json:"health_timeout_ms"`
	HealthFailThreshold *int `json:"health_fail_threshold,omitempty"`
}

type parsedBackend struct {
	name      string
	url       *url.URL
	healthURL string
}

type parsedCompute struct {
	perNodeMax       int
	queueMax         int
	queueTimeout     time.Duration
	backendTimeout   time.Duration
	perContractMax   int
	perContractRPS   float64
	perContractBurst int
}

type parsedABCI struct {
	perNodeMax     int
	queueMax       int
	queueTimeout   time.Duration
	backendTimeout time.Duration
}

type parsedSimulate struct {
	perNodeMax     int
	queueMax       int
	queueTimeout   time.Duration
	backendTimeout time.Duration
	perIPRPS       float64
	perIPBurst     int
	perIPMax       int
	globalMax      int
}

type parsedCache struct {
	enabled       bool
	maxBytes      int64
	maxEntryBytes int64
	shortTTL      time.Duration
	mediumTTL     time.Duration
	immutableTTL  time.Duration
}

type parsedPool struct {
	name           string
	rpcBackends    []*parsedBackend
	lcdBackends    []*parsedBackend
	cacheSig       string
	cacheGen       uint64
	compute        parsedCompute
	abci           parsedABCI
	simulate       parsedSimulate
	wsMax          int
	effectiveWSMax int
	wsPerIP        int
}

type parsedUARule struct {
	name     string
	hosts    map[string]bool // nil/empty = all hosts
	prefixes []string        // pre-lowercased
	exact    []string        // pre-lowercased
	contains []string        // pre-lowercased
	rps      float64
	burst    int
}

type settings struct {
	rpcListen string
	lcdListen string

	rpcBackends []*parsedBackend
	lcdBackends []*parsedBackend

	defaultPool    *parsedPool
	pools          map[string]*parsedPool
	hosts          map[string]*parsedPool
	exemptWSPerIP  map[string]bool
	hostWSPerIP    map[string]int
	wsPoolReserves map[string]int

	trustedNets []*net.IPNet

	wsPerIP               int
	wsMax                 int
	wsMsgsPerSec          float64
	wsMsgsBurst           int
	wsAppIdleTimeout      time.Duration
	maxInflightBodyBytes  int64
	maxInflightReplyBytes int64

	perNodeMax     int
	queueMax       int
	queueTimeout   time.Duration
	backendTimeout time.Duration
	compute        parsedCompute
	abci           parsedABCI
	simulate       parsedSimulate
	cache          parsedCache

	uaRules []parsedUARule

	healthInterval      time.Duration
	healthTimeout       time.Duration
	healthFailThreshold int
}

func hostKey(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func (s *settings) lookupPool(host string) *parsedPool {
	if len(s.hosts) > 0 {
		if p := s.hosts[hostKey(host)]; p != nil {
			return p
		}
	}
	if s.defaultPool != nil {
		return s.defaultPool
	}
	return nil
}

func (s *settings) wsExempt(host string) bool {
	return s.exemptWSPerIP[hostKey(host)]
}

func (s *settings) wsHostPerIP(host string) int {
	return s.hostWSPerIP[hostKey(host)]
}

func httpURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%s %q: %v", field, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s %q: scheme must be http or https", field, raw)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%s %q: needs a host, and no user or fragment", field, raw)
	}
	return u, nil
}

func msField(name string, v, def int) (time.Duration, error) {
	if v == 0 {
		v = def
	}
	if v < 1 || v > maxTimeoutMS {
		return 0, fmt.Errorf("%s %d is outside 1..%d", name, v, maxTimeoutMS)
	}
	return time.Duration(v) * time.Millisecond, nil
}

func parseBackends(label string, entries []BackendEntry) ([]*parsedBackend, error) {
	if len(entries) > maxBackends {
		return nil, fmt.Errorf("%s: %d backends; at most %d", label, len(entries), maxBackends)
	}
	names := map[string]bool{}
	keys := map[string]bool{}
	var out []*parsedBackend
	for i, e := range entries {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			return nil, fmt.Errorf("%s[%d]: name is empty", label, i)
		}
		if names[name] {
			return nil, fmt.Errorf("%s[%d]: name %q used twice", label, i, name)
		}
		names[name] = true
		u, err := httpURL("url", e.URL)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %s: %v", label, i, name, err)
		}
		key := u.String()
		if keys[key] {
			return nil, fmt.Errorf("%s[%d] %s: url %s used twice", label, i, name, key)
		}
		keys[key] = true
		hu, err := httpURL("health_url", e.HealthURL)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %s: %v", label, i, name, err)
		}
		out = append(out, &parsedBackend{name: name, url: u, healthURL: hu.String()})
	}
	return out, nil
}

func parseComputeConfig(prefix string, c ComputeConfig) (parsedCompute, error) {
	var pc parsedCompute
	var err error
	pc.perNodeMax = c.PerNodeMax
	if pc.perNodeMax == 0 {
		pc.perNodeMax = defaultPerNodeMax
	}
	if pc.perNodeMax < 1 || pc.perNodeMax > HardPerNodeCap {
		return pc, fmt.Errorf("%s.per_node_max %d is outside 1..%d", prefix, pc.perNodeMax, HardPerNodeCap)
	}
	pc.queueMax = defaultQueueMax
	if c.QueueMax != nil {
		pc.queueMax = *c.QueueMax
	}
	if pc.queueMax < 0 || pc.queueMax > maxQueueMax {
		return pc, fmt.Errorf("%s.queue_max %d is outside 0..%d", prefix, pc.queueMax, maxQueueMax)
	}
	if pc.queueTimeout, err = msField(prefix+".queue_timeout_ms", c.QueueTimeoutMS, defaultQueueTimeoutMS); err != nil {
		return pc, err
	}
	if pc.backendTimeout, err = msField(prefix+".backend_timeout_ms", c.BackendTimeoutMS, defaultBackendTimeoutMS); err != nil {
		return pc, err
	}
	if c.PerContractMax < 0 || c.PerContractMax > maxPerContractMax {
		return pc, fmt.Errorf("%s.per_contract_max %d is outside 0..%d", prefix, c.PerContractMax, maxPerContractMax)
	}
	pc.perContractMax = c.PerContractMax

	if math.IsNaN(c.PerContractRPS) || math.IsInf(c.PerContractRPS, 0) || c.PerContractRPS < 0 || c.PerContractRPS > maxRateLimitRPS {
		return pc, fmt.Errorf("%s.per_contract_rps %v is outside 0..%.0f", prefix, c.PerContractRPS, maxRateLimitRPS)
	}
	pc.perContractRPS = c.PerContractRPS

	if c.PerContractBurst < 0 || c.PerContractBurst > maxRateLimitBurst {
		return pc, fmt.Errorf("%s.per_contract_burst %d is outside 0..%d", prefix, c.PerContractBurst, maxRateLimitBurst)
	}
	if c.PerContractBurst > 0 && c.PerContractRPS == 0 {
		return pc, fmt.Errorf("%s.per_contract_burst requires %s.per_contract_rps > 0", prefix, prefix)
	}
	pc.perContractBurst = c.PerContractBurst
	if pc.perContractRPS > 0 && pc.perContractBurst == 0 {
		b := int(math.Ceil(pc.perContractRPS))
		if b < 1 {
			b = 1
		}
		if b > maxRateLimitBurst {
			b = maxRateLimitBurst
		}
		pc.perContractBurst = b
	}
	return pc, nil
}

func parseABCIConfig(prefix string, c ABCIConfig, defaultBackendTimeout time.Duration) (parsedABCI, error) {
	var pa parsedABCI
	var err error
	pa.perNodeMax = c.PerNodeMax
	if pa.perNodeMax == 0 {
		pa.perNodeMax = defaultABCIPerNodeMax
	}
	if pa.perNodeMax < 1 || pa.perNodeMax > HardABCIPerNodeCap {
		return pa, fmt.Errorf("%s.per_node_max %d is outside 1..%d", prefix, pa.perNodeMax, HardABCIPerNodeCap)
	}
	pa.queueMax = defaultQueueMax
	if c.QueueMax != nil {
		pa.queueMax = *c.QueueMax
	}
	if pa.queueMax < 0 || pa.queueMax > maxQueueMax {
		return pa, fmt.Errorf("%s.queue_max %d is outside 0..%d", prefix, pa.queueMax, maxQueueMax)
	}
	if pa.queueTimeout, err = msField(prefix+".queue_timeout_ms", c.QueueTimeoutMS, defaultQueueTimeoutMS); err != nil {
		return pa, err
	}
	defTimeoutMS := int(defaultBackendTimeout / time.Millisecond)
	if defTimeoutMS < 1 {
		defTimeoutMS = defaultBackendTimeoutMS
	}
	if pa.backendTimeout, err = msField(prefix+".backend_timeout_ms", c.BackendTimeoutMS, defTimeoutMS); err != nil {
		return pa, err
	}
	return pa, nil
}

func parseSimulateConfig(prefix string, c SimulateConfig, defaultBackendTimeout time.Duration) (parsedSimulate, error) {
	var ps parsedSimulate
	var err error
	ps.perNodeMax = c.PerNodeMax
	if ps.perNodeMax == 0 {
		ps.perNodeMax = defaultSimulatePerNode
	}
	if ps.perNodeMax < 1 || ps.perNodeMax > HardSimulatePerNodeCap {
		return ps, fmt.Errorf("%s.per_node_max %d is outside 1..%d", prefix, ps.perNodeMax, HardSimulatePerNodeCap)
	}
	ps.queueMax = defaultSimulateQueueMax
	if c.QueueMax != nil {
		ps.queueMax = *c.QueueMax
	}
	if ps.queueMax < 0 || ps.queueMax > maxQueueMax {
		return ps, fmt.Errorf("%s.queue_max %d is outside 0..%d", prefix, ps.queueMax, maxQueueMax)
	}
	if ps.queueTimeout, err = msField(prefix+".queue_timeout_ms", c.QueueTimeoutMS, defaultQueueTimeoutMS); err != nil {
		return ps, err
	}
	defTimeoutMS := int(defaultBackendTimeout / time.Millisecond)
	if defTimeoutMS < 1 {
		defTimeoutMS = defaultBackendTimeoutMS
	}
	if ps.backendTimeout, err = msField(prefix+".backend_timeout_ms", c.BackendTimeoutMS, defTimeoutMS); err != nil {
		return ps, err
	}

	rpsOmitted := c.PerIPRPS == nil
	if rpsOmitted {
		ps.perIPRPS = defaultSimulatePerIPRPS
	} else {
		rps := *c.PerIPRPS
		if math.IsNaN(rps) || math.IsInf(rps, 0) || rps < 0 || rps > maxRateLimitRPS {
			return ps, fmt.Errorf("%s.per_ip_rps %v is outside 0..%.0f", prefix, rps, maxRateLimitRPS)
		}
		ps.perIPRPS = rps
	}

	if c.PerIPBurst < 0 || c.PerIPBurst > maxRateLimitBurst {
		return ps, fmt.Errorf("%s.per_ip_burst %d is outside 0..%d", prefix, c.PerIPBurst, maxRateLimitBurst)
	}
	if c.PerIPBurst > 0 && ps.perIPRPS == 0 {
		return ps, fmt.Errorf("%s.per_ip_burst requires %s.per_ip_rps > 0", prefix, prefix)
	}
	ps.perIPBurst = c.PerIPBurst
	if ps.perIPRPS > 0 && ps.perIPBurst == 0 {
		if rpsOmitted {
			ps.perIPBurst = defaultSimulatePerIPBst
		} else {
			b := int(math.Ceil(ps.perIPRPS))
			if b < 1 {
				b = 1
			}
			if b > maxRateLimitBurst {
				b = maxRateLimitBurst
			}
			ps.perIPBurst = b
		}
	}

	if c.PerIPMax == nil {
		ps.perIPMax = defaultSimulatePerIPMax
	} else {
		if *c.PerIPMax < 0 || *c.PerIPMax > maxPerContractMax {
			return ps, fmt.Errorf("%s.per_ip_max %d is outside 0..%d", prefix, *c.PerIPMax, maxPerContractMax)
		}
		ps.perIPMax = *c.PerIPMax
	}

	if c.GlobalMax < 0 || c.GlobalMax > maxSimulateGlobalMax {
		return ps, fmt.Errorf("%s.global_max %d is outside 0..%d", prefix, c.GlobalMax, maxSimulateGlobalMax)
	}
	ps.globalMax = c.GlobalMax
	return ps, nil
}

func parseCacheConfig(c CacheConfig) (parsedCache, error) {
	pc := parsedCache{
		enabled: true,
	}
	if c.Enabled != nil {
		pc.enabled = *c.Enabled
	}
	pc.maxBytes = c.MaxBytes
	if pc.maxBytes == 0 {
		pc.maxBytes = defaultCacheMaxBytes
	}
	if pc.maxBytes < 1 || pc.maxBytes > maxCacheMaxBytes {
		return pc, fmt.Errorf("cache.max_bytes %d is outside 1..%d", pc.maxBytes, maxCacheMaxBytes)
	}
	pc.maxEntryBytes = c.MaxEntryBytes
	if pc.maxEntryBytes == 0 {
		pc.maxEntryBytes = defaultCacheMaxEntryBytes
		if pc.maxEntryBytes > pc.maxBytes {
			pc.maxEntryBytes = pc.maxBytes
		}
	}
	if pc.maxEntryBytes < 1 || pc.maxEntryBytes > maxCacheMaxEntryBytes || pc.maxEntryBytes > pc.maxBytes {
		return pc, fmt.Errorf("cache.max_entry_bytes %d is outside 1..%d", pc.maxEntryBytes, min(maxCacheMaxEntryBytes, pc.maxBytes))
	}
	var err error
	if pc.shortTTL, err = msField("cache.short_ttl_ms", c.ShortTTLMS, defaultCacheShortTTLMS); err != nil {
		return pc, err
	}
	if pc.mediumTTL, err = msField("cache.medium_ttl_ms", c.MediumTTLMS, defaultCacheMediumTTLMS); err != nil {
		return pc, err
	}
	immMS := c.ImmutableTTLMS
	if immMS == 0 {
		immMS = defaultCacheImmutableMS
	}
	if immMS < 1 || immMS > maxCacheImmutableMS {
		return pc, fmt.Errorf("cache.immutable_ttl_ms %d is outside 1..%d", immMS, maxCacheImmutableMS)
	}
	pc.immutableTTL = time.Duration(immMS) * time.Millisecond
	return pc, nil
}

func parseUARateLimits(rules []UARateLimitRule) ([]parsedUARule, error) {
	if len(rules) > maxUARateLimitRules {
		return nil, fmt.Errorf("ua_rate_limits: %d rules; at most %d", len(rules), maxUARateLimitRules)
	}
	seenNames := map[string]bool{}
	out := make([]parsedUARule, 0, len(rules))
	for i, r := range rules {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return nil, fmt.Errorf("ua_rate_limits[%d]: name is empty", i)
		}
		if seenNames[name] {
			return nil, fmt.Errorf("ua_rate_limits[%d]: duplicate rule name %q", i, name)
		}
		seenNames[name] = true

		if math.IsNaN(r.RPS) || math.IsInf(r.RPS, 0) || r.RPS <= 0 || r.RPS > maxRateLimitRPS {
			return nil, fmt.Errorf("ua_rate_limits[%d] %q: rps %v must be > 0 and <= %.0f", i, name, r.RPS, maxRateLimitRPS)
		}
		if r.Burst < 0 || r.Burst > maxRateLimitBurst {
			return nil, fmt.Errorf("ua_rate_limits[%d] %q: burst %d is outside 0..%d", i, name, r.Burst, maxRateLimitBurst)
		}
		burst := r.Burst
		if burst == 0 {
			burst = int(math.Ceil(r.RPS))
			if burst < 1 {
				burst = 1
			}
			if burst > maxRateLimitBurst {
				burst = maxRateLimitBurst
			}
		}

		if len(r.Hosts) > maxUAHostsPerRule {
			return nil, fmt.Errorf("ua_rate_limits[%d] %q: %d hosts; at most %d", i, name, len(r.Hosts), maxUAHostsPerRule)
		}
		var hosts map[string]bool
		if len(r.Hosts) > 0 {
			hosts = make(map[string]bool, len(r.Hosts))
			for _, h := range r.Hosts {
				hk := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
				if hk == "" || strings.ContainsAny(hk, "/: \t\r\n") {
					return nil, fmt.Errorf("ua_rate_limits[%d] %q: invalid host %q", i, name, h)
				}
				hosts[hk] = true
			}
		}

		totalPatterns := len(r.Prefixes) + len(r.Exact) + len(r.Contains)
		if totalPatterns == 0 {
			return nil, fmt.Errorf("ua_rate_limits[%d] %q: must specify at least one matcher in prefixes, exact, or contains", i, name)
		}
		if totalPatterns > maxUAPatternsPerRule {
			return nil, fmt.Errorf("ua_rate_limits[%d] %q: %d matchers; at most %d", i, name, totalPatterns, maxUAPatternsPerRule)
		}

		normList := func(field string, in []string) ([]string, error) {
			if len(in) == 0 {
				return nil, nil
			}
			res := make([]string, 0, len(in))
			for _, s := range in {
				t := strings.ToLower(strings.TrimSpace(s))
				if t == "" {
					return nil, fmt.Errorf("ua_rate_limits[%d] %q: empty matcher in %s", i, name, field)
				}
				res = append(res, t)
			}
			return res, nil
		}

		prefixes, err := normList("prefixes", r.Prefixes)
		if err != nil {
			return nil, err
		}
		exact, err := normList("exact", r.Exact)
		if err != nil {
			return nil, err
		}
		contains, err := normList("contains", r.Contains)
		if err != nil {
			return nil, err
		}

		out = append(out, parsedUARule{
			name:     name,
			hosts:    hosts,
			prefixes: prefixes,
			exact:    exact,
			contains: contains,
			rps:      r.RPS,
			burst:    burst,
		})
	}
	return out, nil
}

func parseTrustedProxies(raw []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("trusted_proxies: invalid IP %q", s)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			s = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, cidr, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %v", err)
		}
		nets = append(nets, cidr)
	}
	return nets, nil
}

// ParseConfig decodes and validates the config file.
func ParseConfig(data []byte) (*settings, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %v", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data after the JSON object")
	}

	s := &settings{
		pools:         map[string]*parsedPool{},
		hosts:         map[string]*parsedPool{},
		exemptWSPerIP: map[string]bool{},
		hostWSPerIP:   map[string]int{},
	}

	s.rpcListen = c.RPCListen
	if s.rpcListen == "" {
		s.rpcListen = defaultRPCListen
	}
	s.lcdListen = c.LCDListen
	if s.lcdListen == "" {
		s.lcdListen = defaultLCDListen
	}

	var err error
	s.rpcBackends, err = parseBackends("rpc_backends", c.RPCBackends)
	if err != nil {
		return nil, err
	}
	s.lcdBackends, err = parseBackends("lcd_backends", c.LCDBackends)
	if err != nil {
		return nil, err
	}
	if len(c.TrustedProxies) == 0 {
		c.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
	}
	s.trustedNets, err = parseTrustedProxies(c.TrustedProxies)
	if err != nil {
		return nil, err
	}

	s.wsPerIP = c.WSPerIP
	if s.wsPerIP == 0 {
		s.wsPerIP = defaultWSPerIP
	}
	s.wsMax = c.WSMax
	if s.wsMax == 0 {
		s.wsMax = defaultWSMax
	}
	if s.wsPerIP < 1 || s.wsPerIP > 256 || s.wsMax < 1 || s.wsMax > 65536 || s.wsPerIP > s.wsMax {
		return nil, fmt.Errorf("ws_per_ip %d / ws_max %d out of range", s.wsPerIP, s.wsMax)
	}

	if math.IsNaN(c.WSMsgsPerSec) || math.IsInf(c.WSMsgsPerSec, 0) || c.WSMsgsPerSec < 0 || c.WSMsgsPerSec > maxRateLimitRPS {
		return nil, fmt.Errorf("ws_msgs_per_sec %v is outside 0..%.0f", c.WSMsgsPerSec, maxRateLimitRPS)
	}
	s.wsMsgsPerSec = c.WSMsgsPerSec
	if s.wsMsgsPerSec == 0 {
		s.wsMsgsPerSec = defaultWSMsgsPerSec
	}
	if c.WSMsgsBurst < 0 || c.WSMsgsBurst > maxRateLimitBurst {
		return nil, fmt.Errorf("ws_msgs_burst %d is outside 0..%d", c.WSMsgsBurst, maxRateLimitBurst)
	}
	s.wsMsgsBurst = c.WSMsgsBurst
	if s.wsMsgsBurst == 0 {
		if c.WSMsgsPerSec == 0 {
			s.wsMsgsBurst = defaultWSMsgsBurst
		} else {
			b := int(math.Ceil(s.wsMsgsPerSec)) * 2
			if b < 1 {
				b = 1
			}
			if b > maxRateLimitBurst {
				b = maxRateLimitBurst
			}
			s.wsMsgsBurst = b
		}
	}

	wsAppIdleMS := c.WSAppIdleTimeoutMS
	if wsAppIdleMS == 0 {
		wsAppIdleMS = defaultWSAppIdleTimeoutMS
	}
	if wsAppIdleMS < 1 || wsAppIdleMS > maxWSAppIdleTimeoutMS {
		return nil, fmt.Errorf("ws_app_idle_timeout_ms %d is outside 1..%d", wsAppIdleMS, maxWSAppIdleTimeoutMS)
	}
	s.wsAppIdleTimeout = time.Duration(wsAppIdleMS) * time.Millisecond

	s.maxInflightBodyBytes = c.MaxInflightBodyBytes
	if s.maxInflightBodyBytes == 0 {
		s.maxInflightBodyBytes = defaultMaxInflightBodyBytes
	}
	if s.maxInflightBodyBytes < 1 || s.maxInflightBodyBytes > maxMaxInflightBodyBytes {
		return nil, fmt.Errorf("max_inflight_body_bytes %d is outside 1..%d", s.maxInflightBodyBytes, maxMaxInflightBodyBytes)
	}

	s.maxInflightReplyBytes = c.MaxInflightReplyBytes
	if s.maxInflightReplyBytes == 0 {
		s.maxInflightReplyBytes = defaultMaxInflightReplyBytes
	}
	if s.maxInflightReplyBytes < 1 || s.maxInflightReplyBytes > maxMaxInflightReplyBytes {
		return nil, fmt.Errorf("max_inflight_reply_bytes %d is outside 1..%d", s.maxInflightReplyBytes, maxMaxInflightReplyBytes)
	}

	s.compute, err = parseComputeConfig("compute", c.Compute)
	if err != nil {
		return nil, err
	}
	s.perNodeMax = s.compute.perNodeMax
	s.queueMax = s.compute.queueMax
	s.queueTimeout = s.compute.queueTimeout
	s.backendTimeout = s.compute.backendTimeout

	s.abci, err = parseABCIConfig("abci", c.ABCI, s.backendTimeout)
	if err != nil {
		return nil, err
	}

	s.simulate, err = parseSimulateConfig("simulate", c.Simulate, s.backendTimeout)
	if err != nil {
		return nil, err
	}

	s.cache, err = parseCacheConfig(c.Cache)
	if err != nil {
		return nil, err
	}

	s.uaRules, err = parseUARateLimits(c.UARateLimits)
	if err != nil {
		return nil, err
	}

	if s.healthInterval, err = msField("health_interval_ms", c.HealthIntervalMS, defaultHealthIntervalMS); err != nil {
		return nil, err
	}
	if s.healthTimeout, err = msField("health_timeout_ms", c.HealthTimeoutMS, defaultHealthTimeoutMS); err != nil {
		return nil, err
	}
	s.healthFailThreshold = defaultHealthFailThreshold
	if c.HealthFailThreshold != nil {
		s.healthFailThreshold = *c.HealthFailThreshold
	}
	if s.healthFailThreshold < minHealthFailThreshold || s.healthFailThreshold > maxHealthFailThreshold {
		return nil, fmt.Errorf("health_fail_threshold %d is outside %d..%d",
			s.healthFailThreshold, minHealthFailThreshold, maxHealthFailThreshold)
	}

	if len(c.Pools) > maxPools {
		return nil, fmt.Errorf("too many pools (%d, max %d)", len(c.Pools), maxPools)
	}
	if len(c.Hosts) > maxHosts {
		return nil, fmt.Errorf("too many hosts (%d, max %d)", len(c.Hosts), maxHosts)
	}

	totalBackends := len(s.rpcBackends) + len(s.lcdBackends)
	hasTopLevelBackends := totalBackends > 0
	seenRPCURLs := map[string]string{}
	seenLCDURLs := map[string]string{}
	for _, b := range s.rpcBackends {
		seenRPCURLs[b.url.String()] = "default"
	}
	for _, b := range s.lcdBackends {
		seenLCDURLs[b.url.String()] = "default"
	}
	if hasTopLevelBackends || len(c.Pools) == 0 {
		s.defaultPool = &parsedPool{
			name:        "",
			rpcBackends: s.rpcBackends,
			lcdBackends: s.lcdBackends,
			cacheSig:    poolBackendsSignature(s.rpcBackends, s.lcdBackends),
			compute:     s.compute,
			abci:        s.abci,
			simulate:    s.simulate,
		}
	}

	for name, pc := range c.Pools {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || trimmed != name {
			return nil, fmt.Errorf("invalid pool name %q", name)
		}
		if trimmed == "default" && hasTopLevelBackends {
			return nil, errors.New(`pool name "default" conflicts with top-level rpc_backends/lcd_backends`)
		}
		rpcB, err := parseBackends(fmt.Sprintf("pools.%s.rpc_backends", name), pc.RPCBackends)
		if err != nil {
			return nil, err
		}
		lcdB, err := parseBackends(fmt.Sprintf("pools.%s.lcd_backends", name), pc.LCDBackends)
		if err != nil {
			return nil, err
		}
		if len(rpcB) == 0 && len(lcdB) == 0 {
			return nil, fmt.Errorf("pool %q has no rpc_backends or lcd_backends", name)
		}
		for _, b := range rpcB {
			k := b.url.String()
			if prev, dup := seenRPCURLs[k]; dup {
				return nil, fmt.Errorf("pool %q rpc_backends: url %s already used in pool %q", name, k, prev)
			}
			seenRPCURLs[k] = name
		}
		for _, b := range lcdB {
			k := b.url.String()
			if prev, dup := seenLCDURLs[k]; dup {
				return nil, fmt.Errorf("pool %q lcd_backends: url %s already used in pool %q", name, k, prev)
			}
			seenLCDURLs[k] = name
		}
		totalBackends += len(rpcB) + len(lcdB)
		if totalBackends > maxBackends {
			return nil, fmt.Errorf("too many backends total (%d, max %d)", totalBackends, maxBackends)
		}
		comp := s.compute
		if pc.Compute != nil {
			comp, err = parseComputeConfig(fmt.Sprintf("pools.%s.compute", name), *pc.Compute)
			if err != nil {
				return nil, err
			}
		}
		abci := s.abci
		if pc.ABCI != nil {
			abci, err = parseABCIConfig(fmt.Sprintf("pools.%s.abci", name), *pc.ABCI, comp.backendTimeout)
			if err != nil {
				return nil, err
			}
		}
		sim := s.simulate
		if pc.Simulate != nil {
			sim, err = parseSimulateConfig(fmt.Sprintf("pools.%s.simulate", name), *pc.Simulate, comp.backendTimeout)
			if err != nil {
				return nil, err
			}
		}
		if pc.WSMax < 0 || pc.WSMax > s.wsMax {
			return nil, fmt.Errorf("pools.%s.ws_max %d is outside 0..%d", name, pc.WSMax, s.wsMax)
		}
		if pc.WSPerIP < 0 || pc.WSPerIP > s.wsMax {
			return nil, fmt.Errorf("pools.%s.ws_per_ip %d is outside 0..%d", name, pc.WSPerIP, s.wsMax)
		}
		if pc.WSMax > 0 && pc.WSPerIP > pc.WSMax {
			return nil, fmt.Errorf("pools.%s.ws_per_ip %d exceeds pools.%s.ws_max %d", name, pc.WSPerIP, name, pc.WSMax)
		}
		s.pools[name] = &parsedPool{
			name:        name,
			rpcBackends: rpcB,
			lcdBackends: lcdB,
			cacheSig:    poolBackendsSignature(rpcB, lcdB),
			compute:     comp,
			abci:        abci,
			simulate:    sim,
			wsMax:       pc.WSMax,
			wsPerIP:     pc.WSPerIP,
		}
	}

	// Compute per-pool WS quotas and guaranteed minimum floors so no subset of
	// pools can consume all global WS slots.
	var rpcPools []*parsedPool
	if s.defaultPool != nil {
		s.defaultPool.effectiveWSMax = s.wsMax
		if len(s.defaultPool.rpcBackends) > 0 {
			rpcPools = append(rpcPools, s.defaultPool)
		}
	}
	for _, pp := range s.pools {
		if pp.wsMax > 0 {
			pp.effectiveWSMax = pp.wsMax
		} else {
			pp.effectiveWSMax = s.wsMax
		}
		if len(pp.rpcBackends) > 0 {
			rpcPools = append(rpcPools, pp)
		}
	}
	if len(rpcPools) > 1 {
		baseReserve := s.wsMax / (2 * len(rpcPools))
		if baseReserve < 1 && s.wsMax >= len(rpcPools) {
			baseReserve = 1
		}
		if baseReserve > 0 {
			s.wsPoolReserves = make(map[string]int, len(rpcPools))
			for _, pp := range rpcPools {
				r := baseReserve
				if pp.wsMax > 0 && pp.wsMax < r {
					r = pp.wsMax
				}
				if r > 0 {
					s.wsPoolReserves[pp.name] = r
				}
			}
			for _, pp := range rpcPools {
				if pp.wsMax > 0 {
					continue
				}
				reserve := 0
				for _, other := range rpcPools {
					if other == pp {
						continue
					}
					reserve += s.wsPoolReserves[other.name]
				}
				eff := s.wsMax - reserve
				if eff < 1 {
					eff = 1
				}
				pp.effectiveWSMax = eff
			}
		}
	}

	for host, hc := range c.Hosts {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" || strings.ContainsAny(h, "/: \t\r\n") {
			return nil, fmt.Errorf("bad host %q in hosts map", host)
		}
		if _, exists := s.hosts[h]; exists {
			return nil, fmt.Errorf("duplicate host %q in hosts map", host)
		}
		if hc.WSPerIP < 0 || hc.WSPerIP > s.wsMax {
			return nil, fmt.Errorf("host %q ws_per_ip %d is outside 0..%d", host, hc.WSPerIP, s.wsMax)
		}
		var p *parsedPool
		if hc.Pool == "" || (hc.Pool == "default" && s.pools["default"] == nil) {
			if s.defaultPool == nil {
				return nil, fmt.Errorf("host %q has empty pool and no default backends are configured", host)
			}
			p = s.defaultPool
		} else {
			p = s.pools[hc.Pool]
			if p == nil {
				return nil, fmt.Errorf("host %q maps to unknown pool %q", host, hc.Pool)
			}
		}
		s.hosts[h] = p
		if hc.ExemptWSPerIP {
			s.exemptWSPerIP[h] = true
		}
		if hc.WSPerIP > 0 {
			s.hostWSPerIP[h] = hc.WSPerIP
		}
	}

	if err := CheckLoopbackListen(s.rpcListen); err != nil {
		return nil, err
	}
	if err := CheckLoopbackListen(s.lcdListen); err != nil {
		return nil, err
	}
	if s.rpcListen == s.lcdListen {
		return nil, fmt.Errorf("rpc_listen and lcd_listen must differ, both are %q", s.rpcListen)
	}

	return s, nil
}

// CheckLoopbackListen refuses any listen address that is not a loopback IP.
func CheckLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q: %v", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q: must be a loopback IP (127.0.0.0/8 or ::1)", addr)
	}
	return nil
}
