package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	maxBodyBytes = 4 << 20 // 4 MiB body read limit
	maxBackends  = 256

	defaultWSPerIP   = 16
	defaultWSMax     = 1024
	defaultRPCListen = "127.0.0.1:18657"
	defaultLCDListen = "127.0.0.1:18317"

	HardPerNodeCap          = 6
	defaultPerNodeMax       = 5
	defaultQueueMax         = 64
	defaultQueueTimeoutMS   = 12000
	defaultBackendTimeoutMS = 30000
	defaultHealthIntervalMS = 10000
	defaultHealthTimeoutMS  = 3000
	maxQueueMax             = 10000
	maxTimeoutMS            = 600000
)

// BackendEntry is one backend in the config file.
type BackendEntry struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	HealthURL string `json:"health_url"`
}

// ComputeConfig holds the bounded concurrency gate settings for /compute/ queries.
type ComputeConfig struct {
	PerNodeMax       int  `json:"per_node_max"`
	QueueMax         *int `json:"queue_max,omitempty"`
	QueueTimeoutMS   int  `json:"queue_timeout_ms"`
	BackendTimeoutMS int  `json:"backend_timeout_ms"`
}

// Config is the JSON config file.
type Config struct {
	RPCListen      string         `json:"rpc_listen"`
	LCDListen      string         `json:"lcd_listen"`
	RPCBackends    []BackendEntry `json:"rpc_backends"`
	LCDBackends    []BackendEntry `json:"lcd_backends"`
	TrustedProxies []string       `json:"trusted_proxies"`
	WSPerIP        int            `json:"ws_per_ip"`
	WSMax          int            `json:"ws_max"`
	Compute        ComputeConfig  `json:"compute"`

	HealthIntervalMS int `json:"health_interval_ms"`
	HealthTimeoutMS  int `json:"health_timeout_ms"`
}

type parsedBackend struct {
	name      string
	url       *url.URL
	healthURL string
}

type settings struct {
	rpcListen string
	lcdListen string

	rpcBackends []*parsedBackend
	lcdBackends []*parsedBackend

	trustedNets []*net.IPNet

	wsPerIP int
	wsMax   int

	perNodeMax     int
	queueMax       int
	queueTimeout   time.Duration
	backendTimeout time.Duration

	healthInterval time.Duration
	healthTimeout  time.Duration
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

	s := &settings{}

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

	s.perNodeMax = c.Compute.PerNodeMax
	if s.perNodeMax == 0 {
		s.perNodeMax = defaultPerNodeMax
	}
	if s.perNodeMax < 1 || s.perNodeMax > HardPerNodeCap {
		return nil, fmt.Errorf("compute.per_node_max %d is outside 1..%d", s.perNodeMax, HardPerNodeCap)
	}
	s.queueMax = defaultQueueMax
	if c.Compute.QueueMax != nil {
		s.queueMax = *c.Compute.QueueMax
	}
	if s.queueMax < 0 || s.queueMax > maxQueueMax {
		return nil, fmt.Errorf("compute.queue_max %d is outside 0..%d", s.queueMax, maxQueueMax)
	}
	if s.queueTimeout, err = msField("compute.queue_timeout_ms", c.Compute.QueueTimeoutMS, defaultQueueTimeoutMS); err != nil {
		return nil, err
	}
	if s.backendTimeout, err = msField("compute.backend_timeout_ms", c.Compute.BackendTimeoutMS, defaultBackendTimeoutMS); err != nil {
		return nil, err
	}

	if s.healthInterval, err = msField("health_interval_ms", c.HealthIntervalMS, defaultHealthIntervalMS); err != nil {
		return nil, err
	}
	if s.healthTimeout, err = msField("health_timeout_ms", c.HealthTimeoutMS, defaultHealthTimeoutMS); err != nil {
		return nil, err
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
