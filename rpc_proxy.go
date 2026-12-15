package main

// RPC and LCD reverse proxy handlers. Each handler buffers the request body
// (up to 4 MiB), runs the policy check, and proxies allowed requests to a
// healthy backend. The RPC handler also routes /websocket to the WebSocket
// proxy.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Guard is the top-level handler that manages both RPC and LCD listeners.
type Guard struct {
	cfg    atomic.Pointer[settings]
	cfgGen atomic.Uint64
	logf   func(string, ...any)

	rpcHealthMu sync.Mutex
	rpcHealthy  map[string]bool

	lcdHealthMu sync.Mutex
	lcdHealthy  map[string]bool

	gate *ComputeGate
	ws   wsSlots

	dialTimeout      time.Duration
	handshakeTimeout time.Duration
	wsIdle           time.Duration

	healthClient *http.Client
	rpcClient    *http.Client
	lcdClient    *http.Client

	rpcChecked atomic.Uint64
	rpcBlocked atomic.Uint64
	lcdChecked atomic.Uint64
	lcdBlocked atomic.Uint64
	wsOpened   atomic.Uint64
	wsBlocked  atomic.Uint64
	wsRefused  atomic.Uint64

	lastLog  atomic.Int64
	reasonMu sync.Mutex
	reasons  map[Reason]uint64
}

func NewGuard(cfg *settings, logf func(string, ...any)) *Guard {
	if logf == nil {
		logf = log.Printf
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	g := &Guard{
		logf:             logf,
		rpcHealthy:       map[string]bool{},
		lcdHealthy:       map[string]bool{},
		reasons:          map[Reason]uint64{},
		dialTimeout:      5 * time.Second,
		handshakeTimeout: 30 * time.Second,
		wsIdle:           5 * time.Minute,
		healthClient: &http.Client{
			Transport: &http.Transport{
				Proxy:             nil,
				DialContext:       (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		rpcClient: &http.Client{
			Transport: transport.Clone(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		lcdClient: &http.Client{
			Transport: transport.Clone(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	g.gate = newComputeGate(g)
	g.cfg.Store(cfg)
	g.gate.applyBackends(cfg.lcdBackends)
	return g
}

func (g *Guard) config() *settings { return g.cfg.Load() }

func (g *Guard) Settings() *settings { return g.cfg.Load() }

func (g *Guard) Apply(cfg *settings) {
	g.rpcHealthMu.Lock()
	g.lcdHealthMu.Lock()
	g.cfgGen.Add(1)
	g.cfg.Store(cfg)
	g.lcdHealthMu.Unlock()
	g.rpcHealthMu.Unlock()
	g.gate.applyBackends(cfg.lcdBackends)
}

func (g *Guard) countBlock(why Reason, where string) {
	g.reasonMu.Lock()
	g.reasons[why]++
	g.reasonMu.Unlock()
	now := time.Now().UnixNano()
	last := g.lastLog.Load()
	if now-last >= int64(time.Second) && g.lastLog.CompareAndSwap(last, now) {
		g.logf("blocked %s: %s", where, why)
	}
}

// ---- client IP extraction -------------------------------------------------

func (g *Guard) clientIP(r *http.Request) string {
	cfg := g.config()
	peer := peerIP(r)
	if !isTrusted(peer, cfg.trustedNets) {
		return peer
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		joined := strings.Join(xff, ",")
		parts := strings.Split(joined, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			tok := strings.TrimSpace(parts[i])
			if tok == "" {
				continue
			}
			ip := net.ParseIP(tok)
			if ip == nil {
				return peer
			}
			if !isTrusted(ip.String(), cfg.trustedNets) {
				return ip.String()
			}
		}
	}
	if xri := r.Header.Get("X-Real-Ip"); xri != "" {
		if ip := net.ParseIP(strings.TrimSpace(xri)); ip != nil {
			return ip.String()
		}
	}
	return peer
}

func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isTrusted(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ---- RPC backend pool -----------------------------------------------------

func (g *Guard) pickRPCBackends(n int) []*url.URL {
	cfg := g.config()
	g.rpcHealthMu.Lock()
	var ok []*url.URL
	for _, b := range cfg.rpcBackends {
		key := b.url.String()
		if h, seen := g.rpcHealthy[key]; !seen || h {
			ok = append(ok, b.url)
		}
	}
	g.rpcHealthMu.Unlock()
	rand.Shuffle(len(ok), func(i, j int) { ok[i], ok[j] = ok[j], ok[i] })
	if len(ok) > n {
		ok = ok[:n]
	}
	return ok
}

func (g *Guard) pickLCDBackend() *url.URL {
	cfg := g.config()
	g.lcdHealthMu.Lock()
	var ok []*url.URL
	for _, b := range cfg.lcdBackends {
		key := b.url.String()
		if h, seen := g.lcdHealthy[key]; !seen || h {
			ok = append(ok, b.url)
		}
	}
	g.lcdHealthMu.Unlock()
	if len(ok) == 0 {
		return nil
	}
	return ok[rand.IntN(len(ok))]
}

func (g *Guard) probeURL(ctx context.Context, rawURL string) bool {
	cfg := g.config()
	ctx, cancel := context.WithTimeout(ctx, cfg.healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	resp, err := g.healthClient.Do(req)
	if err != nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	var probe struct {
		Syncing bool `json:"syncing"`
		Result  struct {
			SyncInfo struct {
				CatchingUp bool `json:"catching_up"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &probe) == nil {
		if probe.Syncing || probe.Result.SyncInfo.CatchingUp {
			return false
		}
	}
	return true
}

func (g *Guard) probeRPCAll(ctx context.Context) {
	gen := g.cfgGen.Load()
	cfg := g.config()
	var wg sync.WaitGroup
	results := map[string]bool{}
	var mu sync.Mutex
	for _, b := range cfg.rpcBackends {
		wg.Add(1)
		go func(b *parsedBackend) {
			defer wg.Done()
			ok := g.probeURL(ctx, b.healthURL)
			mu.Lock()
			results[b.url.String()] = ok
			mu.Unlock()
		}(b)
	}
	wg.Wait()
	g.rpcHealthMu.Lock()
	if g.cfgGen.Load() == gen {
		g.rpcHealthy = results
	}
	g.rpcHealthMu.Unlock()
}

func (g *Guard) probeLCDAll(ctx context.Context) {
	gen := g.cfgGen.Load()
	cfg := g.config()
	results := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, b := range cfg.lcdBackends {
		wg.Add(1)
		go func(b *parsedBackend) {
			defer wg.Done()
			ok := g.probeURL(ctx, b.healthURL)
			mu.Lock()
			results[b.url.String()] = ok
			mu.Unlock()
		}(b)
	}
	wg.Wait()
	g.lcdHealthMu.Lock()
	same := g.cfgGen.Load() == gen
	if same {
		g.lcdHealthy = results
	}
	g.lcdHealthMu.Unlock()
	if same {
		g.gate.applyHealth(results)
	}
}

// ProbeAll probes every RPC and LCD backend.
func (g *Guard) ProbeAll(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); g.probeRPCAll(ctx) }()
	go func() { defer wg.Done(); g.probeLCDAll(ctx) }()
	wg.Wait()
}

// HealthLoop probes all backends on the configured interval.
func (g *Guard) HealthLoop(ctx context.Context) {
	for {
		cfg := g.config()
		t := time.NewTimer(cfg.healthInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			g.ProbeAll(ctx)
		}
	}
}

// Watch polls the config file and applies changes without dropping in-flight requests.
func (g *Guard) Watch(ctx context.Context, file string, every time.Duration) {
	var lastMod time.Time
	var lastSize int64 = -1
	if fi, err := os.Stat(file); err == nil {
		lastMod, lastSize = fi.ModTime(), fi.Size()
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		fi, err := os.Stat(file)
		if err != nil || (fi.ModTime().Equal(lastMod) && fi.Size() == lastSize) {
			continue
		}
		lastMod, lastSize = fi.ModTime(), fi.Size()
		data, err := os.ReadFile(file)
		if err != nil {
			g.logf("reload %s: %v", file, err)
			continue
		}
		cfg, err := ParseConfig(data)
		if err != nil {
			g.logf("reload %s: %v (keeping running config)", file, err)
			continue
		}
		g.Apply(cfg)
		g.ProbeAll(ctx)
		g.logf("reloaded %s: rpc_backends=%d lcd_backends=%d", file, len(cfg.rpcBackends), len(cfg.lcdBackends))
	}
}

// ---- RPC handler ----------------------------------------------------------

type RPCHandler struct {
	guard *Guard
}

func (h *RPCHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clean := strings.ToLower(path.Clean("/" + r.URL.Path))
	if clean == "/_health" {
		h.guard.serveHealth(w, r)
		return
	}
	if clean == "/websocket" {
		h.guard.serveWebSocket(w, r)
		return
	}
	h.guard.rpcChecked.Add(1)

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}

	uri := r.URL.RequestURI()
	why, v := CheckRPC(true, r.Method, uri, r.Header.Get("Content-Type"), body)
	if why != allow {
		h.guard.rpcBlocked.Add(1)
		h.guard.countBlock(why, "rpc")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(why.Status())
		if v == nil {
			v = &RPCVerdict{}
		}
		v.Reason = why
		_, _ = w.Write(append(JSONRPCError(*v), '\n'))
		return
	}

	backends := h.guard.pickRPCBackends(3)
	if len(backends) == 0 {
		http.Error(w, "no healthy RPC backend", http.StatusBadGateway)
		return
	}

	h.guard.proxyToBackend(w, r, body, backends, "rpc")
}

// ---- LCD handler ----------------------------------------------------------

type LCDHandler struct {
	guard *Guard
}

func (h *LCDHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := strings.ToLower(path.Clean("/" + r.URL.Path))
	if cleanPath == "/_health" {
		h.guard.serveHealth(w, r)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}

	uri := r.URL.RequestURI()
	why := CheckLCD(true, r.Method, uri, r.Header.Get("Content-Type"), body)
	if why != allow {
		h.guard.lcdBlocked.Add(1)
		h.guard.countBlock(why, "lcd")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		code := 7
		if why.Status() == http.StatusBadRequest {
			code = 3
		}
		w.WriteHeader(why.Status())
		b, _ := json.Marshal(map[string]any{"code": code, "message": string(why), "details": []any{}})
		_, _ = w.Write(append(b, '\n'))
		return
	}

	h.guard.lcdChecked.Add(1)

	if isComputePath(cleanPath) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.guard.gate.ServeCompute(w, r)
		return
	}

	backend := h.guard.pickLCDBackend()
	if backend == nil {
		http.Error(w, "no healthy LCD backend", http.StatusBadGateway)
		return
	}

	h.guard.proxyToBackend(w, r, body, []*url.URL{backend}, "lcd")
}

// ---- shared proxy logic ---------------------------------------------------

var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func stripHopByHop(h http.Header) {
	for _, hdr := range h.Values("Connection") {
		for _, tok := range strings.Split(hdr, ",") {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				h.Del(tok)
			}
		}
	}
	for k := range hopByHop {
		h.Del(k)
	}
}

func joinPath(base, suffix string) string {
	if base == "" || base == "/" {
		return suffix
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(suffix, "/")
}

func (g *Guard) proxyToBackend(w http.ResponseWriter, r *http.Request, body []byte, backends []*url.URL, kind string) {
	cfg := g.config()
	var client *http.Client
	if kind == "rpc" {
		client = g.rpcClient
	} else {
		client = g.lcdClient
	}

	ctx, cancel := context.WithTimeout(r.Context(), cfg.backendTimeout)
	defer cancel()
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(cfg.backendTimeout))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}

	var lastErr error
	for _, backend := range backends {
		target := *backend
		target.Path = joinPath(backend.Path, r.URL.Path)
		target.RawQuery = r.URL.RawQuery
		if r.URL.RawPath != "" {
			target.RawPath = joinPath(backend.Path, r.URL.RawPath)
		}

		outReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Host") {
				continue
			}
			outReq.Header[k] = append([]string(nil), vs...)
		}
		stripHopByHop(outReq.Header)
		outReq.Host = r.Host
		outReq.ContentLength = int64(len(body))

		resp, err := client.Do(outReq)
		if err != nil {
			lastErr = err
			continue
		}

		respHdr := make(http.Header, len(resp.Header))
		for k, vs := range resp.Header {
			respHdr[k] = append([]string(nil), vs...)
		}
		stripHopByHop(respHdr)
		for k, vs := range respHdr {
			w.Header()[k] = vs
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		resp.Body.Close()
		return
	}

	g.logf("proxy %s: all backends failed: %v", kind, lastErr)
	http.Error(w, "backend error", http.StatusBadGateway)
}

// ---- health endpoint ------------------------------------------------------

type HealthStatus struct {
	Status  string          `json:"status"`
	RPC     RPCHealth       `json:"rpc"`
	LCD     LCDHealth       `json:"lcd"`
	Compute ComputeSnapshot `json:"compute"`
	WS      WSHealth        `json:"ws"`
}

type RPCHealth struct {
	Backends int    `json:"backends"`
	Healthy  int    `json:"healthy"`
	Checked  uint64 `json:"checked"`
	Blocked  uint64 `json:"blocked"`
}

type LCDHealth struct {
	Backends int    `json:"backends"`
	Healthy  int    `json:"healthy"`
	Checked  uint64 `json:"checked"`
	Blocked  uint64 `json:"blocked"`
}

type WSHealth struct {
	Open    int    `json:"open"`
	Clients int    `json:"clients"`
	Opened  uint64 `json:"opened"`
	Blocked uint64 `json:"blocked"`
	Refused uint64 `json:"refused"`
	PerIP   int    `json:"per_ip"`
	Max     int    `json:"max"`
}

func (g *Guard) Snapshot() HealthStatus {
	cfg := g.config()

	rpcHealthy := 0
	g.rpcHealthMu.Lock()
	for _, b := range cfg.rpcBackends {
		if h, seen := g.rpcHealthy[b.url.String()]; !seen || h {
			rpcHealthy++
		}
	}
	g.rpcHealthMu.Unlock()

	lcdHealthy := 0
	g.lcdHealthMu.Lock()
	for _, b := range cfg.lcdBackends {
		if h, seen := g.lcdHealthy[b.url.String()]; !seen || h {
			lcdHealthy++
		}
	}
	g.lcdHealthMu.Unlock()

	wsOpen, wsClients := g.ws.count()
	status := "ok"
	if rpcHealthy == 0 && len(cfg.rpcBackends) > 0 {
		status = "degraded"
	}
	if lcdHealthy == 0 && len(cfg.lcdBackends) > 0 {
		status = "degraded"
	}

	return HealthStatus{
		Status: status,
		RPC: RPCHealth{
			Backends: len(cfg.rpcBackends),
			Healthy:  rpcHealthy,
			Checked:  g.rpcChecked.Load(),
			Blocked:  g.rpcBlocked.Load(),
		},
		LCD: LCDHealth{
			Backends: len(cfg.lcdBackends),
			Healthy:  lcdHealthy,
			Checked:  g.lcdChecked.Load(),
			Blocked:  g.lcdBlocked.Load(),
		},
		Compute: g.gate.snapshot(),
		WS: WSHealth{
			Open:    wsOpen,
			Clients: wsClients,
			Opened:  g.wsOpened.Load(),
			Blocked: g.wsBlocked.Load(),
			Refused: g.wsRefused.Load(),
			PerIP:   cfg.wsPerIP,
			Max:     cfg.wsMax,
		},
	}
}

func (g *Guard) serveHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	if !isLoopbackDirect(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	snap := g.Snapshot()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(snap)
}

// NewServer creates an http.Server with bounded timeouts.
func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func isLoopbackDirect(r *http.Request) bool {
	for k := range r.Header {
		if strings.HasPrefix(k, "X-Forwarded-") || k == "Forwarded" || k == "X-Real-Ip" {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
