package main

// RPC and LCD reverse proxy handlers. Each handler runs optional User-Agent
// rate limits, buffers the request body (up to 16 MiB), runs the policy check,
// routes to the host's configured pool (or default pool), applies bounded
// concurrency gates for heavy abci_query and compute paths, and proxies to a
// healthy backend. The RPC handler also routes /websocket to the WebSocket
// proxy.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxABCIResponseBytes       = 16 << 20 // 16 MiB buffered gated response cap for early slot release
	maxCacheFetchBytes         = 16 << 20 // 16 MiB max response read during cache-miss fetch
	bodyReadChunkBytes         = 32 << 10
	maxPerIPInflightBodyBytes  = 64 << 20 // 64 MiB per-IP ceiling on buffered in-flight request bodies (4 x 16 MiB)
	maxPerIPInflightReplyBytes = 64 << 20 // 64 MiB per-IP ceiling on buffered in-flight replies (4 x 16 MiB)
	defaultErrorWriteTimeout   = 5 * time.Second
)

func (g *Guard) errWriteTimeout() time.Duration {
	if g != nil {
		if d := time.Duration(g.errorWriteTimeout.Load()); d > 0 {
			return d
		}
	}
	return defaultErrorWriteTimeout
}

func (g *Guard) setErrorWriteDeadline(w http.ResponseWriter) {
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(g.errWriteTimeout()))
	}
}

func flushResponse(w http.ResponseWriter) {
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.Flush()
	}
}

func perIPBodyLimit(globalLimit int64) int64 {
	p := globalLimit / 8
	if p > maxPerIPInflightBodyBytes {
		p = maxPerIPInflightBodyBytes
	}
	if p < 1 {
		p = 1
	}
	if p > globalLimit {
		p = globalLimit
	}
	return p
}

func perIPReplyLimit(globalLimit int64) int64 {
	p := globalLimit / 8
	if p > maxPerIPInflightReplyBytes {
		p = maxPerIPInflightReplyBytes
	}
	if p < 1 {
		p = 1
	}
	if p > globalLimit {
		p = globalLimit
	}
	return p
}

// bodyByteBudget bounds total and per-IP in-flight HTTP request-body bytes
// across RPC and LCD handlers, accounting incrementally as bytes are read.
type bodyByteBudget struct {
	mu          sync.Mutex
	used        int64
	perIP       map[string]int64
	rejected503 atomic.Uint64
}

func (b *bodyByteBudget) tryAcquire(ip string, n, globalLimit, ipLimit int64) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perIP == nil {
		b.perIP = map[string]int64{}
	}
	if b.used+n > globalLimit || b.perIP[ip]+n > ipLimit {
		b.rejected503.Add(1)
		return false
	}
	b.used += n
	b.perIP[ip] += n
	return true
}

func (b *bodyByteBudget) release(ip string, n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	if cur := b.perIP[ip] - n; cur <= 0 {
		delete(b.perIP, ip)
	} else {
		b.perIP[ip] = cur
	}
	b.mu.Unlock()
}

func (b *bodyByteBudget) stats() (used int64, rejected uint64) {
	b.mu.Lock()
	used = b.used
	b.mu.Unlock()
	return used, b.rejected503.Load()
}

// replyByteBudget bounds total and per-IP in-flight buffered upstream reply
// bytes held while writing responses to potentially slow clients.
type replyByteBudget struct {
	mu          sync.Mutex
	used        int64
	perIP       map[string]int64
	rejected503 atomic.Uint64
}

func (b *replyByteBudget) exhausted(ip string, globalLimit, ipLimit int64) bool {
	b.mu.Lock()
	full := b.used >= globalLimit || b.perIP[ip] >= ipLimit
	b.mu.Unlock()
	if full {
		b.rejected503.Add(1)
	}
	return full
}

func (b *replyByteBudget) tryAcquire(ip string, n, globalLimit, ipLimit int64) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perIP == nil {
		b.perIP = map[string]int64{}
	}
	if b.used+n > globalLimit || b.perIP[ip]+n > ipLimit {
		b.rejected503.Add(1)
		return false
	}
	b.used += n
	b.perIP[ip] += n
	return true
}

func (b *replyByteBudget) release(ip string, n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	if cur := b.perIP[ip] - n; cur <= 0 {
		delete(b.perIP, ip)
	} else {
		b.perIP[ip] = cur
	}
	b.mu.Unlock()
}

func (b *replyByteBudget) stats() (used int64, rejected uint64) {
	b.mu.Lock()
	used = b.used
	b.mu.Unlock()
	return used, b.rejected503.Load()
}

type healthEntry struct {
	healthy     bool
	consecFails int
}

// inFlightTracker maintains lock-free atomic in-flight request counters per
// backend URL for Power-of-Two-Choices (P2C) load balancing.
type inFlightTracker struct {
	mu     sync.RWMutex
	counts map[string]*atomic.Int64
}

func newInFlightTracker() *inFlightTracker {
	return &inFlightTracker{counts: make(map[string]*atomic.Int64)}
}

func (t *inFlightTracker) get(key string) int64 {
	t.mu.RLock()
	c := t.counts[key]
	t.mu.RUnlock()
	if c == nil {
		return 0
	}
	return c.Load()
}

func (t *inFlightTracker) inc(key string) *atomic.Int64 {
	t.mu.RLock()
	c := t.counts[key]
	t.mu.RUnlock()
	if c == nil {
		t.mu.Lock()
		c = t.counts[key]
		if c == nil {
			c = &atomic.Int64{}
			t.counts[key] = c
		}
		t.mu.Unlock()
	}
	c.Add(1)
	return c
}

func (t *inFlightTracker) prune(valid map[string]bool) {
	t.mu.Lock()
	for k, c := range t.counts {
		if !valid[k] && c.Load() <= 0 {
			delete(t.counts, k)
		}
	}
	t.mu.Unlock()
}

type poolState struct {
	name            string
	computeGate     *ComputeGate
	abciGate        *ABCIGate
	lcdABCIGate     *ABCIGate
	simulateGate    *SimulateGate
	rpcSimulateGate *ABCIGate

	heightMu     sync.Mutex
	heightGen    uint64
	latestHeight int64
}

func poolBackendsSignature(rpcB, lcdB []*parsedBackend) string {
	var parts []string
	for _, b := range rpcB {
		parts = append(parts, "r:"+b.url.String())
	}
	for _, b := range lcdB {
		parts = append(parts, "l:"+b.url.String())
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func (ps *poolState) getLatestHeight(gen uint64) int64 {
	if ps == nil {
		return 0
	}
	ps.heightMu.Lock()
	var h int64
	if ps.heightGen == gen {
		h = ps.latestHeight
	}
	ps.heightMu.Unlock()
	return h
}

func (ps *poolState) setHeightGen(gen uint64) {
	if ps == nil {
		return
	}
	ps.heightMu.Lock()
	if gen > ps.heightGen {
		ps.heightGen = gen
		ps.latestHeight = 0
	}
	ps.heightMu.Unlock()
}

func (ps *poolState) updateLatestHeight(gen uint64, h int64) {
	if ps == nil || h <= 0 {
		return
	}
	ps.heightMu.Lock()
	if gen == ps.heightGen && h > ps.latestHeight {
		ps.latestHeight = h
	}
	ps.heightMu.Unlock()
}

// Guard is the top-level handler that manages both RPC and LCD listeners.
type Guard struct {
	cfg         atomic.Pointer[settings]
	cfgGen      atomic.Uint64
	nextPoolGen atomic.Uint64
	applyMu     sync.Mutex
	logf        func(string, ...any)

	rpcHealthMu sync.Mutex
	rpcHealth   map[string]*healthEntry

	lcdHealthMu sync.Mutex
	lcdHealth   map[string]*healthEntry

	rpcInFlight *inFlightTracker
	lcdInFlight *inFlightTracker

	poolsMu         sync.RWMutex
	pools           map[string]*poolState
	computeHosts    *computeHostPool
	simulateHosts   *computeHostPool
	gate            *ComputeGate  // default pool compute gate
	abciGate        *ABCIGate     // default pool RPC ABCI gate
	lcdABCIGate     *ABCIGate     // default pool LCD ABCI gate
	simulateGate    *SimulateGate // default pool LCD simulate gate
	rpcSimulateGate *ABCIGate     // default pool RPC simulate gate

	cache       *microCache
	ua          *uaLimiter
	ws          wsSlots
	bodyBudget  bodyByteBudget
	replyBudget replyByteBudget

	dialFunc          func(ctx context.Context, network, addr string) (net.Conn, error)
	dialTimeout       time.Duration
	handshakeTimeout  time.Duration
	wsIdle            time.Duration
	wsAppIdle         time.Duration
	wsMsgReadTimeout  atomic.Int64
	errorWriteTimeout atomic.Int64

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

func (g *Guard) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if g.dialFunc != nil {
		return g.dialFunc(ctx, network, addr)
	}
	return (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
}

func NewGuard(cfg *settings, logf func(string, ...any)) *Guard {
	if logf == nil {
		logf = log.Printf
	}
	g := &Guard{
		logf:             logf,
		rpcHealth:        map[string]*healthEntry{},
		lcdHealth:        map[string]*healthEntry{},
		rpcInFlight:      newInFlightTracker(),
		lcdInFlight:      newInFlightTracker(),
		pools:            map[string]*poolState{},
		computeHosts:     newComputeHostPool(),
		simulateHosts:    newComputeHostPool(),
		cache:            newMicroCache(cfg.cache),
		reasons:          map[Reason]uint64{},
		dialTimeout:      5 * time.Second,
		handshakeTimeout: 30 * time.Second,
		wsIdle:           5 * time.Minute,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           g.dial,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	g.healthClient = &http.Client{
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       g.dial,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	g.rpcClient = &http.Client{
		Transport: transport.Clone(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	g.lcdClient = &http.Client{
		Transport: transport.Clone(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	g.ua = newUALimiter(cfg.uaRules)
	g.assignPoolCacheGens(nil, cfg)
	g.cfg.Store(cfg)

	defState := &poolState{
		name:            "",
		computeGate:     newComputeGate(g, "", cfg.compute),
		abciGate:        newABCIGate(g, "", cfg.abci),
		lcdABCIGate:     newABCIGate(g, "", cfg.abci),
		simulateGate:    newSimulateGate(g, "", cfg.simulate),
		rpcSimulateGate: newRPCSimulateGate(g, "", cfg.simulate),
	}
	g.pools[""] = defState
	g.gate = defState.computeGate
	g.abciGate = defState.abciGate
	g.lcdABCIGate = defState.lcdABCIGate
	g.simulateGate = defState.simulateGate
	g.rpcSimulateGate = defState.rpcSimulateGate

	g.applyPools(cfg, nil, nil)
	return g
}

// assignPoolCacheGens assigns an immutable monotonic cacheGen to every
// parsedPool in next, preserving the previous generation only when the pool
// existed in prev with the exact same backend signature.
func (g *Guard) assignPoolCacheGens(prev, next *settings) {
	assign := func(oldP, newP *parsedPool) {
		if newP == nil {
			return
		}
		if oldP != nil && oldP.cacheGen != 0 && oldP.cacheSig == newP.cacheSig {
			newP.cacheGen = oldP.cacheGen
			return
		}
		newP.cacheGen = g.nextPoolGen.Add(1)
	}
	var oldDef *parsedPool
	if prev != nil {
		oldDef = prev.defaultPool
	}
	assign(oldDef, next.defaultPool)
	for name, np := range next.pools {
		var op *parsedPool
		if prev != nil {
			op = prev.pools[name]
		}
		assign(op, np)
	}
}

func (g *Guard) config() *settings { return g.cfg.Load() }

func (g *Guard) Settings() *settings { return g.cfg.Load() }

func (g *Guard) snapshotKnownHealth() (rpcKnown, lcdKnown map[string]bool) {
	g.rpcHealthMu.Lock()
	rpcKnown = make(map[string]bool, len(g.rpcHealth))
	for k, e := range g.rpcHealth {
		rpcKnown[k] = e.healthy
	}
	g.rpcHealthMu.Unlock()

	g.lcdHealthMu.Lock()
	lcdKnown = make(map[string]bool, len(g.lcdHealth))
	for k, e := range g.lcdHealth {
		lcdKnown[k] = e.healthy
	}
	g.lcdHealthMu.Unlock()
	return rpcKnown, lcdKnown
}

func (g *Guard) applyPools(cfg *settings, rpcKnown, lcdKnown map[string]bool) {
	g.poolsMu.Lock()
	defer g.poolsMu.Unlock()

	defState := g.pools[""]
	simAsABCI := func(ps parsedSimulate) parsedABCI {
		return parsedABCI{
			perNodeMax:     ps.perNodeMax,
			queueMax:       ps.queueMax,
			queueTimeout:   ps.queueTimeout,
			backendTimeout: ps.backendTimeout,
		}
	}
	if cfg.defaultPool != nil {
		defState.setHeightGen(cfg.defaultPool.cacheGen)
		defState.computeGate.applyConfigAndBackends(cfg.defaultPool.compute, cfg.defaultPool.lcdBackends, lcdKnown)
		defState.abciGate.applyConfigAndBackends(cfg.defaultPool.abci, cfg.defaultPool.rpcBackends, true, rpcKnown)
		defState.lcdABCIGate.applyConfigAndBackends(cfg.defaultPool.abci, cfg.defaultPool.lcdBackends, true, lcdKnown)
		defState.simulateGate.applyConfigAndBackends(cfg.defaultPool.simulate, cfg.defaultPool.lcdBackends, lcdKnown)
		defState.rpcSimulateGate.applyConfigAndBackends(simAsABCI(cfg.defaultPool.simulate), cfg.defaultPool.rpcBackends, true, rpcKnown)
	} else {
		defState.computeGate.applyConfigAndBackends(cfg.compute, nil, lcdKnown)
		defState.abciGate.applyConfigAndBackends(cfg.abci, nil, true, rpcKnown)
		defState.lcdABCIGate.applyConfigAndBackends(cfg.abci, nil, true, lcdKnown)
		defState.simulateGate.applyConfigAndBackends(cfg.simulate, nil, lcdKnown)
		defState.rpcSimulateGate.applyConfigAndBackends(simAsABCI(cfg.simulate), nil, true, rpcKnown)
	}

	seen := map[string]bool{"": true}
	for name, pp := range cfg.pools {
		seen[name] = true
		ps := g.pools[name]
		if ps == nil {
			ps = &poolState{
				name:            name,
				computeGate:     newComputeGate(g, name, pp.compute),
				abciGate:        newABCIGate(g, name, pp.abci),
				lcdABCIGate:     newABCIGate(g, name, pp.abci),
				simulateGate:    newSimulateGate(g, name, pp.simulate),
				rpcSimulateGate: newRPCSimulateGate(g, name, pp.simulate),
			}
			g.pools[name] = ps
		}
		ps.setHeightGen(pp.cacheGen)
		ps.computeGate.applyConfigAndBackends(pp.compute, pp.lcdBackends, lcdKnown)
		ps.abciGate.applyConfigAndBackends(pp.abci, pp.rpcBackends, true, rpcKnown)
		ps.lcdABCIGate.applyConfigAndBackends(pp.abci, pp.lcdBackends, true, lcdKnown)
		ps.simulateGate.applyConfigAndBackends(pp.simulate, pp.lcdBackends, lcdKnown)
		ps.rpcSimulateGate.applyConfigAndBackends(simAsABCI(pp.simulate), pp.rpcBackends, true, rpcKnown)
	}
	for name, ps := range g.pools {
		if seen[name] {
			continue
		}
		ps.computeGate.applyConfigAndBackends(cfg.compute, nil, nil)
		ps.abciGate.applyConfigAndBackends(cfg.abci, nil, true, nil)
		ps.lcdABCIGate.applyConfigAndBackends(cfg.abci, nil, true, nil)
		ps.simulateGate.applyConfigAndBackends(cfg.simulate, nil, nil)
		ps.rpcSimulateGate.applyConfigAndBackends(simAsABCI(cfg.simulate), nil, true, nil)
	}
}

func (g *Guard) cleanupRemovedPools(cfg *settings) {
	g.poolsMu.Lock()
	defer g.poolsMu.Unlock()
	for name, ps := range g.pools {
		if name == "" || cfg.pools[name] != nil {
			continue
		}
		if ps.computeGate.ng.empty() && ps.abciGate.ng.empty() && ps.lcdABCIGate.ng.empty() &&
			ps.simulateGate.ng.empty() && ps.rpcSimulateGate.ng.empty() {
			g.computeHosts.unregister(ps.computeGate.ng)
			g.computeHosts.unregister(ps.abciGate.ng)
			g.computeHosts.unregister(ps.lcdABCIGate.ng)
			g.simulateHosts.unregister(ps.simulateGate.ng)
			g.simulateHosts.unregister(ps.rpcSimulateGate.ng)
			delete(g.pools, name)
		}
	}
}

// Apply installs a new validated config in place. Serialized across Watch and
// SIGHUP callers; pools and preserved health state are installed before the
// new config becomes visible to incoming requests.
func (g *Guard) Apply(cfg *settings) {
	g.applyMu.Lock()
	defer g.applyMu.Unlock()

	g.assignPoolCacheGens(g.cfg.Load(), cfg)
	rpcKnown, lcdKnown := g.snapshotKnownHealth()
	g.applyPools(cfg, rpcKnown, lcdKnown)

	g.rpcHealthMu.Lock()
	g.lcdHealthMu.Lock()
	g.cfgGen.Add(1)
	g.cfg.Store(cfg)
	g.pruneHealthLocked(cfg)
	g.lcdHealthMu.Unlock()
	g.rpcHealthMu.Unlock()

	g.cleanupRemovedPools(cfg)
	g.cache.apply(cfg.cache)
	g.ua.apply(cfg.uaRules)
}

func (g *Guard) pruneHealthLocked(cfg *settings) {
	rpcKeys := map[string]bool{}
	lcdKeys := map[string]bool{}
	addPool := func(p *parsedPool) {
		if p == nil {
			return
		}
		for _, b := range p.rpcBackends {
			rpcKeys[b.url.String()] = true
		}
		for _, b := range p.lcdBackends {
			lcdKeys[b.url.String()] = true
		}
	}
	addPool(cfg.defaultPool)
	for _, p := range cfg.pools {
		addPool(p)
	}
	for k := range g.rpcHealth {
		if !rpcKeys[k] {
			delete(g.rpcHealth, k)
		}
	}
	for k := range g.lcdHealth {
		if !lcdKeys[k] {
			delete(g.lcdHealth, k)
		}
	}
	g.rpcInFlight.prune(rpcKeys)
	g.lcdInFlight.prune(lcdKeys)
}

func (g *Guard) markRPCDialFailed(key string) {
	threshold := g.config().healthFailThreshold
	g.rpcHealthMu.Lock()
	g.rpcHealth[key] = &healthEntry{healthy: false, consecFails: threshold}
	g.rpcHealthMu.Unlock()

	g.poolsMu.RLock()
	for _, ps := range g.pools {
		ps.abciGate.markUnhealthy(key)
		ps.rpcSimulateGate.markUnhealthy(key)
	}
	g.poolsMu.RUnlock()
}

func (g *Guard) markLCDDialFailed(key string) {
	threshold := g.config().healthFailThreshold
	g.lcdHealthMu.Lock()
	g.lcdHealth[key] = &healthEntry{healthy: false, consecFails: threshold}
	g.lcdHealthMu.Unlock()

	g.poolsMu.RLock()
	for _, ps := range g.pools {
		ps.computeGate.markUnhealthy(key)
		ps.lcdABCIGate.markUnhealthy(key)
		ps.simulateGate.markUnhealthy(key)
	}
	g.poolsMu.RUnlock()
}

func (g *Guard) resolvePool(host string) (*parsedPool, *poolState) {
	cfg := g.config()
	pp := cfg.lookupPool(host)
	if pp == nil {
		return nil, nil
	}
	g.poolsMu.RLock()
	ps := g.pools[pp.name]
	g.poolsMu.RUnlock()
	return pp, ps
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

func (g *Guard) snapshotReasons() map[string]uint64 {
	g.reasonMu.Lock()
	out := make(map[string]uint64, len(g.reasons))
	for r, n := range g.reasons {
		out[string(r)] = n
	}
	g.reasonMu.Unlock()
	return out
}

func (g *Guard) checkUARateLimit(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := g.ua.allow(r.Host, r.Header.Get("User-Agent")); !ok {
		g.setErrorWriteDeadline(w)
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "rate limit exceeded, retry", http.StatusTooManyRequests)
		flushResponse(w)
		return false
	}
	return true
}

// ---- client IP extraction -------------------------------------------------

var ipv6Prefix64Mask = net.CIDRMask(64, 128)

// normalizeIP unwraps IPv4-mapped IPv6 addresses to IPv4 and collapses
// non-loopback IPv6 addresses to their /64 prefix for per-IP rate and slot
// bucketing.
func normalizeIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if ip.IsLoopback() {
		return ip.String()
	}
	return ip.Mask(ipv6Prefix64Mask).String()
}

func normalizeClientIP(raw string) string {
	if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
		return normalizeIP(ip)
	}
	return raw
}

func (g *Guard) clientIP(r *http.Request) string {
	cfg := g.config()
	peer := peerIP(r)
	if !isTrusted(peer, cfg.trustedNets) {
		return normalizeClientIP(peer)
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
				return normalizeClientIP(peer)
			}
			if !isTrusted(ip.String(), cfg.trustedNets) {
				return normalizeIP(ip)
			}
		}
	}
	if xri := r.Header.Get("X-Real-Ip"); xri != "" {
		if ip := net.ParseIP(strings.TrimSpace(xri)); ip != nil {
			return normalizeIP(ip)
		}
	}
	return normalizeClientIP(peer)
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

// ---- backend pools & health hysteresis ------------------------------------

// pickP2COrder selects up to n distinct backends using Power-of-Two-Choices
// (picking the lower in-flight count among two uniformly random candidates).
func pickP2COrder(ok []*url.URL, n int, load func(string) int64) []*url.URL {
	if len(ok) == 0 || n <= 0 {
		return nil
	}
	if n > len(ok) {
		n = len(ok)
	}
	rem := make([]*url.URL, len(ok))
	copy(rem, ok)
	out := make([]*url.URL, 0, n)
	for len(out) < n {
		m := len(rem)
		if m == 1 {
			out = append(out, rem[0])
			break
		}
		i := rand.IntN(m)
		j := rand.IntN(m - 1)
		if j >= i {
			j++
		}
		chosen := i
		if load(rem[j].String()) < load(rem[i].String()) {
			chosen = j
		}
		out = append(out, rem[chosen])
		rem[chosen] = rem[m-1]
		rem = rem[:m-1]
	}
	return out
}

func (g *Guard) pickRPCBackends(p *parsedPool, n int) []*url.URL {
	if p == nil {
		return nil
	}
	g.rpcHealthMu.Lock()
	var ok []*url.URL
	for _, b := range p.rpcBackends {
		key := b.url.String()
		if e, seen := g.rpcHealth[key]; !seen || e.healthy {
			ok = append(ok, b.url)
		}
	}
	g.rpcHealthMu.Unlock()
	return pickP2COrder(ok, n, g.rpcInFlight.get)
}

func (g *Guard) pickLCDBackends(p *parsedPool, n int) []*url.URL {
	if p == nil {
		return nil
	}
	g.lcdHealthMu.Lock()
	var ok []*url.URL
	for _, b := range p.lcdBackends {
		key := b.url.String()
		if e, seen := g.lcdHealth[key]; !seen || e.healthy {
			ok = append(ok, b.url)
		}
	}
	g.lcdHealthMu.Unlock()
	return pickP2COrder(ok, n, g.lcdInFlight.get)
}

func (g *Guard) pickLCDBackend(p *parsedPool) *url.URL {
	backends := g.pickLCDBackends(p, 1)
	if len(backends) == 0 {
		return nil
	}
	return backends[0]
}

func (g *Guard) probeURLWithHeight(ctx context.Context, rawURL string) (bool, int64) {
	cfg := g.config()
	ctx, cancel := context.WithTimeout(ctx, cfg.healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, 0
	}
	resp, err := g.healthClient.Do(req)
	if err != nil {
		return false, 0
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, 0
	}
	var probe struct {
		Syncing bool `json:"syncing"`
		Result  struct {
			SyncInfo struct {
				CatchingUp        bool   `json:"catching_up"`
				LatestBlockHeight string `json:"latest_block_height"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	var height int64
	if json.Unmarshal(body, &probe) == nil {
		if probe.Syncing || probe.Result.SyncInfo.CatchingUp {
			return false, 0
		}
		if h, ok := parsePositiveHeightParam(probe.Result.SyncInfo.LatestBlockHeight); ok {
			height = h
		}
	}
	return true, height
}

func (g *Guard) probeURL(ctx context.Context, rawURL string) bool {
	ok, _ := g.probeURLWithHeight(ctx, rawURL)
	return ok
}

// applyHysteresisLocked updates health entries with consecutive-failure
// hysteresis and returns the effective key -> healthy map.
//   - First probe ever: ok -> healthy; !ok -> immediately unhealthy.
//   - Previously healthy: stays healthy until threshold consecutive failures.
//   - Previously unhealthy: recovers immediately on any single ok probe.
func applyHysteresisLocked(state map[string]*healthEntry, raw map[string]bool, threshold int, kind string, logf func(string, ...any)) map[string]bool {
	if threshold < 1 {
		threshold = 1
	}
	effective := make(map[string]bool, len(raw))
	for k, ok := range raw {
		e, seen := state[k]
		if !seen {
			e = &healthEntry{}
			state[k] = e
			if ok {
				e.healthy = true
				e.consecFails = 0
			} else {
				e.healthy = false
				e.consecFails = 1
			}
			effective[k] = e.healthy
			continue
		}
		if ok {
			wasHealthy := e.healthy
			e.consecFails = 0
			e.healthy = true
			if !wasHealthy && logf != nil {
				logf("%s backend %s recovered (healthy)", kind, k)
			}
		} else {
			e.consecFails++
			if e.healthy && e.consecFails >= threshold {
				e.healthy = false
				if logf != nil {
					logf("%s backend %s drained after %d consecutive probe failures", kind, k, e.consecFails)
				}
			}
		}
		effective[k] = e.healthy
	}
	return effective
}

func collectUniqueBackends(cfg *settings, isRPC bool) []*parsedBackend {
	seen := map[string]bool{}
	var out []*parsedBackend
	add := func(list []*parsedBackend) {
		for _, b := range list {
			k := b.url.String()
			if !seen[k] {
				seen[k] = true
				out = append(out, b)
			}
		}
	}
	if cfg.defaultPool != nil {
		if isRPC {
			add(cfg.defaultPool.rpcBackends)
		} else {
			add(cfg.defaultPool.lcdBackends)
		}
	}
	for _, p := range cfg.pools {
		if isRPC {
			add(p.rpcBackends)
		} else {
			add(p.lcdBackends)
		}
	}
	return out
}

func (g *Guard) probeRPCAll(ctx context.Context) {
	gen := g.cfgGen.Load()
	cfg := g.config()
	backends := collectUniqueBackends(cfg, true)
	var wg sync.WaitGroup
	raw := make(map[string]bool, len(backends))
	heights := make(map[string]int64, len(backends))
	var mu sync.Mutex
	for _, b := range backends {
		wg.Add(1)
		go func(b *parsedBackend) {
			defer wg.Done()
			ok, h := g.probeURLWithHeight(ctx, b.healthURL)
			mu.Lock()
			raw[b.url.String()] = ok
			if ok && h > 0 {
				heights[b.url.String()] = h
			}
			mu.Unlock()
		}(b)
	}
	wg.Wait()

	g.rpcHealthMu.Lock()
	same := g.cfgGen.Load() == gen
	var effective map[string]bool
	if same {
		effective = applyHysteresisLocked(g.rpcHealth, raw, cfg.healthFailThreshold, "rpc", g.logf)
	}
	g.rpcHealthMu.Unlock()

	if same {
		updatePoolHeight := func(pp *parsedPool, ps *poolState) {
			if pp == nil || ps == nil {
				return
			}
			var maxH int64
			for _, b := range pp.rpcBackends {
				if h := heights[b.url.String()]; h > maxH {
					maxH = h
				}
			}
			if maxH > 0 {
				ps.updateLatestHeight(pp.cacheGen, maxH)
			}
		}
		g.poolsMu.RLock()
		for _, ps := range g.pools {
			ps.abciGate.applyHealth(effective)
			ps.rpcSimulateGate.applyHealth(effective)
		}
		updatePoolHeight(cfg.defaultPool, g.pools[""])
		for name, pp := range cfg.pools {
			updatePoolHeight(pp, g.pools[name])
		}
		g.poolsMu.RUnlock()
	}
}

func (g *Guard) probeLCDAll(ctx context.Context) {
	gen := g.cfgGen.Load()
	cfg := g.config()
	backends := collectUniqueBackends(cfg, false)
	raw := make(map[string]bool, len(backends))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, b := range backends {
		wg.Add(1)
		go func(b *parsedBackend) {
			defer wg.Done()
			ok := g.probeURL(ctx, b.healthURL)
			mu.Lock()
			raw[b.url.String()] = ok
			mu.Unlock()
		}(b)
	}
	wg.Wait()

	g.lcdHealthMu.Lock()
	same := g.cfgGen.Load() == gen
	var effective map[string]bool
	if same {
		effective = applyHysteresisLocked(g.lcdHealth, raw, cfg.healthFailThreshold, "lcd", g.logf)
	}
	g.lcdHealthMu.Unlock()

	if same {
		g.poolsMu.RLock()
		for _, ps := range g.pools {
			ps.computeGate.applyHealth(effective)
			ps.lcdABCIGate.applyHealth(effective)
			ps.simulateGate.applyHealth(effective)
		}
		g.poolsMu.RUnlock()
	}
}

// ProbeAll probes every RPC and LCD backend across all pools.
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
		g.logf("reloaded %s: rpc_backends=%d lcd_backends=%d pools=%d",
			file, len(cfg.rpcBackends), len(cfg.lcdBackends), len(cfg.pools))
	}
}

// ---- RPC handler ----------------------------------------------------------

type RPCHandler struct {
	guard *Guard
}

func jsonRPCBusyError(v *RPCVerdict, msg string) []byte {
	one := func(id json.RawMessage) map[string]any {
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      boundedErrorID(id),
			"error": map[string]any{
				"code":    -32005,
				"message": msg,
			},
		}
	}
	var out any
	if v != nil && v.Batch && len(v.IDs) > 0 {
		arr := make([]any, 0, len(v.IDs))
		for _, id := range v.IDs {
			arr = append(arr, one(id))
		}
		out = arr
	} else {
		var id json.RawMessage
		if v != nil && len(v.IDs) > 0 {
			id = v.IDs[0]
		}
		out = one(id)
	}
	b, _ := json.Marshal(out)
	return b
}

func writeABCI429(w http.ResponseWriter, v *RPCVerdict, msg string) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	if v != nil && (v.HasABCIQuery || v.HasSearch || v.HasHeavyRPC) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write(append(jsonRPCBusyError(v, msg), '\n'))
		return
	}
	http.Error(w, msg, http.StatusTooManyRequests)
}

func writeLCDError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	code := 7
	if status == http.StatusBadRequest {
		code = 3
	}
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"code": code, "message": msg, "details": []any{}})
	_, _ = w.Write(append(b, '\n'))
}

// boundedBody owns a buffered HTTP request body alongside its body-budget
// release callback. Passing *boundedBody down the proxy call chain ensures
// releaseAll() drops the sole slice reference across all caller frames before
// releasing bodyBudget.
type boundedBody struct {
	data    []byte
	release func()
}

func (b *boundedBody) bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

func (b *boundedBody) releaseAll() {
	if b == nil {
		return
	}
	b.data = nil
	if b.release != nil {
		b.release()
	}
}

// readBoundedBody reads r.Body up to maxBodyBytes while charging the global
// and per-IP in-flight body byte budgets incrementally as bytes are actually
// received. Callers MUST invoke releaseAll on the returned *boundedBody once
// finished with the body.
func (g *Guard) readBoundedBody(r *http.Request) (*boundedBody, int) {
	if r.ContentLength > maxBodyBytes {
		return &boundedBody{}, http.StatusRequestEntityTooLarge
	}
	if r.Body == nil || r.Body == http.NoBody {
		return &boundedBody{}, 0
	}

	limit := g.config().maxInflightBodyBytes
	if limit <= 0 {
		limit = defaultMaxInflightBodyBytes
	}
	ipLimit := perIPBodyLimit(limit)

	var (
		ip   string
		held int64
		out  []byte
	)

	var chunk [bodyReadChunkBytes]byte
	lr := io.LimitReader(r.Body, maxBodyBytes+1)
	for {
		n, err := lr.Read(chunk[:])
		if n > 0 {
			if len(out)+n > maxBodyBytes {
				g.bodyBudget.release(ip, held)
				return &boundedBody{}, http.StatusRequestEntityTooLarge
			}
			if ip == "" {
				ip = g.clientIP(r)
			}
			if !g.bodyBudget.tryAcquire(ip, int64(n), limit, ipLimit) {
				g.bodyBudget.release(ip, held)
				return &boundedBody{}, http.StatusServiceUnavailable
			}
			held += int64(n)
			out = append(out, chunk[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			g.bodyBudget.release(ip, held)
			return &boundedBody{}, http.StatusBadRequest
		}
	}

	if held == 0 {
		return &boundedBody{data: out}, 0
	}
	var once sync.Once
	finalIP := ip
	finalHeld := held
	return &boundedBody{
		data: out,
		release: func() {
			once.Do(func() {
				g.bodyBudget.release(finalIP, finalHeld)
			})
		},
	}, 0
}

func writeBodyReadError(w http.ResponseWriter, status int) {
	switch status {
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "request body memory budget exhausted, retry", http.StatusServiceUnavailable)
	case http.StatusRequestEntityTooLarge:
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
	default:
		http.Error(w, "read error", http.StatusBadRequest)
	}
}

func writeReplyBudget503(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "reply memory budget exhausted, retry", http.StatusServiceUnavailable)
}

// serveGatedABCI acquires an ABCI gate slot with dial-error failover across
// healthy peers and buffers responses up to maxABCIResponseBytes (charged to
// the shared in-flight reply byte budget until the client write finishes) so
// the backend slot is released before slow downstream clients finish draining.
// Upstream execution uses a cancel-detached bounded context so a client
// hang-up cannot release the backend slot while the backend keeps executing.
// When computeCap > 0, the slot also consumes from the shared per-physical-host
// compute concurrency pool.
func (g *Guard) serveGatedABCI(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, gate *ABCIGate, kind string, computeCap int, v *RPCVerdict, releaseContract func()) {
	var client *http.Client
	if kind == "rpc" {
		client = g.rpcClient
	} else {
		client = g.lcdClient
	}
	if hasDotSegment(r.URL) {
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		g.setErrorWriteDeadline(w)
		if kind == "lcd" {
			writeLCDError(w, http.StatusBadRequest, string(reasonParse))
		} else {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(append(JSONRPCError(RPCVerdict{Reason: reasonParse}), '\n'))
		}
		flushResponse(w)
		return
	}
	replyLimit := g.config().maxInflightReplyBytes
	if replyLimit <= 0 {
		replyLimit = defaultMaxInflightReplyBytes
	}
	replyIPLimit := perIPReplyLimit(replyLimit)
	clientIP := g.clientIP(r)
	if g.replyBudget.exhausted(clientIP, replyLimit, replyIPLimit) {
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		g.setErrorWriteDeadline(w)
		writeReplyBudget503(w)
		flushResponse(w)
		return
	}
	isCompute := computeCap > 0
	timeout := gate.backendTimeout()
	var exclude map[string]bool
	hadDialFail := false

	for attempt := 0; attempt < maxDialFailoverTries; attempt++ {
		var b *gatedBackend
		var status int
		if isCompute {
			b, status = gate.acquireExcludingCompute(r.Context(), clientIP, computeCap, exclude)
		} else {
			b, status = gate.acquireExcluding(r.Context(), clientIP, 0, exclude)
		}
		switch status {
		case 0:
		case http.StatusTooManyRequests:
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			g.setErrorWriteDeadline(w)
			writeABCI429(w, v, "abci_query queue full, retry")
			flushResponse(w)
			return
		case http.StatusServiceUnavailable:
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			g.setErrorWriteDeadline(w)
			if hadDialFail {
				http.Error(w, "backend error", http.StatusBadGateway)
				flushResponse(w)
				return
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "no healthy backend", http.StatusServiceUnavailable)
			flushResponse(w)
			return
		default:
			return
		}

		// Detach upstream execution from client disconnect so hanging up cannot
		// free the gate slot while the backend continues running the query.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
		target := *b.target
		target.Path = joinPath(b.target.Path, r.URL.Path)
		target.RawQuery = r.URL.RawQuery
		if r.URL.RawPath != "" {
			target.RawPath = joinPath(b.target.Path, r.URL.RawPath)
		}

		bodyBytes := reqBody.bytes()
		outReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(bodyBytes))
		if err != nil {
			bodyBytes = nil
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			b.errors.Add(1)
			g.setErrorWriteDeadline(w)
			http.Error(w, "backend error", http.StatusBadGateway)
			flushResponse(w)
			return
		}
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Host") {
				continue
			}
			outReq.Header[k] = append([]string(nil), vs...)
		}
		stripHopByHop(outReq.Header)
		outReq.Host = r.Host
		outReq.ContentLength = int64(len(bodyBytes))
		bodyBytes = nil

		resp, err := client.Do(outReq)
		outReq = nil
		if err != nil {
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if isDialError(err) && attempt < maxDialFailoverTries-1 && r.Context().Err() == nil {
				b.errors.Add(1)
				if kind == "rpc" {
					g.markRPCDialFailed(b.key)
				} else {
					g.markLCDDialFailed(b.key)
				}
				if exclude == nil {
					exclude = map[string]bool{}
				}
				exclude[b.key] = true
				hadDialFail = true
				continue
			}
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
				b.canceled.Add(1)
				w.WriteHeader(499)
				return
			}
			b.errors.Add(1)
			g.setErrorWriteDeadline(w)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				http.Error(w, "backend timeout", http.StatusGatewayTimeout)
				flushResponse(w)
				return
			}
			g.logf("proxy %s abci_query: %v", kind, err)
			http.Error(w, "backend error", http.StatusBadGateway)
			flushResponse(w)
			return
		}
		resp.Request = nil

		// If the client already hung up while the backend was executing, drain
		// the upstream body until EOF/timeout before releasing the gate slot.
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			b.canceled.Add(1)
			w.WriteHeader(499)
			return
		}

		// Reject non-HEAD responses that already declare a Content-Length above
		// the cap before buffering or charging the reply budget.
		if r.Method != http.MethodHead && resp.ContentLength > maxABCIResponseBytes {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			b.errors.Add(1)
			g.setErrorWriteDeadline(w)
			http.Error(w, "response too large", http.StatusBadGateway)
			flushResponse(w)
			return
		}

		// Read up to maxABCIResponseBytes while holding the gate slot and
		// charging each chunk (or upfront declared Content-Length) to the
		// shared in-flight reply memory budget.
		var (
			buf          []byte
			heldReply    int64
			readErr      error
			budgetDenied bool
		)
		releaseReply := func() {
			if heldReply > 0 {
				g.replyBudget.release(clientIP, heldReply)
				heldReply = 0
			}
		}
		defer releaseReply()

		if r.Method != http.MethodHead && resp.ContentLength > 0 {
			if !g.replyBudget.tryAcquire(clientIP, resp.ContentLength, replyLimit, replyIPLimit) {
				budgetDenied = true
			} else {
				heldReply = resp.ContentLength
				buf = make([]byte, 0, resp.ContentLength)
			}
		}

		if !budgetDenied {
			var chunk [bodyReadChunkBytes]byte
			lr := io.LimitReader(resp.Body, maxABCIResponseBytes+1)
			for {
				n, err := lr.Read(chunk[:])
				if n > 0 {
					need := int64(len(buf)+n) - heldReply
					if need > 0 {
						if !g.replyBudget.tryAcquire(clientIP, need, replyLimit, replyIPLimit) {
							budgetDenied = true
							break
						}
						heldReply += need
					}
					buf = append(buf, chunk[:n]...)
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					readErr = err
					break
				}
			}
			if !budgetDenied && readErr == nil && int64(len(buf)) < heldReply {
				excess := heldReply - int64(len(buf))
				g.replyBudget.release(clientIP, excess)
				heldReply -= excess
			}
		}

		if budgetDenied {
			buf = nil
			releaseReply()
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			g.setErrorWriteDeadline(w)
			writeReplyBudget503(w)
			flushResponse(w)
			return
		}

		if readErr != nil {
			resp.Body.Close()
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			releaseReply()
			if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
				b.canceled.Add(1)
				w.WriteHeader(499)
				return
			}
			b.errors.Add(1)
			g.setErrorWriteDeadline(w)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				http.Error(w, "backend timeout", http.StatusGatewayTimeout)
				flushResponse(w)
				return
			}
			http.Error(w, "backend error", http.StatusBadGateway)
			flushResponse(w)
			return
		}

		if len(buf) > maxABCIResponseBytes {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			cancel()
			gate.releaseCompute(b, isCompute, clientIP)
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			buf = nil
			releaseReply()
			b.errors.Add(1)
			g.setErrorWriteDeadline(w)
			http.Error(w, "response too large", http.StatusBadGateway)
			flushResponse(w)
			return
		}

		resp.Body.Close()
		cancel()
		gate.releaseCompute(b, isCompute, clientIP)
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()

		if rc := http.NewResponseController(w); rc != nil {
			_ = rc.SetWriteDeadline(time.Now().Add(timeout))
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
		_, _ = w.Write(buf)
		flushResponse(w)
		buf = nil
		releaseReply()
		b.served.Add(1)
		return
	}
}

func isGenuineCORSPreflight(r *http.Request, body []byte) bool {
	return r.Method == http.MethodOptions &&
		len(body) == 0 &&
		strings.TrimSpace(r.Header.Get("Origin")) != "" &&
		strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")) != ""
}

func isRPCABCIPath(r *http.Request) bool {
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	return cleanRPCPath(rawPath) == "/abci_query"
}

func isRPCSearchPath(r *http.Request) bool {
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	clean := cleanRPCPath(rawPath)
	return clean == "/tx_search" || clean == "/block_search"
}

func isRPCHeavyPath(r *http.Request) bool {
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	return isHeavyRPCMethod(strings.TrimPrefix(cleanRPCPath(rawPath), "/"))
}

func (h *RPCHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(h.guard.config().backendTimeout + h.guard.errWriteTimeout()))
	}
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	exactClean := strings.ToLower(path.Clean("/" + r.URL.Path))
	if exactClean == "/_health" {
		h.guard.setErrorWriteDeadline(w)
		h.guard.serveHealth(w, r)
		flushResponse(w)
		return
	}
	if !h.guard.checkUARateLimit(w, r) {
		return
	}
	if hasDotSegment(r.URL) {
		h.guard.rpcChecked.Add(1)
		h.guard.rpcBlocked.Add(1)
		h.guard.countBlock(reasonParse, "rpc")
		h.guard.setErrorWriteDeadline(w)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(append(JSONRPCError(RPCVerdict{Reason: reasonParse}), '\n'))
		flushResponse(w)
		return
	}
	if cleanRPCPath(rawPath) == "/websocket" {
		h.guard.serveWebSocket(w, r)
		return
	}
	h.guard.rpcChecked.Add(1)

	reqBody, bodyStatus := h.guard.readBoundedBody(r)
	if bodyStatus != 0 {
		h.guard.setErrorWriteDeadline(w)
		writeBodyReadError(w, bodyStatus)
		flushResponse(w)
		return
	}
	defer reqBody.releaseAll()

	uri := r.URL.RequestURI()
	why, v := CheckRPC(true, r.Method, uri, r.Header.Get("Content-Type"), reqBody.bytes())
	if why != allow {
		reqBody.releaseAll()
		h.guard.rpcBlocked.Add(1)
		h.guard.countBlock(why, "rpc")
		h.guard.setErrorWriteDeadline(w)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(why.Status())
		if v == nil {
			v = &RPCVerdict{}
		}
		v.Reason = why
		_, _ = w.Write(append(JSONRPCError(*v), '\n'))
		flushResponse(w)
		return
	}

	pp, ps := h.guard.resolvePool(r.Host)
	if pp == nil || ps == nil {
		reqBody.releaseAll()
		h.guard.setErrorWriteDeadline(w)
		http.Error(w, "no backend pool for host", http.StatusBadGateway)
		flushResponse(w)
		return
	}

	if !isGenuineCORSPreflight(r, reqBody.bytes()) || isRPCABCIPath(r) || isRPCSearchPath(r) || isRPCHeavyPath(r) {
		isABCI, isCompute, isSimulate, invalidCompute, contracts := inspectRPCABCI(r, reqBody.bytes(), v)
		if invalidCompute {
			reqBody.releaseAll()
			h.guard.rpcBlocked.Add(1)
			h.guard.countBlock(reasonParse, "rpc")
			h.guard.setErrorWriteDeadline(w)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			if v == nil {
				v = &RPCVerdict{}
			}
			v.Reason = reasonParse
			_, _ = w.Write(append(JSONRPCError(*v), '\n'))
			flushResponse(w)
			return
		}
		if isABCI {
			if isSimulate {
				releaseSim, ok, simCfg := ps.simulateGate.acquireLimits(h.guard.clientIP(r))
				if !ok {
					reqBody.releaseAll()
					h.guard.setErrorWriteDeadline(w)
					writeABCI429(w, v, "simulate rate limit exceeded, retry")
					flushResponse(w)
					return
				}
				if releaseSim != nil {
					defer releaseSim()
				}
				h.guard.serveGatedABCI(w, r, reqBody, ps.rpcSimulateGate, "rpc", simCfg.perNodeMax, v, releaseSim)
				return
			}
			var releaseContract func()
			computeCap := 0
			if isCompute {
				pc := ps.computeGate.getConfig()
				if pc.perContractMax > 0 || pc.perContractRPS > 0 {
					if len(contracts) == 0 {
						contracts = []string{syntheticUnknownContractBucket}
					}
					rel, ok := ps.computeGate.contracts.acquireMany(contracts, pc.perContractMax, pc.perContractRPS, pc.perContractBurst)
					if !ok {
						reqBody.releaseAll()
						h.guard.setErrorWriteDeadline(w)
						writeABCI429(w, v, "per-contract compute limit exceeded, retry")
						flushResponse(w)
						return
					}
					if rel != nil {
						releaseContract = rel
						defer rel()
					}
				}
				computeCap = pc.perNodeMax
			}
			h.guard.serveGatedABCI(w, r, reqBody, ps.abciGate, "rpc", computeCap, v, releaseContract)
			return
		}
		if isRPCSearchPath(r) || isRPCHeavyPath(r) || (v != nil && (v.HasSearch || v.HasHeavyRPC)) {
			h.guard.serveGatedABCI(w, r, reqBody, ps.abciGate, "rpc", 0, v, nil)
			return
		}
	}

	if ct, ok := classifyCacheable("rpc", pp.name, pp.cacheGen, r, reqBody.bytes(), ps.getLatestHeight(pp.cacheGen), h.guard.config().cache); ok {
		if h.guard.serveCached(w, r, pp, ps, "rpc", ct, false) {
			reqBody.releaseAll()
			return
		}
	}

	backends := h.guard.pickRPCBackends(pp, 3)
	if len(backends) == 0 {
		reqBody.releaseAll()
		h.guard.setErrorWriteDeadline(w)
		http.Error(w, "no healthy RPC backend", http.StatusBadGateway)
		flushResponse(w)
		return
	}

	h.guard.proxyToBackendWithRelease(w, r, reqBody, backends, "rpc")
}

// ---- LCD handler ----------------------------------------------------------

type LCDHandler struct {
	guard *Guard
}

func (h *LCDHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(h.guard.config().backendTimeout + h.guard.errWriteTimeout()))
	}
	cleanPath := strings.ToLower(path.Clean("/" + r.URL.Path))
	if cleanPath == "/_health" {
		h.guard.setErrorWriteDeadline(w)
		h.guard.serveHealth(w, r)
		flushResponse(w)
		return
	}
	if !h.guard.checkUARateLimit(w, r) {
		return
	}

	if hasDotSegment(r.URL) ||
		strings.TrimSpace(r.Header.Get("X-HTTP-Method-Override")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Method-Override")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Http-Method")) != "" {
		h.guard.lcdBlocked.Add(1)
		h.guard.countBlock(reasonParse, "lcd")
		h.guard.setErrorWriteDeadline(w)
		writeLCDError(w, http.StatusBadRequest, string(reasonParse))
		flushResponse(w)
		return
	}

	reqBody, bodyStatus := h.guard.readBoundedBody(r)
	if bodyStatus != 0 {
		h.guard.setErrorWriteDeadline(w)
		writeBodyReadError(w, bodyStatus)
		flushResponse(w)
		return
	}
	defer reqBody.releaseAll()

	uri := r.URL.RequestURI()
	why := CheckLCD(true, r.Method, uri, r.Header.Get("Content-Type"), reqBody.bytes())
	if why != allow {
		reqBody.releaseAll()
		h.guard.lcdBlocked.Add(1)
		h.guard.countBlock(why, "lcd")
		h.guard.setErrorWriteDeadline(w)
		writeLCDError(w, why.Status(), string(why))
		flushResponse(w)
		return
	}

	h.guard.lcdChecked.Add(1)

	pp, ps := h.guard.resolvePool(r.Host)
	if pp == nil || ps == nil {
		reqBody.releaseAll()
		h.guard.setErrorWriteDeadline(w)
		http.Error(w, "no backend pool for host", http.StatusBadGateway)
		flushResponse(w)
		return
	}

	if !isGenuineCORSPreflight(r, reqBody.bytes()) {
		rawPath := r.URL.Path
		if r.URL.RawPath != "" {
			rawPath = r.URL.RawPath
		}
		if isSimulatePath(r.URL.Path) || (r.URL.RawPath != "" && isSimulatePath(r.URL.RawPath)) {
			ps.simulateGate.ServeSimulateWithRelease(w, r, reqBody)
			return
		}
		if isComputePath(r.URL.Path) || (r.URL.RawPath != "" && isComputePath(r.URL.RawPath)) {
			contract, invalid := extractContractAddress(rawPath, r.Header.Get("Content-Type"), reqBody.bytes())
			if invalid {
				reqBody.releaseAll()
				h.guard.lcdBlocked.Add(1)
				h.guard.countBlock(reasonParse, "lcd")
				h.guard.setErrorWriteDeadline(w)
				writeLCDError(w, http.StatusBadRequest, string(reasonParse))
				flushResponse(w)
				return
			}
			ps.computeGate.ServeComputeWithRelease(w, r, reqBody, contract)
			return
		}

		isABCI, isCompute, isSimulate, invalidABCI, contracts := inspectLCDABCI(rawPath, r.URL.RawQuery, r.Header.Get("Content-Type"), reqBody.bytes())
		if invalidABCI {
			reqBody.releaseAll()
			h.guard.lcdBlocked.Add(1)
			h.guard.countBlock(reasonParse, "lcd")
			h.guard.setErrorWriteDeadline(w)
			writeLCDError(w, http.StatusBadRequest, string(reasonParse))
			flushResponse(w)
			return
		}
		if isSimulate {
			ps.simulateGate.ServeSimulateWithRelease(w, r, reqBody)
			return
		}
		if isCompute {
			ps.computeGate.ServeComputeManyWithRelease(w, r, reqBody, contracts)
			return
		}

		gatedList := isGatedLCDListOrSearch(r.Method, rawPath, r.Header.Get("Content-Type"))
		if !isABCI {
			if ct, ok := classifyCacheable("lcd", pp.name, pp.cacheGen, r, reqBody.bytes(), ps.getLatestHeight(pp.cacheGen), h.guard.config().cache); ok {
				if h.guard.serveCached(w, r, pp, ps, "lcd", ct, gatedList) {
					reqBody.releaseAll()
					return
				}
			}
		}

		if isABCI || gatedList {
			h.guard.serveGatedABCI(w, r, reqBody, ps.lcdABCIGate, "lcd", 0, nil, nil)
			return
		}
	}

	backend := h.guard.pickLCDBackend(pp)
	if backend == nil {
		reqBody.releaseAll()
		h.guard.setErrorWriteDeadline(w)
		http.Error(w, "no healthy LCD backend", http.StatusBadGateway)
		flushResponse(w)
		return
	}

	h.guard.proxyToBackendWithRelease(w, r, reqBody, []*url.URL{backend}, "lcd")
}

// ---- shared proxy logic ---------------------------------------------------

var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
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

type cacheFetchStatusError struct {
	status int
	msg    string
	retry  bool
}

func (e *cacheFetchStatusError) Error() string { return e.msg }

func (g *Guard) fetchForCache(ctx context.Context, r *http.Request, pp *parsedPool, ps *poolState, kind string, ct cacheTarget, gatedLCD bool) (*cachedResponse, bool, error) {
	cfg := g.config()
	timeout := cfg.backendTimeout
	if gatedLCD && ps != nil && ps.lcdABCIGate != nil {
		timeout = ps.lcdABCIGate.backendTimeout()
	}
	if timeout <= 0 {
		timeout = defaultBackendTimeoutMS * time.Millisecond
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var client *http.Client
	var tracker *inFlightTracker
	if kind == "rpc" {
		client = g.rpcClient
		tracker = g.rpcInFlight
	} else {
		client = g.lcdClient
		tracker = g.lcdInFlight
	}

	replyLimit := cfg.maxInflightReplyBytes
	if replyLimit <= 0 {
		replyLimit = defaultMaxInflightReplyBytes
	}
	replyIPLimit := perIPReplyLimit(replyLimit)
	leaderIP := g.clientIP(r)
	if g.replyBudget.exhausted(leaderIP, replyLimit, replyIPLimit) {
		if !gatedLCD {
			return nil, false, errCacheBypass
		}
		return nil, false, &cacheFetchStatusError{
			status: http.StatusServiceUnavailable,
			msg:    "reply memory budget exhausted, retry",
			retry:  true,
		}
	}

	doAttempt := func(reqCtx context.Context, backend *url.URL) (*cachedResponse, bool, error) {
		target := *backend
		target.Path = joinPath(backend.Path, ct.canonPath)
		target.RawQuery = ct.canonQuery
		outReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target.String(), nil)
		if err != nil {
			return nil, false, err
		}
		// Build the shared upstream request strictly from a minimal header
		// allowlist and target Host so client headers can never vary or
		// poison cached or coalesced replies.
		outReq.Header.Set("Accept", "application/json")
		if ct.origin != "" {
			outReq.Header.Set("Origin", ct.origin)
		}
		outReq.Host = backend.Host

		cnt := tracker.inc(backend.String())
		defer cnt.Add(-1)
		resp, err := client.Do(outReq)
		if err != nil {
			return nil, false, err
		}
		defer resp.Body.Close()

		var (
			body      []byte
			heldReply int64
			chunk     [bodyReadChunkBytes]byte
		)
		defer func() {
			if heldReply > 0 {
				g.replyBudget.release(leaderIP, heldReply)
				heldReply = 0
			}
		}()

		fetchCap := maxCacheFetchBytes
		if gatedLCD {
			fetchCap = maxABCIResponseBytes
		}
		if r.Method != http.MethodHead && resp.ContentLength > int64(fetchCap) {
			if gatedLCD {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, false, &cacheFetchStatusError{status: http.StatusBadGateway, msg: "response too large"}
			}
			return nil, false, errCacheBypass
		}
		lr := io.LimitReader(resp.Body, int64(fetchCap)+1)
		for {
			n, rerr := lr.Read(chunk[:])
			if n > 0 {
				if !g.replyBudget.tryAcquire(leaderIP, int64(n), replyLimit, replyIPLimit) {
					body = nil
					if heldReply > 0 {
						g.replyBudget.release(leaderIP, heldReply)
						heldReply = 0
					}
					if !gatedLCD {
						return nil, false, errCacheBypass
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					return nil, false, &cacheFetchStatusError{
						status: http.StatusServiceUnavailable,
						msg:    "reply memory budget exhausted, retry",
						retry:  true,
					}
				}
				heldReply += int64(n)
				body = append(body, chunk[:n]...)
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return nil, false, rerr
			}
		}
		if len(body) > fetchCap {
			if gatedLCD {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, false, &cacheFetchStatusError{status: http.StatusBadGateway, msg: "response too large"}
			}
			// Non-gated routes stream arbitrarily large replies; close and
			// fall back to normal streaming proxy instead of failing with 502.
			return nil, false, errCacheBypass
		}
		respHdr := make(http.Header, len(resp.Header))
		for k, vs := range resp.Header {
			respHdr[k] = append([]string(nil), vs...)
		}
		stripHopByHop(respHdr)
		if resp.StatusCode == http.StatusOK {
			if h := extractLatestHeight(kind, ct.cleanPath, body); h > 0 {
				ps.updateLatestHeight(pp.cacheGen, h)
			}
		}
		cacheable := isCacheableResponse(kind, ct.cleanPath, resp.StatusCode, respHdr, body, cfg.cache.maxEntryBytes)
		return &cachedResponse{
			statusCode: resp.StatusCode,
			header:     respHdr,
			body:       body,
		}, cacheable, nil
	}

	if gatedLCD && ps != nil && ps.lcdABCIGate != nil {
		// Queue wait remains cancellable via fetchCtx, but once a backend slot
		// is held we detach upstream execution (matching serveGatedABCI) and
		// defer slot release so client disconnect or panic cannot leak/free a
		// busy backend slot early.
		var exclude map[string]bool
		hadDialFail := false
		for attempt := 0; attempt < maxDialFailoverTries; attempt++ {
			b, status := ps.lcdABCIGate.acquireExcluding(fetchCtx, leaderIP, 0, exclude)
			switch status {
			case 0:
			case http.StatusTooManyRequests:
				return nil, false, &cacheFetchStatusError{status: http.StatusTooManyRequests, msg: "abci_query queue full, retry", retry: true}
			case http.StatusServiceUnavailable:
				if hadDialFail {
					return nil, false, &cacheFetchStatusError{status: http.StatusBadGateway, msg: "backend error"}
				}
				return nil, false, &cacheFetchStatusError{status: http.StatusServiceUnavailable, msg: "no healthy backend", retry: true}
			default:
				return nil, false, context.Canceled
			}
			cr, cacheable, err := func() (*cachedResponse, bool, error) {
				defer ps.lcdABCIGate.release(b, leaderIP)
				execCtx, execCancel := context.WithTimeout(context.WithoutCancel(fetchCtx), timeout)
				defer execCancel()
				return doAttempt(execCtx, b.target)
			}()
			if err != nil {
				if isDialError(err) && attempt < maxDialFailoverTries-1 && fetchCtx.Err() == nil {
					b.errors.Add(1)
					g.markLCDDialFailed(b.key)
					if exclude == nil {
						exclude = map[string]bool{}
					}
					exclude[b.key] = true
					hadDialFail = true
					continue
				}
				b.errors.Add(1)
				return nil, false, err
			}
			b.served.Add(1)
			return cr, cacheable, nil
		}
		return nil, false, &cacheFetchStatusError{status: http.StatusBadGateway, msg: "backend error"}
	}

	var backends []*url.URL
	if kind == "rpc" {
		backends = g.pickRPCBackends(pp, 3)
	} else {
		backends = g.pickLCDBackends(pp, 3)
	}
	if len(backends) == 0 {
		msg := "no healthy LCD backend"
		if kind == "rpc" {
			msg = "no healthy RPC backend"
		}
		return nil, false, &cacheFetchStatusError{status: http.StatusBadGateway, msg: msg}
	}
	var lastErr error
	for _, backend := range backends {
		cr, cacheable, err := doAttempt(fetchCtx, backend)
		if err != nil {
			lastErr = err
			if isDialError(err) && fetchCtx.Err() == nil {
				if kind == "rpc" {
					g.markRPCDialFailed(backend.String())
				} else {
					g.markLCDDialFailed(backend.String())
				}
				continue
			}
			return nil, false, err
		}
		return cr, cacheable, nil
	}
	return nil, false, lastErr
}

// serveCached attempts to satisfy the request from microCache/singleflight.
// Returns true if the response was written; returns false when the caller
// should fall back to normal uncached proxying (e.g. errCacheBypass).
func (g *Guard) serveCached(w http.ResponseWriter, r *http.Request, pp *parsedPool, ps *poolState, kind string, ct cacheTarget, gatedLCD bool) bool {
	clientIP := g.clientIP(r)
	resp, _, err := g.cache.do(r.Context(), clientIP, ct.key, ct.ttl, func(fetchCtx context.Context) (*cachedResponse, bool, error) {
		return g.fetchForCache(fetchCtx, r, pp, ps, kind, ct, gatedLCD)
	})
	if err != nil {
		if errors.Is(err, errCacheBypass) {
			return false
		}
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			w.WriteHeader(499)
			return true
		}
		g.setErrorWriteDeadline(w)
		var se *cacheFetchStatusError
		if errors.As(err, &se) {
			if se.retry {
				w.Header().Set("Retry-After", "1")
				w.Header().Set("Cache-Control", "no-store")
			}
			http.Error(w, se.msg, se.status)
			flushResponse(w)
			return true
		}
		if errors.Is(err, context.DeadlineExceeded) {
			http.Error(w, "backend timeout", http.StatusGatewayTimeout)
			flushResponse(w)
			return true
		}
		g.logf("proxy %s cache fetch: %v", kind, err)
		http.Error(w, "backend error", http.StatusBadGateway)
		flushResponse(w)
		return true
	}

	replyLimit := g.config().maxInflightReplyBytes
	if replyLimit <= 0 {
		replyLimit = defaultMaxInflightReplyBytes
	}
	replyIPLimit := perIPReplyLimit(replyLimit)
	bodyLen := int64(len(resp.body))
	if bodyLen > 0 {
		if !g.replyBudget.tryAcquire(clientIP, bodyLen, replyLimit, replyIPLimit) {
			if !gatedLCD {
				return false
			}
			g.setErrorWriteDeadline(w)
			writeReplyBudget503(w)
			flushResponse(w)
			return true
		}
		defer g.replyBudget.release(clientIP, bodyLen)
	}

	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(g.config().backendTimeout))
	}
	for k, vs := range resp.header {
		w.Header()[k] = append([]string(nil), vs...)
	}
	w.WriteHeader(resp.statusCode)
	_, _ = w.Write(resp.body)
	flushResponse(w)
	return true
}

func (g *Guard) proxyToBackendWithRelease(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, backends []*url.URL, kind string) {
	g.proxyToBackendWithTimeoutAndRelease(w, r, reqBody, backends, kind, g.config().backendTimeout)
}

func (g *Guard) proxyToBackendWithTimeoutAndRelease(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, backends []*url.URL, kind string, timeout time.Duration) (served bool, canceled bool) {
	if hasDotSegment(r.URL) {
		reqBody.releaseAll()
		g.setErrorWriteDeadline(w)
		if kind == "lcd" {
			writeLCDError(w, http.StatusBadRequest, string(reasonParse))
		} else {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(append(JSONRPCError(RPCVerdict{Reason: reasonParse}), '\n'))
		}
		flushResponse(w)
		return false, false
	}

	var client *http.Client
	var tracker *inFlightTracker
	if kind == "rpc" {
		client = g.rpcClient
		tracker = g.rpcInFlight
	} else {
		client = g.lcdClient
		tracker = g.lcdInFlight
	}
	if timeout <= 0 {
		timeout = g.config().backendTimeout
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(timeout))
	}

	var lastErr error
	for _, backend := range backends {
		target := *backend
		target.Path = joinPath(backend.Path, r.URL.Path)
		target.RawQuery = r.URL.RawQuery
		if r.URL.RawPath != "" {
			target.RawPath = joinPath(backend.Path, r.URL.RawPath)
		}

		bodyBytes := reqBody.bytes()
		outReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), bytes.NewReader(bodyBytes))
		if err != nil {
			bodyBytes = nil
			lastErr = err
			break
		}
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Host") {
				continue
			}
			outReq.Header[k] = append([]string(nil), vs...)
		}
		stripHopByHop(outReq.Header)
		outReq.Host = r.Host
		outReq.ContentLength = int64(len(bodyBytes))
		bodyBytes = nil

		cnt := tracker.inc(backend.String())
		resp, err := client.Do(outReq)
		if err != nil {
			cnt.Add(-1)
			lastErr = err
			if isDialError(err) && r.Context().Err() == nil {
				if kind == "rpc" {
					g.markRPCDialFailed(backend.String())
				} else {
					g.markLCDDialFailed(backend.String())
				}
				continue
			}
			break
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
		flushResponse(w)
		resp.Body.Close()
		cnt.Add(-1)
		outReq = nil
		resp.Request = nil
		reqBody.releaseAll()
		return true, false
	}

	reqBody.releaseAll()
	if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
		w.WriteHeader(499)
		return false, true
	}
	g.setErrorWriteDeadline(w)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		http.Error(w, "backend timeout", http.StatusGatewayTimeout)
		flushResponse(w)
		return false, false
	}
	g.logf("proxy %s: all backends failed: %v", kind, lastErr)
	http.Error(w, "backend error", http.StatusBadGateway)
	flushResponse(w)
	return false, false
}

// ---- health endpoint ------------------------------------------------------

type PoolHealth struct {
	RPCBackends int              `json:"rpc_backends"`
	RPCHealthy  int              `json:"rpc_healthy"`
	LCDBackends int              `json:"lcd_backends"`
	LCDHealthy  int              `json:"lcd_healthy"`
	WSOpen      int              `json:"ws_open,omitempty"`
	WSMax       int              `json:"ws_max,omitempty"`
	Compute     ComputeSnapshot  `json:"compute"`
	ABCI        GateSnapshot     `json:"abci"`
	LCDABCI     GateSnapshot     `json:"lcd_abci_gate"`
	Simulate    SimulateSnapshot `json:"simulate"`
}

type BodyBudgetHealth struct {
	InFlightBytes int64  `json:"in_flight_bytes"`
	MaxBytes      int64  `json:"max_bytes"`
	Rejected503   uint64 `json:"rejected_503"`
}

type HealthStatus struct {
	Status              string                `json:"status"`
	HealthFailThreshold int                   `json:"health_fail_threshold"`
	RPC                 RPCHealth             `json:"rpc"`
	LCD                 LCDHealth             `json:"lcd"`
	Compute             ComputeSnapshot       `json:"compute"`
	ABCI                GateSnapshot          `json:"abci"`
	LCDABCI             GateSnapshot          `json:"lcd_abci_gate"`
	Simulate            SimulateSnapshot      `json:"simulate"`
	Cache               CacheSnapshot         `json:"cache"`
	WS                  WSHealth              `json:"ws"`
	BodyBudget          BodyBudgetHealth      `json:"body_budget"`
	ReplyBudget         BodyBudgetHealth      `json:"reply_budget"`
	UARateLimits        UARateLimitSnapshot   `json:"ua_rate_limits"`
	Reasons             map[string]uint64     `json:"reasons"`
	Pools               map[string]PoolHealth `json:"pools,omitempty"`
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

func (g *Guard) countPoolHealthy(p *parsedPool) (rpcHealthy, lcdHealthy int) {
	if p == nil {
		return 0, 0
	}
	g.rpcHealthMu.Lock()
	for _, b := range p.rpcBackends {
		if e, seen := g.rpcHealth[b.url.String()]; !seen || e.healthy {
			rpcHealthy++
		}
	}
	g.rpcHealthMu.Unlock()

	g.lcdHealthMu.Lock()
	for _, b := range p.lcdBackends {
		if e, seen := g.lcdHealth[b.url.String()]; !seen || e.healthy {
			lcdHealthy++
		}
	}
	g.lcdHealthMu.Unlock()
	return rpcHealthy, lcdHealthy
}

func (g *Guard) Snapshot() HealthStatus {
	cfg := g.config()

	totalRPC, totalRPCHealthy := 0, 0
	totalLCD, totalLCDHealthy := 0, 0
	degraded := false

	if cfg.defaultPool != nil {
		rh, lh := g.countPoolHealthy(cfg.defaultPool)
		totalRPC += len(cfg.defaultPool.rpcBackends)
		totalRPCHealthy += rh
		totalLCD += len(cfg.defaultPool.lcdBackends)
		totalLCDHealthy += lh
		if (len(cfg.defaultPool.rpcBackends) > 0 && rh == 0) || (len(cfg.defaultPool.lcdBackends) > 0 && lh == 0) {
			degraded = true
		}
	}

	var poolsHealth map[string]PoolHealth
	if len(cfg.pools) > 0 {
		poolsHealth = make(map[string]PoolHealth, len(cfg.pools))
		names := make([]string, 0, len(cfg.pools))
		for name := range cfg.pools {
			names = append(names, name)
		}
		sort.Strings(names)
		g.poolsMu.RLock()
		for _, name := range names {
			pp := cfg.pools[name]
			ps := g.pools[name]
			rh, lh := g.countPoolHealthy(pp)
			totalRPC += len(pp.rpcBackends)
			totalRPCHealthy += rh
			totalLCD += len(pp.lcdBackends)
			totalLCDHealthy += lh
			if (len(pp.rpcBackends) > 0 && rh == 0) || (len(pp.lcdBackends) > 0 && lh == 0) {
				degraded = true
			}
			var ph PoolHealth
			ph.RPCBackends = len(pp.rpcBackends)
			ph.RPCHealthy = rh
			ph.LCDBackends = len(pp.lcdBackends)
			ph.LCDHealthy = lh
			ph.WSOpen = g.ws.countPool(name)
			ph.WSMax = pp.effectiveWSMax
			if ps != nil {
				ph.Compute = ps.computeGate.snapshot()
				ph.ABCI = ps.abciGate.snapshot()
				ph.LCDABCI = ps.lcdABCIGate.snapshot()
				ph.Simulate = ps.simulateGate.snapshot()
			}
			poolsHealth[name] = ph
		}
		g.poolsMu.RUnlock()
	}

	wsOpen, wsClients := g.ws.count()
	bodyUsed, bodyRej := g.bodyBudget.stats()
	replyUsed, replyRej := g.replyBudget.stats()
	status := "ok"
	if degraded {
		status = "degraded"
	}

	return HealthStatus{
		Status:              status,
		HealthFailThreshold: cfg.healthFailThreshold,
		RPC: RPCHealth{
			Backends: totalRPC,
			Healthy:  totalRPCHealthy,
			Checked:  g.rpcChecked.Load(),
			Blocked:  g.rpcBlocked.Load(),
		},
		LCD: LCDHealth{
			Backends: totalLCD,
			Healthy:  totalLCDHealthy,
			Checked:  g.lcdChecked.Load(),
			Blocked:  g.lcdBlocked.Load(),
		},
		Compute:  g.gate.snapshot(),
		ABCI:     g.abciGate.snapshot(),
		LCDABCI:  g.lcdABCIGate.snapshot(),
		Simulate: g.simulateGate.snapshot(),
		Cache:    g.cache.snapshot(),
		WS: WSHealth{
			Open:    wsOpen,
			Clients: wsClients,
			Opened:  g.wsOpened.Load(),
			Blocked: g.wsBlocked.Load(),
			Refused: g.wsRefused.Load(),
			PerIP:   cfg.wsPerIP,
			Max:     cfg.wsMax,
		},
		BodyBudget: BodyBudgetHealth{
			InFlightBytes: bodyUsed,
			MaxBytes:      cfg.maxInflightBodyBytes,
			Rejected503:   bodyRej,
		},
		ReplyBudget: BodyBudgetHealth{
			InFlightBytes: replyUsed,
			MaxBytes:      cfg.maxInflightReplyBytes,
			Rejected503:   replyRej,
		},
		UARateLimits: g.ua.snapshot(),
		Reasons:      g.snapshotReasons(),
		Pools:        poolsHealth,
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
