package main

// Bounded per-node concurrency gates for LCD compute queries (ComputeGate) and
// RPC/LCD abci_query calls (ABCIGate). Both share nodeGate: each backend runs
// at most per_node_max concurrent queries (least-loaded first with random
// tie-breaking), bursts wait in a bounded FIFO queue, and overflow or timeout
// returns 429 Retry-After: 1.

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	computePrefix          = "/compute/"
	secretComputePrefix    = "/secret/compute/"
	secretComputeDotPrefix = "/secret.compute."
	cosmwasmWasmPrefix     = "/cosmwasm/wasm/"
	cosmwasmWasmDotPrefix  = "/cosmwasm.wasm."
	lcdTxSimulatePath      = "/cosmos/tx/v1beta1/simulate"
	grpcWebTxSimulatePath  = "/cosmos.tx.v1beta1.service/simulate"
	abciSimulatePath       = "/app/simulate"
	abciSimulatePrefix     = "/app/simulate/"
	maxDialFailoverTries   = 3
)

func isLocalResourceError(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

func isDialError(err error) bool {
	if err == nil || isLocalResourceError(err) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTDOWN) ||
		errors.Is(err, syscall.ENETDOWN) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		if isLocalResourceError(opErr.Err) {
			return false
		}
		return true
	}
	return false
}

func physicalNodeHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

// computeHostPool coordinates physical-node compute concurrency slots across
// LCD compute queries, RPC abci_query compute queries, and WebSocket
// abci_query compute queries sharing the same physical host (url.Hostname()).
type computeHostPool struct {
	mu       sync.Mutex
	inFlight map[string]int
	nextSeq  uint64
	gates    []*nodeGate
}

func newComputeHostPool() *computeHostPool {
	return &computeHostPool{
		inFlight: map[string]int{},
	}
}

func (hp *computeHostPool) register(ng *nodeGate) {
	if hp == nil || ng == nil {
		return
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	for _, g := range hp.gates {
		if g == ng {
			return
		}
	}
	hp.gates = append(hp.gates, ng)
}

func (hp *computeHostPool) unregister(ng *nodeGate) {
	if hp == nil || ng == nil {
		return
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	for i, g := range hp.gates {
		if g == ng {
			hp.gates = append(hp.gates[:i], hp.gates[i+1:]...)
			return
		}
	}
}

func (hp *computeHostPool) hostLoadLocked(host string) int {
	if hp == nil || host == "" {
		return 0
	}
	return hp.inFlight[host]
}

func (hp *computeHostPool) incLocked(host string) {
	if hp == nil || host == "" {
		return
	}
	hp.inFlight[host]++
}

func (hp *computeHostPool) decLocked(host string) {
	if hp == nil || host == "" {
		return
	}
	hp.inFlight[host]--
	if hp.inFlight[host] <= 0 {
		delete(hp.inFlight, host)
	}
}

func (hp *computeHostPool) nextWaiterSeqLocked() uint64 {
	hp.nextSeq++
	return hp.nextSeq
}

func (hp *computeHostPool) dispatchAllLocked() {
	if hp == nil {
		return
	}
	for {
		var bestGate *nodeGate
		var bestElem *list.Element
		var bestBackend *gatedBackend
		var bestSeq uint64
		progressed := false

		for _, ng := range hp.gates {
			if ng.failUnavailableWaitersLocked() {
				progressed = true
			}
			elem, b, seq := ng.peekDispatchableLocked()
			if elem != nil && (bestGate == nil || seq < bestSeq) {
				bestGate = ng
				bestElem = elem
				bestBackend = b
				bestSeq = seq
			}
		}
		if bestGate != nil {
			bestGate.grantWaiterLocked(bestElem, bestBackend)
			progressed = true
		}
		if !progressed {
			return
		}
	}
}

func (hp *computeHostPool) snapshot() map[string]int {
	if hp == nil {
		return nil
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	if len(hp.inFlight) == 0 {
		return nil
	}
	out := make(map[string]int, len(hp.inFlight))
	for k, v := range hp.inFlight {
		out[k] = v
	}
	return out
}

type gatedBackend struct {
	key    string
	host   string
	target *url.URL

	name      string
	healthURL string
	inFlight  int
	healthy   bool
	active    bool

	served   atomic.Uint64
	errors   atomic.Uint64
	canceled atomic.Uint64
}

type gateGrant struct {
	b      *gatedBackend
	status int
}

type gateWaiter struct {
	ch         chan gateGrant
	elem       *list.Element
	clientIP   string
	capLimit   int
	computeCap int
	exclude    map[string]bool
	pinKey     string
	seq        uint64
}

type gateLimits struct {
	perNodeMax   int
	queueMax     int
	queueTimeout time.Duration
}

// nodeGate is the reusable per-node bounded concurrency + FIFO queue engine.
// When attached to a computeHostPool, compute-targeted acquires share the
// physical-host concurrency cap and global FIFO dispatch across gates.
type nodeGate struct {
	mu       sync.Mutex
	hostPool *computeHostPool
	limits   gateLimits
	active   []*gatedBackend
	all      map[string]*gatedBackend
	queue    *list.List
	perIP    map[string]int
	localSeq uint64

	rejected429 atomic.Uint64
	rejected503 atomic.Uint64
}

func newNodeGate(lim gateLimits, hostPool *computeHostPool) *nodeGate {
	ng := &nodeGate{
		hostPool: hostPool,
		limits:   lim,
		all:      map[string]*gatedBackend{},
		queue:    list.New(),
		perIP:    map[string]int{},
	}
	if hostPool != nil {
		hostPool.register(ng)
	}
	return ng
}

func (ng *nodeGate) lock() {
	if ng.hostPool != nil {
		ng.hostPool.mu.Lock()
		return
	}
	ng.mu.Lock()
}

func (ng *nodeGate) unlock() {
	if ng.hostPool != nil {
		ng.hostPool.mu.Unlock()
		return
	}
	ng.mu.Unlock()
}

func (ng *nodeGate) nextSeqLocked() uint64 {
	if ng.hostPool != nil {
		return ng.hostPool.nextWaiterSeqLocked()
	}
	ng.localSeq++
	return ng.localSeq
}

func (ng *nodeGate) applyConfigAndBackends(lim gateLimits, backends []*parsedBackend, defaultHealthy bool, knownHealth map[string]bool) {
	ng.lock()
	ng.limits = lim
	seen := map[*gatedBackend]bool{}
	next := make([]*gatedBackend, 0, len(backends))
	for _, spec := range backends {
		key := spec.url.String()
		b := ng.all[key]
		if b == nil {
			h := defaultHealthy
			if knownHealth != nil {
				if kh, ok := knownHealth[key]; ok {
					h = kh
				}
			}
			b = &gatedBackend{
				key:     key,
				host:    physicalNodeHost(spec.url),
				target:  spec.url,
				healthy: h,
			}
			ng.all[key] = b
		} // else: existing backend retains its healthy status across reload
		b.name = spec.name
		b.healthURL = spec.healthURL
		b.active = true
		seen[b] = true
		next = append(next, b)
	}
	for _, b := range ng.active {
		if seen[b] {
			continue
		}
		b.active = false
		b.healthy = false
		if b.inFlight == 0 {
			delete(ng.all, b.key)
		}
	}
	ng.active = next
	if ng.hostPool != nil {
		ng.hostPool.dispatchAllLocked()
	} else {
		ng.dispatchLocked()
	}
	ng.unlock()
}

func (ng *nodeGate) effectiveCapLocked(capLimit int) int {
	c := ng.limits.perNodeMax
	if capLimit > 0 && capLimit < c {
		c = capLimit
	}
	return c
}

func (ng *nodeGate) healthyLocked() int {
	n := 0
	for _, b := range ng.active {
		if b.healthy {
			n++
		}
	}
	return n
}

func (ng *nodeGate) healthyForLocked(exclude map[string]bool, pinKey string) int {
	n := 0
	for _, b := range ng.active {
		if !b.healthy {
			continue
		}
		if pinKey != "" {
			if b.key == pinKey {
				return 1
			}
			continue
		}
		if exclude != nil && exclude[b.key] {
			continue
		}
		n++
	}
	return n
}

func (ng *nodeGate) pickLocked(capLimit, computeCap int, exclude map[string]bool, pinKey string) *gatedBackend {
	effCap := ng.effectiveCapLocked(capLimit)
	if computeCap > 0 && ng.hostPool == nil && computeCap < effCap {
		effCap = computeCap
	}
	var best *gatedBackend
	bestLoad := 0
	ties := 0
	for _, b := range ng.active {
		if !b.healthy || b.inFlight >= effCap {
			continue
		}
		load := b.inFlight
		if computeCap > 0 && ng.hostPool != nil {
			hLoad := ng.hostPool.hostLoadLocked(b.host)
			if hLoad >= computeCap {
				continue
			}
			load = hLoad
		}
		if pinKey != "" {
			if b.key == pinKey {
				return b
			}
			continue
		}
		if exclude != nil && exclude[b.key] {
			continue
		}
		switch {
		case best == nil || load < bestLoad || (load == bestLoad && b.inFlight < best.inFlight):
			best, bestLoad, ties = b, load, 1
		case load == bestLoad && b.inFlight == best.inFlight:
			ties++
			if rand.IntN(ties) == 0 {
				best = b
			}
		}
	}
	return best
}

func (ng *nodeGate) perIPCapLocked(capLimit, computeCap int) int {
	healthy := ng.healthyLocked()
	effPerNode := ng.effectiveCapLocked(capLimit)
	if computeCap > 0 && computeCap < effPerNode {
		effPerNode = computeCap
	}
	totalCap := healthy*effPerNode + ng.limits.queueMax
	ipCap := totalCap / 4
	if ipCap < 1 {
		ipCap = 1
	}
	return ipCap
}

func (ng *nodeGate) decPerIPLocked(ip string) {
	if ip == "" {
		return
	}
	if cur := ng.perIP[ip] - 1; cur <= 0 {
		delete(ng.perIP, ip)
	} else {
		ng.perIP[ip] = cur
	}
}

func (ng *nodeGate) failUnavailableWaitersLocked() bool {
	if ng.queue.Len() == 0 {
		return false
	}
	removed := false
	for e := ng.queue.Front(); e != nil; {
		next := e.Next()
		w := e.Value.(*gateWaiter)
		if ng.healthyForLocked(w.exclude, w.pinKey) == 0 {
			ng.queue.Remove(e)
			w.elem = nil
			ng.decPerIPLocked(w.clientIP)
			w.ch <- gateGrant{status: http.StatusServiceUnavailable}
			ng.rejected503.Add(1)
			removed = true
		}
		e = next
	}
	return removed
}

func (ng *nodeGate) peekDispatchableLocked() (*list.Element, *gatedBackend, uint64) {
	if ng.queue.Len() == 0 {
		return nil, nil, 0
	}
	blockedPlain := false
	blockedCompute := false
	for e := ng.queue.Front(); e != nil; e = e.Next() {
		w := e.Value.(*gateWaiter)
		isCompute := w.computeCap > 0
		unconstrained := w.capLimit == 0 && len(w.exclude) == 0 && w.pinKey == ""
		if unconstrained && !isCompute && blockedPlain {
			continue
		}
		if unconstrained && isCompute && blockedCompute {
			continue
		}
		if b := ng.pickLocked(w.capLimit, w.computeCap, w.exclude, w.pinKey); b != nil {
			return e, b, w.seq
		}
		if unconstrained {
			if isCompute {
				blockedCompute = true
			} else {
				blockedPlain = true
			}
			if blockedPlain && blockedCompute {
				return nil, nil, 0
			}
		}
	}
	return nil, nil, 0
}

func (ng *nodeGate) grantWaiterLocked(e *list.Element, b *gatedBackend) {
	w := e.Value.(*gateWaiter)
	ng.queue.Remove(e)
	w.elem = nil
	b.inFlight++
	if w.computeCap > 0 && ng.hostPool != nil {
		ng.hostPool.incLocked(b.host)
	}
	w.ch <- gateGrant{b: b}
}

func (ng *nodeGate) dispatchLocked() {
	for {
		ng.failUnavailableWaitersLocked()
		e, b, _ := ng.peekDispatchableLocked()
		if e == nil {
			return
		}
		ng.grantWaiterLocked(e, b)
	}
}

func (ng *nodeGate) acquire(ctx context.Context, clientIP string) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, clientIP, 0, 0, nil, "")
}

func (ng *nodeGate) acquireExcluding(ctx context.Context, clientIP string, capLimit int, exclude map[string]bool) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, clientIP, capLimit, 0, exclude, "")
}

func (ng *nodeGate) acquireExcludingCompute(ctx context.Context, clientIP string, computeCap int, exclude map[string]bool) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, clientIP, 0, computeCap, exclude, "")
}

func (ng *nodeGate) acquireForBackend(ctx context.Context, clientIP, pinKey string, capLimit int) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, clientIP, capLimit, 0, nil, pinKey)
}

func (ng *nodeGate) acquireForBackendCompute(ctx context.Context, clientIP, pinKey string, computeCap int) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, clientIP, 0, computeCap, nil, pinKey)
}

func (ng *nodeGate) hasBlockingWaiterLocked(isCompute bool) bool {
	for e := ng.queue.Front(); e != nil; e = e.Next() {
		w := e.Value.(*gateWaiter)
		if w.capLimit == 0 && len(w.exclude) == 0 && w.pinKey == "" && (w.computeCap > 0) == isCompute {
			return true
		}
	}
	return false
}

func (ng *nodeGate) acquireWithOptions(ctx context.Context, clientIP string, capLimit, computeCap int, exclude map[string]bool, pinKey string) (*gatedBackend, int) {
	ng.lock()
	if ng.healthyForLocked(exclude, pinKey) == 0 {
		ng.unlock()
		ng.rejected503.Add(1)
		return nil, http.StatusServiceUnavailable
	}
	if clientIP != "" && ng.perIP[clientIP] >= ng.perIPCapLocked(capLimit, computeCap) {
		ng.unlock()
		ng.rejected429.Add(1)
		return nil, http.StatusTooManyRequests
	}
	isCompute := computeCap > 0
	if !ng.hasBlockingWaiterLocked(isCompute) || pinKey != "" || len(exclude) > 0 {
		if b := ng.pickLocked(capLimit, computeCap, exclude, pinKey); b != nil {
			b.inFlight++
			if clientIP != "" {
				ng.perIP[clientIP]++
			}
			if isCompute && ng.hostPool != nil {
				ng.hostPool.incLocked(b.host)
			}
			ng.unlock()
			return b, 0
		}
	}
	if ng.queue.Len() >= ng.limits.queueMax {
		ng.unlock()
		ng.rejected429.Add(1)
		return nil, http.StatusTooManyRequests
	}
	var exclCopy map[string]bool
	if len(exclude) > 0 {
		exclCopy = make(map[string]bool, len(exclude))
		for k := range exclude {
			exclCopy[k] = true
		}
	}
	w := &gateWaiter{
		ch:         make(chan gateGrant, 1),
		clientIP:   clientIP,
		capLimit:   capLimit,
		computeCap: computeCap,
		exclude:    exclCopy,
		pinKey:     pinKey,
		seq:        ng.nextSeqLocked(),
	}
	if clientIP != "" {
		ng.perIP[clientIP]++
	}
	w.elem = ng.queue.PushBack(w)
	wait := ng.limits.queueTimeout
	ng.unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	status := 0
	select {
	case gr := <-w.ch:
		return gr.b, gr.status
	case <-timer.C:
		status = http.StatusTooManyRequests
	case <-ctx.Done():
		status = 499
	}
	ng.lock()
	if w.elem != nil {
		ng.queue.Remove(w.elem)
		w.elem = nil
		ng.decPerIPLocked(clientIP)
		ng.unlock()
		if status == http.StatusTooManyRequests {
			ng.rejected429.Add(1)
		}
		return nil, status
	}
	ng.unlock()
	gr := <-w.ch
	if gr.b != nil && status == 499 {
		ng.releaseWithCompute(gr.b, isCompute, clientIP)
		return nil, 499
	}
	return gr.b, gr.status
}

func (ng *nodeGate) release(b *gatedBackend, clientIP string) {
	ng.releaseWithCompute(b, false, clientIP)
}

func (ng *nodeGate) releaseWithCompute(b *gatedBackend, isCompute bool, clientIP string) {
	ng.lock()
	b.inFlight--
	if b.inFlight < 0 {
		b.inFlight = 0
	}
	ng.decPerIPLocked(clientIP)
	if isCompute && ng.hostPool != nil {
		ng.hostPool.decLocked(b.host)
	}
	if !b.active && b.inFlight == 0 && ng.all[b.key] == b {
		delete(ng.all, b.key)
	}
	if isCompute && ng.hostPool != nil {
		ng.hostPool.dispatchAllLocked()
	} else {
		ng.dispatchLocked()
	}
	ng.unlock()
}

func (ng *nodeGate) applyHealth(results map[string]bool) {
	ng.lock()
	defer ng.unlock()
	for _, b := range ng.active {
		if ok, found := results[b.key]; found {
			b.healthy = ok
		}
	}
	if ng.hostPool != nil {
		ng.hostPool.dispatchAllLocked()
	} else {
		ng.dispatchLocked()
	}
}

func (ng *nodeGate) markUnhealthy(key string) {
	ng.lock()
	defer ng.unlock()
	if b := ng.all[key]; b != nil && b.healthy {
		b.healthy = false
		if ng.hostPool != nil {
			ng.hostPool.dispatchAllLocked()
		} else {
			ng.dispatchLocked()
		}
	}
}

func (ng *nodeGate) empty() bool {
	ng.lock()
	defer ng.unlock()
	return len(ng.all) == 0 && len(ng.active) == 0
}

// ComputeBackendStatus is one backend in gate status output.
type ComputeBackendStatus struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Healthy     bool   `json:"healthy"`
	Active      bool   `json:"active"`
	InFlight    int    `json:"in_flight"`
	TotalServed uint64 `json:"total_served"`
	Errors      uint64 `json:"errors"`
	Canceled    uint64 `json:"canceled"`
}

// GateSnapshot is the status of a per-node concurrency gate (ABCI or compute).
type GateSnapshot struct {
	PerNodeMax      int                    `json:"per_node_max"`
	QueueMax        int                    `json:"queue_max"`
	Queued          int                    `json:"queued"`
	HealthyBackends int                    `json:"healthy_backends"`
	Rejected429     uint64                 `json:"rejected_429"`
	Rejected503     uint64                 `json:"rejected_503"`
	Backends        []ComputeBackendStatus `json:"backends"`
}

func (ng *nodeGate) snapshot() GateSnapshot {
	ng.lock()
	defer ng.unlock()
	s := GateSnapshot{
		PerNodeMax:      ng.limits.perNodeMax,
		QueueMax:        ng.limits.queueMax,
		Queued:          ng.queue.Len(),
		HealthyBackends: ng.healthyLocked(),
		Rejected429:     ng.rejected429.Load(),
		Rejected503:     ng.rejected503.Load(),
		Backends:        []ComputeBackendStatus{},
	}
	add := func(b *gatedBackend) {
		s.Backends = append(s.Backends, ComputeBackendStatus{
			Name: b.name, URL: b.key, Healthy: b.healthy, Active: b.active,
			InFlight: b.inFlight, TotalServed: b.served.Load(),
			Errors: b.errors.Load(), Canceled: b.canceled.Load(),
		})
	}
	for _, b := range ng.active {
		add(b)
	}
	var draining []*gatedBackend
	for _, b := range ng.all {
		if !b.active {
			draining = append(draining, b)
		}
	}
	sort.Slice(draining, func(i, j int) bool { return draining[i].key < draining[j].key })
	for _, b := range draining {
		add(b)
	}
	return s
}

// ---- ComputeGate (LCD compute paths + per-contract limiter) ----------------

// ComputeGate is the bounded concurrency + per-contract gate for LCD compute queries.
type ComputeGate struct {
	guard    *Guard
	poolName string

	cfgMu sync.RWMutex
	pc    parsedCompute

	ng        *nodeGate
	contracts *contractLimiter
	client    *http.Client
}

func newComputeGate(g *Guard, poolName string, pc parsedCompute) *ComputeGate {
	var hostPool *computeHostPool
	if g != nil {
		hostPool = g.computeHosts
	}
	cg := &ComputeGate{
		guard:    g,
		poolName: poolName,
		pc:       pc,
		ng: newNodeGate(gateLimits{
			perNodeMax:   pc.perNodeMax,
			queueMax:     pc.queueMax,
			queueTimeout: pc.queueTimeout,
		}, hostPool),
		contracts: newContractLimiter(defaultMaxTrackedContracts, defaultContractIdleTTL),
	}
	dialFn := (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	if g != nil {
		dialFn = g.dial
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	cg.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cg
}

func (cg *ComputeGate) applyConfigAndBackends(pc parsedCompute, backends []*parsedBackend, knownHealth map[string]bool) {
	cg.cfgMu.Lock()
	cg.pc = pc
	cg.cfgMu.Unlock()
	cg.ng.applyConfigAndBackends(gateLimits{
		perNodeMax:   pc.perNodeMax,
		queueMax:     pc.queueMax,
		queueTimeout: pc.queueTimeout,
	}, backends, false, knownHealth)
}

func (cg *ComputeGate) applyHealth(results map[string]bool) {
	cg.ng.applyHealth(results)
}

func (cg *ComputeGate) markUnhealthy(key string) {
	cg.ng.markUnhealthy(key)
}

func (cg *ComputeGate) getConfig() parsedCompute {
	cg.cfgMu.RLock()
	pc := cg.pc
	cg.cfgMu.RUnlock()
	if cg.poolName == "" {
		if cfg := cg.guard.config(); cfg != nil && cfg.backendTimeout != cfg.compute.backendTimeout {
			pc.backendTimeout = cfg.backendTimeout
		}
	}
	return pc
}

func (cg *ComputeGate) serveComputeAttempt(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, b *gatedBackend, clientIP string, timeout time.Duration, canRetry bool, releaseContract func()) (served, retryable bool) {
	slotReleased := false
	releaseSlot := func() {
		if !slotReleased {
			slotReleased = true
			cg.ng.releaseWithCompute(b, true, clientIP)
		}
	}
	defer releaseSlot()

	if hasDotSegment(r.URL) {
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		cg.guard.setErrorWriteDeadline(w)
		writeLCDError(w, http.StatusBadRequest, string(reasonParse))
		flushResponse(w)
		return false, false
	}

	replyLimit := defaultMaxInflightReplyBytes
	if cg.guard != nil {
		if l := cg.guard.config().maxInflightReplyBytes; l > 0 {
			replyLimit = l
		}
	}
	replyIPLimit := perIPReplyLimit(replyLimit)

	// Decouple upstream execution from client disconnect so dropping a client
	// connection cannot free the compute slot while the backend keeps running.
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
	defer cancel()

	target := *b.target
	target.Path = joinPath(b.target.Path, r.URL.Path)
	if r.URL.RawPath != "" {
		target.RawPath = joinPath(b.target.Path, r.URL.RawPath)
	}
	if _, err := url.ParseQuery(r.URL.RawQuery); err == nil {
		target.RawQuery = r.URL.RawQuery
	}

	bodyBytes := reqBody.bytes()
	outReq, err := http.NewRequestWithContext(bgCtx, r.Method, target.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		bodyBytes = nil
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		b.errors.Add(1)
		cg.guard.setErrorWriteDeadline(w)
		http.Error(w, "compute backend error", http.StatusBadGateway)
		flushResponse(w)
		return false, false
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

	resp, err := cg.client.Do(outReq)
	outReq = nil
	if err != nil {
		cancel()
		releaseSlot()
		if isDialError(err) && canRetry && r.Context().Err() == nil {
			b.errors.Add(1)
			return false, true
		}
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			b.canceled.Add(1)
			w.WriteHeader(499)
			return false, false
		}
		b.errors.Add(1)
		cg.guard.setErrorWriteDeadline(w)
		if errors.Is(bgCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "compute backend timeout", http.StatusGatewayTimeout)
			flushResponse(w)
			return false, false
		}
		http.Error(w, "compute backend error", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}
	resp.Request = nil

	// If the client already hung up while the backend was executing, drain
	// the upstream body until EOF/timeout before releasing the compute slot.
	if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		b.canceled.Add(1)
		w.WriteHeader(499)
		return false, false
	}

	if r.Method != http.MethodHead && resp.ContentLength > maxABCIResponseBytes {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		b.errors.Add(1)
		cg.guard.setErrorWriteDeadline(w)
		http.Error(w, "compute response too large", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	// Buffer up to maxABCIResponseBytes against replyBudget so compute and
	// per-contract slots are released before writing to potentially slow clients.
	var (
		buf          []byte
		heldReply    int64
		readErr      error
		budgetDenied bool
	)
	releaseReply := func() {
		if heldReply > 0 && cg.guard != nil {
			cg.guard.replyBudget.release(clientIP, heldReply)
			heldReply = 0
		}
	}
	defer releaseReply()

	if r.Method != http.MethodHead && resp.ContentLength > 0 && cg.guard != nil {
		if !cg.guard.replyBudget.tryAcquire(clientIP, resp.ContentLength, replyLimit, replyIPLimit) {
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
			n, rerr := lr.Read(chunk[:])
			if n > 0 {
				need := int64(len(buf)+n) - heldReply
				if need > 0 {
					if cg.guard != nil && !cg.guard.replyBudget.tryAcquire(clientIP, need, replyLimit, replyIPLimit) {
						budgetDenied = true
						break
					}
					heldReply += need
				}
				buf = append(buf, chunk[:n]...)
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				readErr = rerr
				break
			}
		}
		if !budgetDenied && readErr == nil && int64(len(buf)) < heldReply && cg.guard != nil {
			excess := heldReply - int64(len(buf))
			cg.guard.replyBudget.release(clientIP, excess)
			heldReply -= excess
		}
	}

	if budgetDenied {
		buf = nil
		releaseReply()
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		cg.guard.setErrorWriteDeadline(w)
		writeReplyBudget503(w)
		flushResponse(w)
		return false, false
	}

	if readErr != nil {
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		releaseReply()
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			b.canceled.Add(1)
			w.WriteHeader(499)
			return false, false
		}
		b.errors.Add(1)
		cg.guard.setErrorWriteDeadline(w)
		if errors.Is(bgCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "compute backend timeout", http.StatusGatewayTimeout)
			flushResponse(w)
			return false, false
		}
		http.Error(w, "compute backend error", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	if len(buf) > maxABCIResponseBytes {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseContract != nil {
			releaseContract()
		}
		reqBody.releaseAll()
		buf = nil
		releaseReply()
		b.errors.Add(1)
		cg.guard.setErrorWriteDeadline(w)
		http.Error(w, "compute response too large", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	resp.Body.Close()
	cancel()
	releaseSlot()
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
	return true, false
}

// ServeComputeWithRelease handles a compute query, enforcing optional per-contract limits
// before acquiring a per-node backend slot, with dial-error failover across
// healthy peers.
func (cg *ComputeGate) ServeComputeWithRelease(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, contract string) {
	if contract == "" {
		cg.ServeComputeManyWithRelease(w, r, reqBody, nil)
		return
	}
	cg.ServeComputeManyWithRelease(w, r, reqBody, []string{contract})
}

// ServeComputeManyWithRelease handles a compute query with one or more contract/bucket keys.
func (cg *ComputeGate) ServeComputeManyWithRelease(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, contracts []string) {
	pc := cg.getConfig()
	clientIP := ""
	if cg.guard != nil {
		clientIP = cg.guard.clientIP(r)
		replyLimit := cg.guard.config().maxInflightReplyBytes
		if replyLimit <= 0 {
			replyLimit = defaultMaxInflightReplyBytes
		}
		replyIPLimit := perIPReplyLimit(replyLimit)
		if cg.guard.replyBudget.exhausted(clientIP, replyLimit, replyIPLimit) {
			reqBody.releaseAll()
			cg.guard.setErrorWriteDeadline(w)
			writeReplyBudget503(w)
			flushResponse(w)
			return
		}
	}

	var releaseContract func()
	if pc.perContractMax > 0 || pc.perContractRPS > 0 {
		if len(contracts) == 0 {
			contracts = []string{syntheticUnknownContractBucket}
		}
		rel, ok := cg.contracts.acquireMany(contracts, pc.perContractMax, pc.perContractRPS, pc.perContractBurst)
		if !ok {
			reqBody.releaseAll()
			cg.guard.setErrorWriteDeadline(w)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "per-contract compute limit exceeded, retry", http.StatusTooManyRequests)
			flushResponse(w)
			return
		}
		if rel != nil {
			releaseContract = rel
			defer rel()
		}
	}

	var exclude map[string]bool
	hadDialFail := false
	for attempt := 0; attempt < maxDialFailoverTries; attempt++ {
		b, status := cg.ng.acquireExcludingCompute(r.Context(), clientIP, pc.perNodeMax, exclude)
		switch status {
		case 0:
		case http.StatusTooManyRequests:
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			cg.guard.setErrorWriteDeadline(w)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "compute queue full, retry", http.StatusTooManyRequests)
			flushResponse(w)
			return
		case http.StatusServiceUnavailable:
			if releaseContract != nil {
				releaseContract()
			}
			reqBody.releaseAll()
			cg.guard.setErrorWriteDeadline(w)
			if hadDialFail {
				http.Error(w, "compute backend error", http.StatusBadGateway)
				flushResponse(w)
				return
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "no healthy compute backend", http.StatusServiceUnavailable)
			flushResponse(w)
			return
		default:
			return
		}

		served, retryable := cg.serveComputeAttempt(w, r, reqBody, b, clientIP, pc.backendTimeout, attempt < maxDialFailoverTries-1, releaseContract)
		if retryable {
			hadDialFail = true
			cg.guard.markLCDDialFailed(b.key)
			if exclude == nil {
				exclude = map[string]bool{}
			}
			exclude[b.key] = true
			continue
		}
		if served {
			b.served.Add(1)
		}
		return
	}
}

// isComputePath returns true for paths that resolve under compute or CosmWasm
// endpoints once percent-encoding and dot segments are decoded and cleaned.
// Transaction simulation paths are matched separately by isSimulatePath.
func isComputePath(p string) bool {
	return isComputeClean(decodePathLenient(p))
}

func isComputeClean(p string) bool {
	clean := strings.ToLower(path.Clean("/" + p))
	return clean == "/compute" || strings.HasPrefix(clean, computePrefix) ||
		clean == "/secret/compute" || strings.HasPrefix(clean, secretComputePrefix) ||
		strings.HasPrefix(clean, secretComputeDotPrefix) ||
		clean == "/cosmwasm/wasm" || strings.HasPrefix(clean, cosmwasmWasmPrefix) ||
		strings.HasPrefix(clean, cosmwasmWasmDotPrefix)
}

// ComputeSnapshot is the status of the compute gate on /_health.
type ComputeSnapshot struct {
	PerNodeMax               int                    `json:"per_node_max"`
	QueueMax                 int                    `json:"queue_max"`
	Queued                   int                    `json:"queued"`
	HealthyBackends          int                    `json:"healthy_backends"`
	Rejected429              uint64                 `json:"rejected_429"`
	Rejected503              uint64                 `json:"rejected_503"`
	PerContractMax           int                    `json:"per_contract_max,omitempty"`
	PerContractRPS           float64                `json:"per_contract_rps,omitempty"`
	PerContractBurst         int                    `json:"per_contract_burst,omitempty"`
	ContractRejected429      uint64                 `json:"contract_rejected_429,omitempty"`
	TrackedContracts         int                    `json:"tracked_contracts,omitempty"`
	ContractLimiterEvictions uint64                 `json:"contract_limiter_evictions,omitempty"`
	Backends                 []ComputeBackendStatus `json:"backends"`
}

func (cg *ComputeGate) snapshot() ComputeSnapshot {
	pc := cg.getConfig()
	gs := cg.ng.snapshot()
	tracked, cRej, cEvict := cg.contracts.stats()
	return ComputeSnapshot{
		PerNodeMax:               gs.PerNodeMax,
		QueueMax:                 gs.QueueMax,
		Queued:                   gs.Queued,
		HealthyBackends:          gs.HealthyBackends,
		Rejected429:              gs.Rejected429,
		Rejected503:              gs.Rejected503,
		PerContractMax:           pc.perContractMax,
		PerContractRPS:           pc.perContractRPS,
		PerContractBurst:         pc.perContractBurst,
		ContractRejected429:      cRej,
		TrackedContracts:         tracked,
		ContractLimiterEvictions: cEvict,
		Backends:                 gs.Backends,
	}
}

// ---- ABCIGate (RPC and LCD abci_query concurrency gate) --------------------

// ABCIGate is the bounded per-node concurrency gate for abci_query calls.
type ABCIGate struct {
	guard    *Guard
	poolName string

	cfgMu sync.RWMutex
	pa    parsedABCI

	ng *nodeGate
}

func newABCIGate(g *Guard, poolName string, pa parsedABCI) *ABCIGate {
	var hostPool *computeHostPool
	if g != nil {
		hostPool = g.computeHosts
	}
	return &ABCIGate{
		guard:    g,
		poolName: poolName,
		pa:       pa,
		ng: newNodeGate(gateLimits{
			perNodeMax:   pa.perNodeMax,
			queueMax:     pa.queueMax,
			queueTimeout: pa.queueTimeout,
		}, hostPool),
	}
}

func (ag *ABCIGate) applyConfigAndBackends(pa parsedABCI, backends []*parsedBackend, defaultHealthy bool, knownHealth map[string]bool) {
	ag.cfgMu.Lock()
	ag.pa = pa
	ag.cfgMu.Unlock()
	ag.ng.applyConfigAndBackends(gateLimits{
		perNodeMax:   pa.perNodeMax,
		queueMax:     pa.queueMax,
		queueTimeout: pa.queueTimeout,
	}, backends, defaultHealthy, knownHealth)
}

func (ag *ABCIGate) applyHealth(results map[string]bool) {
	ag.ng.applyHealth(results)
}

func (ag *ABCIGate) markUnhealthy(key string) {
	ag.ng.markUnhealthy(key)
}

func (ag *ABCIGate) backendTimeout() time.Duration {
	ag.cfgMu.RLock()
	t := ag.pa.backendTimeout
	ag.cfgMu.RUnlock()
	if ag.poolName == "" {
		if cfg := ag.guard.config(); cfg != nil && cfg.backendTimeout != cfg.compute.backendTimeout {
			return cfg.backendTimeout
		}
	}
	return t
}

func (ag *ABCIGate) acquire(ctx context.Context, clientIP string) (*gatedBackend, int) {
	return ag.ng.acquire(ctx, clientIP)
}

func (ag *ABCIGate) acquireExcluding(ctx context.Context, clientIP string, capLimit int, exclude map[string]bool) (*gatedBackend, int) {
	return ag.ng.acquireExcluding(ctx, clientIP, capLimit, exclude)
}

func (ag *ABCIGate) acquireExcludingCompute(ctx context.Context, clientIP string, computeCap int, exclude map[string]bool) (*gatedBackend, int) {
	return ag.ng.acquireExcludingCompute(ctx, clientIP, computeCap, exclude)
}

func (ag *ABCIGate) acquireForBackend(ctx context.Context, clientIP, pinKey string, capLimit int) (*gatedBackend, int) {
	return ag.ng.acquireForBackend(ctx, clientIP, pinKey, capLimit)
}

func (ag *ABCIGate) acquireForBackendCompute(ctx context.Context, clientIP, pinKey string, computeCap int) (*gatedBackend, int) {
	return ag.ng.acquireForBackendCompute(ctx, clientIP, pinKey, computeCap)
}

func (ag *ABCIGate) release(b *gatedBackend, clientIP string) {
	ag.ng.release(b, clientIP)
}

func (ag *ABCIGate) releaseCompute(b *gatedBackend, isCompute bool, clientIP string) {
	ag.ng.releaseWithCompute(b, isCompute, clientIP)
}

func (ag *ABCIGate) snapshot() GateSnapshot {
	return ag.ng.snapshot()
}
