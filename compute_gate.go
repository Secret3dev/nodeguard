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
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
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

type gatedBackend struct {
	key    string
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
	ch       chan gateGrant
	elem     *list.Element
	capLimit int
	exclude  map[string]bool
	pinKey   string
}

type gateLimits struct {
	perNodeMax   int
	queueMax     int
	queueTimeout time.Duration
}

// nodeGate is the reusable per-node bounded concurrency + FIFO queue engine.
type nodeGate struct {
	mu     sync.Mutex
	limits gateLimits
	active []*gatedBackend
	all    map[string]*gatedBackend
	queue  *list.List

	rejected429 atomic.Uint64
	rejected503 atomic.Uint64
}

func newNodeGate(lim gateLimits) *nodeGate {
	return &nodeGate{
		limits: lim,
		all:    map[string]*gatedBackend{},
		queue:  list.New(),
	}
}

func (ng *nodeGate) applyConfigAndBackends(lim gateLimits, backends []*parsedBackend, defaultHealthy bool, knownHealth map[string]bool) {
	ng.mu.Lock()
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
			b = &gatedBackend{key: key, target: spec.url, healthy: h}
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
	ng.dispatchLocked()
	ng.mu.Unlock()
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

func (ng *nodeGate) pickLocked(capLimit int, exclude map[string]bool, pinKey string) *gatedBackend {
	effCap := ng.effectiveCapLocked(capLimit)
	var best *gatedBackend
	ties := 0
	for _, b := range ng.active {
		if !b.healthy || b.inFlight >= effCap {
			continue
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
		case best == nil || b.inFlight < best.inFlight:
			best, ties = b, 1
		case b.inFlight == best.inFlight:
			ties++
			if rand.IntN(ties) == 0 {
				best = b
			}
		}
	}
	return best
}

func (ng *nodeGate) dispatchLocked() {
	if ng.queue.Len() == 0 {
		return
	}
	for e := ng.queue.Front(); e != nil; {
		next := e.Next()
		w := e.Value.(*gateWaiter)
		if ng.healthyForLocked(w.exclude, w.pinKey) == 0 {
			ng.queue.Remove(e)
			w.elem = nil
			w.ch <- gateGrant{status: http.StatusServiceUnavailable}
			ng.rejected503.Add(1)
			e = next
			continue
		}
		b := ng.pickLocked(w.capLimit, w.exclude, w.pinKey)
		if b != nil {
			ng.queue.Remove(e)
			w.elem = nil
			b.inFlight++
			w.ch <- gateGrant{b: b}
			e = next
			continue
		}
		// Preserve strict FIFO ordering for unconstrained waiters.
		if w.capLimit == 0 && len(w.exclude) == 0 && w.pinKey == "" {
			return
		}
		e = next
	}
}

func (ng *nodeGate) acquire(ctx context.Context) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, 0, nil, "")
}

func (ng *nodeGate) acquireExcluding(ctx context.Context, capLimit int, exclude map[string]bool) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, capLimit, exclude, "")
}

func (ng *nodeGate) acquireForBackend(ctx context.Context, pinKey string, capLimit int) (*gatedBackend, int) {
	return ng.acquireWithOptions(ctx, capLimit, nil, pinKey)
}

func (ng *nodeGate) hasNormalWaiterLocked() bool {
	for e := ng.queue.Front(); e != nil; e = e.Next() {
		w := e.Value.(*gateWaiter)
		if w.capLimit == 0 && len(w.exclude) == 0 && w.pinKey == "" {
			return true
		}
	}
	return false
}

func (ng *nodeGate) acquireWithOptions(ctx context.Context, capLimit int, exclude map[string]bool, pinKey string) (*gatedBackend, int) {
	ng.mu.Lock()
	if ng.healthyForLocked(exclude, pinKey) == 0 {
		ng.mu.Unlock()
		ng.rejected503.Add(1)
		return nil, http.StatusServiceUnavailable
	}
	if !ng.hasNormalWaiterLocked() || pinKey != "" || len(exclude) > 0 {
		if b := ng.pickLocked(capLimit, exclude, pinKey); b != nil {
			b.inFlight++
			ng.mu.Unlock()
			return b, 0
		}
	}
	if ng.queue.Len() >= ng.limits.queueMax {
		ng.mu.Unlock()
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
		ch:       make(chan gateGrant, 1),
		capLimit: capLimit,
		exclude:  exclCopy,
		pinKey:   pinKey,
	}
	w.elem = ng.queue.PushBack(w)
	wait := ng.limits.queueTimeout
	ng.mu.Unlock()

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
	ng.mu.Lock()
	if w.elem != nil {
		ng.queue.Remove(w.elem)
		w.elem = nil
		ng.mu.Unlock()
		if status == http.StatusTooManyRequests {
			ng.rejected429.Add(1)
		}
		return nil, status
	}
	ng.mu.Unlock()
	gr := <-w.ch
	if gr.b != nil && status == 499 {
		ng.release(gr.b)
		return nil, 499
	}
	return gr.b, gr.status
}

func (ng *nodeGate) release(b *gatedBackend) {
	ng.mu.Lock()
	b.inFlight--
	if b.inFlight < 0 {
		b.inFlight = 0
	}
	if !b.active && b.inFlight == 0 && ng.all[b.key] == b {
		delete(ng.all, b.key)
	}
	ng.dispatchLocked()
	ng.mu.Unlock()
}

func (ng *nodeGate) applyHealth(results map[string]bool) {
	ng.mu.Lock()
	defer ng.mu.Unlock()
	for _, b := range ng.active {
		if ok, found := results[b.key]; found {
			b.healthy = ok
		}
	}
	ng.dispatchLocked()
}

func (ng *nodeGate) markUnhealthy(key string) {
	ng.mu.Lock()
	defer ng.mu.Unlock()
	if b := ng.all[key]; b != nil && b.healthy {
		b.healthy = false
		ng.dispatchLocked()
	}
}

func (ng *nodeGate) empty() bool {
	ng.mu.Lock()
	defer ng.mu.Unlock()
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
	ng.mu.Lock()
	defer ng.mu.Unlock()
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

type ctxKeyType struct{}

var ctxKey = ctxKeyType{}

type proxyState struct {
	b         *gatedBackend
	failed    bool
	canRetry  bool
	retryable bool
}

// ComputeGate is the bounded concurrency + per-contract gate for LCD compute queries.
type ComputeGate struct {
	guard    *Guard
	poolName string

	cfgMu sync.RWMutex
	pc    parsedCompute

	ng        *nodeGate
	contracts *contractLimiter
	proxy     *httputil.ReverseProxy
}

func newComputeGate(g *Guard, poolName string, pc parsedCompute) *ComputeGate {
	cg := &ComputeGate{
		guard:    g,
		poolName: poolName,
		pc:       pc,
		ng: newNodeGate(gateLimits{
			perNodeMax:   pc.perNodeMax,
			queueMax:     pc.queueMax,
			queueTimeout: pc.queueTimeout,
		}),
		contracts: newContractLimiter(defaultMaxTrackedContracts, defaultContractIdleTTL),
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   HardPerNodeCap * 2,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	cg.proxy = &httputil.ReverseProxy{
		Rewrite:       cg.rewrite,
		Transport:     transport,
		FlushInterval: 100 * time.Millisecond,
		ModifyResponse: func(resp *http.Response) error {
			stripHopByHop(resp.Header)
			return nil
		},
		ErrorHandler: cg.proxyError,
		ErrorLog:     log.New(io.Discard, "", 0),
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

func (cg *ComputeGate) rewrite(pr *httputil.ProxyRequest) {
	st := pr.In.Context().Value(ctxKey).(*proxyState)
	pr.SetURL(st.b.target)
	pr.Out.URL.Path = joinPath(st.b.target.Path, pr.In.URL.Path)
	if _, err := url.ParseQuery(pr.In.URL.RawQuery); err == nil {
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	}
	pr.Out.Host = pr.In.Host
	for k, v := range pr.In.Header {
		if strings.HasPrefix(k, "X-Forwarded-") || k == "Forwarded" || k == "X-Real-Ip" {
			pr.Out.Header[k] = append([]string(nil), v...)
		}
	}
	stripHopByHop(pr.Out.Header)
}

func (cg *ComputeGate) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	st := r.Context().Value(ctxKey).(*proxyState)
	st.failed = true
	if isDialError(err) && st.canRetry && r.Context().Err() == nil {
		st.b.errors.Add(1)
		st.retryable = true
		return
	}
	switch {
	case errors.Is(r.Context().Err(), context.DeadlineExceeded):
		st.b.errors.Add(1)
		http.Error(w, "compute backend timeout", http.StatusGatewayTimeout)
	case r.Context().Err() != nil:
		st.b.canceled.Add(1)
		w.WriteHeader(499)
	default:
		st.b.errors.Add(1)
		http.Error(w, "compute backend error", http.StatusBadGateway)
	}
}

func (cg *ComputeGate) serveComputeAttempt(w http.ResponseWriter, r *http.Request, body []byte, b *gatedBackend, timeout time.Duration, canRetry bool) (served, retryable bool) {
	defer cg.ng.release(b)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(timeout + 5*time.Second))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	st := &proxyState{b: b, canRetry: canRetry}
	reqCopy := r.WithContext(context.WithValue(ctx, ctxKey, st))
	reqCopy.Body = io.NopCloser(bytes.NewReader(body))
	reqCopy.ContentLength = int64(len(body))
	cg.proxy.ServeHTTP(w, reqCopy)
	return !st.failed, st.retryable
}

// ServeCompute handles a compute query, enforcing optional per-contract limits
// before acquiring a per-node backend slot, with dial-error failover across
// healthy peers.
func (cg *ComputeGate) ServeCompute(w http.ResponseWriter, r *http.Request, body []byte, contract string) {
	pc := cg.getConfig()
	if contract != "" && (pc.perContractMax > 0 || pc.perContractRPS > 0) {
		releaseContract, ok := cg.contracts.acquire(contract, pc.perContractMax, pc.perContractRPS, pc.perContractBurst)
		if !ok {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "per-contract compute limit exceeded, retry", http.StatusTooManyRequests)
			return
		}
		if releaseContract != nil {
			defer releaseContract()
		}
	}

	var exclude map[string]bool
	hadDialFail := false
	for attempt := 0; attempt < maxDialFailoverTries; attempt++ {
		b, status := cg.ng.acquireExcluding(r.Context(), 0, exclude)
		switch status {
		case 0:
		case http.StatusTooManyRequests:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "compute queue full, retry", http.StatusTooManyRequests)
			return
		case http.StatusServiceUnavailable:
			if hadDialFail {
				http.Error(w, "compute backend error", http.StatusBadGateway)
				return
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "no healthy compute backend", http.StatusServiceUnavailable)
			return
		default:
			return
		}

		served, retryable := cg.serveComputeAttempt(w, r, body, b, pc.backendTimeout, attempt < maxDialFailoverTries-1)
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

// isComputePath returns true for paths that resolve under /compute/,
// /secret/compute/, or /secret.compute. (gRPC-Web) once percent-encoding and
// dot segments are decoded and cleaned.
func isComputePath(p string) bool {
	return isComputeClean(decodePathLenient(p))
}

func isComputeClean(p string) bool {
	clean := strings.ToLower(path.Clean("/" + p))
	return clean == "/compute" || strings.HasPrefix(clean, computePrefix) ||
		clean == "/secret/compute" || strings.HasPrefix(clean, secretComputePrefix) ||
		strings.HasPrefix(clean, secretComputeDotPrefix)
}

// ComputeSnapshot is the status of the compute gate on /_health.
type ComputeSnapshot struct {
	PerNodeMax          int                    `json:"per_node_max"`
	QueueMax            int                    `json:"queue_max"`
	Queued              int                    `json:"queued"`
	HealthyBackends     int                    `json:"healthy_backends"`
	Rejected429         uint64                 `json:"rejected_429"`
	Rejected503         uint64                 `json:"rejected_503"`
	PerContractMax      int                    `json:"per_contract_max,omitempty"`
	PerContractRPS      float64                `json:"per_contract_rps,omitempty"`
	PerContractBurst    int                    `json:"per_contract_burst,omitempty"`
	ContractRejected429 uint64                 `json:"contract_rejected_429,omitempty"`
	TrackedContracts    int                    `json:"tracked_contracts,omitempty"`
	Backends            []ComputeBackendStatus `json:"backends"`
}

func (cg *ComputeGate) snapshot() ComputeSnapshot {
	pc := cg.getConfig()
	gs := cg.ng.snapshot()
	tracked, cRej := cg.contracts.stats()
	return ComputeSnapshot{
		PerNodeMax:          gs.PerNodeMax,
		QueueMax:            gs.QueueMax,
		Queued:              gs.Queued,
		HealthyBackends:     gs.HealthyBackends,
		Rejected429:         gs.Rejected429,
		Rejected503:         gs.Rejected503,
		PerContractMax:      pc.perContractMax,
		PerContractRPS:      pc.perContractRPS,
		PerContractBurst:    pc.perContractBurst,
		ContractRejected429: cRej,
		TrackedContracts:    tracked,
		Backends:            gs.Backends,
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
	return &ABCIGate{
		guard:    g,
		poolName: poolName,
		pa:       pa,
		ng: newNodeGate(gateLimits{
			perNodeMax:   pa.perNodeMax,
			queueMax:     pa.queueMax,
			queueTimeout: pa.queueTimeout,
		}),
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

func (ag *ABCIGate) acquire(ctx context.Context) (*gatedBackend, int) {
	return ag.ng.acquire(ctx)
}

func (ag *ABCIGate) acquireExcluding(ctx context.Context, capLimit int, exclude map[string]bool) (*gatedBackend, int) {
	return ag.ng.acquireExcluding(ctx, capLimit, exclude)
}

func (ag *ABCIGate) acquireForBackend(ctx context.Context, pinKey string, capLimit int) (*gatedBackend, int) {
	return ag.ng.acquireForBackend(ctx, pinKey, capLimit)
}

func (ag *ABCIGate) release(b *gatedBackend) {
	ag.ng.release(b)
}

func (ag *ABCIGate) snapshot() GateSnapshot {
	return ag.ng.snapshot()
}
