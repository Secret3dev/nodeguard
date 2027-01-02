package main

// Dedicated concurrency and per-IP rate limiter for transaction simulation
// endpoints (/cosmos/tx/v1beta1/simulate, /cosmos.tx.v1beta1.Service/Simulate,
// and /app/simulate across RPC, LCD, and WebSocket). Decoupled from
// ComputeGate's per-contract limits so wallet simulation bursts scale with the
// backend fleet while single-IP floods remain strictly bounded.

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxTrackedSimulateIPs = 16384
	defaultSimulateIPIdleTTL     = 5 * time.Minute
)

// isSimulatePath reports whether an LCD request path targets transaction
// simulation (REST /cosmos/tx/v1beta1/simulate or gRPC-Web
// /cosmos.tx.v1beta1.Service/Simulate) once percent-encoding and dot segments
// are decoded and cleaned.
func isSimulatePath(p string) bool {
	return isSimulateClean(decodePathLenient(p))
}

func isSimulateClean(p string) bool {
	clean := strings.ToLower(path.Clean("/" + p))
	return clean == lcdTxSimulatePath || clean == grpcWebTxSimulatePath
}

// isABCISimulatePath reports whether an abci_query path targets transaction
// simulation (/app/simulate, /app/simulate/..., or
// /cosmos.tx.v1beta1.Service/Simulate).
func isABCISimulatePath(p string) bool {
	if isRawABCISimulatePath(p) {
		return true
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(strings.TrimSpace(p))))
	return clean == abciSimulatePath || strings.HasPrefix(clean, abciSimulatePrefix) ||
		clean == grpcWebTxSimulatePath
}

type simulateIPEntry struct {
	ip         string
	inFlight   int
	hasBucket  bool
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
	refillTTL  time.Duration
	lruElem    *list.Element
}

type simulateLimiter struct {
	mu             sync.Mutex
	maxEntries     int
	idleTTL        time.Duration
	entries        map[string]*simulateIPEntry
	lru            *list.List
	globalInFlight int
	now            func() time.Time

	perIPRejected429  atomic.Uint64
	globalRejected429 atomic.Uint64
	evictions         atomic.Uint64
}

func newSimulateLimiter(maxEntries int, idleTTL time.Duration) *simulateLimiter {
	if maxEntries <= 0 {
		maxEntries = defaultMaxTrackedSimulateIPs
	}
	if idleTTL <= 0 {
		idleTTL = defaultSimulateIPIdleTTL
	}
	return &simulateLimiter{
		maxEntries: maxEntries,
		idleTTL:    idleTTL,
		entries:    make(map[string]*simulateIPEntry),
		lru:        list.New(),
		now:        time.Now,
	}
}

func (sl *simulateLimiter) pruneExpiredLocked(now time.Time, budget int) {
	checked := 0
	for e := sl.lru.Back(); e != nil && checked < budget; {
		prev := e.Prev()
		se := e.Value.(*simulateIPEntry)
		ttl := sl.idleTTL
		if se.refillTTL > ttl {
			ttl = se.refillTTL
		}
		if se.inFlight == 0 && now.Sub(se.lastSeen) > ttl {
			sl.lru.Remove(e)
			delete(sl.entries, se.ip)
			sl.evictions.Add(1)
		}
		checked++
		e = prev
	}
}

func (sl *simulateLimiter) evictOneIdleLocked() bool {
	for e := sl.lru.Back(); e != nil; e = e.Prev() {
		se := e.Value.(*simulateIPEntry)
		if se.inFlight == 0 {
			sl.lru.Remove(e)
			delete(sl.entries, se.ip)
			sl.evictions.Add(1)
			return true
		}
	}
	return false
}

// acquire atomically checks fleet-wide concurrency (globalMax), per-IP
// concurrency (perIPMax), and per-IP token-bucket RPS/burst. When allowed,
// returns a non-nil idempotent release func if any concurrency slot was held.
func (sl *simulateLimiter) acquire(clientIP string, perIPMax int, perIPRPS float64, perIPBurst int, globalMax int) (func(), bool) {
	if globalMax <= 0 && (clientIP == "" || (perIPMax <= 0 && perIPRPS <= 0)) {
		return nil, true
	}

	sl.mu.Lock()
	if globalMax > 0 && sl.globalInFlight >= globalMax {
		sl.mu.Unlock()
		sl.globalRejected429.Add(1)
		return nil, false
	}

	var se *simulateIPEntry
	heldIP := false
	if clientIP != "" && (perIPMax > 0 || perIPRPS > 0) {
		now := sl.now()
		sl.pruneExpiredLocked(now, 4)

		se = sl.entries[clientIP]
		if se == nil {
			if len(sl.entries) >= sl.maxEntries {
				if !sl.evictOneIdleLocked() {
					sl.mu.Unlock()
					sl.perIPRejected429.Add(1)
					return nil, false
				}
			}
			se = &simulateIPEntry{
				ip:       clientIP,
				lastSeen: now,
			}
			se.lruElem = sl.lru.PushFront(se)
			sl.entries[clientIP] = se
		} else {
			sl.lru.MoveToFront(se.lruElem)
			se.lastSeen = now
		}

		if perIPMax > 0 && se.inFlight >= perIPMax {
			sl.mu.Unlock()
			sl.perIPRejected429.Add(1)
			return nil, false
		}

		if perIPRPS > 0 {
			burst := perIPBurst
			if burst < 1 {
				burst = 1
			}
			refillSecs := math.Ceil(float64(burst) / perIPRPS)
			const maxRefillSecs = float64(24 * 3600)
			if refillSecs > maxRefillSecs {
				refillSecs = maxRefillSecs
			}
			se.refillTTL = time.Duration(refillSecs) * time.Second
			if !se.hasBucket {
				se.tokens = float64(burst)
				se.lastRefill = now
				se.hasBucket = true
			} else {
				if elapsed := now.Sub(se.lastRefill).Seconds(); elapsed > 0 {
					se.tokens += elapsed * perIPRPS
				}
				if se.tokens > float64(burst) {
					se.tokens = float64(burst)
				}
				se.lastRefill = now
			}
			if se.tokens < 1.0 {
				sl.mu.Unlock()
				sl.perIPRejected429.Add(1)
				return nil, false
			}
			se.tokens -= 1.0
		} else {
			se.hasBucket = false
			se.refillTTL = 0
		}

		if perIPMax > 0 {
			se.inFlight++
			heldIP = true
		}
	}

	heldGlobal := false
	if globalMax > 0 {
		sl.globalInFlight++
		heldGlobal = true
	}
	sl.mu.Unlock()

	if !heldIP && !heldGlobal {
		return nil, true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			sl.mu.Lock()
			if heldIP && se != nil {
				if se.inFlight > 0 {
					se.inFlight--
				}
				se.lastSeen = sl.now()
			}
			if heldGlobal && sl.globalInFlight > 0 {
				sl.globalInFlight--
			}
			sl.mu.Unlock()
		})
	}, true
}

func (sl *simulateLimiter) stats() (tracked, globalInFlight int, perIPRej, globalRej, evictions uint64) {
	sl.mu.Lock()
	tracked = len(sl.entries)
	globalInFlight = sl.globalInFlight
	sl.mu.Unlock()
	return tracked, globalInFlight, sl.perIPRejected429.Load(), sl.globalRejected429.Load(), sl.evictions.Load()
}

// SimulateGate enforces dedicated per-IP token-bucket, per-IP concurrency,
// optional fleet-wide concurrency, and per-node backend concurrency limits for
// transaction simulation traffic.
type SimulateGate struct {
	guard    *Guard
	poolName string

	cfgMu sync.RWMutex
	ps    parsedSimulate

	ng      *nodeGate
	limiter *simulateLimiter
	client  *http.Client
}

func newSimulateGate(g *Guard, poolName string, ps parsedSimulate) *SimulateGate {
	var hostPool *computeHostPool
	if g != nil {
		hostPool = g.simulateHosts
	}
	sg := &SimulateGate{
		guard:    g,
		poolName: poolName,
		ps:       ps,
		ng: newNodeGate(gateLimits{
			perNodeMax:   ps.perNodeMax,
			queueMax:     ps.queueMax,
			queueTimeout: ps.queueTimeout,
		}, hostPool),
		limiter: newSimulateLimiter(defaultMaxTrackedSimulateIPs, defaultSimulateIPIdleTTL),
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
	sg.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return sg
}

func (sg *SimulateGate) applyConfigAndBackends(ps parsedSimulate, backends []*parsedBackend, knownHealth map[string]bool) {
	sg.cfgMu.Lock()
	sg.ps = ps
	sg.cfgMu.Unlock()
	sg.ng.applyConfigAndBackends(gateLimits{
		perNodeMax:   ps.perNodeMax,
		queueMax:     ps.queueMax,
		queueTimeout: ps.queueTimeout,
	}, backends, false, knownHealth)
}

func (sg *SimulateGate) applyHealth(results map[string]bool) {
	sg.ng.applyHealth(results)
}

func (sg *SimulateGate) markUnhealthy(key string) {
	sg.ng.markUnhealthy(key)
}

func (sg *SimulateGate) getConfig() parsedSimulate {
	sg.cfgMu.RLock()
	ps := sg.ps
	sg.cfgMu.RUnlock()
	return ps
}

func (sg *SimulateGate) acquireLimits(clientIP string) (func(), bool, parsedSimulate) {
	ps := sg.getConfig()
	rel, ok := sg.limiter.acquire(clientIP, ps.perIPMax, ps.perIPRPS, ps.perIPBurst, ps.globalMax)
	return rel, ok, ps
}

func (sg *SimulateGate) serveSimulateAttempt(w http.ResponseWriter, r *http.Request, reqBody *boundedBody, b *gatedBackend, clientIP string, timeout time.Duration, canRetry bool, releaseLimit func()) (served, retryable bool) {
	slotReleased := false
	releaseSlot := func() {
		if !slotReleased {
			slotReleased = true
			sg.ng.releaseWithCompute(b, true, clientIP)
		}
	}
	defer releaseSlot()

	if hasDotSegment(r.URL) {
		releaseSlot()
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		sg.guard.setErrorWriteDeadline(w)
		writeLCDError(w, http.StatusBadRequest, string(reasonParse))
		flushResponse(w)
		return false, false
	}

	replyLimit := defaultMaxInflightReplyBytes
	if sg.guard != nil {
		if l := sg.guard.config().maxInflightReplyBytes; l > 0 {
			replyLimit = l
		}
	}
	replyIPLimit := perIPReplyLimit(replyLimit)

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
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		b.errors.Add(1)
		sg.guard.setErrorWriteDeadline(w)
		http.Error(w, "simulate backend error", http.StatusBadGateway)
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

	resp, err := sg.client.Do(outReq)
	outReq = nil
	if err != nil {
		cancel()
		releaseSlot()
		if isDialError(err) && canRetry && r.Context().Err() == nil {
			b.errors.Add(1)
			return false, true
		}
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			b.canceled.Add(1)
			w.WriteHeader(499)
			return false, false
		}
		b.errors.Add(1)
		sg.guard.setErrorWriteDeadline(w)
		if errors.Is(bgCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "simulate backend timeout", http.StatusGatewayTimeout)
			flushResponse(w)
			return false, false
		}
		http.Error(w, "simulate backend error", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}
	resp.Request = nil

	if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseLimit != nil {
			releaseLimit()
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
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		b.errors.Add(1)
		sg.guard.setErrorWriteDeadline(w)
		http.Error(w, "simulate response too large", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	var (
		buf          []byte
		heldReply    int64
		readErr      error
		budgetDenied bool
	)
	releaseReply := func() {
		if heldReply > 0 && sg.guard != nil {
			sg.guard.replyBudget.release(clientIP, heldReply)
			heldReply = 0
		}
	}
	defer releaseReply()

	if r.Method != http.MethodHead && resp.ContentLength > 0 && sg.guard != nil {
		if !sg.guard.replyBudget.tryAcquire(clientIP, resp.ContentLength, replyLimit, replyIPLimit) {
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
					if sg.guard != nil && !sg.guard.replyBudget.tryAcquire(clientIP, need, replyLimit, replyIPLimit) {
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
		if !budgetDenied && readErr == nil && int64(len(buf)) < heldReply && sg.guard != nil {
			excess := heldReply - int64(len(buf))
			sg.guard.replyBudget.release(clientIP, excess)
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
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		sg.guard.setErrorWriteDeadline(w)
		writeReplyBudget503(w)
		flushResponse(w)
		return false, false
	}

	if readErr != nil {
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		releaseReply()
		if r.Context().Err() != nil && !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			b.canceled.Add(1)
			w.WriteHeader(499)
			return false, false
		}
		b.errors.Add(1)
		sg.guard.setErrorWriteDeadline(w)
		if errors.Is(bgCtx.Err(), context.DeadlineExceeded) {
			http.Error(w, "simulate backend timeout", http.StatusGatewayTimeout)
			flushResponse(w)
			return false, false
		}
		http.Error(w, "simulate backend error", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	if len(buf) > maxABCIResponseBytes {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		releaseSlot()
		if releaseLimit != nil {
			releaseLimit()
		}
		reqBody.releaseAll()
		buf = nil
		releaseReply()
		b.errors.Add(1)
		sg.guard.setErrorWriteDeadline(w)
		http.Error(w, "simulate response too large", http.StatusBadGateway)
		flushResponse(w)
		return false, false
	}

	resp.Body.Close()
	cancel()
	releaseSlot()
	if releaseLimit != nil {
		releaseLimit()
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

// ServeSimulateWithRelease handles LCD transaction simulation requests
// (/cosmos/tx/v1beta1/simulate, /cosmos.tx.v1beta1.Service/Simulate, and LCD
// abci_query /app/simulate) under SimulateGate.
func (sg *SimulateGate) ServeSimulateWithRelease(w http.ResponseWriter, r *http.Request, reqBody *boundedBody) {
	clientIP := ""
	if sg.guard != nil {
		clientIP = sg.guard.clientIP(r)
		replyLimit := sg.guard.config().maxInflightReplyBytes
		if replyLimit <= 0 {
			replyLimit = defaultMaxInflightReplyBytes
		}
		replyIPLimit := perIPReplyLimit(replyLimit)
		if sg.guard.replyBudget.exhausted(clientIP, replyLimit, replyIPLimit) {
			reqBody.releaseAll()
			sg.guard.setErrorWriteDeadline(w)
			writeReplyBudget503(w)
			flushResponse(w)
			return
		}
	}

	releaseLimit, ok, ps := sg.acquireLimits(clientIP)
	if !ok {
		reqBody.releaseAll()
		sg.guard.setErrorWriteDeadline(w)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "simulate rate limit exceeded, retry", http.StatusTooManyRequests)
		flushResponse(w)
		return
	}
	if releaseLimit != nil {
		defer releaseLimit()
	}

	var exclude map[string]bool
	hadDialFail := false
	for attempt := 0; attempt < maxDialFailoverTries; attempt++ {
		b, status := sg.ng.acquireExcludingCompute(r.Context(), clientIP, ps.perNodeMax, exclude)
		switch status {
		case 0:
		case http.StatusTooManyRequests:
			if releaseLimit != nil {
				releaseLimit()
			}
			reqBody.releaseAll()
			sg.guard.setErrorWriteDeadline(w)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "simulate queue full, retry", http.StatusTooManyRequests)
			flushResponse(w)
			return
		case http.StatusServiceUnavailable:
			if releaseLimit != nil {
				releaseLimit()
			}
			reqBody.releaseAll()
			sg.guard.setErrorWriteDeadline(w)
			if hadDialFail {
				http.Error(w, "simulate backend error", http.StatusBadGateway)
				flushResponse(w)
				return
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "no healthy simulate backend", http.StatusServiceUnavailable)
			flushResponse(w)
			return
		default:
			return
		}

		served, retryable := sg.serveSimulateAttempt(w, r, reqBody, b, clientIP, ps.backendTimeout, attempt < maxDialFailoverTries-1, releaseLimit)
		if retryable {
			hadDialFail = true
			sg.guard.markLCDDialFailed(b.key)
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

// SimulateSnapshot is the status of the dedicated simulate gate on /_health.
type SimulateSnapshot struct {
	PerNodeMax        int                    `json:"per_node_max"`
	QueueMax          int                    `json:"queue_max"`
	Queued            int                    `json:"queued"`
	HealthyBackends   int                    `json:"healthy_backends"`
	Rejected429       uint64                 `json:"rejected_429"`
	Rejected503       uint64                 `json:"rejected_503"`
	PerIPRPS          float64                `json:"per_ip_rps,omitempty"`
	PerIPBurst        int                    `json:"per_ip_burst,omitempty"`
	PerIPMax          int                    `json:"per_ip_max,omitempty"`
	GlobalMax         int                    `json:"global_max,omitempty"`
	GlobalInFlight    int                    `json:"global_in_flight,omitempty"`
	PerIPRejected429  uint64                 `json:"per_ip_rejected_429,omitempty"`
	GlobalRejected429 uint64                 `json:"global_rejected_429,omitempty"`
	TrackedIPs        int                    `json:"tracked_ips,omitempty"`
	LimiterEvictions  uint64                 `json:"limiter_evictions,omitempty"`
	Backends          []ComputeBackendStatus `json:"backends"`
}

func (sg *SimulateGate) snapshot() SimulateSnapshot {
	ps := sg.getConfig()
	gs := sg.ng.snapshot()
	tracked, globalIF, perIPRej, globalRej, evictions := sg.limiter.stats()
	return SimulateSnapshot{
		PerNodeMax:        gs.PerNodeMax,
		QueueMax:          gs.QueueMax,
		Queued:            gs.Queued,
		HealthyBackends:   gs.HealthyBackends,
		Rejected429:       gs.Rejected429,
		Rejected503:       gs.Rejected503,
		PerIPRPS:          ps.perIPRPS,
		PerIPBurst:        ps.perIPBurst,
		PerIPMax:          ps.perIPMax,
		GlobalMax:         ps.globalMax,
		GlobalInFlight:    globalIF,
		PerIPRejected429:  perIPRej,
		GlobalRejected429: globalRej,
		TrackedIPs:        tracked,
		LimiterEvictions:  evictions,
		Backends:          gs.Backends,
	}
}

// rpcSimulateGate coordinates RPC/WebSocket /app/simulate concurrency against
// the same physical-host simulateHosts pool as LCD SimulateGate.
func newRPCSimulateGate(g *Guard, poolName string, ps parsedSimulate) *ABCIGate {
	var hostPool *computeHostPool
	if g != nil {
		hostPool = g.simulateHosts
	}
	return &ABCIGate{
		guard:    g,
		poolName: poolName,
		pa: parsedABCI{
			perNodeMax:     ps.perNodeMax,
			queueMax:       ps.queueMax,
			queueTimeout:   ps.queueTimeout,
			backendTimeout: ps.backendTimeout,
		},
		ng: newNodeGate(gateLimits{
			perNodeMax:   ps.perNodeMax,
			queueMax:     ps.queueMax,
			queueTimeout: ps.queueTimeout,
		}, hostPool),
	}
}
