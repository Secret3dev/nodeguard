package main

// Bounded concurrency gate for /compute/ queries on the LCD listener.
// Limits each LCD backend to at most per_node_max concurrent queries
// (hard ceiling 6 to keep execution threads free for consensus), queues
// a bounded FIFO burst, and returns 429 Retry-After: 1 on overflow.

import (
	"container/list"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"math/rand/v2"
)

const (
	computePrefix          = "/compute/"
	secretComputePrefix    = "/secret/compute/"
	secretComputeDotPrefix = "/secret.compute."
)

type computeBackend struct {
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

type computeGrant struct {
	b      *computeBackend
	status int
}

type computeWaiter struct {
	ch   chan computeGrant
	elem *list.Element
}

type ctxKeyType struct{}

var ctxKey = ctxKeyType{}

type proxyState struct {
	b      *computeBackend
	failed bool
}

// ComputeGate is the bounded concurrency gate for LCD compute queries.
type ComputeGate struct {
	guard *Guard

	mu     sync.Mutex
	active []*computeBackend
	all    map[string]*computeBackend
	queue  *list.List

	proxy *httputil.ReverseProxy

	rejected429 atomic.Uint64
	rejected503 atomic.Uint64
}

func newComputeGate(g *Guard) *ComputeGate {
	cg := &ComputeGate{
		guard: g,
		all:   map[string]*computeBackend{},
		queue: list.New(),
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

func (cg *ComputeGate) applyBackends(backends []*parsedBackend) {
	cg.mu.Lock()
	seen := map[*computeBackend]bool{}
	next := make([]*computeBackend, 0, len(backends))
	for _, spec := range backends {
		key := spec.url.String()
		b := cg.all[key]
		if b == nil {
			b = &computeBackend{key: key, target: spec.url}
			cg.all[key] = b
		} // else: existing backend retains its healthy status across reload
		b.name = spec.name
		b.healthURL = spec.healthURL
		b.active = true
		seen[b] = true
		next = append(next, b)
	}
	for _, b := range cg.active {
		if seen[b] {
			continue
		}
		b.active = false
		b.healthy = false
		if b.inFlight == 0 {
			delete(cg.all, b.key)
		}
	}
	cg.active = next
	cg.dispatchLocked()
	cg.mu.Unlock()
}

func (cg *ComputeGate) healthyLocked() int {
	n := 0
	for _, b := range cg.active {
		if b.healthy {
			n++
		}
	}
	return n
}

func (cg *ComputeGate) pickLocked(perNodeMax int) *computeBackend {
	var best *computeBackend
	ties := 0
	for _, b := range cg.active {
		if !b.healthy || b.inFlight >= perNodeMax {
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

func (cg *ComputeGate) dispatchLocked() {
	if cg.queue.Len() == 0 {
		return
	}
	cfg := cg.guard.config()
	if cg.healthyLocked() == 0 {
		for e := cg.queue.Front(); e != nil; e = cg.queue.Front() {
			w := cg.queue.Remove(e).(*computeWaiter)
			w.elem = nil
			w.ch <- computeGrant{status: http.StatusServiceUnavailable}
			cg.rejected503.Add(1)
		}
		return
	}
	for cg.queue.Len() > 0 {
		b := cg.pickLocked(cfg.perNodeMax)
		if b == nil {
			return
		}
		w := cg.queue.Remove(cg.queue.Front()).(*computeWaiter)
		w.elem = nil
		b.inFlight++
		w.ch <- computeGrant{b: b}
	}
}

func (cg *ComputeGate) acquire(ctx context.Context) (*computeBackend, int) {
	cfg := cg.guard.config()
	cg.mu.Lock()
	if cg.healthyLocked() == 0 {
		cg.mu.Unlock()
		cg.rejected503.Add(1)
		return nil, http.StatusServiceUnavailable
	}
	if cg.queue.Len() == 0 {
		if b := cg.pickLocked(cfg.perNodeMax); b != nil {
			b.inFlight++
			cg.mu.Unlock()
			return b, 0
		}
	}
	if cg.queue.Len() >= cfg.queueMax {
		cg.mu.Unlock()
		cg.rejected429.Add(1)
		return nil, http.StatusTooManyRequests
	}
	w := &computeWaiter{ch: make(chan computeGrant, 1)}
	w.elem = cg.queue.PushBack(w)
	wait := cfg.queueTimeout
	cg.mu.Unlock()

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
	cg.mu.Lock()
	if w.elem != nil {
		cg.queue.Remove(w.elem)
		w.elem = nil
		cg.mu.Unlock()
		if status == http.StatusTooManyRequests {
			cg.rejected429.Add(1)
		}
		return nil, status
	}
	cg.mu.Unlock()
	gr := <-w.ch
	if gr.b != nil && status == 499 {
		cg.release(gr.b)
		return nil, 499
	}
	return gr.b, gr.status
}

func (cg *ComputeGate) release(b *computeBackend) {
	cg.mu.Lock()
	b.inFlight--
	if b.inFlight < 0 {
		b.inFlight = 0
	}
	if !b.active && b.inFlight == 0 && cg.all[b.key] == b {
		delete(cg.all, b.key)
	}
	cg.dispatchLocked()
	cg.mu.Unlock()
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

// ServeCompute handles a request known to be on a compute path.
func (cg *ComputeGate) ServeCompute(w http.ResponseWriter, r *http.Request) {
	b, status := cg.acquire(r.Context())
	switch status {
	case 0:
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "compute queue full, retry", http.StatusTooManyRequests)
		return
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "no healthy compute backend", http.StatusServiceUnavailable)
		return
	default:
		return
	}
	defer cg.release(b)
	cfg := cg.guard.config()
	ctx, cancel := context.WithTimeout(r.Context(), cfg.backendTimeout)
	defer cancel()
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(cfg.backendTimeout + 5*time.Second))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	st := &proxyState{b: b}
	cg.proxy.ServeHTTP(w, r.WithContext(context.WithValue(ctx, ctxKey, st)))
	if !st.failed {
		b.served.Add(1)
	}
}

// isComputePath returns true for paths under /compute/, /secret/compute/, or
// /secret.compute. (gRPC-Web) that stay under those prefixes once dot segments
// and percent-encoding are resolved.
func isComputePath(p string) bool {
	candidates := []string{p}
	if decoded, err := url.PathUnescape(p); err == nil && decoded != p {
		candidates = append(candidates, decoded)
	}
	for _, c := range candidates {
		if !isComputeClean(c) {
			return false
		}
	}
	return isComputeClean(p)
}

func isComputeClean(p string) bool {
	clean := strings.ToLower(path.Clean("/" + p))
	return clean == "/compute" || strings.HasPrefix(clean, computePrefix) ||
		clean == "/secret/compute" || strings.HasPrefix(clean, secretComputePrefix) ||
		strings.HasPrefix(clean, secretComputeDotPrefix)
}

// applyHealth applies externally-probed health results to compute backends.
func (cg *ComputeGate) applyHealth(results map[string]bool) {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	for _, b := range cg.active {
		if ok, found := results[b.key]; found {
			b.healthy = ok
		}
	}
	cg.dispatchLocked()
}

// ComputeSnapshot is the status of the compute gate.
type ComputeSnapshot struct {
	PerNodeMax      int                    `json:"per_node_max"`
	QueueMax        int                    `json:"queue_max"`
	Queued          int                    `json:"queued"`
	HealthyBackends int                    `json:"healthy_backends"`
	Rejected429     uint64                 `json:"rejected_429"`
	Rejected503     uint64                 `json:"rejected_503"`
	Backends        []ComputeBackendStatus `json:"backends"`
}

// ComputeBackendStatus is one LCD backend in the status output.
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

func (cg *ComputeGate) snapshot() ComputeSnapshot {
	cfg := cg.guard.config()
	cg.mu.Lock()
	defer cg.mu.Unlock()
	s := ComputeSnapshot{
		PerNodeMax:      cfg.perNodeMax,
		QueueMax:        cfg.queueMax,
		Queued:          cg.queue.Len(),
		HealthyBackends: cg.healthyLocked(),
		Rejected429:     cg.rejected429.Load(),
		Rejected503:     cg.rejected503.Load(),
		Backends:        []ComputeBackendStatus{},
	}
	add := func(b *computeBackend) {
		s.Backends = append(s.Backends, ComputeBackendStatus{
			Name: b.name, URL: b.key, Healthy: b.healthy, Active: b.active,
			InFlight: b.inFlight, TotalServed: b.served.Load(),
			Errors: b.errors.Load(), Canceled: b.canceled.Load(),
		})
	}
	for _, b := range cg.active {
		add(b)
	}
	var draining []*computeBackend
	for _, b := range cg.all {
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
