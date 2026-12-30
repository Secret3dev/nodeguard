package main

// Local Traefik forwardAuth rate limiter. Shared token bucket per (group,
// client IP) served over HTTP/1.1 keep-alive with zero per-request stat()
// syscalls (limits reloaded via background ticker / SIGHUP and swapped
// atomically) and sharded buckets (zero global lock on the hot path).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	defaultListenAddr     = "127.0.0.1:9199"
	defaultLimitsPath     = "/etc/nodeguard/rl-limits.json"
	defaultMaxEntries     = 100_000
	defaultEntryTTL       = 300 * time.Second
	defaultSweepInterval  = 30 * time.Second
	defaultReloadInterval = 1 * time.Second
	defaultShards         = 64
	maxLimitsFileBytes    = 4 << 20
	rateLimitedBody       = "rate limited\n"
)

type limitSpec struct {
	Average float64
	Burst   float64
	Period  float64       // seconds
	Rate    float64       // Average / Period
	MinTTL  time.Duration // ceil(Burst / Rate) so slow-refill buckets do not reset early
}

type limitTable map[string]limitSpec

type fileSig struct {
	modTimeNano int64
	size        int64
	ino         uint64
}

func statSig(fi os.FileInfo) fileSig {
	sig := fileSig{
		modTimeNano: fi.ModTime().UnixNano(),
		size:        fi.Size(),
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		sig.ino = st.Ino
	}
	return sig
}

func parsePeriod(raw any) (float64, error) {
	var secs float64
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return 0, fmt.Errorf("invalid period: %q", v.String())
		}
		secs = f
	case float64:
		secs = v
	case string:
		text := strings.ToLower(strings.TrimSpace(v))
		if text == "" {
			return 0, errors.New("empty period")
		}
		var err error
		switch {
		case strings.HasSuffix(text, "ms"):
			secs, err = strconv.ParseFloat(strings.TrimSuffix(text, "ms"), 64)
			secs /= 1000.0
		case strings.HasSuffix(text, "s"):
			secs, err = strconv.ParseFloat(strings.TrimSuffix(text, "s"), 64)
		case strings.HasSuffix(text, "m"):
			secs, err = strconv.ParseFloat(strings.TrimSuffix(text, "m"), 64)
			secs *= 60.0
		default:
			secs, err = strconv.ParseFloat(text, 64)
		}
		if err != nil {
			return 0, fmt.Errorf("invalid period %q: %w", v, err)
		}
	default:
		return 0, fmt.Errorf("invalid period type: %T", raw)
	}
	if math.IsNaN(secs) || math.IsInf(secs, 0) || secs <= 0 {
		return 0, fmt.Errorf("period must be > 0: %v", raw)
	}
	return secs, nil
}

func parseFiniteNumber(raw any, name, group string) (float64, error) {
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("group %q: %s must be a finite number, got %v", group, name, raw)
		}
		return f, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, fmt.Errorf("group %q: %s must be finite", group, name)
		}
		return v, nil
	default:
		return 0, fmt.Errorf("group %q: %s must be a number, got %T", group, name, raw)
	}
}

func validateLimitsBytes(raw []byte) (limitTable, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("limits payload must be valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON limits object")
	}
	obj, ok := top.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("limits payload must be a JSON object")
	}
	validated := make(limitTable, len(obj))
	for group, specAny := range obj {
		specMap, ok := specAny.(map[string]any)
		if !ok || specMap == nil {
			return nil, fmt.Errorf("invalid bucket entry for group %q", group)
		}
		avgRaw, hasAvg := specMap["average"]
		if !hasAvg {
			return nil, fmt.Errorf("group %q: missing average", group)
		}
		avg, err := parseFiniteNumber(avgRaw, "average", group)
		if err != nil {
			return nil, err
		}
		if avg <= 0 {
			return nil, fmt.Errorf("group %q: average must be > 0, got %v", group, avg)
		}
		burst := avg
		if burstRaw, hasBurst := specMap["burst"]; hasBurst {
			burst, err = parseFiniteNumber(burstRaw, "burst", group)
			if err != nil {
				return nil, err
			}
		}
		if burst < 1.0 {
			return nil, fmt.Errorf("group %q: burst must be >= 1, got %v", group, burst)
		}
		period := 1.0
		if periodRaw, hasPeriod := specMap["period"]; hasPeriod {
			period, err = parsePeriod(periodRaw)
			if err != nil {
				return nil, fmt.Errorf("group %q: %w", group, err)
			}
		}
		rate := avg / period
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 {
			return nil, fmt.Errorf("group %q: computed rate must be positive and finite", group)
		}
		refillSecs := math.Ceil(burst / rate)
		var minTTL time.Duration
		if !math.IsNaN(refillSecs) && !math.IsInf(refillSecs, 0) && refillSecs > 0 {
			const maxTTLSecs = float64(365 * 24 * 3600)
			if refillSecs > maxTTLSecs {
				refillSecs = maxTTLSecs
			}
			minTTL = time.Duration(refillSecs) * time.Second
		}
		validated[group] = limitSpec{
			Average: avg,
			Burst:   burst,
			Period:  period,
			Rate:    rate,
			MinTTL:  minTTL,
		}
	}
	return validated, nil
}

// normalizeIP normalizes a client IP string, stripping optional port suffixes,
// unwrapping IPv4-mapped IPv6 addresses to IPv4, and collapsing IPv6 hosts to
// their /64 network prefix. Unparseable inputs are capped to 64 bytes.
func normalizeIP(raw string) string {
	text := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(text); err == nil && host != "" {
		text = host
	}
	if strings.HasPrefix(text, "[") {
		if end := strings.IndexByte(text, ']'); end > 1 {
			text = text[1:end]
		}
	}
	if pct := strings.IndexByte(text, '%'); pct >= 0 {
		text = text[:pct]
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		if len(text) > 64 {
			return text[:64]
		}
		return text
	}
	if addr.Is4In6() {
		return addr.Unmap().String()
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr().String()
	}
	return addr.String()
}

type bucketKey struct {
	group string
	ip    string
}

type bucketNode struct {
	key       bucketKey
	tokens    float64
	ts        time.Time
	expiresAt time.Time
	prev      *bucketNode
	next      *bucketNode
	heapIdx   int
}

type bucketShard struct {
	mu         sync.Mutex
	maxEntries int
	entryTTL   time.Duration
	sweepInt   time.Duration
	lastSweep  time.Time
	entries    map[bucketKey]*bucketNode
	head       *bucketNode // MRU
	tail       *bucketNode // LRU
	expHeap    []*bucketNode
}

func newBucketShard(maxEntries int, entryTTL, sweepInt time.Duration, now time.Time) *bucketShard {
	if maxEntries < 1 {
		maxEntries = 1
	}
	return &bucketShard{
		maxEntries: maxEntries,
		entryTTL:   entryTTL,
		sweepInt:   sweepInt,
		lastSweep:  now,
		entries:    make(map[bucketKey]*bucketNode),
	}
}

func (s *bucketShard) heapSwapLocked(i, j int) {
	s.expHeap[i], s.expHeap[j] = s.expHeap[j], s.expHeap[i]
	s.expHeap[i].heapIdx = i
	s.expHeap[j].heapIdx = j
}

func (s *bucketShard) heapSiftUpLocked(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !s.expHeap[i].expiresAt.Before(s.expHeap[p].expiresAt) {
			break
		}
		s.heapSwapLocked(i, p)
		i = p
	}
}

func (s *bucketShard) heapSiftDownLocked(i int) {
	n := len(s.expHeap)
	for {
		l := 2*i + 1
		if l >= n {
			break
		}
		smallest := l
		if r := l + 1; r < n && s.expHeap[r].expiresAt.Before(s.expHeap[l].expiresAt) {
			smallest = r
		}
		if !s.expHeap[smallest].expiresAt.Before(s.expHeap[i].expiresAt) {
			break
		}
		s.heapSwapLocked(i, smallest)
		i = smallest
	}
}

func (s *bucketShard) heapPushLocked(n *bucketNode) {
	n.heapIdx = len(s.expHeap)
	s.expHeap = append(s.expHeap, n)
	s.heapSiftUpLocked(n.heapIdx)
}

func (s *bucketShard) heapFixLocked(n *bucketNode) {
	if n.heapIdx < 0 || n.heapIdx >= len(s.expHeap) {
		return
	}
	s.heapSiftUpLocked(n.heapIdx)
	s.heapSiftDownLocked(n.heapIdx)
}

func (s *bucketShard) heapRemoveLocked(n *bucketNode) {
	idx := n.heapIdx
	if idx < 0 || idx >= len(s.expHeap) {
		return
	}
	last := len(s.expHeap) - 1
	if idx != last {
		s.heapSwapLocked(idx, last)
		s.expHeap[last] = nil
		s.expHeap = s.expHeap[:last]
		s.heapSiftUpLocked(idx)
		s.heapSiftDownLocked(idx)
	} else {
		s.expHeap[last] = nil
		s.expHeap = s.expHeap[:last]
	}
	n.heapIdx = -1
}

func (s *bucketShard) pushFrontLocked(n *bucketNode) {
	n.prev = nil
	n.next = s.head
	if s.head != nil {
		s.head.prev = n
	} else {
		s.tail = n
	}
	s.head = n
}

func (s *bucketShard) moveToFrontLocked(n *bucketNode) {
	if s.head == n {
		return
	}
	s.unlinkLocked(n)
	s.pushFrontLocked(n)
}

func (s *bucketShard) unlinkLocked(n *bucketNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		s.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		s.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (s *bucketShard) removeNodeLocked(n *bucketNode) {
	s.unlinkLocked(n)
	s.heapRemoveLocked(n)
	delete(s.entries, n.key)
}

func (s *bucketShard) popTailLocked() {
	if s.tail == nil {
		return
	}
	s.removeNodeLocked(s.tail)
}

func (s *bucketShard) sweepLocked(now time.Time) {
	for len(s.expHeap) > 0 && !s.expHeap[0].expiresAt.After(now) {
		s.removeNodeLocked(s.expHeap[0])
	}
	s.lastSweep = now
}

func (s *bucketShard) allow(key bucketKey, spec limitSpec, now time.Time) bool {
	effTTL := s.entryTTL
	if spec.MinTTL > effTTL {
		effTTL = spec.MinTTL
	}
	s.mu.Lock()
	if now.Sub(s.lastSweep) >= s.sweepInt {
		s.sweepLocked(now)
	}
	n := s.entries[key]
	var tokens float64
	var ts time.Time
	isNew := false
	if n != nil {
		tokens, ts = n.tokens, n.ts
		if now.Sub(ts) > effTTL {
			tokens, ts = spec.Burst, now
		}
		s.moveToFrontLocked(n)
	} else {
		if len(s.entries) >= s.maxEntries {
			s.sweepLocked(now)
			for len(s.entries) >= s.maxEntries {
				s.popTailLocked()
			}
		}
		tokens, ts = spec.Burst, now
		n = &bucketNode{key: key, heapIdx: -1}
		s.entries[key] = n
		s.pushFrontLocked(n)
		isNew = true
	}
	if elapsed := now.Sub(ts).Seconds(); elapsed > 0 {
		tokens += elapsed * spec.Rate
		if tokens > spec.Burst {
			tokens = spec.Burst
		}
	}
	allowed := tokens >= 1.0
	if allowed {
		n.tokens = tokens - 1.0
	} else {
		n.tokens = tokens
	}
	n.ts = now
	n.expiresAt = now.Add(effTTL)
	if isNew {
		s.heapPushLocked(n)
	} else {
		s.heapFixLocked(n)
	}
	s.mu.Unlock()
	return allowed
}

func (s *bucketShard) extendGroupTTLs(tbl limitTable) {
	s.mu.Lock()
	for _, n := range s.entries {
		spec, ok := tbl[n.key.group]
		if !ok {
			continue
		}
		effTTL := s.entryTTL
		if spec.MinTTL > effTTL {
			effTTL = spec.MinTTL
		}
		wantExp := n.ts.Add(effTTL)
		if wantExp.After(n.expiresAt) {
			n.expiresAt = wantExp
			s.heapFixLocked(n)
		}
	}
	s.mu.Unlock()
}

func (s *bucketShard) len() int {
	s.mu.Lock()
	n := len(s.entries)
	s.mu.Unlock()
	return n
}

func hashShardIndex(group, ip string, mask uint64) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(group); i++ {
		h ^= uint64(group[i])
		h *= prime64
	}
	h ^= 0
	h *= prime64
	for i := 0; i < len(ip); i++ {
		h ^= uint64(ip[i])
		h *= prime64
	}
	return h & mask
}

// Buckets is a sharded, bounded-memory token-bucket rate limiter with
// lock-free atomic limits lookup and background / SIGHUP config reloads.
type Buckets struct {
	limitsPath string
	shards     []*bucketShard
	shardMask  uint64
	limits     atomic.Pointer[limitTable]
	now        func() time.Time
	warnf      func(string, ...any)

	reloadMu      sync.Mutex
	hasLoadedSig  bool
	loadedSig     fileSig
	hasFailedSig  bool
	lastFailedSig fileSig
}

type BucketsOptions struct {
	LimitsPath    string
	RequireFile   bool
	MaxEntries    int
	EntryTTL      time.Duration
	SweepInterval time.Duration
	Shards        int
	Now           func() time.Time
	Warnf         func(string, ...any)
}

func NewBuckets(opts BucketsOptions) (*Buckets, error) {
	if opts.MaxEntries < 1 {
		opts.MaxEntries = defaultMaxEntries
	}
	if opts.EntryTTL <= 0 {
		opts.EntryTTL = defaultEntryTTL
	}
	if opts.SweepInterval <= 0 {
		opts.SweepInterval = defaultSweepInterval
	}
	shards := opts.Shards
	if shards <= 0 {
		shards = defaultShards
	}
	// Round shards up to power of two for fast bitmask indexing.
	p2 := 1
	for p2 < shards {
		p2 <<= 1
	}
	shards = p2
	if opts.MaxEntries < shards {
		// Ensure total capacity across shards never exceeds MaxEntries when tiny.
		shards = 1
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	warnf := opts.Warnf
	if warnf == nil {
		warnf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}

	b := &Buckets{
		limitsPath: opts.LimitsPath,
		shards:     make([]*bucketShard, shards),
		shardMask:  uint64(shards - 1),
		now:        nowFn,
		warnf:      warnf,
	}
	empty := make(limitTable)
	b.limits.Store(&empty)

	baseCap := opts.MaxEntries / shards
	rem := opts.MaxEntries % shards
	now := nowFn()
	for i := 0; i < shards; i++ {
		capI := baseCap
		if i < rem {
			capI++
		}
		b.shards[i] = newBucketShard(capI, opts.EntryTTL, opts.SweepInterval, now)
	}

	if err := b.reloadInternal(true, opts.RequireFile); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Buckets) reloadInternal(initial, requireFile bool) error {
	if b.limitsPath == "" {
		return nil
	}
	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	f, err := os.OpenFile(b.limitsPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if requireFile {
				return err
			}
			if initial {
				b.warnf("rl-auth: warning: limits file %s not found; starting with empty limits", b.limitsPath)
			}
			if cur := b.limits.Load(); cur == nil || len(*cur) == 0 {
				b.hasLoadedSig = false
			}
			b.hasFailedSig = false
			return nil
		}
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		return nil
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		b.warnf("rl-auth: warning: stat failed for %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		return nil
	}

	sig := statSig(fi)
	if b.hasLoadedSig && sig == b.loadedSig {
		return nil
	}
	if !initial && b.hasFailedSig && sig == b.lastFailedSig {
		return nil
	}

	if !fi.Mode().IsRegular() {
		err := fmt.Errorf("limits path is not a regular file (mode %s)", fi.Mode())
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		b.hasFailedSig = true
		b.lastFailedSig = sig
		return nil
	}

	if fi.Size() > maxLimitsFileBytes {
		err := fmt.Errorf("limits file exceeds %d bytes", maxLimitsFileBytes)
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		b.hasFailedSig = true
		b.lastFailedSig = sig
		return nil
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, maxLimitsFileBytes+1))
	if readErr != nil {
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, readErr)
		if initial {
			return readErr
		}
		return nil
	}
	if int64(len(raw)) > maxLimitsFileBytes {
		err := fmt.Errorf("limits file exceeds %d bytes", maxLimitsFileBytes)
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		b.hasFailedSig = true
		b.lastFailedSig = sig
		return nil
	}

	validated, err := validateLimitsBytes(raw)
	if err != nil {
		b.warnf("rl-auth: warning: ignoring invalid limits file %s: %v", b.limitsPath, err)
		if initial {
			return err
		}
		b.hasFailedSig = true
		b.lastFailedSig = sig
		return nil
	}

	prev := b.limits.Load()
	b.limits.Store(&validated)
	b.hasLoadedSig = true
	b.loadedSig = sig
	b.hasFailedSig = false

	// If any group's refill TTL grew on reload, extend live bucket expiries
	// so previously exhausted buckets are not swept early.
	if prev != nil && len(*prev) > 0 {
		needExtend := false
		for group, spec := range validated {
			if oldSpec, ok := (*prev)[group]; ok && spec.MinTTL > oldSpec.MinTTL {
				needExtend = true
				break
			}
		}
		if needExtend {
			for _, sh := range b.shards {
				sh.extendGroupTTLs(validated)
			}
		}
	}
	return nil
}

// Reload re-checks the limits file and atomically swaps valid updates.
func (b *Buckets) Reload() {
	_ = b.reloadInternal(false, false)
}

// Allow checks whether (group, ip) has token capacity. Hot path performs zero
// filesystem syscalls and zero global locking.
func (b *Buckets) Allow(group, ip string) bool {
	tbl := b.limits.Load()
	if tbl == nil {
		return true
	}
	spec, ok := (*tbl)[group]
	if !ok {
		return true
	}
	normIP := normalizeIP(ip)
	idx := hashShardIndex(group, normIP, b.shardMask)
	return b.shards[idx].allow(bucketKey{group: group, ip: normIP}, spec, b.now())
}

func (b *Buckets) Len() int {
	total := 0
	for _, s := range b.shards {
		total += s.len()
	}
	return total
}

func (b *Buckets) LimitsSnapshot() limitTable {
	tbl := b.limits.Load()
	if tbl == nil {
		return nil
	}
	out := make(limitTable, len(*tbl))
	for k, v := range *tbl {
		out[k] = v
	}
	return out
}

func parseForwardedIP(raw string) (string, bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(text); err == nil && host != "" {
		text = host
	}
	if strings.HasPrefix(text, "[") {
		if end := strings.IndexByte(text, ']'); end > 1 {
			text = text[1:end]
		}
	}
	if pct := strings.IndexByte(text, '%'); pct >= 0 {
		text = text[:pct]
	}
	if _, err := netip.ParseAddr(text); err != nil {
		return "", false
	}
	return text, true
}

func extractClientIP(r *http.Request) string {
	xffs := r.Header.Values("X-Forwarded-For")
	if len(xffs) > 0 {
		last := xffs[len(xffs)-1]
		if idx := strings.LastIndexByte(last, ','); idx >= 0 {
			last = last[idx+1:]
		}
		if ip, ok := parseForwardedIP(last); ok {
			return ip
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func extractGroup(rawQuery string) string {
	// Fast zero-alloc scan for common single-param "?group=<name>".
	if rawQuery == "" {
		return "default"
	}
	if strings.HasPrefix(rawQuery, "group=") && !strings.ContainsAny(rawQuery[6:], "&;%+") {
		g := rawQuery[6:]
		if g == "" {
			return "default"
		}
		return g
	}
	for rawQuery != "" {
		var pair string
		if i := strings.IndexByte(rawQuery, '&'); i >= 0 {
			pair, rawQuery = rawQuery[:i], rawQuery[i+1:]
		} else {
			pair, rawQuery = rawQuery, ""
		}
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			k, v := pair[:eq], pair[eq+1:]
			if k == "group" {
				if v == "" {
					continue
				}
				if strings.ContainsAny(v, "%+") {
					return ""
				}
				return v
			}
		}
	}
	return "default"
}

// NewHandler returns the HTTP/1.1 keep-alive Traefik forwardAuth handler.
func NewHandler(buckets *Buckets) http.Handler {
	rateLimitedBytes := []byte(rateLimitedBody)
	rateLimitedLen := strconv.Itoa(len(rateLimitedBytes))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		group := extractGroup(r.URL.RawQuery)
		if group == "" {
			for _, v := range r.URL.Query()["group"] {
				if v != "" {
					group = v
					break
				}
			}
			if group == "" {
				group = "default"
			}
		}
		ip := extractClientIP(r)
		if buckets.Allow(group, ip) {
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", rateLimitedLen)
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method != http.MethodHead {
			_, _ = w.Write(rateLimitedBytes)
		}
	})
}

func checkLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q: must be a loopback IP (127.0.0.0/8 or ::1)", addr)
	}
	return nil
}

func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func main() {
	listenAddr := flag.String("listen", defaultListenAddr, "loopback listen address")
	limitsPath := flag.String("limits", defaultLimitsPath, "limits JSON file path")
	maxEntries := flag.Int("max-entries", defaultMaxEntries, "max tracked (group, IP) buckets")
	entryTTL := flag.Duration("entry-ttl", defaultEntryTTL, "idle bucket entry TTL")
	sweepInterval := flag.Duration("sweep-interval", defaultSweepInterval, "idle bucket sweep interval")
	reloadInterval := flag.Duration("reload-interval", defaultReloadInterval, "background limits file reload interval")
	shards := flag.Int("shards", defaultShards, "number of bucket shards (power of two)")
	check := flag.Bool("check", false, "validate -limits file and exit")
	flag.Parse()

	if err := checkLoopbackListen(*listenAddr); err != nil {
		fmt.Fprintf(os.Stderr, "rl-auth: %v\n", err)
		os.Exit(1)
	}

	buckets, err := NewBuckets(BucketsOptions{
		LimitsPath:    *limitsPath,
		RequireFile:   *check,
		MaxEntries:    *maxEntries,
		EntryTTL:      *entryTTL,
		SweepInterval: *sweepInterval,
		Shards:        *shards,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "rl-auth: %v\n", err)
		os.Exit(1)
	}

	if *check {
		fmt.Printf("ok: listen=%s limits=%s groups=%d max_entries=%d shards=%d\n",
			*listenAddr, *limitsPath, len(buckets.LimitsSnapshot()), *maxEntries, len(buckets.shards))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if *reloadInterval > 0 {
		go func() {
			t := time.NewTicker(*reloadInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					buckets.Reload()
				}
			}
		}()
	}

	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				buckets.Reload()
			}
		}
	}()

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rl-auth: listen %s: %v\n", *listenAddr, err)
		os.Exit(1)
	}

	srv := NewServer(NewHandler(buckets))
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "rl-auth: serve: %v\n", err)
		os.Exit(1)
	}
	<-shutdownDone
}
