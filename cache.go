package main

// Bounded LRU micro-cache with singleflight stampede protection for read-only
// RPC and LCD routes. Never caches non-200 responses, JSON-RPC error payloads,
// POST broadcasts, /simulate, account-specific balances/nonces, or requests
// carrying height-override/metadata/conditional/range/auth headers.

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	cacheEntryOverheadBytes   = 192
	maxConcurrentCacheFlights = 256
	maxPerIPCacheFlights      = 16
	maxCacheOriginLen         = 128
)

var errCacheBypass = errors.New("cache bypass")

type cachedResponse struct {
	statusCode int
	header     http.Header
	body       []byte
}

type cacheEntry struct {
	key       string
	resp      *cachedResponse
	sizeBytes int64
	expiresAt time.Time
	lruElem   *list.Element
}

type cacheFlight struct {
	done      chan struct{}
	cancel    context.CancelFunc
	waiters   int
	leaderIP  string
	resp      *cachedResponse
	cacheable bool
	err       error
}

// CacheSnapshot is the telemetry view of the micro-cache on /_health.
type CacheSnapshot struct {
	Enabled   bool   `json:"enabled"`
	Entries   int    `json:"entries"`
	BytesUsed int64  `json:"bytes_used"`
	MaxBytes  int64  `json:"max_bytes"`
	Hits      uint64 `json:"hits"`
	Misses    uint64 `json:"misses"`
	Coalesced uint64 `json:"coalesced"`
	Stores    uint64 `json:"stores"`
	Evictions uint64 `json:"evictions"`
}

type microCache struct {
	mu            sync.Mutex
	cfg           parsedCache
	entries       map[string]*cacheEntry
	lru           *list.List
	bytesUsed     int64
	inflight      map[string]*cacheFlight
	inflightPerIP map[string]int
	now           func() time.Time

	hits      atomic.Uint64
	misses    atomic.Uint64
	coalesced atomic.Uint64
	stores    atomic.Uint64
	evictions atomic.Uint64
}

func newMicroCache(cfg parsedCache) *microCache {
	return &microCache{
		cfg:           cfg,
		entries:       make(map[string]*cacheEntry),
		lru:           list.New(),
		inflight:      make(map[string]*cacheFlight),
		inflightPerIP: make(map[string]int),
		now:           time.Now,
	}
}

func (mc *microCache) config() parsedCache {
	mc.mu.Lock()
	c := mc.cfg
	mc.mu.Unlock()
	return c
}

func (mc *microCache) apply(cfg parsedCache) {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.cfg = cfg
	if !cfg.enabled {
		mc.clearLocked()
		return
	}
	mc.evictToBudgetLocked(cfg.maxBytes)
}

func (mc *microCache) clearLocked() {
	mc.entries = make(map[string]*cacheEntry)
	mc.lru.Init()
	mc.bytesUsed = 0
}

func (mc *microCache) removeEntryLocked(e *cacheEntry, countEviction bool) {
	if e.lruElem != nil {
		mc.lru.Remove(e.lruElem)
		e.lruElem = nil
	}
	delete(mc.entries, e.key)
	mc.bytesUsed -= e.sizeBytes
	if mc.bytesUsed < 0 {
		mc.bytesUsed = 0
	}
	if countEviction {
		mc.evictions.Add(1)
	}
}

func (mc *microCache) pruneExpiredLocked(now time.Time, budget int) {
	checked := 0
	for elem := mc.lru.Back(); elem != nil && checked < budget; {
		prev := elem.Prev()
		e := elem.Value.(*cacheEntry)
		if !now.Before(e.expiresAt) {
			mc.removeEntryLocked(e, true)
		}
		checked++
		elem = prev
	}
}

func (mc *microCache) evictToBudgetLocked(limit int64) {
	for mc.bytesUsed > limit {
		elem := mc.lru.Back()
		if elem == nil {
			mc.bytesUsed = 0
			return
		}
		e := elem.Value.(*cacheEntry)
		mc.removeEntryLocked(e, true)
	}
}

func entrySizeBytes(key string, resp *cachedResponse) int64 {
	sz := int64(cacheEntryOverheadBytes + len(key) + len(resp.body))
	for k, vs := range resp.header {
		sz += int64(len(k))
		for _, v := range vs {
			sz += int64(len(v))
		}
	}
	return sz
}

func (mc *microCache) getLocked(key string, now time.Time) (*cachedResponse, bool) {
	if !mc.cfg.enabled {
		return nil, false
	}
	e := mc.entries[key]
	if e == nil {
		return nil, false
	}
	if !now.Before(e.expiresAt) {
		mc.removeEntryLocked(e, true)
		return nil, false
	}
	mc.lru.MoveToFront(e.lruElem)
	return e.resp, true
}

func (mc *microCache) putLocked(key string, resp *cachedResponse, ttl time.Duration, now time.Time) {
	if !mc.cfg.enabled || ttl <= 0 || resp == nil {
		return
	}
	sz := entrySizeBytes(key, resp)
	if int64(len(resp.body)) > mc.cfg.maxEntryBytes || sz > mc.cfg.maxBytes {
		return
	}
	mc.pruneExpiredLocked(now, 8)
	if prev := mc.entries[key]; prev != nil {
		mc.removeEntryLocked(prev, false)
	}
	if mc.bytesUsed+sz > mc.cfg.maxBytes {
		mc.evictToBudgetLocked(mc.cfg.maxBytes - sz)
	}
	if mc.bytesUsed+sz > mc.cfg.maxBytes {
		return
	}
	// Shrink slice capacity before caching so retained memory matches len(body).
	if cap(resp.body) > len(resp.body) {
		exact := make([]byte, len(resp.body))
		copy(exact, resp.body)
		resp = &cachedResponse{
			statusCode: resp.statusCode,
			header:     resp.header,
			body:       exact,
		}
	}
	e := &cacheEntry{
		key:       key,
		resp:      resp,
		sizeBytes: sz,
		expiresAt: now.Add(ttl),
	}
	e.lruElem = mc.lru.PushFront(e)
	mc.entries[key] = e
	mc.bytesUsed += sz
	mc.stores.Add(1)
}

func (mc *microCache) decInflightIPLocked(ip string) {
	if ip == "" {
		return
	}
	if cur := mc.inflightPerIP[ip] - 1; cur <= 0 {
		delete(mc.inflightPerIP, ip)
	} else {
		mc.inflightPerIP[ip] = cur
	}
}

func (mc *microCache) leaveFlight(fl *cacheFlight) {
	mc.mu.Lock()
	fl.waiters--
	if fl.waiters <= 0 && fl.cancel != nil {
		fl.cancel()
	}
	mc.mu.Unlock()
}

// do returns a cached response if fresh, coalesces concurrent cache misses via
// singleflight, cancels the upstream fetch as soon as all waiters disconnect,
// caps concurrent detached flights globally and per IP, and avoids sharing
// uncacheable or error responses with coalesced followers (returning
// errCacheBypass so followers fall back to an independent request).
func (mc *microCache) do(ctx context.Context, clientIP, key string, ttl time.Duration, fetch func(fetchCtx context.Context) (*cachedResponse, bool, error)) (resp *cachedResponse, hit bool, err error) {
	mc.mu.Lock()
	now := mc.now()
	if cached, ok := mc.getLocked(key, now); ok {
		mc.mu.Unlock()
		mc.hits.Add(1)
		return cached, true, nil
	}
	if fl, ok := mc.inflight[key]; ok {
		fl.waiters++
		mc.mu.Unlock()
		mc.coalesced.Add(1)
		select {
		case <-fl.done:
			mc.leaveFlight(fl)
			if fl.err != nil || !fl.cacheable || fl.resp == nil {
				return nil, false, errCacheBypass
			}
			return fl.resp, false, nil
		case <-ctx.Done():
			mc.leaveFlight(fl)
			return nil, false, ctx.Err()
		}
	}
	if len(mc.inflight) >= maxConcurrentCacheFlights || (clientIP != "" && mc.inflightPerIP[clientIP] >= maxPerIPCacheFlights) {
		mc.mu.Unlock()
		return nil, false, errCacheBypass
	}

	fetchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	fl := &cacheFlight{
		done:     make(chan struct{}),
		cancel:   cancel,
		waiters:  1,
		leaderIP: clientIP,
	}
	mc.inflight[key] = fl
	if clientIP != "" {
		mc.inflightPerIP[clientIP]++
	}
	mc.mu.Unlock()
	mc.misses.Add(1)

	go func() {
		var (
			fResp      *cachedResponse
			fCacheable bool
			fErr       error
		)
		defer func() {
			if rec := recover(); rec != nil {
				fResp = nil
				fCacheable = false
				fErr = fmt.Errorf("cache fetch panic: %v", rec)
			}
			cancel()
			mc.mu.Lock()
			if fErr == nil && fCacheable && fResp != nil {
				mc.putLocked(key, fResp, ttl, mc.now())
			}
			fl.resp = fResp
			fl.cacheable = fCacheable
			fl.err = fErr
			if mc.inflight[key] == fl {
				delete(mc.inflight, key)
			}
			mc.decInflightIPLocked(fl.leaderIP)
			mc.mu.Unlock()
			close(fl.done)
		}()
		fResp, fCacheable, fErr = fetch(fetchCtx)
	}()

	select {
	case <-fl.done:
		mc.leaveFlight(fl)
		return fl.resp, false, fl.err
	case <-ctx.Done():
		mc.leaveFlight(fl)
		return nil, false, ctx.Err()
	}
}

func (mc *microCache) snapshot() CacheSnapshot {
	mc.mu.Lock()
	snap := CacheSnapshot{
		Enabled:   mc.cfg.enabled,
		Entries:   len(mc.entries),
		BytesUsed: mc.bytesUsed,
		MaxBytes:  mc.cfg.maxBytes,
		Hits:      mc.hits.Load(),
		Misses:    mc.misses.Load(),
		Coalesced: mc.coalesced.Load(),
		Stores:    mc.stores.Load(),
		Evictions: mc.evictions.Load(),
	}
	mc.mu.Unlock()
	return snap
}

// ---- Route classification & response validation ----------------------------

var cacheableListQueryKeys = map[string]bool{
	"status":                 true,
	"pagination.limit":       true,
	"pagination.key":         true,
	"pagination.offset":      true,
	"pagination.reverse":     true,
	"pagination.count_total": true,
}

func isValidTxHashSegment(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if strings.EqualFold(s, "block") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func canonicalCacheQuery(rawQuery string, allowedKeys map[string]bool) (string, bool) {
	if rawQuery == "" {
		return "", true
	}
	if len(rawQuery) > 256 {
		return "", false
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", false
	}
	for k := range vals {
		if !allowedKeys[k] {
			return "", false
		}
	}
	return vals.Encode(), true
}

func parsePositiveHeightParam(raw string) (int64, bool) {
	s := unquoteRPCNumeric(raw)
	if !isStrictDecimalUint(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func hasCacheBypassHeaders(h http.Header) bool {
	for k, vs := range h {
		lk := strings.ToLower(k)
		switch lk {
		case "x-cosmos-block-height",
			"authorization",
			"cookie",
			"range",
			"if-range",
			"if-none-match",
			"if-modified-since",
			"if-match",
			"if-unmodified-since":
			return true
		case "cache-control":
			for _, v := range vs {
				lv := strings.ToLower(v)
				if strings.Contains(lv, "no-cache") || strings.Contains(lv, "no-store") || strings.Contains(lv, "max-age=0") {
					return true
				}
			}
		case "pragma":
			for _, v := range vs {
				if strings.Contains(strings.ToLower(v), "no-cache") {
					return true
				}
			}
		default:
			if strings.HasPrefix(lk, "grpc-metadata-") {
				return true
			}
		}
	}
	return false
}

// cacheTarget describes a cache-eligible request along with its canonical key,
// canonical upstream path/query, optional Origin header, and TTL.
type cacheTarget struct {
	key        string
	cleanPath  string
	canonPath  string
	canonQuery string
	origin     string
	ttl        time.Duration
}

// classifyCacheable returns a cacheTarget if the request is eligible for
// micro-caching. Only canonical GET requests with empty bodies and no
// height-override, Grpc-Metadata-*, auth, cookie, conditional, or range
// headers are eligible. Keys include pool name, pool backend generation, and
// normalized Origin so responses never leak across pools, reloads, or origins.
func classifyCacheable(kind, poolName string, poolGen uint64, r *http.Request, body []byte, latestHeight int64, cfg parsedCache) (cacheTarget, bool) {
	if !cfg.enabled || r.Method != http.MethodGet || len(body) > 0 {
		return cacheTarget{}, false
	}
	if hasCacheBypassHeaders(r.Header) {
		return cacheTarget{}, false
	}

	var origin string
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) > 1 {
			return cacheTarget{}, false
		}
		origin = strings.TrimSpace(origins[0])
		if len(origin) > maxCacheOriginLen || strings.ContainsAny(origin, "\r\n\x00") {
			return cacheTarget{}, false
		}
	}

	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	var cleanPath string
	if kind == "rpc" {
		cleanPath = cleanRPCPath(rawPath)
	} else {
		cleanPath = strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	}
	// Require canonical request path so non-canonical variants (e.g. /STATUS)
	// cannot collide with canonical keys or forward non-canonical paths upstream.
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		return cacheTarget{}, false
	}

	prefix := poolName + "\x00" + strconv.FormatUint(poolGen, 10) + "\x00" + origin + "\x00" + kind + "\x00"

	switch kind {
	case "rpc":
		if r.URL.Path != cleanPath {
			return cacheTarget{}, false
		}
		switch cleanPath {
		case "/status", "/abci_info":
			if r.URL.RawQuery != "" {
				return cacheTarget{}, false
			}
			return cacheTarget{
				key:       prefix + cleanPath,
				cleanPath: cleanPath,
				canonPath: cleanPath,
				origin:    origin,
				ttl:       cfg.shortTTL,
			}, true

		case "/block":
			if r.URL.RawQuery == "" || len(r.URL.RawQuery) > 128 {
				return cacheTarget{}, false
			}
			vals, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || len(vals) != 1 || len(vals["height"]) != 1 {
				return cacheTarget{}, false
			}
			h, valid := parsePositiveHeightParam(vals["height"][0])
			if !valid || latestHeight < 3 || h > latestHeight-2 {
				return cacheTarget{}, false
			}
			cq := "height=" + strconv.FormatInt(h, 10)
			return cacheTarget{
				key:        prefix + "/block?" + cq,
				cleanPath:  cleanPath,
				canonPath:  "/block",
				canonQuery: cq,
				origin:     origin,
				ttl:        cfg.immutableTTL,
			}, true

		case "/tx":
			if r.URL.RawQuery == "" || len(r.URL.RawQuery) > 256 {
				return cacheTarget{}, false
			}
			vals, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || len(vals["hash"]) != 1 {
				return cacheTarget{}, false
			}
			for k := range vals {
				if k != "hash" && k != "prove" {
					return cacheTarget{}, false
				}
			}
			hashVal := strings.TrimSpace(vals["hash"][0])
			if len(hashVal) == 0 || len(hashVal) > 140 || strings.ContainsAny(hashVal, " \t\r\n") {
				return cacheTarget{}, false
			}
			outVals := url.Values{"hash": {hashVal}}
			if ps := vals["prove"]; len(ps) > 0 {
				if len(ps) != 1 {
					return cacheTarget{}, false
				}
				p := strings.ToLower(strings.TrimSpace(ps[0]))
				if p != "true" && p != "false" {
					return cacheTarget{}, false
				}
				outVals.Set("prove", p)
			}
			cq := outVals.Encode()
			return cacheTarget{
				key:        prefix + "/tx?" + cq,
				cleanPath:  cleanPath,
				canonPath:  "/tx",
				canonQuery: cq,
				origin:     origin,
				ttl:        cfg.immutableTTL,
			}, true
		}

	case "lcd":
		switch cleanPath {
		case "/cosmos/base/tendermint/v1beta1/node_info",
			"/cosmos/base/tendermint/v1beta1/syncing",
			"/cosmos/base/tendermint/v1beta1/blocks/latest":
			if r.URL.Path != cleanPath || r.URL.RawQuery != "" {
				return cacheTarget{}, false
			}
			return cacheTarget{
				key:       prefix + cleanPath,
				cleanPath: cleanPath,
				canonPath: cleanPath,
				origin:    origin,
				ttl:       cfg.shortTTL,
			}, true

		case "/cosmos/staking/v1beta1/validators",
			"/cosmos/bank/v1beta1/supply":
			if r.URL.Path != cleanPath {
				return cacheTarget{}, false
			}
			cq, valid := canonicalCacheQuery(r.URL.RawQuery, cacheableListQueryKeys)
			if !valid {
				return cacheTarget{}, false
			}
			k := prefix + cleanPath
			if cq != "" {
				k += "?" + cq
			}
			return cacheTarget{
				key:        k,
				cleanPath:  cleanPath,
				canonPath:  cleanPath,
				canonQuery: cq,
				origin:     origin,
				ttl:        cfg.mediumTTL,
			}, true

		case "/secret/legacyunwrap/params",
			"/secret/legacyunwrap/v1beta1/params",
			"/secret/legacyunwrap/escrows",
			"/secret/legacyunwrap/v1beta1/escrows",
			"/secret/host/params",
			"/secret/program/params",
			"/secret/checkpoint/params":
			if r.URL.Path != cleanPath || r.URL.RawQuery != "" {
				return cacheTarget{}, false
			}
			return cacheTarget{
				key:       prefix + cleanPath,
				cleanPath: cleanPath,
				canonPath: cleanPath,
				origin:    origin,
				ttl:       cfg.mediumTTL,
			}, true
		}

		const lcdTxPrefix = "/cosmos/tx/v1beta1/txs/"
		if strings.HasPrefix(r.URL.Path, lcdTxPrefix) && r.URL.RawQuery == "" {
			hashPart := r.URL.Path[len(lcdTxPrefix):]
			if !strings.Contains(hashPart, "/") && isValidTxHashSegment(hashPart) {
				return cacheTarget{
					key:       prefix + lcdTxPrefix + hashPart,
					cleanPath: cleanPath,
					canonPath: r.URL.Path,
					origin:    origin,
					ttl:       cfg.immutableTTL,
				}, true
			}
		}
	}

	return cacheTarget{}, false
}

func isRawJSONNullOrEmpty(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

func hasUncacheableResponseHeaders(hdr http.Header) bool {
	if strings.TrimSpace(hdr.Get("Content-Encoding")) != "" {
		return true
	}
	if len(hdr.Values("Set-Cookie")) > 0 {
		return true
	}
	for _, cc := range hdr.Values("Cache-Control") {
		lcc := strings.ToLower(cc)
		if strings.Contains(lcc, "private") || strings.Contains(lcc, "no-store") {
			return true
		}
	}
	for _, vary := range hdr.Values("Vary") {
		for _, tok := range strings.Split(vary, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "accept-encoding" || t == "origin" {
				continue
			}
			return true
		}
	}
	return false
}

// isCacheableResponse verifies that an upstream response is HTTP 200,
// uncompressed, safe to share (no Set-Cookie, Cache-Control private/no-store,
// or unhandled Vary), within maxEntryBytes, valid JSON, and free of JSON-RPC
// or REST error payloads.
func isCacheableResponse(kind, cleanPath string, statusCode int, hdr http.Header, body []byte, maxEntryBytes int64) bool {
	if statusCode != http.StatusOK || len(body) == 0 || int64(len(body)) > maxEntryBytes {
		return false
	}
	if hasUncacheableResponseHeaders(hdr) {
		return false
	}
	var env struct {
		Error      json.RawMessage `json:"error"`
		Result     json.RawMessage `json:"result"`
		Code       *int            `json:"code"`
		TxResponse json.RawMessage `json:"tx_response"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return false
	}
	if !isRawJSONNullOrEmpty(env.Error) {
		return false
	}
	if kind == "rpc" {
		if cleanPath == "/tx" || cleanPath == "/block" {
			if isRawJSONNullOrEmpty(env.Result) {
				return false
			}
			if cleanPath == "/tx" {
				var txRes struct {
					Height *string `json:"height"`
				}
				if json.Unmarshal(env.Result, &txRes) == nil && txRes.Height != nil {
					if *txRes.Height == "" || *txRes.Height == "0" {
						return false
					}
				}
			}
		}
		return true
	}

	// LCD response checks.
	if env.Code != nil && *env.Code != 0 {
		return false
	}
	if strings.HasPrefix(cleanPath, "/cosmos/tx/v1beta1/txs/") {
		if isRawJSONNullOrEmpty(env.TxResponse) {
			return false
		}
		var txResp struct {
			Height *string `json:"height"`
		}
		if json.Unmarshal(env.TxResponse, &txResp) == nil && txResp.Height != nil {
			if *txResp.Height == "" || *txResp.Height == "0" {
				return false
			}
		}
	}
	return true
}

// extractLatestHeight extracts the latest committed block height from RPC
// /status or LCD /cosmos/base/tendermint/v1beta1/blocks/latest responses.
func extractLatestHeight(kind, cleanPath string, body []byte) int64 {
	switch {
	case kind == "rpc" && cleanPath == "/status":
		var st struct {
			Result struct {
				SyncInfo struct {
					LatestBlockHeight string `json:"latest_block_height"`
				} `json:"sync_info"`
			} `json:"result"`
		}
		if json.Unmarshal(body, &st) == nil {
			if h, ok := parsePositiveHeightParam(st.Result.SyncInfo.LatestBlockHeight); ok {
				return h
			}
		}
	case kind == "lcd" && cleanPath == "/cosmos/base/tendermint/v1beta1/blocks/latest":
		var blk struct {
			Block struct {
				Header struct {
					Height string `json:"height"`
				} `json:"header"`
			} `json:"block"`
			SDKBlock struct {
				Header struct {
					Height string `json:"height"`
				} `json:"header"`
			} `json:"sdk_block"`
		}
		if json.Unmarshal(body, &blk) == nil {
			if h, ok := parsePositiveHeightParam(blk.Block.Header.Height); ok {
				return h
			}
			if h, ok := parsePositiveHeightParam(blk.SDKBlock.Header.Height); ok {
				return h
			}
		}
	}
	return 0
}
