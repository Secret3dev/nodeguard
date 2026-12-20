package main

// Per-contract concurrency and token-bucket rate limiter for compute queries.
// Bounded memory: tracks at most maxEntries contracts with LRU + idle-TTL
// eviction so spraying arbitrary contract addresses cannot grow memory.

import (
	"container/list"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxTrackedContracts            = 4096
	defaultContractIdleTTL                = 5 * time.Minute
	syntheticComputeCodesBucket           = "__compute_codes__"
	syntheticComputeContractsByCodeBucket = "__compute_contracts_by_code__"
	syntheticTxSimulateBucket             = "__tx_simulate__"
	syntheticUnaddressedComputeBucket     = "__compute_unaddressed__"
	syntheticUnknownContractBucket        = "__compute_unknown__"
	bech32Charset                         = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 != 0 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	ret := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, hrp[i]>>5)
	}
	ret = append(ret, 0)
	for i := 0; i < len(hrp); i++ {
		ret = append(ret, hrp[i]&31)
	}
	return ret
}

func verifyBech32Checksum(hrp, data string) bool {
	vals := bech32HRPExpand(hrp)
	for i := 0; i < len(data); i++ {
		idx := strings.IndexByte(bech32Charset, data[i])
		if idx < 0 {
			return false
		}
		vals = append(vals, byte(idx))
	}
	return bech32Polymod(vals) == 1
}

// decodePathLenient undoes up to 3 layers of percent-encoding, falling back to
// per-segment unescaping when an unrelated segment contains a malformed escape.
func decodePathLenient(s string) string {
	for i := 0; i < 3; i++ {
		if d, err := url.PathUnescape(s); err == nil {
			if d == s {
				return s
			}
			s = d
			continue
		}
		segs := strings.Split(s, "/")
		changed := false
		for j, seg := range segs {
			if d, err := url.PathUnescape(seg); err == nil && d != seg {
				segs[j] = d
				changed = true
			}
		}
		if !changed {
			return s
		}
		s = strings.Join(segs, "/")
	}
	return s
}

// isContractAddr reports whether s is a normalized lowercase Bech32 contract
// address (<hrp>1<data>) with a valid BIP-173 checksum.
func isContractAddr(s string) bool {
	if len(s) < 9 || len(s) > 128 {
		return false
	}
	sep := strings.LastIndexByte(s, '1')
	if sep < 2 || sep > 16 {
		return false
	}
	hrp := s[:sep]
	data := s[sep+1:]
	if len(data) < 6 || len(data) > 110 {
		return false
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 'a' || hrp[i] > 'z' {
			return false
		}
	}
	return verifyBech32Checksum(hrp, data)
}

// isRawABCISimulatePath matches Cosmos SDK SplitABCIQueryPath semantics, which
// splits on '/' without path cleaning or percent-decoding and dispatches to
// simulation whenever the first two path segments are "app" and "simulate".
func isRawABCISimulatePath(raw string) bool {
	s := strings.TrimSpace(raw)
	for _, cand := range []string{s, decodePathLenient(s)} {
		trimmed := strings.TrimPrefix(cand, "/")
		segs := strings.Split(trimmed, "/")
		if len(segs) >= 2 && strings.EqualFold(segs[0], "app") && strings.EqualFold(segs[1], "simulate") {
			return true
		}
	}
	return false
}

// isABCIComputePath reports whether an abci_query path targets a compute,
// CosmWasm, or transaction simulation handler.
func isABCIComputePath(p string) bool {
	if isRawABCISimulatePath(p) {
		return true
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(strings.TrimSpace(p))))
	return strings.HasPrefix(clean, secretComputeDotPrefix) ||
		strings.HasPrefix(clean, "/compute.") ||
		clean == "/compute" || strings.HasPrefix(clean, computePrefix) ||
		clean == "/secret/compute" || strings.HasPrefix(clean, secretComputePrefix) ||
		strings.HasPrefix(clean, cosmwasmWasmDotPrefix) ||
		clean == "/cosmwasm/wasm" || strings.HasPrefix(clean, cosmwasmWasmPrefix) ||
		clean == abciSimulatePath || strings.HasPrefix(clean, abciSimulatePrefix) ||
		clean == grpcWebTxSimulatePath
}

// extractContractFromProtobuf decodes a protobuf compute query payload and
// extracts the last singular field-1 (wire type 2) value (matching protobuf
// last-value-wins semantics). Returns ok=false on malformed protobuf wire data.
func extractContractFromProtobuf(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", true
	}
	fields, ok := pbFields(data)
	if !ok {
		return "", false
	}
	var lastField1 string
	hasField1 := false
	for _, f := range fields {
		if f.num == 1 && f.wire == 2 {
			lastField1 = strings.ToLower(strings.TrimSpace(string(f.bytes)))
			hasField1 = true
		}
	}
	if hasField1 && isContractAddr(lastField1) {
		return lastField1, true
	}
	return "", true
}

// decodeRPCURIData decodes a CometBFT HTTP URI abci_query data parameter:
// empty returns nil, double-quoted strings ("...") are JSON-unquoted to their
// canonical UTF-8/byte string (NOT hex), and 0x-prefixed strings decode as hex.
// Any other unquoted or malformed format returns ok=false.
func decodeRPCURIData(raw string) ([]byte, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, true
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var unquoted string
		if err := json.Unmarshal([]byte(s), &unquoted); err != nil {
			return nil, false
		}
		return []byte(unquoted), true
	}
	if len(s) >= 2 && (strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X")) {
		b, err := hex.DecodeString(s[2:])
		if err != nil {
			return nil, false
		}
		return b, true
	}
	return nil, false
}

// decodeABCIData decodes an abci_query data argument for JSON-RPC (preferHex=true)
// or Cosmos REST (preferHex=false, base64 or 0x-hex).
func decodeABCIData(raw string, preferHex bool) ([]byte, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, true
	}
	if len(s) >= 2 && (strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X")) {
		b, err := hex.DecodeString(s[2:])
		if err != nil {
			return nil, false
		}
		return b, true
	}
	if preferHex {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, false
		}
		return b, true
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// computeSyntheticBucket returns a fixed-cardinality bucket key for compute
// listing endpoints and transaction simulation paths that do not address a
// single contract, so they remain bounded under ComputeGate without unbounded
// LRU key cardinality.
func computeSyntheticBucket(rawPath string) string {
	if isRawABCISimulatePath(rawPath) {
		return syntheticTxSimulateBucket
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(strings.TrimSpace(rawPath))))
	if clean == lcdTxSimulatePath || clean == grpcWebTxSimulatePath ||
		clean == abciSimulatePath || strings.HasPrefix(clean, abciSimulatePrefix) {
		return syntheticTxSimulateBucket
	}
	if strings.HasPrefix(clean, secretComputeDotPrefix) ||
		strings.HasPrefix(clean, "/compute.") ||
		strings.HasPrefix(clean, cosmwasmWasmDotPrefix) {
		if idx := strings.LastIndexByte(clean, '/'); idx >= 0 {
			switch clean[idx+1:] {
			case "codes":
				return syntheticComputeCodesBucket
			case "contractsbycodeid", "contractsbycode":
				return syntheticComputeContractsByCodeBucket
			case "code", "codehashbycodeid", "addressbylabel", "codeinfo", "pinnedcodes", "params", "buildaddress":
				return syntheticUnaddressedComputeBucket
			}
		}
		return ""
	}
	if strings.HasPrefix(clean, cosmwasmWasmPrefix) {
		segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		if len(segs) < 4 || segs[0] != "cosmwasm" || segs[1] != "wasm" || !strings.HasPrefix(segs[2], "v") {
			return ""
		}
		switch segs[3] {
		case "codes":
			if len(segs) >= 5 && segs[4] == "pinned" {
				return syntheticUnaddressedComputeBucket
			}
			return syntheticComputeCodesBucket
		case "code":
			if len(segs) == 4 {
				return syntheticComputeCodesBucket
			}
			if len(segs) >= 6 && segs[5] == "contracts" {
				return syntheticComputeContractsByCodeBucket
			}
			if len(segs) == 5 {
				return syntheticUnaddressedComputeBucket
			}
		case "params":
			return syntheticUnaddressedComputeBucket
		}
		return ""
	}
	if strings.HasPrefix(clean, secretComputePrefix) {
		clean = strings.TrimPrefix(clean, "/secret")
	}
	if !strings.HasPrefix(clean, computePrefix) {
		return ""
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(segs) < 3 || segs[0] != "compute" || !strings.HasPrefix(segs[1], "v") {
		return ""
	}
	switch segs[2] {
	case "codes":
		return syntheticComputeCodesBucket
	case "contracts":
		return syntheticComputeContractsByCodeBucket
	case "code":
		if len(segs) >= 5 && segs[4] == "contracts" {
			return syntheticComputeContractsByCodeBucket
		}
		if len(segs) >= 4 {
			return syntheticUnaddressedComputeBucket
		}
	case "code_hash":
		if len(segs) >= 4 && segs[3] == "by_code_id" {
			return syntheticUnaddressedComputeBucket
		}
	case "label", "contract_address", "params":
		return syntheticUnaddressedComputeBucket
	}
	return ""
}

// extractContractAddress extracts and normalizes (lowercase) a Bech32 contract
// address from REST compute/CosmWasm paths (/compute/..., /secret/compute/...,
// /cosmwasm/wasm/...) or gRPC-Web /secret.compute.* and /cosmwasm.wasm.*
// requests (protobuf field 1, last-value-wins), or a bounded synthetic bucket
// key for listing and transaction simulation endpoints.
// Returns invalid=true when a gRPC-Web compute request is compressed or has an
// unparseable frame/protobuf payload (callers must reject with 400).
func extractContractAddress(rawPath, contentType string, body []byte) (string, bool) {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	if strings.HasPrefix(clean, secretComputeDotPrefix) || strings.HasPrefix(clean, cosmwasmWasmDotPrefix) {
		bucket := computeSyntheticBucket(clean)
		if len(body) == 0 && strings.TrimSpace(contentType) == "" {
			if bucket != "" {
				return bucket, false
			}
			return syntheticUnknownContractBucket, false
		}
		msgs, why := grpcWebMessages(contentType, body)
		if why != allow {
			return "", true
		}
		var contract string
		for _, m := range msgs {
			c, ok := extractContractFromProtobuf(m)
			if !ok {
				return "", true
			}
			if c != "" {
				contract = c
			}
		}
		if bucket != "" {
			return bucket, false
		}
		if contract != "" {
			return contract, false
		}
		return syntheticUnknownContractBucket, false
	}

	if bucket := computeSyntheticBucket(clean); bucket != "" {
		return bucket, false
	}

	if strings.HasPrefix(clean, cosmwasmWasmPrefix) {
		segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		if len(segs) >= 5 && segs[0] == "cosmwasm" && segs[1] == "wasm" && strings.HasPrefix(segs[2], "v") && segs[3] == "contract" {
			cand := strings.ToLower(strings.TrimSpace(decodePathLenient(segs[4])))
			if isContractAddr(cand) {
				return cand, false
			}
		}
		return syntheticUnknownContractBucket, false
	}

	if strings.HasPrefix(clean, secretComputePrefix) {
		clean = strings.TrimPrefix(clean, "/secret")
	}
	if !strings.HasPrefix(clean, computePrefix) {
		if clean == "/compute" || clean == "/secret/compute" || clean == "/cosmwasm/wasm" {
			return syntheticUnknownContractBucket, false
		}
		return "", false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(segs) < 4 || segs[0] != "compute" || !strings.HasPrefix(segs[1], "v") {
		return syntheticUnknownContractBucket, false
	}
	var cand string
	switch segs[2] {
	case "query", "contract", "contract_history", "info":
		cand = segs[3]
	case "code_hash":
		if len(segs) >= 5 && segs[3] == "by_contract_address" {
			cand = segs[4]
		}
	}
	cand = strings.ToLower(strings.TrimSpace(decodePathLenient(cand)))
	if isContractAddr(cand) {
		return cand, false
	}
	return syntheticUnknownContractBucket, false
}

type contractEntry struct {
	addr       string
	inFlight   int
	hasBucket  bool
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
	lruElem    *list.Element
}

type contractLimiter struct {
	mu         sync.Mutex
	maxEntries int
	idleTTL    time.Duration
	entries    map[string]*contractEntry
	lru        *list.List
	now        func() time.Time

	rejected429 atomic.Uint64
	evictions   atomic.Uint64
}

func newContractLimiter(maxEntries int, idleTTL time.Duration) *contractLimiter {
	if maxEntries <= 0 {
		maxEntries = defaultMaxTrackedContracts
	}
	if idleTTL <= 0 {
		idleTTL = defaultContractIdleTTL
	}
	return &contractLimiter{
		maxEntries: maxEntries,
		idleTTL:    idleTTL,
		entries:    make(map[string]*contractEntry),
		lru:        list.New(),
		now:        time.Now,
	}
}

func (cl *contractLimiter) pruneExpiredLocked(now time.Time, budget int) {
	checked := 0
	for e := cl.lru.Back(); e != nil && checked < budget; {
		prev := e.Prev()
		ce := e.Value.(*contractEntry)
		if ce.inFlight == 0 && now.Sub(ce.lastSeen) > cl.idleTTL {
			cl.lru.Remove(e)
			delete(cl.entries, ce.addr)
			cl.evictions.Add(1)
		}
		checked++
		e = prev
	}
}

func (cl *contractLimiter) evictOneIdleLocked() bool {
	for e := cl.lru.Back(); e != nil; e = e.Prev() {
		ce := e.Value.(*contractEntry)
		if ce.inFlight == 0 {
			cl.lru.Remove(e)
			delete(cl.entries, ce.addr)
			cl.evictions.Add(1)
			return true
		}
	}
	return false
}

// acquire checks both per-contract concurrency and per-contract RPS limits.
// When allowed, returns a non-nil release func if a concurrency slot was taken.
// When denied, returns (nil, false).
func (cl *contractLimiter) acquire(addr string, maxConc int, rps float64, burst int) (func(), bool) {
	if addr == "" || (maxConc <= 0 && rps <= 0) {
		return nil, true
	}

	cl.mu.Lock()
	now := cl.now()
	cl.pruneExpiredLocked(now, 4)

	ce := cl.entries[addr]
	if ce == nil {
		if len(cl.entries) >= cl.maxEntries {
			if !cl.evictOneIdleLocked() {
				cl.mu.Unlock()
				cl.rejected429.Add(1)
				return nil, false
			}
		}
		ce = &contractEntry{
			addr:     addr,
			lastSeen: now,
		}
		ce.lruElem = cl.lru.PushFront(ce)
		cl.entries[addr] = ce
	} else {
		cl.lru.MoveToFront(ce.lruElem)
		ce.lastSeen = now
	}

	if maxConc > 0 && ce.inFlight >= maxConc {
		cl.mu.Unlock()
		cl.rejected429.Add(1)
		return nil, false
	}

	if rps > 0 {
		if burst < 1 {
			burst = 1
		}
		if !ce.hasBucket {
			ce.tokens = float64(burst)
			ce.lastRefill = now
			ce.hasBucket = true
		} else {
			if elapsed := now.Sub(ce.lastRefill).Seconds(); elapsed > 0 {
				ce.tokens += elapsed * rps
			}
			if ce.tokens > float64(burst) {
				ce.tokens = float64(burst)
			}
			ce.lastRefill = now
		}
		if ce.tokens < 1.0 {
			cl.mu.Unlock()
			cl.rejected429.Add(1)
			return nil, false
		}
		ce.tokens -= 1.0
	} else {
		ce.hasBucket = false
	}

	if maxConc > 0 {
		ce.inFlight++
		cl.mu.Unlock()
		var once sync.Once
		return func() {
			once.Do(func() {
				cl.mu.Lock()
				if ce.inFlight > 0 {
					ce.inFlight--
				}
				ce.lastSeen = cl.now()
				cl.mu.Unlock()
			})
		}, true
	}

	cl.mu.Unlock()
	return nil, true
}

// acquireMany enforces per-contract concurrency and per-call token-bucket rate
// limits across a list of contract addresses (e.g. a JSON-RPC batch). Duplicate
// occurrences of the same contract in one batch each consume a rate token. On
// any denial, all tentatively consumed tokens and concurrency slots are rolled
// back cleanly.
func (cl *contractLimiter) acquireMany(addrs []string, maxConc int, rps float64, burst int) (func(), bool) {
	if len(addrs) == 0 || (maxConc <= 0 && rps <= 0) {
		return nil, true
	}
	counts := make(map[string]int, len(addrs))
	order := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if counts[a] == 0 {
			order = append(order, a)
		}
		counts[a]++
	}
	if len(order) == 0 {
		return nil, true
	}

	cl.mu.Lock()
	now := cl.now()
	cl.pruneExpiredLocked(now, 4)

	type taken struct {
		ce       *contractEntry
		tokens   float64
		concHeld int
	}
	var applied []taken
	rollback := func() {
		for _, t := range applied {
			if t.tokens > 0 {
				t.ce.tokens += t.tokens
			}
			if t.concHeld > 0 {
				t.ce.inFlight -= t.concHeld
				if t.ce.inFlight < 0 {
					t.ce.inFlight = 0
				}
			}
		}
	}

	for _, addr := range order {
		n := counts[addr]
		need := float64(n)
		ce := cl.entries[addr]
		if ce == nil {
			if len(cl.entries) >= cl.maxEntries {
				if !cl.evictOneIdleLocked() {
					rollback()
					cl.mu.Unlock()
					cl.rejected429.Add(1)
					return nil, false
				}
			}
			ce = &contractEntry{
				addr:     addr,
				lastSeen: now,
			}
			ce.lruElem = cl.lru.PushFront(ce)
			cl.entries[addr] = ce
		} else {
			cl.lru.MoveToFront(ce.lruElem)
			ce.lastSeen = now
		}

		if maxConc > 0 && ce.inFlight+n > maxConc {
			rollback()
			cl.mu.Unlock()
			cl.rejected429.Add(1)
			return nil, false
		}

		var spent float64
		if rps > 0 {
			effBurst := burst
			if effBurst < 1 {
				effBurst = 1
			}
			if !ce.hasBucket {
				ce.tokens = float64(effBurst)
				ce.lastRefill = now
				ce.hasBucket = true
			} else {
				if elapsed := now.Sub(ce.lastRefill).Seconds(); elapsed > 0 {
					ce.tokens += elapsed * rps
				}
				if ce.tokens > float64(effBurst) {
					ce.tokens = float64(effBurst)
				}
				ce.lastRefill = now
			}
			if ce.tokens < need {
				rollback()
				cl.mu.Unlock()
				cl.rejected429.Add(1)
				return nil, false
			}
			ce.tokens -= need
			spent = need
		} else {
			ce.hasBucket = false
		}

		concHeld := 0
		if maxConc > 0 {
			ce.inFlight += n
			concHeld = n
		}
		applied = append(applied, taken{ce: ce, tokens: spent, concHeld: concHeld})
	}
	cl.mu.Unlock()

	if maxConc <= 0 {
		return nil, true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cl.mu.Lock()
			tnow := cl.now()
			for _, t := range applied {
				if t.concHeld > 0 {
					t.ce.inFlight -= t.concHeld
					if t.ce.inFlight < 0 {
						t.ce.inFlight = 0
					}
					t.ce.lastSeen = tnow
				}
			}
			cl.mu.Unlock()
		})
	}, true
}

func (cl *contractLimiter) stats() (tracked int, rejected429 uint64, evictions uint64) {
	cl.mu.Lock()
	tracked = len(cl.entries)
	cl.mu.Unlock()
	return tracked, cl.rejected429.Load(), cl.evictions.Load()
}
