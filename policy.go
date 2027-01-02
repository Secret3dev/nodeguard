package main

// Request policy: validates every way a query reaches a Cosmos SDK / CometBFT
// node. CometBFT serves the same methods three ways: GET /<method>?arg=...,
// a JSON-RPC body on / (single or batch), and JSON-RPC messages on /websocket.
// The Cosmos REST gateway and gRPC-Web share the LCD port.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const (
	lcdPageLimitMax              = 500
	txsPageLimitMax              = 100
	boundedPageMax               = 10000
	pageOffsetMax                = 10000
	maxJSONRPCBatch              = 64
	maxJSONRPCErrorIDBytes       = 256
	maxJSONRPCParamsArray        = 16
	maxJSONRPCParamsDuplicates   = 32
	maxJSONRPCObjectKeys         = 64
	maxABCIQueryDuplicates       = 8
	maxABCIPathBytes             = 4096
	maxSearchQueryBytes          = 4096
	maxPrimaryParamRawBytes      = 6*maxABCIPathBytes + 2
	maxSearchPredicates          = 32
	maxContractFieldBytes        = 256
	maxPBFields                  = 4096
	maxPBGroupDepth              = 64
	maxGRPCWebFrames             = 64
	maxSubscribeQueryLen         = 512
	maxSubscribePredicates       = 8
	maxWSSubscriptionsPerSession = 5
	maxSearchHeightRange         = 100
	txsPath                      = "/cosmos/tx/v1beta1/txs"
	lcdABCIQueryPath             = "/cosmos/base/tendermint/v1beta1/abci_query"
	grpcWebABCIQuery             = "/cosmos.base.tendermint.v1beta1.service/abciquery"
	grpcWebTxsEvent              = "/cosmos.tx.v1beta1.service/gettxsevent"
	grpcWebPacketAcks            = "/ibc.core.channel.v1.query/packetacknowledgements"
	grpcWebFlagTrailr            = 0x80
	grpcWebFlagCompr             = 0x01
)

type Reason string

const (
	allow              Reason = ""
	reasonMethod       Reason = "method not served on public RPC"
	reasonSubspace     Reason = "abci_query store subspace scans are not served"
	reasonUnbounded    Reason = "tx and block searches need a bounded query (an exact match, no ranges, EXISTS or CONTAINS)"
	reasonSubscribe    Reason = "subscribe query must be bounded (<= 512 bytes, <= 8 exact predicates, no ranges, EXISTS or CONTAINS)"
	reasonSubscribeCap Reason = "too many active subscriptions on websocket session"
	reasonBatchABCI    Reason = "batch requests may include at most one non-compute abci_query"
	reasonPageLimit    Reason = "pagination limit too large"
	reasonParse        Reason = "request could not be parsed"
	reasonNeedsBody    Reason = "request must pass the body check"
	reasonWebSocket    Reason = "websocket must use the guarded route"
	reasonCompressed   Reason = "compressed gRPC-Web messages are not accepted"
)

func (r Reason) Status() int {
	switch r {
	case reasonPageLimit, reasonParse, reasonCompressed, reasonBatchABCI:
		return http.StatusBadRequest
	}
	return http.StatusForbidden
}

// ---- method names ----------------------------------------------------------

var sensitiveMethods = map[string]bool{
	"dump_consensus_state": true,
	"consensus_state":      true,
	"net_info":             true,
	"unconfirmed_txs":      true,
	"num_unconfirmed_txs":  true,
	"genesis":              true,
	"genesis_chunked":      true,
}

func isSensitiveMethod(m string) bool {
	m = strings.ToLower(strings.TrimSpace(m))
	return sensitiveMethods[m] || strings.HasPrefix(m, "dial_") || strings.HasPrefix(m, "unsafe_")
}

var argNames = map[string][]string{
	"abci_query":   {"path", "data", "height", "prove"},
	"tx_search":    {"query", "prove", "page", "per_page", "order_by"},
	"block_search": {"query", "page", "per_page", "order_by"},
	"subscribe":    {"query"},
}

// ---- argument rules --------------------------------------------------------

func decodeRepeated(s string) string {
	for i := 0; i < 3; i++ {
		d, err := url.PathUnescape(s)
		if err != nil || d == s {
			return s
		}
		s = d
	}
	return s
}

func isBlockedABCIPath(p string) bool {
	if len(p) > maxABCIPathBytes {
		return true
	}
	for _, c := range []string{p, decodeRepeated(p)} {
		for _, seg := range strings.Split(strings.ToLower(c), "/") {
			if strings.TrimSpace(seg) == "subspace" {
				return true
			}
		}
	}
	return false
}

var (
	reQuoted       = regexp.MustCompile(`'[^']*'`)
	reHeightRange  = regexp.MustCompile(`(?:tx|block)\.height(?:<|>)`)
	reScanOperator = regexp.MustCompile(`(?:^|[^a-z0-9_.])(?:exists|contains)(?:$|[^a-z0-9_])`)
)

// narrowTxSelectorKeys lists exact-match tx_search / GetTxsEvent attribute keys
// that scope a search to a narrow entity (hash, account, IBC packet, proposal)
// rather than broad module/action scans.
var narrowTxSelectorKeys = map[string]bool{
	"tx.hash":                               true,
	"message.sender":                        true,
	"transfer.recipient":                    true,
	"transfer.sender":                       true,
	"coin_spent.spender":                    true,
	"coin_received.receiver":                true,
	"send_packet.packet_sequence":           true,
	"recv_packet.packet_sequence":           true,
	"acknowledge_packet.packet_sequence":    true,
	"write_acknowledgement.packet_sequence": true,
	"timeout_packet.packet_sequence":        true,
	"proposal_vote.proposal_id":             true,
	"submit_proposal.proposal_id":           true,
}

func isUnboundedSubscribe(q string) bool {
	if strings.TrimSpace(q) == "" {
		return true
	}
	for _, c := range []string{q, decodeRepeated(q)} {
		c = strings.ToLower(c)
		c = strings.NewReplacer(`"`, "", "`", "").Replace(c)
		compact := strings.Join(strings.Fields(c), "")
		if compact == "" || reHeightRange.MatchString(compact) {
			return true
		}
		bare := c
		if strings.Count(c, "'")%2 == 0 {
			bare = reQuoted.ReplaceAllString(c, "''")
		}
		if strings.ContainsAny(bare, "<>") || reScanOperator.MatchString(bare) {
			return true
		}
	}
	return false
}

type searchPredicate struct {
	key    string
	op     string
	val    string
	quoted bool
}

func isSearchIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}

func isValidSearchKey(k string) bool {
	if k == "" {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c >= 'a' && c <= 'z' {
			hasAlpha = true
			continue
		}
		if (c >= '0' && c <= '9') || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return hasAlpha
}

// parseSearchPredicates splits a CometBFT event query into AND-separated
// comparison predicates outside single quotes, rejecting unbalanced quotes,
// OR/EXISTS/CONTAINS operators, and malformed predicates.
func parseSearchPredicates(q string) ([]searchPredicate, bool) {
	if len(q) > maxSearchQueryBytes {
		return nil, false
	}
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, false
	}
	var parts []string
	inQuote := false
	start := 0
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c == '\'' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if c == '"' || c == '`' {
			return nil, false
		}
		// Match whole-word case-insensitive AND / OR / EXISTS / CONTAINS.
		if i == 0 || !isSearchIdentChar(q[i-1]) {
			rem := q[i:]
			if len(rem) >= 3 && strings.EqualFold(rem[:3], "and") && (len(rem) == 3 || !isSearchIdentChar(rem[3])) {
				parts = append(parts, q[start:i])
				if len(parts) >= maxSearchPredicates {
					return nil, false
				}
				i += 2
				start = i + 1
				continue
			}
			if len(rem) >= 2 && strings.EqualFold(rem[:2], "or") && (len(rem) == 2 || !isSearchIdentChar(rem[2])) {
				return nil, false
			}
			if len(rem) >= 6 && strings.EqualFold(rem[:6], "exists") && (len(rem) == 6 || !isSearchIdentChar(rem[6])) {
				return nil, false
			}
			if len(rem) >= 8 && strings.EqualFold(rem[:8], "contains") && (len(rem) == 8 || !isSearchIdentChar(rem[8])) {
				return nil, false
			}
		}
	}
	if inQuote {
		return nil, false
	}
	parts = append(parts, q[start:])
	if len(parts) > maxSearchPredicates {
		return nil, false
	}

	preds := make([]searchPredicate, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return nil, false
		}
		opIdx := -1
		opLen := 0
		inQ := false
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c == '\'' {
				inQ = !inQ
				continue
			}
			if inQ {
				continue
			}
			if c == '=' || c == '<' || c == '>' {
				if opIdx >= 0 {
					return nil, false
				}
				opIdx = i
				opLen = 1
				if (c == '<' || c == '>') && i+1 < len(seg) && seg[i+1] == '=' {
					opLen = 2
					i++
				}
			}
		}
		if opIdx < 0 {
			return nil, false
		}
		key := strings.ToLower(strings.TrimSpace(seg[:opIdx]))
		if !isValidSearchKey(key) {
			return nil, false
		}
		op := seg[opIdx : opIdx+opLen]
		valRaw := strings.TrimSpace(seg[opIdx+opLen:])
		if valRaw == "" {
			return nil, false
		}
		var val string
		quoted := false
		if valRaw[0] == '\'' {
			if len(valRaw) < 2 || valRaw[len(valRaw)-1] != '\'' {
				return nil, false
			}
			inner := valRaw[1 : len(valRaw)-1]
			if strings.ContainsRune(inner, '\'') {
				return nil, false
			}
			val = inner
			quoted = true
		} else {
			if strings.ContainsAny(valRaw, " \t\r\n'\"`") {
				return nil, false
			}
			val = valRaw
		}
		preds = append(preds, searchPredicate{key: key, op: op, val: val, quoted: quoted})
	}
	return preds, len(preds) > 0
}

func parseStrictDecimalUint(s string) (uint64, bool) {
	if !isStrictDecimalUint(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// isBoundedSearchClauses validates that one or more AND-ed search clauses
// contain only safe predicates (no EXISTS/CONTAINS/OR, no non-height ranges,
// and any height range must be two-sided with span <= maxSearchHeightRange)
// and include at least one narrow selector (tx.hash, bounded/exact tx.height,
// or an allowlisted address/packet/proposal key; block.height for block_search).
func isBoundedSearchClauses(kind string, clauses []string) bool {
	if len(clauses) > maxSearchPredicates {
		return false
	}
	heightKey := "tx.height"
	if kind == "block" {
		heightKey = "block.height"
	}
	var allPreds []searchPredicate
	nonEmpty := false
	for _, raw := range clauses {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		nonEmpty = true
		preds, ok := parseSearchPredicates(raw)
		if !ok {
			return false
		}
		if len(allPreds)+len(preds) > maxSearchPredicates {
			return false
		}
		// Also verify repeated percent-decoding cannot introduce hidden operators.
		if dec := decodeRepeated(raw); dec != raw {
			if _, decOK := parseSearchPredicates(dec); !decOK {
				return false
			}
		}
		allPreds = append(allPreds, preds...)
	}
	if !nonEmpty || len(allPreds) == 0 {
		return false
	}
	hasNarrow := false
	hasLo := false
	hasHi := false
	var minLo, maxHi uint64
	for _, p := range allPreds {
		switch p.op {
		case "<", "<=", ">", ">=":
			if p.key != heightKey || p.quoted {
				return false
			}
			n, ok := parseStrictDecimalUint(p.val)
			if !ok {
				return false
			}
			switch p.op {
			case ">=":
				if !hasLo || n > minLo {
					minLo = n
					hasLo = true
				}
			case ">":
				if n == math.MaxUint64 {
					return false
				}
				lo := n + 1
				if !hasLo || lo > minLo {
					minLo = lo
					hasLo = true
				}
			case "<=":
				if !hasHi || n < maxHi {
					maxHi = n
					hasHi = true
				}
			case "<":
				if n == 0 {
					return false
				}
				hi := n - 1
				if !hasHi || hi < maxHi {
					maxHi = hi
					hasHi = true
				}
			}
		case "=":
			if p.key == heightKey {
				if _, ok := parseStrictDecimalUint(p.val); !ok {
					return false
				}
				hasNarrow = true
			} else if kind == "tx" && narrowTxSelectorKeys[p.key] {
				if strings.TrimSpace(p.val) == "" {
					return false
				}
				hasNarrow = true
			}
		default:
			return false
		}
	}
	if hasLo || hasHi {
		if !hasLo || !hasHi || minLo > maxHi || maxHi-minLo > maxSearchHeightRange {
			return false
		}
		hasNarrow = true
	}
	return hasNarrow
}

func uriArgCandidates(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	out := []string{raw}
	if trimmed != raw {
		out = append(out, trimmed)
	}
	if len(trimmed) >= 2 && strings.HasPrefix(strings.ToLower(trimmed), "0x") {
		if b, err := hex.DecodeString(trimmed[2:]); err == nil {
			out = append(out, string(b))
		}
	}
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		var s string
		if json.Unmarshal([]byte(trimmed), &s) == nil {
			out = append(out, s)
		} else {
			out = append(out, trimmed[1:len(trimmed)-1])
		}
	}
	return out
}

func uriArgEffective(raw string) string {
	c := uriArgCandidates(raw)
	return c[len(c)-1]
}

func valuesFold(v url.Values, name string) []string {
	var out []string
	for k, vs := range v {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			out = append(out, vs...)
		}
	}
	return out
}

func countQueryPredicates(q string) int {
	c := strings.ToLower(q)
	bare := c
	if strings.Count(c, "'")%2 == 0 {
		bare = reQuoted.ReplaceAllString(c, "''")
	}
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
	}
	andCount := 0
	for i := 0; i+3 <= len(bare); i++ {
		if bare[i:i+3] == "and" {
			leftOK := i == 0 || !isIdent(bare[i-1])
			rightOK := i+3 == len(bare) || !isIdent(bare[i+3])
			if leftOK && rightOK {
				andCount++
				i += 2
			}
		}
	}
	eqCount := strings.Count(bare, "=")
	preds := andCount + 1
	if eqCount > preds {
		preds = eqCount
	}
	return preds
}

func checkSubscribeQuery(q string) Reason {
	if len(q) > maxSubscribeQueryLen {
		return reasonSubscribe
	}
	dec := decodeRepeated(q)
	if len(dec) > maxSubscribeQueryLen {
		return reasonSubscribe
	}
	if isUnboundedSubscribe(q) {
		return reasonSubscribe
	}
	if countQueryPredicates(q) > maxSubscribePredicates || countQueryPredicates(dec) > maxSubscribePredicates {
		return reasonSubscribe
	}
	return allow
}

// pageExceedsOffset reports whether a 1-indexed page number violates page >= 1
// or (page - 1) * effectiveLimit > pageOffsetMax without integer overflow.
func pageExceedsOffset(page, effectiveLimit uint64) bool {
	if page == 0 {
		return true
	}
	if effectiveLimit == 0 {
		effectiveLimit = uint64(txsPageLimitMax)
	}
	return page-1 > uint64(pageOffsetMax)/effectiveLimit
}

// parseStrictPositiveUint parses a strict unsigned decimal integer (>= 1).
func parseStrictPositiveUint(s string) (uint64, bool) {
	if !isStrictDecimalUint(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}

// unquoteRPCNumeric unwraps optional surrounding JSON double quotes on URI
// numeric parameters (e.g. page="1" -> "1") without hex-decoding.
func unquoteRPCNumeric(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		var s string
		if json.Unmarshal([]byte(trimmed), &s) == nil {
			return s
		}
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

func hasNonExactKey(v url.Values, exact string) bool {
	for k := range v {
		if k != exact && strings.EqualFold(strings.TrimSpace(k), exact) {
			return true
		}
	}
	return false
}

// checkSearchPagination enforces 1 <= per_page <= txsPageLimitMax and
// page >= 1 with (page - 1) * effectivePerPage <= pageOffsetMax.
func checkSearchPagination(pages, perPages []string, forceDefaultPerPage bool) Reason {
	var maxPerPage uint64
	for _, raw := range perPages {
		n, ok := parseStrictPositiveUint(raw)
		if !ok || n > uint64(txsPageLimitMax) {
			return reasonPageLimit
		}
		if n > maxPerPage {
			maxPerPage = n
		}
	}
	effectivePerPage := maxPerPage
	if effectivePerPage == 0 || forceDefaultPerPage {
		effectivePerPage = uint64(txsPageLimitMax)
	}
	for _, raw := range pages {
		pg, ok := parseStrictPositiveUint(raw)
		if !ok || pageExceedsOffset(pg, effectivePerPage) {
			return reasonPageLimit
		}
	}
	return allow
}

type abciDataMode uint8

const (
	abciDataRPCURI abciDataMode = iota
	abciDataJSONRPC
	abciDataLCDREST
)

func checkMethodArgs(method string, args map[string][]string, dataMode abciDataMode) Reason {
	switch method {
	case "abci_query":
		for _, p := range args["path"] {
			if len(p) > maxABCIPathBytes {
				return reasonParse
			}
			if isBlockedABCIPath(p) {
				return reasonSubspace
			}
		}
		if why := checkABCIQueryPagination(args["path"], args["data"], dataMode); why != allow {
			return why
		}
	case "tx_search", "block_search":
		kind := "tx"
		if method == "block_search" {
			kind = "block"
		}
		qs := args["query"]
		if len(qs) == 0 {
			return reasonUnbounded
		}
		for _, q := range qs {
			if !isBoundedSearchClauses(kind, []string{q}) {
				return reasonUnbounded
			}
		}
		if len(args["__bad_page_key__"]) > 0 {
			return reasonPageLimit
		}
		if why := checkSearchPagination(args["page"], args["per_page"], len(args["__null_per_page__"]) > 0); why != allow {
			return why
		}
	case "subscribe":
		qs := args["query"]
		if len(qs) == 0 {
			return reasonSubscribe
		}
		for _, q := range qs {
			if why := checkSubscribeQuery(q); why != allow {
				return why
			}
		}
	}
	return allow
}

// ---- CometBFT URI requests (GET /<method>?...) ----------------------------

// cleanRPCPath normalizes an RPC request path (decoding percent-escapes,
// cleaning slashes, lowercasing) and strips a leading CometBFT /v1/ prefix so
// /v1/<method> and /<method> are evaluated identically.
func cleanRPCPath(raw string) string {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(raw)))
	for strings.HasPrefix(clean, "/v1/") {
		clean = clean[len("/v1"):]
	}
	if clean == "/v1" {
		return "/"
	}
	return clean
}

// hasDotSegment reports whether a request URL path contains "." or ".."
// segments either verbatim or after repeated percent-decoding.
func hasDotSegment(u *url.URL) bool {
	if u == nil {
		return false
	}
	cands := []string{u.Path, decodePathLenient(u.Path)}
	if u.RawPath != "" {
		cands = append(cands, u.RawPath, decodePathLenient(u.RawPath))
	}
	for _, cand := range cands {
		for _, seg := range strings.Split(cand, "/") {
			if seg == "." || seg == ".." {
				return true
			}
		}
	}
	return false
}

func CheckRPCURI(method string, u *url.URL, form url.Values) Reason {
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.Path
	}
	clean := cleanRPCPath(rawPath)
	name := strings.TrimPrefix(clean, "/")
	if name == "websocket" {
		return reasonWebSocket
	}
	if isSensitiveMethod(name) {
		return reasonMethod
	}
	names, ok := argNames[name]
	if !ok {
		return allow
	}
	query, _ := url.ParseQuery(u.RawQuery)
	args := map[string][]string{}
	for _, an := range names[:1] {
		var raws []string
		raws = append(raws, valuesFold(query, an)...)
		raws = append(raws, valuesFold(form, an)...)
		var vals []string
		nonEmpty := false
		for _, r := range raws {
			if name == "tx_search" || name == "block_search" {
				eff := uriArgEffective(r)
				vals = append(vals, eff)
				if strings.TrimSpace(eff) != "" {
					nonEmpty = true
				}
				continue
			}
			for _, c := range uriArgCandidates(r) {
				vals = append(vals, c)
			}
			if strings.TrimSpace(uriArgEffective(r)) != "" {
				nonEmpty = true
			}
		}
		if !nonEmpty {
			vals = append(vals, "")
		}
		args[an] = vals
	}
	if name == "abci_query" {
		var dataRaws []string
		dataRaws = append(dataRaws, valuesFold(query, "data")...)
		dataRaws = append(dataRaws, valuesFold(form, "data")...)
		if len(dataRaws) > 0 {
			args["data"] = dataRaws
		}
	}
	if name == "tx_search" || name == "block_search" {
		for _, an := range []string{"page", "per_page"} {
			if hasNonExactKey(query, an) || hasNonExactKey(form, an) {
				args["__bad_page_key__"] = []string{"1"}
			}
			var raws []string
			raws = append(raws, query[an]...)
			raws = append(raws, form[an]...)
			for _, r := range raws {
				args[an] = append(args[an], unquoteRPCNumeric(r))
			}
		}
	}
	return checkMethodArgs(name, args, abciDataRPCURI)
}

// ---- JSON-RPC (POST / and /websocket) -------------------------------------

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func stringArg(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// pageParamArg parses a JSON-RPC page or per_page parameter, accepting JSON
// null (omitted), a JSON string, or a JSON number token. Non-scalar types
// return ok=false.
func pageParamArg(raw json.RawMessage) (string, bool, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", false, true
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", false, false
		}
		return s, true, true
	}
	if raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9') {
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil || dec.More() {
			return "", false, false
		}
		return string(n), true, true
	}
	return "", false, false
}

func decodeJSONArrayCapped(raw []byte, maxElems int) ([]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, false
	}
	var elems []json.RawMessage
	for dec.More() {
		if len(elems) >= maxElems {
			return nil, false
		}
		var e json.RawMessage
		if err := dec.Decode(&e); err != nil {
			return nil, false
		}
		elems = append(elems, e)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return elems, true
}

func paramsArgs(method string, params json.RawMessage) (map[string][]string, bool) {
	names := argNames[method]
	args := map[string][]string{}
	params = bytes.TrimSpace(params)
	if len(params) == 0 || bytes.Equal(params, []byte("null")) {
		args[names[0]] = []string{""}
		return args, true
	}
	if params[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(params))
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return nil, false
		}
		an := names[0]
		hasExactPrimary := false
		var lastExactPrimary string
		var otherPrimaryVals []string
		isSearch := method == "tx_search" || method == "block_search"
		paramKeys := 0
		for dec.More() {
			paramKeys++
			if paramKeys > maxJSONRPCObjectKeys {
				return nil, false
			}
			kt, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, ok := kt.(string)
			if !ok {
				return nil, false
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, false
			}
			lk := strings.ToLower(strings.TrimSpace(key))
			if lk == an {
				if len(raw) > maxPrimaryParamRawBytes {
					return nil, false
				}
				s, ok := stringArg(raw)
				if !ok {
					return nil, false
				}
				if key == an {
					if hasExactPrimary {
						otherPrimaryVals = append(otherPrimaryVals, lastExactPrimary)
					}
					lastExactPrimary = s
					hasExactPrimary = true
				} else {
					otherPrimaryVals = append(otherPrimaryVals, s)
				}
				if len(otherPrimaryVals) > maxJSONRPCParamsDuplicates {
					return nil, false
				}
				continue
			}
			if method == "abci_query" && lk == "data" {
				s, ok := stringArg(raw)
				if !ok {
					return nil, false
				}
				args["data"] = append(args["data"], s)
				if len(args["data"]) > maxJSONRPCParamsDuplicates {
					return nil, false
				}
				continue
			}
			if isSearch && (lk == "page" || lk == "per_page") {
				if key != lk {
					args["__bad_page_key__"] = []string{"1"}
					continue
				}
				s, present, ok := pageParamArg(raw)
				if !ok {
					return nil, false
				}
				if present {
					args[lk] = append(args[lk], s)
					if len(args[lk]) > maxJSONRPCParamsDuplicates {
						return nil, false
					}
				} else if lk == "per_page" {
					args["__null_per_page__"] = []string{"1"}
				}
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return nil, false
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, false
		}
		primaryVals := make([]string, 0, 1+len(otherPrimaryVals))
		if hasExactPrimary {
			primaryVals = append(primaryVals, lastExactPrimary)
		} else {
			primaryVals = append(primaryVals, "")
		}
		primaryVals = append(primaryVals, otherPrimaryVals...)
		args[an] = primaryVals
		return args, true
	}
	if params[0] == '[' {
		a, ok := decodeJSONArrayCapped(params, maxJSONRPCParamsArray)
		if !ok {
			return nil, false
		}
		if len(a) == 0 {
			args[names[0]] = []string{""}
			return args, true
		}
		if len(a[0]) > maxPrimaryParamRawBytes {
			return nil, false
		}
		s, ok := stringArg(a[0])
		if !ok {
			return nil, false
		}
		args[names[0]] = []string{s}
		if method == "abci_query" && len(a) >= 2 {
			d, ok := stringArg(a[1])
			if !ok {
				return nil, false
			}
			args["data"] = []string{d}
		}
		if method == "tx_search" || method == "block_search" {
			for i, name := range names {
				if (name == "page" || name == "per_page") && i < len(a) {
					v, present, ok := pageParamArg(a[i])
					if !ok {
						return nil, false
					}
					if present {
						args[name] = []string{v}
					}
				}
			}
		}
		return args, true
	}
	return nil, false
}

func checkRPCRequest(req rpcRequest) Reason {
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "websocket" {
		return reasonWebSocket
	}
	if isSensitiveMethod(method) {
		return reasonMethod
	}
	if _, ok := argNames[method]; !ok {
		return allow
	}
	args, ok := paramsArgs(method, req.Params)
	if !ok {
		return reasonParse
	}
	return checkMethodArgs(method, args, abciDataJSONRPC)
}

type subOpKind uint8

const (
	subOpSubscribe subOpKind = iota + 1
	subOpUnsubscribe
	subOpUnsubscribeAll
)

type subOp struct {
	kind  subOpKind
	query string
}

type RPCVerdict struct {
	Reason             Reason
	IDs                []json.RawMessage
	Batch              bool
	TotalReqs          int
	HasABCIQuery       bool
	HasSearch          bool
	HasHeavyRPC        bool
	HasComputeABCI     bool
	HasSimulateABCI    bool
	HasSubOp           bool
	ComputeContracts   []string
	InvalidComputeData bool
	SubOps             []subOp
}

func rawObjectHasSubMethod(raw json.RawMessage) bool {
	low := bytes.ToLower(raw)
	if !bytes.Contains(low, []byte("subscribe")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false
	}
	keys := 0
	for dec.More() {
		keys++
		if keys > maxJSONRPCObjectKeys {
			return false
		}
		kt, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := kt.(string)
		if !ok {
			return false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(key), "method") {
			var m string
			if json.Unmarshal(val, &m) == nil {
				switch strings.ToLower(strings.TrimSpace(m)) {
				case "subscribe", "unsubscribe", "unsubscribe_all":
					return true
				}
			}
		}
	}
	return false
}

func abciDataParams(params json.RawMessage) ([]string, bool) {
	params = bytes.TrimSpace(params)
	if len(params) == 0 || bytes.Equal(params, []byte("null")) {
		return nil, true
	}
	if params[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(params))
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return nil, false
		}
		var vals []string
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, ok := kt.(string)
			if !ok {
				return nil, false
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, false
			}
			if strings.EqualFold(strings.TrimSpace(key), "data") {
				s, ok := stringArg(raw)
				if !ok {
					return nil, false
				}
				if s != "" {
					vals = append(vals, s)
					if len(vals) > maxJSONRPCParamsDuplicates {
						return nil, false
					}
				}
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return nil, false
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, false
		}
		return vals, true
	}
	if params[0] == '[' {
		a, ok := decodeJSONArrayCapped(params, maxJSONRPCParamsArray)
		if !ok {
			return nil, false
		}
		if len(a) < 2 {
			return nil, true
		}
		s, ok := stringArg(a[1])
		if !ok {
			return nil, false
		}
		if s == "" {
			return nil, true
		}
		return []string{s}, true
	}
	return nil, false
}

func rawObjectHasABCIMethod(raw json.RawMessage) bool {
	if !bytes.Contains(bytes.ToLower(raw), []byte("abci_query")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false
	}
	keys := 0
	for dec.More() {
		keys++
		if keys > maxJSONRPCObjectKeys {
			return false
		}
		kt, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := kt.(string)
		if !ok {
			return false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(key), "method") {
			var m string
			if json.Unmarshal(val, &m) == nil && strings.EqualFold(strings.TrimSpace(m), "abci_query") {
				return true
			}
		}
	}
	return false
}

func rawObjectHasSearchMethod(raw json.RawMessage) bool {
	low := bytes.ToLower(raw)
	if !bytes.Contains(low, []byte("tx_search")) && !bytes.Contains(low, []byte("block_search")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false
	}
	keys := 0
	for dec.More() {
		keys++
		if keys > maxJSONRPCObjectKeys {
			return false
		}
		kt, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := kt.(string)
		if !ok {
			return false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(key), "method") {
			var m string
			if json.Unmarshal(val, &m) == nil {
				switch strings.ToLower(strings.TrimSpace(m)) {
				case "tx_search", "block_search":
					return true
				}
			}
		}
	}
	return false
}

func isHeavyRPCMethod(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "block_results", "blockchain":
		return true
	}
	return false
}

func rawObjectHasHeavyRPCMethod(raw json.RawMessage) bool {
	low := bytes.ToLower(raw)
	if !bytes.Contains(low, []byte("block_results")) && !bytes.Contains(low, []byte("blockchain")) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false
	}
	keys := 0
	for dec.More() {
		keys++
		if keys > maxJSONRPCObjectKeys {
			return false
		}
		kt, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := kt.(string)
		if !ok {
			return false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(key), "method") {
			var m string
			if json.Unmarshal(val, &m) == nil && isHeavyRPCMethod(m) {
				return true
			}
		}
	}
	return false
}

// collectSyntheticBuckets returns all distinct synthetic listing bucket keys
// matched across compute path candidates and reports whether any candidate is a
// non-listing compute path (e.g. QuerySecretContract).
func collectSyntheticBuckets(paths []string) (buckets []string, hasNonListing bool) {
	seen := map[string]bool{}
	for _, p := range paths {
		if b := computeSyntheticBucket(p); b != "" {
			if !seen[b] {
				seen[b] = true
				buckets = append(buckets, b)
			}
		} else {
			hasNonListing = true
		}
	}
	return buckets, hasNonListing
}

func inspectJSONRPCABCI(req rpcRequest, v *RPCVerdict) {
	args, ok := paramsArgs("abci_query", req.Params)
	if !ok {
		return
	}
	var computePaths []string
	hasSim := false
	for _, p := range args["path"] {
		if isABCISimulatePath(p) {
			hasSim = true
		}
		if isABCIComputePath(p) {
			computePaths = append(computePaths, p)
		}
	}
	if hasSim {
		v.HasSimulateABCI = true
		if len(computePaths) > 0 {
			v.InvalidComputeData = true
			if v.Reason == allow {
				v.Reason = reasonParse
			}
			return
		}
		return
	}
	if len(computePaths) == 0 {
		return
	}
	v.HasComputeABCI = true
	dataVals, ok := abciDataParams(req.Params)
	if !ok {
		v.InvalidComputeData = true
		if v.Reason == allow {
			v.Reason = reasonParse
		}
		return
	}
	buckets, hasNonListing := collectSyntheticBuckets(computePaths)
	v.ComputeContracts = append(v.ComputeContracts, buckets...)
	if !hasNonListing {
		return
	}
	foundContract := false
	for _, rawData := range dataVals {
		b, ok := decodeABCIData(rawData, true)
		if !ok {
			v.InvalidComputeData = true
			if v.Reason == allow {
				v.Reason = reasonParse
			}
			return
		}
		c, ok := extractContractFromProtobuf(b)
		if !ok {
			v.InvalidComputeData = true
			if v.Reason == allow {
				v.Reason = reasonParse
			}
			return
		}
		if hasNonListing && c != "" {
			v.ComputeContracts = append(v.ComputeContracts, c)
			foundContract = true
		}
	}
	if hasNonListing && !foundContract {
		v.ComputeContracts = append(v.ComputeContracts, syntheticUnknownContractBucket)
	}
}

func CheckJSONRPC(body []byte) RPCVerdict {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return RPCVerdict{}
	}
	var v RPCVerdict
	dec := json.NewDecoder(bytes.NewReader(body))
	first := true
	totalReqs := 0
	abciCount := 0
	searchCount := 0
	heavyCount := 0
	for {
		off := int(dec.InputOffset())
		for off < len(body) && (body[off] == ' ' || body[off] == '\t' || body[off] == '\r' || body[off] == '\n') {
			off++
		}
		if off >= len(body) {
			break
		}
		type parsedReq struct {
			req rpcRequest
			raw json.RawMessage
		}
		var reqs []parsedReq
		if body[off] == '[' {
			tok, err := dec.Token()
			if err != nil {
				v.Reason = reasonParse
				return v
			}
			if d, ok := tok.(json.Delim); !ok || d != '[' {
				v.Reason = reasonParse
				return v
			}
			if first {
				v.Batch = true
			}
			elemCount := 0
			for dec.More() {
				elemCount++
				if elemCount > maxJSONRPCBatch || totalReqs+elemCount > maxJSONRPCBatch {
					v.Reason = reasonParse
					v.Batch = false
					v.IDs = nil
					return v
				}
				var e json.RawMessage
				if err := dec.Decode(&e); err != nil {
					v.Reason = reasonParse
					return v
				}
				var r rpcRequest
				if json.Unmarshal(e, &r) != nil {
					v.Reason = reasonParse
					return v
				}
				reqs = append(reqs, parsedReq{req: r, raw: e})
			}
			endTok, err := dec.Token()
			if err != nil {
				v.Reason = reasonParse
				return v
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				v.Reason = reasonParse
				return v
			}
		} else {
			if totalReqs+1 > maxJSONRPCBatch {
				v.Reason = reasonParse
				v.Batch = false
				v.IDs = nil
				return v
			}
			var raw json.RawMessage
			err := dec.Decode(&raw)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				v.Reason = reasonParse
				return v
			}
			raw = bytes.TrimSpace(raw)
			var r rpcRequest
			if json.Unmarshal(raw, &r) != nil {
				v.Reason = reasonParse
				return v
			}
			reqs = append(reqs, parsedReq{req: r, raw: raw})
		}
		totalReqs += len(reqs)
		first = false
		for _, item := range reqs {
			r := item.req
			v.IDs = append(v.IDs, r.ID)
			if v.Reason != allow {
				continue
			}
			if why := checkRPCRequest(r); why != allow {
				v.Reason = why
				continue
			}
			method := strings.ToLower(strings.TrimSpace(r.Method))
			switch method {
			case "subscribe":
				v.HasSubOp = true
				if args, ok := paramsArgs("subscribe", r.Params); ok && len(args["query"]) > 0 {
					v.SubOps = append(v.SubOps, subOp{kind: subOpSubscribe, query: strings.TrimSpace(args["query"][0])})
				}
			case "unsubscribe", "unsubscribe_all":
				v.HasSubOp = true
			default:
				if rawObjectHasSubMethod(item.raw) {
					v.HasSubOp = true
				}
			}
			if method == "abci_query" || rawObjectHasABCIMethod(item.raw) {
				v.HasABCIQuery = true
				abciCount++
				inspectJSONRPCABCI(r, &v)
			}
			if method == "tx_search" || method == "block_search" || rawObjectHasSearchMethod(item.raw) {
				v.HasSearch = true
				searchCount++
			}
			if isHeavyRPCMethod(method) || rawObjectHasHeavyRPCMethod(item.raw) {
				v.HasHeavyRPC = true
				heavyCount++
			}
		}
	}
	v.TotalReqs = totalReqs
	if abciCount+searchCount+heavyCount > 1 || ((v.HasComputeABCI || v.HasSimulateABCI) && (v.Batch || totalReqs > 1)) {
		if v.Reason == allow {
			v.Reason = reasonBatchABCI
		}
	}
	return v
}

func boundedErrorID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || len(trimmed) > maxJSONRPCErrorIDBytes {
		return json.RawMessage("null")
	}
	return trimmed
}

func JSONRPCError(v RPCVerdict) []byte {
	one := func(id json.RawMessage) map[string]any {
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      boundedErrorID(id),
			"error": map[string]any{
				"code":    -32600,
				"message": "Invalid request",
				"data":    string(v.Reason),
			},
		}
	}
	var out any
	if v.Batch && len(v.IDs) > 0 {
		arr := make([]any, 0, len(v.IDs))
		for _, id := range v.IDs {
			arr = append(arr, one(id))
		}
		out = arr
	} else {
		var id json.RawMessage
		if len(v.IDs) > 0 {
			id = v.IDs[0]
		}
		out = one(id)
	}
	b, _ := json.Marshal(out)
	return b
}

// ---- Cosmos REST (LCD) ----------------------------------------------------

var boundedPagePaths = []*regexp.Regexp{
	regexp.MustCompile(`^/cosmos/bank/v1beta1/(?:balances|spendable_balances)/[^/]+$`),
	regexp.MustCompile(`^/cosmos/bank/v1beta1/balances/[^/]+/by_denom$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/validators$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/delegations/[^/]+$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/delegators/[^/]+/(?:unbonding_delegations|redelegations|validators)$`),
	regexp.MustCompile(`^/cosmos/distribution/v1beta1/delegators/[^/]+/(?:rewards|validators)$`),
	regexp.MustCompile(`^/cosmos/gov/v1(?:beta1)?/proposals$`),
	regexp.MustCompile(`^/ibc/core/channel/v1/channels$`),
	regexp.MustCompile(`^/ibc/core/connection/v1/connections$`),
	regexp.MustCompile(`^/ibc/core/client/v1/client_states$`),
	regexp.MustCompile(`^/ibc/apps/transfer/v1/denom_traces$`),
}

func isBoundedPagePath(p string) bool {
	for _, re := range boundedPagePaths {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

var unboundedPaginatedRESTPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/cosmos/auth/v1beta1/accounts$`),
	regexp.MustCompile(`^/cosmos/bank/v1beta1/supply$`),
	regexp.MustCompile(`^/cosmos/bank/v1beta1/denoms_metadata$`),
	regexp.MustCompile(`^/cosmos/bank/v1beta1/denom_owners/[^/]+$`),
	regexp.MustCompile(`^/cosmos/bank/v1beta1/denom_owners_by_query$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/validators/[^/]+/delegations$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/validators/[^/]+/unbonding_delegations$`),
	regexp.MustCompile(`^/cosmos/staking/v1beta1/redelegations$`),
	regexp.MustCompile(`^/cosmos/gov/v1(?:beta1)?/proposals/[^/]+/(?:votes|deposits)$`),
	regexp.MustCompile(`^/cosmos/authz/v1beta1/grants(?:/(?:granter|grantee)/[^/]+)?$`),
	regexp.MustCompile(`^/cosmos/feegrant/v1beta1/allowances/[^/]+$`),
	regexp.MustCompile(`^/cosmos/feegrant/v1beta1/issued/[^/]+$`),
	regexp.MustCompile(`^/cosmos/slashing/v1beta1/signing_infos$`),
	regexp.MustCompile(`^/cosmos/evidence/v1beta1/evidence$`),
	regexp.MustCompile(`^/cosmos/tx/v1beta1/txs/block/[^/]+$`),
	regexp.MustCompile(`^/ibc/core/channel/v1/channels/[^/]+/ports/[^/]+/(?:packet_commitments|packet_acknowledgements)$`),
	regexp.MustCompile(`^/ibc/core/channel/v1/connections/[^/]+/channels$`),
	regexp.MustCompile(`^/ibc/core/client/v1/consensus_states/[^/]+$`),
	regexp.MustCompile(`^/ibc/core/client/v1/consensus_states/[^/]+/heights$`),
	regexp.MustCompile(`^/cosmos/nft/v1beta1/nfts$`),
	regexp.MustCompile(`^/cosmos/nft/v1beta1/classes$`),
	regexp.MustCompile(`^/cosmwasm/wasm/v1/code$`),
	regexp.MustCompile(`^/cosmwasm/wasm/v1/code/[^/]+/contracts$`),
	regexp.MustCompile(`^/cosmwasm/wasm/v1/contract/[^/]+/(?:history|state)$`),
	regexp.MustCompile(`^/secret/checkpoint(?:/v1(?:beta1)?)?/(?:tips|heads|writers)$`),
	regexp.MustCompile(`^/secret/host(?:/v1(?:beta1)?)?/(?:hosts|seats|placements)$`),
	regexp.MustCompile(`^/secret/program(?:/v1(?:beta1)?)?/(?:programs|os_image_proposals)$`),
	regexp.MustCompile(`^/secret/cron(?:/v1(?:beta1)?)?/schedule$`),
}

func isUnboundedPaginatedRESTPath(p string) bool {
	for _, re := range unboundedPaginatedRESTPaths {
		if re.MatchString(p) {
			return true
		}
	}
	return false
}

func hasAnyPaginationParam(query url.Values) bool {
	for k := range query {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(k)), "pagination.") {
			return true
		}
	}
	return false
}

func pageLimitMax(p string) int {
	if p == txsPath {
		return txsPageLimitMax
	}
	if isBoundedPagePath(p) {
		return boundedPageMax
	}
	return lcdPageLimitMax
}

func isCountTotalTrue(vals []string) bool {
	for _, s := range vals {
		v := strings.ToLower(strings.TrimSpace(s))
		if v == "" || v == "false" || v == "0" || v == "f" {
			continue
		}
		return true
	}
	return false
}

func isStrictDecimalUint(s string) bool {
	if len(s) == 0 {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func overLimit(vals []string, max int) bool {
	for _, s := range vals {
		if s == "" {
			continue
		}
		if !isStrictDecimalUint(s) {
			return true
		}
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return true
		}
		if n > uint64(max) {
			return true
		}
	}
	return false
}

func hasBracketQueryKey(rawQuery string, parsed url.Values) bool {
	for k := range parsed {
		if strings.ContainsAny(k, "[]") || strings.ContainsAny(decodeRepeated(k), "[]") {
			return true
		}
	}
	if rawQuery != "" {
		for _, part := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			key := part
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				key = part[:eq]
			}
			if strings.ContainsAny(key, "[]") || strings.ContainsAny(decodeRepeated(key), "[]") {
				return true
			}
		}
	}
	return false
}

func CheckLCDURI(method string, u *url.URL, body bool) Reason {
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.Path
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	if clean == grpcWebABCIQuery || clean == grpcWebTxsEvent {
		if !body {
			return reasonNeedsBody
		}
		return allow
	}
	query, _ := url.ParseQuery(u.RawQuery)
	if hasBracketQueryKey(u.RawQuery, query) {
		return reasonParse
	}
	reading := method == http.MethodGet || method == http.MethodHead
	if !reading {
		return allow
	}
	if clean == lcdABCIQueryPath {
		paths := valuesFold(query, "path")
		for _, p := range paths {
			if len(p) > maxABCIPathBytes {
				return reasonParse
			}
			if isBlockedABCIPath(p) {
				return reasonSubspace
			}
		}
		if why := checkABCIQueryPagination(paths, valuesFold(query, "data"), abciDataLCDREST); why != allow {
			return why
		}
	}
	if clean == txsPath {
		var queryVals, eventVals []string
		for _, q := range valuesFold(query, "query") {
			if strings.TrimSpace(q) != "" {
				queryVals = append(queryVals, q)
			}
		}
		for _, ev := range valuesFold(query, "events") {
			if strings.TrimSpace(ev) != "" {
				eventVals = append(eventVals, ev)
			}
		}
		if len(queryVals) == 0 && len(eventVals) == 0 {
			return reasonUnbounded
		}
		for _, q := range queryVals {
			if !isBoundedSearchClauses("tx", []string{q}) {
				return reasonUnbounded
			}
		}
		if len(eventVals) > 0 && !isBoundedSearchClauses("tx", eventVals) {
			return reasonUnbounded
		}
		if hasNonExactKey(query, "limit") || hasNonExactKey(query, "page") {
			return reasonPageLimit
		}
		exactLimits := query["limit"]
		if overLimit(exactLimits, txsPageLimitMax) {
			return reasonPageLimit
		}
		pageVals := query["page"]
		if len(pageVals) > 0 {
			var maxLimit uint64
			sawDefaultLimit := false
			for _, s := range exactLimits {
				if s == "" {
					sawDefaultLimit = true
					continue
				}
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					return reasonPageLimit
				}
				if n == 0 {
					sawDefaultLimit = true
				} else if n > maxLimit {
					maxLimit = n
				}
			}
			effectiveLimit := maxLimit
			if effectiveLimit == 0 || sawDefaultLimit {
				effectiveLimit = uint64(txsPageLimitMax)
			}
			for _, s := range pageVals {
				if s == "" {
					continue
				}
				pg, ok := parseStrictPositiveUint(s)
				if !ok || pageExceedsOffset(pg, effectiveLimit) {
					return reasonPageLimit
				}
			}
		}
	}
	limitMax := pageLimitMax(clean)
	if overLimit(valuesFold(query, "pagination.limit"), limitMax) {
		return reasonPageLimit
	}
	if overLimit(valuesFold(query, "pagination.offset"), pageOffsetMax) {
		return reasonPageLimit
	}
	if !isBoundedPagePath(clean) {
		if isCountTotalTrue(valuesFold(query, "pagination.count_total")) ||
			isCountTotalTrue(valuesFold(query, "pagination.countTotal")) {
			return reasonPageLimit
		}
		// Cosmos SDK defaults CountTotal=true whenever pagination.limit is 0 or
		// omitted. Refuse missing, empty, zero, or non-exact pagination.limit on
		// unbounded paginated list routes and any non-bounded route carrying
		// pagination parameters.
		if clean == txsPath {
			for _, v := range valuesFold(query, "pagination.limit") {
				if n, ok := parseStrictPositiveUint(v); !ok || n > uint64(limitMax) {
					return reasonPageLimit
				}
			}
		} else if isUnboundedPaginatedRESTPath(clean) || hasAnyPaginationParam(query) {
			if hasNonExactKey(query, "pagination.limit") {
				return reasonPageLimit
			}
			exactPageLimits := query["pagination.limit"]
			if len(exactPageLimits) == 0 {
				return reasonPageLimit
			}
			for _, v := range exactPageLimits {
				if n, ok := parseStrictPositiveUint(v); !ok || n > uint64(limitMax) {
					return reasonPageLimit
				}
			}
		}
	}
	return allow
}

// ---- gRPC-Web bodies ------------------------------------------------------

func grpcWebMessages(contentType string, body []byte) ([][]byte, Reason) {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, reasonParse
	}
	mt = strings.ToLower(mt)
	if strings.HasPrefix(mt, "application/grpc-web-text") {
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		dec, err := base64.StdEncoding.DecodeString(string(clean))
		if err != nil {
			return nil, reasonParse
		}
		body = dec
	} else if !strings.HasPrefix(mt, "application/grpc-web") {
		return nil, reasonParse
	}
	var out [][]byte
	for len(body) > 0 {
		if len(body) < 5 {
			return nil, reasonParse
		}
		flag := body[0]
		n := binary.BigEndian.Uint32(body[1:5])
		if uint64(n) > uint64(len(body)-5) {
			return nil, reasonParse
		}
		msg := body[5 : 5+n]
		body = body[5+n:]
		if flag&grpcWebFlagCompr != 0 {
			return nil, reasonCompressed
		}
		if flag&grpcWebFlagTrailr != 0 {
			continue
		}
		if len(out) >= maxGRPCWebFrames {
			return nil, reasonParse
		}
		out = append(out, msg)
	}
	return out, allow
}

const pbMaxFieldNum = (1 << 29) - 1

type pbField struct {
	num   uint64
	wire  uint64
	value uint64
	bytes []byte
}

func pbFields(b []byte) ([]pbField, bool) {
	var out []pbField
	for len(b) > 0 {
		if len(out) >= maxPBFields {
			return nil, false
		}
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, false
		}
		b = b[n:]
		f := pbField{num: key >> 3, wire: key & 7}
		if f.num == 0 || f.num > pbMaxFieldNum {
			return nil, false
		}
		switch f.wire {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, false
			}
			f.value, b = v, b[n:]
		case 1:
			if len(b) < 8 {
				return nil, false
			}
			f.value, b = binary.LittleEndian.Uint64(b[:8]), b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return nil, false
			}
			f.bytes, b = b[n:n+int(l)], b[n+int(l):]
		case 5:
			if len(b) < 4 {
				return nil, false
			}
			f.value, b = uint64(binary.LittleEndian.Uint32(b[:4])), b[4:]
		default:
			return nil, false
		}
		out = append(out, f)
	}
	return out, true
}

// pbCompatUvarint decodes an unsigned varint up to 10 bytes, flagging
// nonCanonical when a 10th byte has high bits set (> 1).
func pbCompatUvarint(b []byte) (val uint64, n int, nonCanonical bool, ok bool) {
	for shift := uint(0); shift < 64; shift += 7 {
		if n >= len(b) {
			return 0, 0, false, false
		}
		c := b[n]
		n++
		if shift == 63 && c > 1 {
			nonCanonical = true
		}
		val |= uint64(c&0x7F) << shift
		if c < 0x80 {
			return val, n, nonCanonical, true
		}
	}
	return 0, 0, false, false
}

// skipPBGroup iteratively skips a balanced protobuf group (wire types 3 and 4).
func skipPBGroup(b []byte) ([]byte, bool) {
	depth := 1
	steps := 0
	for depth > 0 {
		if len(b) == 0 || steps >= maxPBFields {
			return nil, false
		}
		steps++
		key, n, _, ok := pbCompatUvarint(b)
		if !ok {
			return nil, false
		}
		b = b[n:]
		switch key & 7 {
		case 0:
			_, n, _, ok = pbCompatUvarint(b)
			if !ok {
				return nil, false
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, false
			}
			b = b[8:]
		case 2:
			l, n, _, ok := pbCompatUvarint(b)
			if !ok || l > uint64(len(b)-n) {
				return nil, false
			}
			b = b[n+int(l):]
		case 3:
			depth++
			if depth > maxPBGroupDepth {
				return nil, false
			}
		case 4:
			depth--
		case 5:
			if len(b) < 4 {
				return nil, false
			}
			b = b[4:]
		default:
			return nil, false
		}
	}
	return b, true
}

// pbFieldsCompat decodes embedded protobuf submessages using wire semantics
// that normalize 32-bit field numbers, skip balanced groups, and decode 10-byte
// varints while reporting whether any non-canonical encoding appeared.
func pbFieldsCompat(b []byte) ([]pbField, bool, bool) {
	var out []pbField
	nonCanonical := false
	fieldCount := 0
	for len(b) > 0 {
		if fieldCount >= maxPBFields {
			return nil, false, false
		}
		fieldCount++
		key, n, nc, ok := pbCompatUvarint(b)
		if !ok {
			return nil, false, false
		}
		if nc {
			nonCanonical = true
		}
		b = b[n:]
		rawNum := key >> 3
		fieldNum := int32(rawNum)
		if fieldNum <= 0 {
			return nil, false, false
		}
		if rawNum > pbMaxFieldNum {
			nonCanonical = true
		}
		f := pbField{num: uint64(fieldNum), wire: key & 7}
		switch f.wire {
		case 0:
			v, n, nc, ok := pbCompatUvarint(b)
			if !ok {
				return nil, false, false
			}
			if nc {
				nonCanonical = true
			}
			f.value, b = v, b[n:]
		case 1:
			if len(b) < 8 {
				return nil, false, false
			}
			f.value, b = binary.LittleEndian.Uint64(b[:8]), b[8:]
		case 2:
			l, n, nc, ok := pbCompatUvarint(b)
			if !ok || l > uint64(len(b)-n) {
				return nil, false, false
			}
			if nc {
				nonCanonical = true
			}
			f.bytes, b = b[n:n+int(l)], b[n+int(l):]
		case 3:
			rest, ok := skipPBGroup(b)
			if !ok {
				return nil, false, false
			}
			nonCanonical = true
			b = rest
			continue
		case 5:
			if len(b) < 4 {
				return nil, false, false
			}
			f.value, b = uint64(binary.LittleEndian.Uint32(b[:4])), b[4:]
		default:
			return nil, false, false
		}
		out = append(out, f)
	}
	return out, nonCanonical, true
}

var allowedLCDPostPaths = map[string]bool{
	"/cosmos/tx/v1beta1/txs":          true,
	"/cosmos/tx/v1beta1/simulate":     true,
	"/cosmos/tx/v1beta1/encode":       true,
	"/cosmos/tx/v1beta1/decode":       true,
	"/cosmos/tx/v1beta1/encode/amino": true,
	"/cosmos/tx/v1beta1/decode/amino": true,
}

var boundedGRPCWebPaths = map[string]bool{
	"/cosmos.bank.v1beta1.query/allbalances":                      true,
	"/cosmos.bank.v1beta1.query/spendablebalances":                true,
	"/cosmos.staking.v1beta1.query/validators":                    true,
	"/cosmos.staking.v1beta1.query/delegatordelegations":          true,
	"/cosmos.staking.v1beta1.query/delegatorunbondingdelegations": true,
	"/cosmos.staking.v1beta1.query/redelegations":                 true,
	"/cosmos.staking.v1beta1.query/delegatorvalidators":           true,
	"/cosmos.distribution.v1beta1.query/delegationtotalrewards":   true,
	"/cosmos.distribution.v1beta1.query/delegatorvalidators":      true,
	"/cosmos.gov.v1beta1.query/proposals":                         true,
	"/cosmos.gov.v1.query/proposals":                              true,
	"/ibc.core.channel.v1.query/channels":                         true,
	"/ibc.core.connection.v1.query/connections":                   true,
	"/ibc.core.client.v1.query/clientstates":                      true,
	"/ibc.applications.transfer.v1.query/denomtraces":             true,
}

var nonPaginatedGRPCWebPaths = map[string]bool{
	"/cosmos.bank.v1beta1.query/balance":                     true,
	"/cosmos.tx.v1beta1.service/broadcasttx":                 true,
	"/cosmos.tx.v1beta1.service/simulate":                    true,
	"/cosmos.tx.v1beta1.service/txdecode":                    true,
	"/cosmos.tx.v1beta1.service/txencode":                    true,
	"/cosmos.tx.v1beta1.service/txdecodeamino":               true,
	"/cosmos.tx.v1beta1.service/txencodeamino":               true,
	"/ibc.core.channel.v1.query/unreceivedpackets":           true,
	"/ibc.core.channel.v1.query/unreceivedacks":              true,
	"/secret.compute.v1beta1.query/querysecretcontract":      true,
	"/secret.compute.v1beta1.query/batchquerysecretcontract": true,
	"/cosmwasm.wasm.v1.query/smartcontractstate":             true,
	"/cosmwasm.wasm.v1.query/rawcontractstate":               true,
}

// unboundedPaginatedGRPCPageField maps known unbounded paginated gRPC query
// paths (lowercased) to the protobuf field number of their PageRequest field.
// On these paths, an omitted, empty, or zero-limit PageRequest triggers
// Cosmos SDK CountTotal=true full-store scans and is refused.
var unboundedPaginatedGRPCPageField = map[string]uint64{
	"/cosmos.auth.v1beta1.query/accounts":                         1,
	"/cosmos.bank.v1beta1.query/totalsupply":                      1,
	"/cosmos.bank.v1beta1.query/denomsmetadata":                   1,
	"/cosmos.bank.v1beta1.query/denomowners":                      2,
	"/cosmos.bank.v1beta1.query/denomownersbyquery":               2,
	"/cosmos.staking.v1beta1.query/validatordelegations":          2,
	"/cosmos.staking.v1beta1.query/validatorunbondingdelegations": 2,
	"/cosmos.gov.v1beta1.query/votes":                             2,
	"/cosmos.gov.v1.query/votes":                                  2,
	"/cosmos.gov.v1beta1.query/deposits":                          2,
	"/cosmos.gov.v1.query/deposits":                               2,
	"/cosmos.authz.v1beta1.query/grants":                          4,
	"/cosmos.authz.v1beta1.query/grantergrants":                   2,
	"/cosmos.authz.v1beta1.query/granteegrants":                   2,
	"/cosmos.feegrant.v1beta1.query/allowances":                   2,
	"/cosmos.feegrant.v1beta1.query/allowancesbygranter":          2,
	"/cosmos.slashing.v1beta1.query/signinginfos":                 1,
	"/cosmos.evidence.v1beta1.query/allevidence":                  1,
	"/cosmos.tx.v1beta1.service/getblockwithtxs":                  2,
	"/ibc.core.channel.v1.query/packetcommitments":                3,
	"/ibc.core.channel.v1.query/packetacknowledgements":           3,
	"/ibc.core.channel.v1.query/connectionchannels":               2,
	"/ibc.core.client.v1.query/consensusstates":                   2,
	"/ibc.core.client.v1.query/consensusstateheights":             2,
	"/cosmos.nft.v1beta1.query/nfts":                              3,
	"/cosmos.nft.v1beta1.query/classes":                           1,
	"/cosmwasm.wasm.v1.query/allcontractstate":                    2,
	"/cosmwasm.wasm.v1.query/contracthistory":                     2,
	"/cosmwasm.wasm.v1.query/contractsbycode":                     2,
	"/cosmwasm.wasm.v1.query/codes":                               1,
	"/secret.checkpoint.query/checkpointtips":                     1,
	"/secret.checkpoint.query/freshheads":                         1,
	"/secret.checkpoint.query/writers":                            1,
	"/secret.checkpoint.v1.query/checkpointtips":                  1,
	"/secret.checkpoint.v1.query/freshheads":                      1,
	"/secret.checkpoint.v1.query/writers":                         1,
	"/secret.checkpoint.v1beta1.query/checkpointtips":             1,
	"/secret.checkpoint.v1beta1.query/freshheads":                 1,
	"/secret.checkpoint.v1beta1.query/writers":                    1,
	"/secret.host.query/hosts":                                    1,
	"/secret.host.query/seats":                                    1,
	"/secret.host.query/placements":                               1,
	"/secret.host.v1.query/hosts":                                 1,
	"/secret.host.v1.query/seats":                                 1,
	"/secret.host.v1.query/placements":                            1,
	"/secret.host.v1beta1.query/hosts":                            1,
	"/secret.host.v1beta1.query/seats":                            1,
	"/secret.host.v1beta1.query/placements":                       1,
	"/secret.program.query/programs":                              1,
	"/secret.program.query/osimageproposals":                      1,
	"/secret.program.v1.query/programs":                           1,
	"/secret.program.v1.query/osimageproposals":                   1,
	"/secret.program.v1beta1.query/programs":                      1,
	"/secret.program.v1beta1.query/osimageproposals":              1,
	"/secret.cron.query/schedules":                                1,
	"/secret.cron.v1.query/schedules":                             1,
	"/secret.cron.v1beta1.query/schedules":                        1,
}

func isGRPCQueryPath(rawPath string) (string, bool) {
	if len(rawPath) > maxABCIPathBytes {
		return "", false
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(strings.TrimSpace(rawPath))))
	trimmed := strings.TrimPrefix(clean, "/")
	segs := strings.SplitN(trimmed, "/", 3)
	if len(segs) != 2 || segs[0] == "" || segs[1] == "" {
		return "", false
	}
	if !strings.Contains(segs[0], ".") {
		return "", false
	}
	return clean, true
}

func decodeABCIDataForMode(raw string, mode abciDataMode) ([][]byte, bool) {
	switch mode {
	case abciDataRPCURI:
		b, ok := decodeRPCURIData(raw)
		if !ok {
			return nil, false
		}
		return [][]byte{b}, true
	case abciDataJSONRPC:
		if b, ok := decodeABCIData(raw, true); ok {
			return [][]byte{b}, true
		}
		if b, ok := decodeABCIData(raw, false); ok {
			return [][]byte{b}, true
		}
		return nil, false
	default: // abciDataLCDREST
		if b, ok := decodeABCIData(raw, false); ok {
			return [][]byte{b}, true
		}
		return nil, false
	}
}

func checkABCIQueryPagination(paths, datas []string, mode abciDataMode) Reason {
	if len(datas) > maxABCIQueryDuplicates || len(paths) > maxABCIQueryDuplicates*4 {
		return reasonParse
	}
	var grpcPaths []string
	seen := map[string]bool{}
	addPath := func(p string) Reason {
		if clean, ok := isGRPCQueryPath(p); ok {
			if clean == grpcWebABCIQuery {
				return reasonMethod
			}
			if !seen[clean] {
				seen[clean] = true
				grpcPaths = append(grpcPaths, clean)
				if len(grpcPaths) > maxABCIQueryDuplicates {
					return reasonParse
				}
			}
		}
		return allow
	}
	for _, p := range paths {
		if why := addPath(p); why != allow {
			return why
		}
		for _, cand := range uriArgCandidates(p) {
			if why := addPath(cand); why != allow {
				return why
			}
		}
	}
	if len(grpcPaths) == 0 {
		return allow
	}
	var decoded [][]byte
	for _, raw := range datas {
		bs, ok := decodeABCIDataForMode(raw, mode)
		if !ok {
			for _, gp := range grpcPaths {
				if !nonPaginatedGRPCWebPaths[gp] {
					return reasonParse
				}
			}
			continue
		}
		decoded = append(decoded, bs...)
		if len(decoded) > maxABCIQueryDuplicates {
			return reasonParse
		}
	}
	if len(decoded) == 0 {
		decoded = [][]byte{nil}
	}
	for _, gp := range grpcPaths {
		for _, msg := range decoded {
			if why := checkGRPCMessagePagination(gp, msg, true); why != allow {
				return why
			}
		}
	}
	return allow
}

func isGRPCWebContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(mt), "application/grpc-web")
}

// checkGRPCWebPageRequest enforces PageRequest pagination bounds (limit,
// offset, count_total) on a decoded protobuf submessage whose fields in 1..5
// match cosmos.base.query.v1beta1.PageRequest wire types.
func checkGRPCWebPageRequest(sub []pbField, nonCanonical bool, limitMax uint64, allowCountTotal bool) Reason {
	if len(sub) == 0 {
		return allow
	}
	hasPageField := false
	allPageFields := true
	for _, f := range sub {
		switch f.num {
		case 1:
			if f.wire != 2 {
				return allow
			}
			hasPageField = true
		case 2, 3, 4, 5:
			if f.wire != 0 {
				return allow
			}
			hasPageField = true
		default:
			allPageFields = false
		}
	}
	var effectiveLimit uint64
	for _, f := range sub {
		switch f.num {
		case 2:
			if f.value > pageOffsetMax {
				return reasonPageLimit
			}
		case 3:
			if f.value > limitMax {
				return reasonPageLimit
			}
			effectiveLimit = f.value
		case 4:
			if f.value != 0 && !allowCountTotal {
				return reasonPageLimit
			}
		}
	}
	if nonCanonical && hasPageField {
		return reasonParse
	}
	if !allowCountTotal && hasPageField && allPageFields && effectiveLimit == 0 {
		return reasonPageLimit
	}
	return allow
}

// checkGRPCMessagePagination validates pagination and search bounds on a
// decoded protobuf request for a gRPC query/service path (used by both
// gRPC-Web on LCD and abci_query across RPC, LCD REST, and WebSocket).
func checkGRPCMessagePagination(clean string, m []byte, skipParseOnNonPaginated bool) Reason {
	if skipParseOnNonPaginated && nonPaginatedGRPCWebPaths[clean] {
		return allow
	}
	fields, ok := pbFields(m)
	if !ok {
		return reasonParse
	}
	if clean == grpcWebABCIQuery {
		var innerPaths []string
		var innerDatas [][]byte
		for _, f := range fields {
			if f.num == 2 && f.wire == 2 {
				if len(f.bytes) > maxABCIPathBytes {
					return reasonParse
				}
				p := string(f.bytes)
				if isBlockedABCIPath(p) {
					return reasonSubspace
				}
				innerPaths = append(innerPaths, p)
				if len(innerPaths) > 1 {
					return reasonParse
				}
			}
			if f.num == 1 && f.wire == 2 {
				innerDatas = append(innerDatas, f.bytes)
				if len(innerDatas) > 1 {
					return reasonParse
				}
			}
		}
		if len(innerDatas) == 0 {
			innerDatas = [][]byte{nil}
		}
		for _, p := range innerPaths {
			if innerClean, isGRPC := isGRPCQueryPath(p); isGRPC {
				if innerClean == grpcWebABCIQuery {
					return reasonMethod
				}
				for _, d := range innerDatas {
					if why := checkGRPCMessagePagination(innerClean, d, true); why != allow {
						return why
					}
				}
			}
		}
		return allow
	}
	if clean == grpcWebTxsEvent {
		var queryClauses []string
		var eventClauses []string
		var pages []uint64
		var maxLimit uint64
		sawZeroLimit := false
		for _, f := range fields {
			switch {
			case f.num == 1 && f.wire == 2:
				q := string(f.bytes)
				if strings.TrimSpace(q) != "" {
					eventClauses = append(eventClauses, q)
				}
			case f.num == 6 && f.wire == 2:
				q := string(f.bytes)
				if strings.TrimSpace(q) != "" {
					queryClauses = append(queryClauses, q)
				}
			case f.num == 4 && f.wire == 0:
				pages = append(pages, f.value)
			case f.num == 5 && f.wire == 0:
				if f.value > txsPageLimitMax {
					return reasonPageLimit
				}
				if f.value == 0 {
					sawZeroLimit = true
				} else if f.value > maxLimit {
					maxLimit = f.value
				}
			case f.num == 2 && f.wire == 2:
				sub, ok := pbFields(f.bytes)
				if !ok {
					return reasonParse
				}
				for _, s := range sub {
					switch {
					case s.num == 2 && s.wire == 0 && s.value > pageOffsetMax:
						return reasonPageLimit
					case s.num == 3 && s.wire == 0 && s.value > txsPageLimitMax:
						return reasonPageLimit
					case s.num == 4 && s.wire == 0 && s.value != 0:
						return reasonPageLimit
					}
				}
			}
		}
		if len(queryClauses) == 0 && len(eventClauses) == 0 {
			return reasonUnbounded
		}
		for _, q := range queryClauses {
			if !isBoundedSearchClauses("tx", []string{q}) {
				return reasonUnbounded
			}
		}
		if len(eventClauses) > 0 && !isBoundedSearchClauses("tx", eventClauses) {
			return reasonUnbounded
		}
		if len(pages) > 0 {
			effectiveLimit := maxLimit
			if effectiveLimit == 0 || sawZeroLimit {
				effectiveLimit = uint64(txsPageLimitMax)
			}
			for _, pg := range pages {
				if pageExceedsOffset(pg, effectiveLimit) {
					return reasonPageLimit
				}
			}
		}
		return allow
	}
	if nonPaginatedGRPCWebPaths[clean] {
		return allow
	}

	limitMax := uint64(lcdPageLimitMax)
	allowCountTotal := false
	if boundedGRPCWebPaths[clean] {
		limitMax = uint64(boundedPageMax)
		allowCountTotal = true
	}

	if reqField, isUnboundedList := unboundedPaginatedGRPCPageField[clean]; isUnboundedList {
		requirePage := true
		if clean == grpcWebPacketAcks {
			for _, f := range fields {
				if f.num == 4 && (f.wire == 0 || (f.wire == 2 && len(f.bytes) > 0)) {
					requirePage = false
					break
				}
			}
		}
		pageFound := false
		anyNonCanonical := false
		var effectiveLimit uint64
		for _, f := range fields {
			if f.num != reqField {
				continue
			}
			if f.wire != 2 {
				return reasonParse
			}
			pageFound = true
			sub, nonCanonical, ok := pbFieldsCompat(f.bytes)
			if !ok {
				return reasonParse
			}
			if nonCanonical {
				anyNonCanonical = true
			}
			for _, s := range sub {
				switch s.num {
				case 1:
					if s.wire != 2 {
						return reasonParse
					}
				case 2:
					if s.wire != 0 {
						return reasonParse
					}
					if s.value > pageOffsetMax {
						return reasonPageLimit
					}
				case 3:
					if s.wire != 0 {
						return reasonParse
					}
					if s.value > limitMax {
						return reasonPageLimit
					}
					effectiveLimit = s.value
				case 4:
					if s.wire != 0 {
						return reasonParse
					}
					if s.value != 0 {
						return reasonPageLimit
					}
				case 5:
					if s.wire != 0 {
						return reasonParse
					}
				}
			}
		}
		if anyNonCanonical {
			return reasonParse
		}
		if requirePage && (!pageFound || effectiveLimit == 0) {
			return reasonPageLimit
		}
		if pageFound && effectiveLimit == 0 {
			return reasonPageLimit
		}
		return allow
	}

	for _, f := range fields {
		if f.wire != 2 || len(f.bytes) == 0 {
			continue
		}
		if clean == grpcWebPacketAcks && f.num == 4 {
			continue
		}
		sub, nonCanonical, ok := pbFieldsCompat(f.bytes)
		if !ok {
			continue
		}
		if why := checkGRPCWebPageRequest(sub, nonCanonical, limitMax, allowCountTotal); why != allow {
			return why
		}
	}
	return allow
}

func CheckGRPCWeb(rawPath, contentType string, body []byte) Reason {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	isGRPCWeb := isGRPCWebContentType(contentType)
	if !isGRPCWeb && clean != grpcWebABCIQuery && clean != grpcWebTxsEvent {
		return allow
	}
	msgs, why := grpcWebMessages(contentType, body)
	if why != allow {
		return why
	}
	if len(msgs) == 0 {
		msgs = [][]byte{nil}
	}
	for _, m := range msgs {
		if why := checkGRPCMessagePagination(clean, m, false); why != allow {
			return why
		}
	}
	return allow
}

// ---- form bodies ----------------------------------------------------------

func bodyForm(method, contentType string, body []byte) (url.Values, bool) {
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return nil, true
	}
	if len(body) == 0 || contentType == "" {
		return nil, true
	}
	isForm := isFormContentType(contentType)
	r, err := http.NewRequest(method, "/", bytes.NewReader(body))
	if err != nil {
		return nil, !isForm
	}
	// Wrap body in MaxBytesReader so Go's ParseForm honors maxBodyBytes (16 MiB)
	// rather than stopping at its hardcoded 10 MiB default and silently skipping
	// RPC policy checks on 10..16 MiB form bodies.
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes+1)
	r.Header.Set("Content-Type", contentType)
	err = r.ParseMultipartForm(int64(len(body)) + 1)
	if r.MultipartForm != nil {
		_ = r.MultipartForm.RemoveAll()
	}
	if err != nil && !errors.Is(err, http.ErrNotMultipart) {
		if isForm {
			return nil, false
		}
		return nil, true
	}
	return r.PostForm, true
}

// CheckRPC runs the full RPC policy check for one request.
func CheckRPC(withBody bool, method, uri, contentType string, body []byte) (Reason, *RPCVerdict) {
	if method == "" || uri == "" {
		return reasonParse, nil
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" || hasDotSegment(u) {
		return reasonParse, nil
	}
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.Path
	}
	clean := cleanRPCPath(rawPath)
	if clean == "/" {
		if !withBody {
			return reasonNeedsBody, nil
		}
		v := CheckJSONRPC(body)
		return v.Reason, &v
	}
	writes := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
	if writes && !withBody {
		return reasonNeedsBody, nil
	}
	var form url.Values
	if withBody {
		var formOK bool
		form, formOK = bodyForm(method, contentType, body)
		if !formOK {
			return reasonParse, nil
		}
	}
	uriWhy := CheckRPCURI(method, u, form)
	var jsonVerdict *RPCVerdict
	if withBody && len(body) > 0 {
		trimBody := bytes.TrimSpace(body)
		isJSON := len(trimBody) > 0 && (trimBody[0] == '{' || trimBody[0] == '[')
		methodName := strings.TrimPrefix(clean, "/")
		isFormToKnown := form != nil && (argNames[methodName] != nil ||
			methodName == "broadcast_tx_sync" || methodName == "broadcast_tx_async" || methodName == "broadcast_tx_commit")
		if isJSON || !isFormToKnown {
			v := CheckJSONRPC(body)
			if v.Reason != allow {
				return v.Reason, &v
			}
			if v.HasABCIQuery || v.HasSearch || v.HasHeavyRPC {
				jsonVerdict = &v
			}
		}
	}
	if uriWhy != allow {
		return uriWhy, nil
	}
	return allow, jsonVerdict
}

// inspectRPCABCI determines whether an RPC HTTP request invokes abci_query
// (via URI /abci_query or JSON-RPC single/batch body), whether it targets a
// compute query path or transaction simulation path, any extracted contract
// addresses, and whether compute protobuf data was malformed.
func inspectRPCABCI(r *http.Request, body []byte, v *RPCVerdict) (isABCI, isCompute, isSimulate, invalid bool, contracts []string) {
	if v != nil && v.HasABCIQuery {
		isABCI = true
		if v.HasSimulateABCI {
			isSimulate = true
			if v.InvalidComputeData {
				invalid = true
			}
		}
		if v.HasComputeABCI {
			isCompute = true
			invalid = invalid || v.InvalidComputeData
			contracts = append(contracts, v.ComputeContracts...)
		}
	}
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	clean := cleanRPCPath(rawPath)
	if clean != "/abci_query" {
		if isCompute && isSimulate {
			return isABCI, isCompute, isSimulate, true, nil
		}
		return isABCI, isCompute, isSimulate, invalid, contracts
	}
	isABCI = true
	query, _ := url.ParseQuery(r.URL.RawQuery)
	form, formOK := bodyForm(r.Method, r.Header.Get("Content-Type"), body)
	if !formOK {
		return true, false, false, true, nil
	}
	pathRaws := append(valuesFold(query, "path"), valuesFold(form, "path")...)
	var computePaths []string
	for _, raw := range pathRaws {
		for _, cand := range uriArgCandidates(raw) {
			if isABCISimulatePath(cand) {
				isSimulate = true
			}
			if isABCIComputePath(cand) {
				computePaths = append(computePaths, cand)
			}
		}
	}
	if isSimulate {
		if len(computePaths) > 0 || isCompute {
			return true, true, true, true, nil
		}
		return true, false, true, invalid, nil
	}
	if len(computePaths) == 0 {
		return isABCI, isCompute, isSimulate, invalid, contracts
	}
	isCompute = true
	buckets, hasNonListing := collectSyntheticBuckets(computePaths)
	contracts = append(contracts, buckets...)
	if !hasNonListing {
		return isABCI, isCompute, false, invalid, contracts
	}
	dataRaws := append(valuesFold(query, "data"), valuesFold(form, "data")...)
	foundContract := false
	for _, raw := range dataRaws {
		b, ok := decodeRPCURIData(raw)
		if !ok {
			return true, true, false, true, nil
		}
		c, ok := extractContractFromProtobuf(b)
		if !ok {
			return true, true, false, true, nil
		}
		if hasNonListing && c != "" {
			contracts = append(contracts, c)
			foundContract = true
		}
	}
	if hasNonListing && !foundContract {
		contracts = append(contracts, syntheticUnknownContractBucket)
	}
	return isABCI, isCompute, false, invalid, contracts
}

// inspectLCDABCI determines whether an LCD request targets REST abci_query or
// gRPC-Web ABCIQuery, whether the inner path targets a compute query or
// transaction simulation, and any contract addresses or synthetic bucket keys
// extracted from its parameters.
func inspectLCDABCI(rawPath, rawQuery, contentType string, body []byte) (isABCI, isCompute, isSimulate, invalid bool, contracts []string) {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	switch clean {
	case lcdABCIQueryPath:
		query, _ := url.ParseQuery(rawQuery)
		var computePaths []string
		for _, p := range valuesFold(query, "path") {
			if isABCISimulatePath(p) {
				isSimulate = true
			}
			if isABCIComputePath(p) {
				computePaths = append(computePaths, p)
			}
		}
		if isSimulate {
			if len(computePaths) > 0 {
				return true, true, true, true, nil
			}
			return true, false, true, false, nil
		}
		if len(computePaths) == 0 {
			return true, false, false, false, nil
		}
		isCompute = true
		buckets, hasNonListing := collectSyntheticBuckets(computePaths)
		contracts = append(contracts, buckets...)
		if !hasNonListing {
			return true, true, false, false, contracts
		}
		foundContract := false
		for _, d := range valuesFold(query, "data") {
			b, ok := decodeABCIData(d, false)
			if !ok {
				return true, true, false, true, nil
			}
			c, ok := extractContractFromProtobuf(b)
			if !ok {
				return true, true, false, true, nil
			}
			if hasNonListing && c != "" {
				contracts = append(contracts, c)
				foundContract = true
			}
		}
		if hasNonListing && !foundContract {
			contracts = append(contracts, syntheticUnknownContractBucket)
		}
		return true, true, false, false, contracts
	case grpcWebABCIQuery:
		msgs, why := grpcWebMessages(contentType, body)
		if why != allow {
			return true, false, false, true, nil
		}
		for _, m := range msgs {
			fields, ok := pbFields(m)
			if !ok {
				return true, false, false, true, nil
			}
			var lastPath string
			var lastData []byte
			for _, f := range fields {
				if f.num == 2 && f.wire == 2 {
					lastPath = string(f.bytes)
				}
				if f.num == 1 && f.wire == 2 {
					lastData = f.bytes
				}
			}
			if isABCISimulatePath(lastPath) {
				isSimulate = true
				continue
			}
			if isABCIComputePath(lastPath) {
				isCompute = true
				bucket := computeSyntheticBucket(lastPath)
				if bucket != "" {
					contracts = append(contracts, bucket)
				} else {
					c, ok := extractContractFromProtobuf(lastData)
					if !ok {
						return true, true, false, true, nil
					}
					if c != "" {
						contracts = append(contracts, c)
					} else {
						contracts = append(contracts, syntheticUnknownContractBucket)
					}
				}
			}
		}
		if isCompute && isSimulate {
			return true, true, true, true, nil
		}
		return true, isCompute, isSimulate, false, contracts
	}
	return false, false, false, false, nil
}

func isFormContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mt = strings.ToLower(mt)
	return mt == "application/x-www-form-urlencoded" || strings.HasPrefix(mt, "multipart/form-data")
}

// CheckLCD runs the full LCD policy check for one request.
func CheckLCD(withBody bool, method, uri, contentType string, body []byte) Reason {
	if method == "" || uri == "" {
		return reasonParse
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" || hasDotSegment(u) {
		return reasonParse
	}
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.Path
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	isGRPCWeb := isGRPCWebContentType(contentType)
	// Reject non-canonical trailing-colon paths unconditionally.
	if strings.HasSuffix(clean, ":") {
		return reasonParse
	}
	writes := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
	if writes {
		if isFormContentType(contentType) || clean == lcdABCIQueryPath {
			return reasonParse
		}
		if method != http.MethodPost {
			return reasonMethod
		}
		if !isGRPCWeb {
			if clean == grpcWebABCIQuery || clean == grpcWebTxsEvent {
				return reasonParse
			}
			if !allowedLCDPostPaths[clean] {
				return reasonMethod
			}
		}
	}
	if isGRPCWeb && !withBody {
		return reasonNeedsBody
	}
	if why := CheckLCDURI(method, u, withBody); why != allow {
		return why
	}
	if withBody && (isGRPCWeb || clean == grpcWebABCIQuery || clean == grpcWebTxsEvent) {
		return CheckGRPCWeb(rawPath, contentType, body)
	}
	return allow
}

// isGatedLCDListOrSearch reports whether an LCD request targets a paginated
// unbounded list route or transaction search route that must pass through the
// LCD concurrency gate.
func isGatedLCDListOrSearch(method, rawPath, contentType string) bool {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	if clean == grpcWebTxsEvent {
		return true
	}
	if isGRPCWebContentType(contentType) && unboundedPaginatedGRPCPageField[clean] > 0 {
		return true
	}
	if method == http.MethodGet || method == http.MethodHead {
		if clean == txsPath || isUnboundedPaginatedRESTPath(clean) {
			return true
		}
	}
	return false
}
