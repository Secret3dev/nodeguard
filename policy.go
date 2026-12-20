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
	maxSubscribeQueryLen         = 512
	maxSubscribePredicates       = 8
	maxWSSubscriptionsPerSession = 5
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

func isUnboundedSearch(q string) bool {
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
	if isUnboundedSearch(q) {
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

func checkMethodArgs(method string, args map[string][]string) Reason {
	switch method {
	case "abci_query":
		for _, p := range args["path"] {
			if isBlockedABCIPath(p) {
				return reasonSubspace
			}
		}
	case "tx_search", "block_search":
		qs := args["query"]
		if len(qs) == 0 {
			return reasonUnbounded
		}
		for _, q := range qs {
			if isUnboundedSearch(q) {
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

func CheckRPCURI(method string, u *url.URL, form url.Values) Reason {
	clean := strings.ToLower(path.Clean("/" + u.Path))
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
	return checkMethodArgs(name, args)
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
			lk := strings.ToLower(strings.TrimSpace(key))
			if lk == an {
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
	var a []json.RawMessage
	if json.Unmarshal(params, &a) == nil {
		if len(a) == 0 {
			args[names[0]] = []string{""}
			return args, true
		}
		s, ok := stringArg(a[0])
		if !ok {
			return nil, false
		}
		args[names[0]] = []string{s}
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
	return checkMethodArgs(method, args)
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
	HasComputeABCI     bool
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
	for dec.More() {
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
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) == nil {
		var vals []string
		for k, raw := range m {
			if strings.EqualFold(strings.TrimSpace(k), "data") {
				s, ok := stringArg(raw)
				if !ok {
					return nil, false
				}
				if s != "" {
					vals = append(vals, s)
				}
			}
		}
		return vals, true
	}
	var a []json.RawMessage
	if json.Unmarshal(params, &a) == nil {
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
	for dec.More() {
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
	for _, p := range args["path"] {
		if isABCIComputePath(p) {
			computePaths = append(computePaths, p)
		}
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
		}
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
	for {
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
		type parsedReq struct {
			req rpcRequest
			raw json.RawMessage
		}
		var reqs []parsedReq
		if len(raw) > 0 && raw[0] == '[' {
			var elems []json.RawMessage
			if json.Unmarshal(raw, &elems) != nil {
				v.Reason = reasonParse
				return v
			}
			if len(elems) > maxJSONRPCBatch || totalReqs+len(elems) > maxJSONRPCBatch {
				v.Reason = reasonParse
				v.Batch = false
				v.IDs = nil
				return v
			}
			if first {
				v.Batch = true
			}
			for _, e := range elems {
				var r rpcRequest
				if json.Unmarshal(e, &r) != nil {
					v.Reason = reasonParse
					return v
				}
				reqs = append(reqs, parsedReq{req: r, raw: e})
			}
		} else {
			if totalReqs+1 > maxJSONRPCBatch {
				v.Reason = reasonParse
				v.Batch = false
				v.IDs = nil
				return v
			}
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
			if why := checkRPCRequest(r); why != allow && v.Reason == allow {
				v.Reason = why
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
		}
	}
	v.TotalReqs = totalReqs
	if abciCount > 1 || (v.HasComputeABCI && (v.Batch || totalReqs > 1)) {
		if v.Reason == allow {
			v.Reason = reasonBatchABCI
		}
	}
	return v
}

func JSONRPCError(v RPCVerdict) []byte {
	one := func(id json.RawMessage) map[string]any {
		if len(bytes.TrimSpace(id)) == 0 {
			id = json.RawMessage("null")
		}
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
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
		for _, p := range valuesFold(query, "path") {
			if isBlockedABCIPath(p) {
				return reasonSubspace
			}
		}
	}
	if clean == txsPath {
		qs := append(valuesFold(query, "query"), valuesFold(query, "events")...)
		nonEmpty := false
		for _, q := range qs {
			if strings.TrimSpace(q) == "" {
				continue
			}
			nonEmpty = true
			if isUnboundedSearch(q) {
				return reasonUnbounded
			}
		}
		if !nonEmpty {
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
	if overLimit(valuesFold(query, "pagination.limit"), pageLimitMax(clean)) {
		return reasonPageLimit
	}
	if overLimit(valuesFold(query, "pagination.offset"), pageOffsetMax) {
		return reasonPageLimit
	}
	if !isBoundedPagePath(clean) &&
		(isCountTotalTrue(valuesFold(query, "pagination.count_total")) ||
			isCountTotalTrue(valuesFold(query, "pagination.countTotal"))) {
		return reasonPageLimit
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
	for depth > 0 {
		if len(b) == 0 {
			return nil, false
		}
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
	for len(b) > 0 {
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
		}
	}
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
		case 4:
			if f.value != 0 && !allowCountTotal {
				return reasonPageLimit
			}
		}
	}
	if nonCanonical && hasPageField {
		return reasonParse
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
	limitMax := uint64(lcdPageLimitMax)
	allowCountTotal := false
	if boundedGRPCWebPaths[clean] {
		limitMax = uint64(boundedPageMax)
		allowCountTotal = true
	}
	for _, m := range msgs {
		fields, ok := pbFields(m)
		if !ok {
			return reasonParse
		}
		if clean == grpcWebABCIQuery {
			for _, f := range fields {
				if f.num == 2 && f.wire == 2 && isBlockedABCIPath(string(f.bytes)) {
					return reasonSubspace
				}
			}
			continue
		}
		if clean == grpcWebTxsEvent {
			bounded := false
			var pages []uint64
			var maxLimit uint64
			sawZeroLimit := false
			for _, f := range fields {
				switch {
				case (f.num == 1 || f.num == 6) && f.wire == 2:
					q := string(f.bytes)
					if strings.TrimSpace(q) == "" {
						continue
					}
					bounded = true
					if isUnboundedSearch(q) {
						return reasonUnbounded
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
			if !bounded {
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
			continue
		}
		if nonPaginatedGRPCWebPaths[clean] {
			continue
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
	}
	return allow
}

// ---- form bodies ----------------------------------------------------------

func bodyForm(method, contentType string, body []byte) url.Values {
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return nil
	}
	if len(body) == 0 || contentType == "" {
		return nil
	}
	r, err := http.NewRequest(method, "/", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	r.Header.Set("Content-Type", contentType)
	_ = r.ParseMultipartForm(int64(len(body)) + 1)
	if r.MultipartForm != nil {
		_ = r.MultipartForm.RemoveAll()
	}
	return r.PostForm
}

// CheckRPC runs the full RPC policy check for one request.
func CheckRPC(withBody bool, method, uri, contentType string, body []byte) (Reason, *RPCVerdict) {
	if method == "" || uri == "" {
		return reasonParse, nil
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return reasonParse, nil
	}
	clean := strings.ToLower(path.Clean("/" + u.Path))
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
		form = bodyForm(method, contentType, body)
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
			if v.HasABCIQuery {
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
// compute query path, any extracted contract addresses, and whether compute
// protobuf data was malformed.
func inspectRPCABCI(r *http.Request, body []byte, v *RPCVerdict) (isABCI, isCompute, invalid bool, contracts []string) {
	if v != nil && v.HasABCIQuery {
		isABCI = true
		if v.HasComputeABCI {
			isCompute = true
			invalid = v.InvalidComputeData
			contracts = append(contracts, v.ComputeContracts...)
		}
	}
	rawPath := r.URL.Path
	if r.URL.RawPath != "" {
		rawPath = r.URL.RawPath
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	if clean != "/abci_query" {
		return isABCI, isCompute, invalid, contracts
	}
	isABCI = true
	query, _ := url.ParseQuery(r.URL.RawQuery)
	form := bodyForm(r.Method, r.Header.Get("Content-Type"), body)
	pathRaws := append(valuesFold(query, "path"), valuesFold(form, "path")...)
	var computePaths []string
	for _, raw := range pathRaws {
		for _, cand := range uriArgCandidates(raw) {
			if isABCIComputePath(cand) {
				computePaths = append(computePaths, cand)
			}
		}
	}
	if len(computePaths) == 0 {
		return isABCI, isCompute, invalid, contracts
	}
	isCompute = true
	buckets, hasNonListing := collectSyntheticBuckets(computePaths)
	contracts = append(contracts, buckets...)
	if !hasNonListing {
		return isABCI, isCompute, invalid, contracts
	}
	dataRaws := append(valuesFold(query, "data"), valuesFold(form, "data")...)
	for _, raw := range dataRaws {
		b, ok := decodeABCIData(raw, true)
		if !ok {
			return true, true, true, nil
		}
		c, ok := extractContractFromProtobuf(b)
		if !ok {
			return true, true, true, nil
		}
		if hasNonListing && c != "" {
			contracts = append(contracts, c)
		}
	}
	return isABCI, isCompute, invalid, contracts
}

// inspectLCDABCI determines whether an LCD request targets REST abci_query or
// gRPC-Web ABCIQuery, whether the inner path targets a compute query, and any
// contract addresses or synthetic bucket keys extracted from its parameters.
func inspectLCDABCI(rawPath, rawQuery, contentType string, body []byte) (isABCI, isCompute, invalid bool, contracts []string) {
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	switch clean {
	case lcdABCIQueryPath:
		query, _ := url.ParseQuery(rawQuery)
		var computePaths []string
		for _, p := range valuesFold(query, "path") {
			if isABCIComputePath(p) {
				computePaths = append(computePaths, p)
			}
		}
		if len(computePaths) == 0 {
			return true, false, false, nil
		}
		isCompute = true
		buckets, hasNonListing := collectSyntheticBuckets(computePaths)
		contracts = append(contracts, buckets...)
		if !hasNonListing {
			return true, true, false, contracts
		}
		for _, d := range valuesFold(query, "data") {
			b, ok := decodeABCIData(d, false)
			if !ok {
				return true, true, true, nil
			}
			c, ok := extractContractFromProtobuf(b)
			if !ok {
				return true, true, true, nil
			}
			if hasNonListing && c != "" {
				contracts = append(contracts, c)
			}
		}
		return true, true, false, contracts
	case grpcWebABCIQuery:
		msgs, why := grpcWebMessages(contentType, body)
		if why != allow {
			return true, false, true, nil
		}
		for _, m := range msgs {
			fields, ok := pbFields(m)
			if !ok {
				return true, false, true, nil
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
			if isABCIComputePath(lastPath) {
				isCompute = true
				bucket := computeSyntheticBucket(lastPath)
				if bucket != "" {
					contracts = append(contracts, bucket)
				} else {
					c, ok := extractContractFromProtobuf(lastData)
					if !ok {
						return true, true, true, nil
					}
					if c != "" {
						contracts = append(contracts, c)
					}
				}
			}
		}
		return true, isCompute, false, contracts
	}
	return false, false, false, nil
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
	if err != nil || u.Scheme != "" || u.Host != "" {
		return reasonParse
	}
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.Path
	}
	clean := strings.ToLower(path.Clean("/" + decodePathLenient(rawPath)))
	isGRPCWeb := isGRPCWebContentType(contentType)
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
