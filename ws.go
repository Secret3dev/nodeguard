package main

// WebSocket proxy: an RFC 6455 relay that inspects every client frame,
// checks it with the JSON-RPC policy, and forwards only allowed ones.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID                  = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsNoncePrefix           = "__ng_abci_"
	maxExpiredWSNonces      = 16
	maxWSMessage            = 1 << 20
	defaultPingInterval     = 45 * time.Second
	defaultWSMsgReadTimeout = 30 * time.Second
	opContinue              = 0x0
	opText                  = 0x1
	opBinary                = 0x2
	opClose                 = 0x8
	opPing                  = 0x9
	opPong                  = 0xA
	closeProtocol           = 1002
	closePolicyViolation    = 1008
	closeTooBig             = 1009
	closeTryAgainLater      = 1013
)

type wsFrame struct {
	fin     bool
	rsv     byte
	opcode  byte
	masked  bool
	mask    [4]byte
	length  uint64
	header  []byte
	payload []byte
}

var errWSProtocol = errors.New("websocket protocol error")

func readFrameHeader(r io.Reader) (wsFrame, error) {
	var f wsFrame
	var h [14]byte
	if _, err := io.ReadFull(r, h[:2]); err != nil {
		return f, err
	}
	f.fin = h[0]&0x80 != 0
	f.rsv = h[0] & 0x70
	f.opcode = h[0] & 0x0F
	f.masked = h[1]&0x80 != 0
	n := 2
	switch l := h[1] & 0x7F; l {
	case 126:
		if _, err := io.ReadFull(r, h[2:4]); err != nil {
			return f, err
		}
		f.length = uint64(binary.BigEndian.Uint16(h[2:4]))
		n = 4
	case 127:
		if _, err := io.ReadFull(r, h[2:10]); err != nil {
			return f, err
		}
		f.length = binary.BigEndian.Uint64(h[2:10])
		if f.length>>63 != 0 {
			return f, errWSProtocol
		}
		n = 10
	default:
		f.length = uint64(l)
	}
	if f.masked {
		if _, err := io.ReadFull(r, h[n:n+4]); err != nil {
			return f, err
		}
		copy(f.mask[:], h[n:n+4])
		n += 4
	}
	f.header = append([]byte(nil), h[:n]...)
	return f, nil
}

func isControl(op byte) bool { return op&0x8 != 0 }

func encodeFrameHeader(fin bool, op byte, length uint64) []byte {
	var out [10]byte
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out[0] = b0
	switch {
	case length < 126:
		out[1] = byte(length)
		return append([]byte(nil), out[:2]...)
	case length <= 0xFFFF:
		out[1] = 126
		binary.BigEndian.PutUint16(out[2:4], uint16(length))
		return append([]byte(nil), out[:4]...)
	default:
		out[1] = 127
		binary.BigEndian.PutUint64(out[2:10], length)
		return append([]byte(nil), out[:10]...)
	}
}

func encodeFrame(op byte, payload []byte, masked bool) []byte {
	out := make([]byte, 0, len(payload)+14)
	out = append(out, 0x80|op)
	mbit := byte(0)
	if masked {
		mbit = 0x80
	}
	switch l := len(payload); {
	case l < 126:
		out = append(out, mbit|byte(l))
	case l <= 0xFFFF:
		out = append(out, mbit|126, byte(l>>8), byte(l))
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(l))
		out = append(out, mbit|127)
		out = append(out, b[:]...)
	}
	if !masked {
		return append(out, payload...)
	}
	var key [4]byte
	_, _ = rand.Read(key[:])
	out = append(out, key[:]...)
	start := len(out)
	out = append(out, payload...)
	for i := range payload {
		out[start+i] ^= key[i%4]
	}
	return out
}

func closePayload(code int, reason string) []byte {
	b := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(b, uint16(code))
	return append(b, reason...)
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// ---- per-IP, per-pool, and total websocket slots --------------------------

type wsSlots struct {
	mu      sync.Mutex
	perIP   map[string]int
	perPool map[string]int
	total   int
}

func (s *wsSlots) acquire(pool, ip string, perIP, poolMax, globalMax int, reserves map[string]int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP == nil {
		s.perIP = map[string]int{}
	}
	if s.perPool == nil {
		s.perPool = map[string]int{}
	}
	if s.total >= globalMax || s.perPool[pool] >= poolMax || s.perIP[ip] >= perIP {
		return false
	}
	neededForOthers := 0
	for other, floor := range reserves {
		if other == pool || floor <= 0 {
			continue
		}
		if cur := s.perPool[other]; cur < floor {
			neededForOthers += floor - cur
		}
	}
	if s.total+1+neededForOthers > globalMax {
		return false
	}
	s.perIP[ip]++
	s.perPool[pool]++
	s.total++
	return true
}

func (s *wsSlots) release(pool, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.total < 0 {
		s.total = 0
	}
	if s.perPool[pool]--; s.perPool[pool] <= 0 {
		delete(s.perPool, pool)
	}
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

func (s *wsSlots) count() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total, len(s.perIP)
}

func (s *wsSlots) countPool(pool string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.perPool[pool]
}

// ---- the handler ----------------------------------------------------------

func (g *Guard) serveWebSocket(w http.ResponseWriter, r *http.Request) {
	cfg := g.config()
	p, ps := g.resolvePool(r.Host)
	if p == nil || ps == nil || len(p.rpcBackends) == 0 {
		http.Error(w, "no backend pool", http.StatusBadGateway)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || !headerHasToken(r.Header, "Connection", "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" || key == "" {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	if k, err := base64.StdEncoding.DecodeString(key); err != nil || len(k) != 16 {
		http.Error(w, "bad Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	ip := g.clientIP(r)
	poolMax := p.effectiveWSMax
	if poolMax <= 0 || poolMax > cfg.wsMax {
		poolMax = cfg.wsMax
	}
	perIP := cfg.wsPerIP
	if hostPerIP := cfg.wsHostPerIP(r.Host); hostPerIP > 0 {
		perIP = hostPerIP
	} else if p.wsPerIP > 0 {
		perIP = p.wsPerIP
	} else if cfg.wsExempt(r.Host) {
		ceiling := cfg.wsMax / 2
		if ceiling < cfg.wsPerIP {
			ceiling = cfg.wsPerIP
		}
		if ceiling < 1 {
			ceiling = 1
		}
		perIP = ceiling
	}
	if perIP > poolMax {
		perIP = poolMax
	}
	if !g.ws.acquire(p.name, ip, perIP, poolMax, cfg.wsMax, cfg.wsPoolReserves) {
		g.wsRefused.Add(1)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many websocket connections", http.StatusTooManyRequests)
		return
	}
	defer g.ws.release(p.name, ip)

	up, upBR, resp, backendKey, err := g.dialWebSocket(r, p, key)
	if err != nil {
		g.logf("websocket dial: %v", err)
		http.Error(w, "backend error", http.StatusBadGateway)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer up.Close()
		for k, vs := range resp.Header {
			if k == "Connection" || k == "Upgrade" || k == "Transfer-Encoding" || k == "Content-Length" {
				continue
			}
			w.Header()[k] = vs
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 64<<10))
		return
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) ||
		resp.Header.Get("Sec-WebSocket-Extensions") != "" ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		up.Close()
		http.Error(w, "backend error", http.StatusBadGateway)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		up.Close()
		http.Error(w, "websocket not supported", http.StatusInternalServerError)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	var hs strings.Builder
	hs.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&hs, "Sec-WebSocket-Accept: %s\r\n", wsAccept(key))
	if proto := resp.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		fmt.Fprintf(&hs, "Sec-WebSocket-Protocol: %s\r\n", proto)
	}
	hs.WriteString("\r\n")
	if _, err := brw.WriteString(hs.String()); err != nil || brw.Flush() != nil {
		conn.Close()
		up.Close()
		return
	}
	g.wsOpened.Add(1)
	pingInterval := defaultPingInterval
	if g.wsIdle > 0 && pingInterval >= g.wsIdle/2 {
		pingInterval = g.wsIdle / 3
		if pingInterval < 10*time.Millisecond {
			pingInterval = 10 * time.Millisecond
		}
	}
	appIdle := cfg.wsAppIdleTimeout
	if g.wsAppIdle > 0 {
		appIdle = g.wsAppIdle
	}
	msgReadTimeout := defaultWSMsgReadTimeout
	if d := time.Duration(g.wsMsgReadTimeout.Load()); d > 0 {
		msgReadTimeout = d
	}
	now := time.Now()
	s := &wsSession{
		g:              g,
		ps:             ps,
		backendKey:     backendKey,
		clientIP:       ip,
		client:         conn,
		clientR:        brw.Reader,
		up:             up,
		upR:            upBR,
		idle:           g.wsIdle,
		appIdle:        appIdle,
		msgReadTimeout: msgReadTimeout,
		pingInterval:   pingInterval,
		frameRPS:       cfg.wsMsgsPerSec,
		frameBurst:     cfg.wsMsgsBurst,
		frameTokens:    float64(cfg.wsMsgsBurst),
		frameRefill:    now,
		stop:           make(chan struct{}),
	}
	s.lastActivity.Store(now.UnixNano())
	s.lastAppActivity.Store(now.UnixNano())
	s.run()
}

func backendHostPort(b *url.URL) string {
	if b.Port() != "" {
		return b.Host
	}
	switch b.Scheme {
	case "https":
		return net.JoinHostPort(b.Hostname(), "443")
	default:
		return net.JoinHostPort(b.Hostname(), "80")
	}
}

func (g *Guard) dialWebSocket(r *http.Request, p *parsedPool, key string) (net.Conn, *bufio.Reader, *http.Response, string, error) {
	backends := g.pickRPCBackends(p, 3)
	var lastErr error = errors.New("no healthy backend")
	for _, b := range backends {
		if r.Context().Err() != nil {
			return nil, nil, nil, "", r.Context().Err()
		}
		addr := backendHostPort(b)
		dialCtx, dialCancel := context.WithTimeout(r.Context(), g.dialTimeout)
		var conn net.Conn
		var err error
		if b.Scheme == "https" {
			if g.dialFunc != nil {
				rawConn, derr := g.dial(dialCtx, "tcp", addr)
				if derr != nil {
					err = derr
				} else {
					tlsConn := tls.Client(rawConn, &tls.Config{ServerName: b.Hostname()})
					if herr := tlsConn.HandshakeContext(dialCtx); herr != nil {
						rawConn.Close()
						err = herr
					} else {
						conn = tlsConn
					}
				}
			} else {
				tlsDialer := &tls.Dialer{
					NetDialer: &net.Dialer{Timeout: g.dialTimeout},
					Config:    &tls.Config{ServerName: b.Hostname()},
				}
				conn, err = tlsDialer.DialContext(dialCtx, "tcp", addr)
			}
		} else {
			conn, err = g.dial(dialCtx, "tcp", addr)
		}
		dialCancel()
		if err != nil {
			if r.Context().Err() != nil {
				return nil, nil, nil, "", r.Context().Err()
			}
			lastErr = err
			if isDialError(err) {
				g.markRPCDialFailed(b.String())
			}
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(g.handshakeTimeout))
		out := &http.Request{
			Method:     http.MethodGet,
			URL:        &url.URL{Path: joinPath(b.Path, "/websocket"), RawQuery: r.URL.RawQuery},
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     http.Header{},
			Host:       r.Host,
		}
		out.Header.Set("Upgrade", "websocket")
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Sec-WebSocket-Key", key)
		out.Header.Set("Sec-WebSocket-Version", "13")
		for _, h := range []string{"Sec-WebSocket-Protocol", "Origin", "User-Agent",
			"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port", "X-Real-Ip"} {
			if v := r.Header.Values(h); len(v) > 0 {
				out.Header[http.CanonicalHeaderKey(h)] = append([]string(nil), v...)
			}
		}
		if err := out.Write(conn); err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		br := bufio.NewReaderSize(conn, 32<<10)
		resp, err := http.ReadResponse(br, out)
		if err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		return conn, br, resp, b.String(), nil
	}
	return nil, nil, nil, "", lastErr
}

// ---- the session ----------------------------------------------------------

type wsABCIWireReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type wsPendingABCI struct {
	release     func()
	timer       *time.Timer
	deadline    time.Time
	nonce       string
	quotedNonce []byte
	origID      json.RawMessage
}

type wsSession struct {
	g              *Guard
	ps             *poolState
	backendKey     string
	clientIP       string
	client         net.Conn
	clientR        *bufio.Reader
	up             net.Conn
	upR            *bufio.Reader
	idle           time.Duration
	appIdle        time.Duration
	msgReadTimeout time.Duration
	pingInterval   time.Duration

	frameRPS    float64
	frameBurst  int
	frameTokens float64
	frameRefill time.Time
	activeSubs  map[string]struct{}

	clientMu        clientWriteLock
	upMu            sync.Mutex
	abciMu          sync.Mutex
	abciActive      *wsPendingABCI
	expiredNonces   map[string]json.RawMessage
	expiredOrder    []string
	stop            chan struct{}
	closeClientOnce sync.Once
	closeUpOnce     sync.Once
	clientClosed    atomic.Bool
	failOnce        sync.Once
	fragmentWait    func()
	lastActivity    atomic.Int64
	lastAppActivity atomic.Int64
}

type clientWriteLock struct {
	mu      sync.Mutex
	meta    sync.Mutex
	hold    int
	waiting int
}

func (l *clientWriteLock) Lock() {
	l.meta.Lock()
	l.waiting++
	l.meta.Unlock()
	l.mu.Lock()
	l.meta.Lock()
	l.waiting--
	l.hold++
	l.meta.Unlock()
}

func (l *clientWriteLock) Unlock() {
	l.meta.Lock()
	l.hold--
	l.meta.Unlock()
	l.mu.Unlock()
}

func (l *clientWriteLock) state() (hold, waiting int) {
	l.meta.Lock()
	defer l.meta.Unlock()
	return l.hold, l.waiting
}

func (s *wsSession) closeClient() {
	s.closeClientOnce.Do(func() {
		s.clientClosed.Store(true)
		if s.stop != nil {
			close(s.stop)
		}
		s.client.Close()
	})
}

func (s *wsSession) closeUp() {
	s.closeUpOnce.Do(func() {
		s.up.Close()
	})
}

func (s *wsSession) closeBoth() {
	s.closeClient()
	s.closeUp()
}

func (s *wsSession) refreshActivity() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *wsSession) refreshAppActivity() {
	now := time.Now().UnixNano()
	s.lastActivity.Store(now)
	s.lastAppActivity.Store(now)
}

func (s *wsSession) recentlyActive() bool {
	if s.idle <= 0 {
		return false
	}
	last := s.lastActivity.Load()
	return last > 0 && time.Since(time.Unix(0, last)) < s.idle
}

func (s *wsSession) appIdleExpired() bool {
	if s.appIdle <= 0 {
		return false
	}
	last := s.lastAppActivity.Load()
	return last > 0 && time.Since(time.Unix(0, last)) >= s.appIdle
}

func (s *wsSession) nextReadDeadline(now time.Time) time.Time {
	var dl time.Time
	if s.idle > 0 {
		dl = now.Add(s.idle)
	}
	if s.appIdle > 0 {
		lastApp := s.lastAppActivity.Load()
		var appDL time.Time
		if lastApp > 0 {
			appDL = time.Unix(0, lastApp).Add(s.appIdle)
		} else {
			appDL = now.Add(s.appIdle)
		}
		if dl.IsZero() || appDL.Before(dl) {
			dl = appDL
		}
	}
	return dl
}

func isValidWSSubID(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return false
	}
	if b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			return false
		}
		return len(s) > 0 && !strings.HasPrefix(s, wsNoncePrefix)
	}
	return isValidWSABCIID(b)
}

func parseExactUnsubscribeQuery(params json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(params)
	if len(b) == 0 {
		return "", false
	}
	if b[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(b))
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return "", false
		}
		seen := map[string]bool{}
		var q string
		found := false
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return "", false
			}
			key, ok := kt.(string)
			if !ok {
				return "", false
			}
			lk := strings.ToLower(strings.TrimSpace(key))
			if seen[lk] {
				return "", false
			}
			seen[lk] = true
			var val json.RawMessage
			if err := dec.Decode(&val); err != nil {
				return "", false
			}
			if key != "query" {
				return "", false
			}
			var s string
			if json.Unmarshal(val, &s) != nil || strings.TrimSpace(s) == "" {
				return "", false
			}
			q = strings.TrimSpace(s)
			found = true
		}
		if _, err := dec.Token(); err != nil {
			return "", false
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return "", false
		}
		return q, found
	}
	if b[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(b, &arr) != nil || len(arr) != 1 {
			return "", false
		}
		var s string
		if json.Unmarshal(arr[0], &s) != nil || strings.TrimSpace(s) == "" {
			return "", false
		}
		return strings.TrimSpace(s), true
	}
	return "", false
}

func isEmptyParams(params json.RawMessage) bool {
	b := bytes.TrimSpace(params)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return true
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) == nil {
		return len(m) == 0
	}
	var a []json.RawMessage
	if json.Unmarshal(b, &a) == nil {
		return len(a) == 0
	}
	return false
}

// parseCanonicalWSUnsubOp parses a single-object JSON-RPC unsubscribe or
// unsubscribe_all request with strict lowercase keys, exact method name, and
// a non-null, non-empty ID so only valid CometBFT unsubscribe requests release
// tracked subscription slots.
func parseCanonicalWSUnsubOp(msg []byte) (subOp, bool) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(msg)))
	tok, err := dec.Token()
	if err != nil {
		return subOp{}, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return subOp{}, false
	}
	seen := map[string]bool{}
	var (
		hasID     bool
		method    string
		hasParams bool
		params    json.RawMessage
	)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return subOp{}, false
		}
		key, ok := kt.(string)
		if !ok {
			return subOp{}, false
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		if seen[lk] {
			return subOp{}, false
		}
		seen[lk] = true
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return subOp{}, false
		}
		switch key {
		case "jsonrpc":
			var ver string
			if json.Unmarshal(val, &ver) != nil || ver != "2.0" {
				return subOp{}, false
			}
		case "id":
			if !isValidWSSubID(val) {
				return subOp{}, false
			}
			hasID = true
		case "method":
			var m string
			if json.Unmarshal(val, &m) != nil {
				return subOp{}, false
			}
			method = m
		case "params":
			params = append(json.RawMessage(nil), bytes.TrimSpace(val)...)
			hasParams = true
		default:
			return subOp{}, false
		}
	}
	if _, err := dec.Token(); err != nil {
		return subOp{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return subOp{}, false
	}
	if !hasID {
		return subOp{}, false
	}
	switch method {
	case "unsubscribe":
		if !hasParams {
			return subOp{}, false
		}
		q, ok := parseExactUnsubscribeQuery(params)
		if !ok {
			return subOp{}, false
		}
		return subOp{kind: subOpUnsubscribe, query: q}, true
	case "unsubscribe_all":
		if hasParams && !isEmptyParams(params) {
			return subOp{}, false
		}
		return subOp{kind: subOpUnsubscribeAll}, true
	default:
		return subOp{}, false
	}
}

func (s *wsSession) applySubOps(ops []subOp) bool {
	if len(ops) == 0 {
		return true
	}
	next := make(map[string]struct{}, len(s.activeSubs)+len(ops))
	for k := range s.activeSubs {
		next[k] = struct{}{}
	}
	for _, op := range ops {
		switch op.kind {
		case subOpSubscribe:
			if _, exists := next[op.query]; !exists {
				if len(next) >= maxWSSubscriptionsPerSession {
					return false
				}
				next[op.query] = struct{}{}
			}
		case subOpUnsubscribe:
			delete(next, op.query)
		case subOpUnsubscribeAll:
			clear(next)
		}
	}
	s.activeSubs = next
	return true
}

func (s *wsSession) allowClientFrame() bool {
	if s.frameRPS <= 0 || s.frameBurst <= 0 {
		return true
	}
	now := time.Now()
	if s.frameRefill.IsZero() {
		s.frameTokens = float64(s.frameBurst)
		s.frameRefill = now
	} else {
		if elapsed := now.Sub(s.frameRefill).Seconds(); elapsed > 0 {
			s.frameTokens += elapsed * s.frameRPS
			if s.frameTokens > float64(s.frameBurst) {
				s.frameTokens = float64(s.frameBurst)
			}
		}
		s.frameRefill = now
	}
	if s.frameTokens < 1.0 {
		return false
	}
	s.frameTokens -= 1.0
	return true
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func newWSNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return wsNoncePrefix + hex.EncodeToString(b[:]), nil
}

func isValidWSABCIID(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return false
	}
	if b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			return false
		}
		return !strings.HasPrefix(s, wsNoncePrefix)
	}
	if b[0] == '-' || (b[0] >= '0' && b[0] <= '9') {
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil || dec.More() {
			return false
		}
		_, err := strconv.ParseFloat(string(n), 64)
		return err == nil
	}
	return false
}

func hasReservedWSNonceID(ids []json.RawMessage) bool {
	for _, raw := range ids {
		b := bytes.TrimSpace(raw)
		if len(b) > 0 && b[0] == '"' {
			var s string
			if json.Unmarshal(b, &s) == nil && strings.HasPrefix(s, wsNoncePrefix) {
				return true
			}
		}
	}
	return false
}

// parseCanonicalWSGatedRPC parses a single JSON-RPC abci_query, tx_search, or
// block_search object, rejecting duplicate case-insensitive top-level keys,
// unknown top-level keys, and any ID that is not a JSON string or number (or
// uses the reserved nonce prefix).
func parseCanonicalWSGatedRPC(msg []byte) (origID json.RawMessage, jsonrpcVer, method string, params json.RawMessage, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(msg)))
	tok, err := dec.Token()
	if err != nil {
		return nil, "", "", nil, false
	}
	if d, isDelim := tok.(json.Delim); !isDelim || d != '{' {
		return nil, "", "", nil, false
	}
	seen := map[string]bool{}
	jsonrpcVer = "2.0"
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, "", "", nil, false
		}
		key, isStr := kt.(string)
		if !isStr {
			return nil, "", "", nil, false
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		if seen[lk] {
			return nil, "", "", nil, false
		}
		seen[lk] = true
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, "", "", nil, false
		}
		switch lk {
		case "jsonrpc":
			var ver string
			if json.Unmarshal(val, &ver) != nil {
				return nil, "", "", nil, false
			}
			jsonrpcVer = ver
		case "id":
			if !isValidWSABCIID(val) {
				return nil, "", "", nil, false
			}
			origID = append(json.RawMessage(nil), bytes.TrimSpace(val)...)
		case "method":
			var m string
			if json.Unmarshal(val, &m) != nil {
				return nil, "", "", nil, false
			}
			lm := strings.ToLower(strings.TrimSpace(m))
			if lm != "abci_query" && lm != "tx_search" && lm != "block_search" && !isHeavyRPCMethod(lm) {
				return nil, "", "", nil, false
			}
			method = lm
		case "params":
			params = append(json.RawMessage(nil), bytes.TrimSpace(val)...)
		default:
			return nil, "", "", nil, false
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, "", "", nil, false
	}
	if d, isDelim := endTok.(json.Delim); !isDelim || d != '}' || dec.More() {
		return nil, "", "", nil, false
	}
	if method == "" || len(origID) == 0 {
		return nil, "", "", nil, false
	}
	return origID, jsonrpcVer, method, params, true
}

func (s *wsSession) getPendingABCI() *wsPendingABCI {
	s.abciMu.Lock()
	p := s.abciActive
	s.abciMu.Unlock()
	return p
}

func (s *wsSession) hasPendingABCI() bool {
	return s.getPendingABCI() != nil
}

func (s *wsSession) hasPendingOrExpired() bool {
	s.abciMu.Lock()
	ok := s.abciActive != nil || len(s.expiredNonces) > 0
	s.abciMu.Unlock()
	return ok
}

func (s *wsSession) recordExpiredLocked(nonce string, origID json.RawMessage) {
	if s.expiredNonces == nil {
		s.expiredNonces = make(map[string]json.RawMessage, maxExpiredWSNonces)
	}
	if _, exists := s.expiredNonces[nonce]; !exists {
		if len(s.expiredOrder) >= maxExpiredWSNonces {
			oldest := s.expiredOrder[0]
			s.expiredOrder = s.expiredOrder[1:]
			delete(s.expiredNonces, oldest)
		}
		s.expiredOrder = append(s.expiredOrder, nonce)
	}
	s.expiredNonces[nonce] = append(json.RawMessage(nil), origID...)
}

func (s *wsSession) popExpiredNonce(nonce string) (json.RawMessage, bool) {
	s.abciMu.Lock()
	defer s.abciMu.Unlock()
	origID, ok := s.expiredNonces[nonce]
	if !ok {
		return nil, false
	}
	delete(s.expiredNonces, nonce)
	for i, k := range s.expiredOrder {
		if k == nonce {
			s.expiredOrder = append(s.expiredOrder[:i], s.expiredOrder[i+1:]...)
			break
		}
	}
	return origID, true
}

func (s *wsSession) expirePendingABCI(target *wsPendingABCI) {
	s.abciMu.Lock()
	p := s.abciActive
	if p == nil || p != target {
		s.abciMu.Unlock()
		return
	}
	s.abciActive = nil
	s.recordExpiredLocked(p.nonce, p.origID)
	s.abciMu.Unlock()
	if p.release != nil {
		p.release()
	}
	if s.clientClosed.Load() {
		s.closeUp()
	}
}

func (s *wsSession) releasePendingABCI(target *wsPendingABCI) {
	s.abciMu.Lock()
	p := s.abciActive
	if p == nil || (target != nil && p != target) {
		s.abciMu.Unlock()
		return
	}
	s.abciActive = nil
	s.abciMu.Unlock()
	if p.timer != nil {
		p.timer.Stop()
	}
	if p.release != nil {
		p.release()
	}
}

// matchOversizedPrefixNonce checks if the prefix of an oversized reply contains
// an active or recently-expired guard nonce as a quoted JSON string.
func (s *wsSession) matchOversizedPrefixNonce(head []byte) (active *wsPendingABCI, quotedNonce []byte, origID json.RawMessage, matched bool) {
	s.abciMu.Lock()
	defer s.abciMu.Unlock()
	if p := s.abciActive; p != nil && bytes.Contains(head, p.quotedNonce) {
		return p, p.quotedNonce, p.origID, true
	}
	for nonce, id := range s.expiredNonces {
		qn := []byte(strconv.Quote(nonce))
		if bytes.Contains(head, qn) {
			delete(s.expiredNonces, nonce)
			for i, k := range s.expiredOrder {
				if k == nonce {
					s.expiredOrder = append(s.expiredOrder[:i], s.expiredOrder[i+1:]...)
					break
				}
			}
			return nil, qn, id, true
		}
	}
	return nil, nil, nil, false
}

// processNodeReply inspects a buffered server reply when an abci_query is in
// flight or recently timed out. It releases the active gate slot ONLY on an
// exact top-level match of the guard-generated nonce ID, restoring the client's
// original ID. Late replies for expired nonces also have their original ID
// restored without leaking the internal nonce.
func (s *wsSession) processNodeReply(payload []byte) []byte {
	b := bytes.TrimSpace(payload)
	if len(b) == 0 || b[0] != '{' {
		return payload
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil {
		return payload
	}
	rawID, hasID := obj["id"]
	if !hasID {
		return payload
	}
	var idStr string
	if json.Unmarshal(bytes.TrimSpace(rawID), &idStr) != nil || !strings.HasPrefix(idStr, wsNoncePrefix) {
		return payload
	}
	if p := s.getPendingABCI(); p != nil && idStr == p.nonce {
		obj["id"] = p.origID
		out, err := json.Marshal(obj)
		s.releasePendingABCI(p)
		if err == nil {
			return out
		}
		return payload
	}
	if origID, ok := s.popExpiredNonce(idStr); ok {
		obj["id"] = origID
		if out, err := json.Marshal(obj); err == nil {
			return out
		}
	}
	return payload
}

func (s *wsSession) run() {
	done := make(chan struct{})
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		s.pingLoop()
	}()
	go func() {
		defer close(done)
		s.nodeToClient()
		s.closeBoth()
	}()
	s.clientToNode()
	s.closeClient()
	<-pingDone
	if !s.hasPendingABCI() {
		s.closeUp()
		<-done
		s.releasePendingABCI(nil)
		return
	}
	// A gated backend call is still in flight after client disconnect: leave
	// nodeToClient draining s.up until either the matching reply arrives or
	// the backend timeout expires and releases the gate slot.
}

func (s *wsSession) pingLoop() {
	if s.pingInterval <= 0 {
		return
	}
	t := time.NewTicker(s.pingInterval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			if err := s.writeClient(encodeFrame(opPing, nil, false)); err != nil {
				return
			}
			if err := s.writeNode(encodeFrame(opPing, nil, true)); err != nil {
				return
			}
		}
	}
}

// copyUpToClientOrDrain reads exactly n bytes from upstream r, writing them to
// client w while writes succeed. If a client write fails, it finishes draining
// the remaining bytes from r into io.Discard so the upstream WebSocket frame
// stream stays aligned and reports clientWriteFailed=true with upErr=nil.
func copyUpToClientOrDrain(w io.Writer, r io.Reader, n int64) (clientWriteFailed bool, upErr error) {
	var buf [32 << 10]byte
	rem := n
	for rem > 0 {
		chunk := int64(len(buf))
		if rem < chunk {
			chunk = rem
		}
		nr, rerr := r.Read(buf[:chunk])
		if nr > 0 {
			rem -= int64(nr)
			if !clientWriteFailed {
				if _, werr := w.Write(buf[:nr]); werr != nil {
					clientWriteFailed = true
				}
			}
		}
		if rerr != nil {
			if rem == 0 && rerr == io.EOF {
				return clientWriteFailed, nil
			}
			return clientWriteFailed, rerr
		}
	}
	return clientWriteFailed, nil
}

func (s *wsSession) nodeToClient() {
	held := false
	inFragment := false
	buffering := false
	var replyOp byte
	var replyBuf bytes.Buffer
	var oversizedPending *wsPendingABCI
	defer func() {
		if held {
			s.clientMu.Unlock()
		}
		if !s.clientClosed.Load() {
			s.releasePendingABCI(nil)
		}
	}()
	for {
		if s.clientClosed.Load() {
			p := s.getPendingABCI()
			if p == nil {
				return
			}
			_ = s.up.SetReadDeadline(p.deadline.Add(time.Second))
		} else if dl := s.nextReadDeadline(time.Now()); !dl.IsZero() {
			_ = s.up.SetReadDeadline(dl)
		}
		f, err := readFrameHeader(s.upR)
		if err == nil {
			if isControl(f.opcode) {
				s.refreshActivity()
			} else {
				s.refreshAppActivity()
			}
		}
		if err != nil {
			if s.clientClosed.Load() {
				if p := s.getPendingABCI(); isTimeoutErr(err) && p != nil && time.Now().Before(p.deadline) {
					continue
				}
				return
			}
			if isTimeoutErr(err) {
				if s.appIdleExpired() {
					if held {
						s.clientMu.Unlock()
						held = false
					}
					s.failClient(closePolicyViolation, "idle timeout")
					if s.hasPendingABCI() {
						s.closeClient()
						continue
					}
					return
				}
				if s.recentlyActive() {
					continue
				}
				if s.hasPendingABCI() {
					s.closeClient()
					continue
				}
			}
			return
		}
		if f.masked || f.rsv != 0 {
			return
		}

		// When an abci_query or search is pending, buffer data messages up to
		// maxWSMessage so we can restore the client's original JSON-RPC ID and
		// release the slot on exact nonce match. Control frames still pass
		// through cleanly.
		if isControl(f.opcode) {
			if s.clientClosed.Load() {
				if _, err = io.CopyN(io.Discard, s.upR, int64(f.length)); err != nil {
					return
				}
				continue
			}
			if !held {
				s.clientMu.Lock()
				held = true
			}
			_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
			var clientWriteFailed bool
			var upErr error
			if _, werr := s.client.Write(f.header); werr != nil {
				clientWriteFailed = true
				_, upErr = io.CopyN(io.Discard, s.upR, int64(f.length))
			} else {
				clientWriteFailed, upErr = copyUpToClientOrDrain(s.client, s.upR, int64(f.length))
			}
			if clientWriteFailed {
				s.closeClient()
				if held {
					s.clientMu.Unlock()
					held = false
				}
			} else if !inFragment {
				s.clientMu.Unlock()
				held = false
			}
			if upErr != nil {
				return
			}
			if clientWriteFailed && !s.hasPendingABCI() && oversizedPending == nil {
				return
			}
			continue
		}

		// Start of a new data message.
		if !inFragment && !buffering {
			if s.hasPendingOrExpired() {
				if f.length <= maxWSMessage {
					replyBuf.Reset()
					replyOp = f.opcode
					buffering = true
					if _, err = io.CopyN(&replyBuf, s.upR, int64(f.length)); err != nil {
						return
					}
					if !f.fin {
						continue
					}
					buffering = false
					out := s.processNodeReply(replyBuf.Bytes())
					replyBuf.Reset()
					if s.clientClosed.Load() {
						if !s.hasPendingABCI() {
							return
						}
						continue
					}
					if err = s.writeClient(encodeFrame(replyOp, out, false)); err != nil {
						s.closeClient()
						if s.hasPendingABCI() {
							continue
						}
						return
					}
					continue
				}
				// Oversized (> maxWSMessage) single or initial frame while a
				// gated call is pending or expired: inspect prefix and restore
				// original ID / release active slot ONLY on exact nonce match.
				headLen := uint64(4096)
				if f.length < headLen {
					headLen = f.length
				}
				head := make([]byte, headLen)
				if _, err = io.ReadFull(s.upR, head); err != nil {
					return
				}
				hdr := f.header
				if matchedActive, qn, origID, ok := s.matchOversizedPrefixNonce(head); ok {
					head = bytes.Replace(head, qn, origID, 1)
					newLen := uint64(int64(f.length) - int64(len(qn)) + int64(len(origID)))
					hdr = encodeFrameHeader(f.fin, f.opcode, newLen)
					oversizedPending = matchedActive
				}
				if s.clientClosed.Load() {
					if _, err = io.CopyN(io.Discard, s.upR, int64(f.length-headLen)); err != nil {
						return
					}
					if !f.fin {
						inFragment = true
						continue
					}
					if oversizedPending != nil {
						s.releasePendingABCI(oversizedPending)
						oversizedPending = nil
					}
					if !s.hasPendingABCI() {
						return
					}
					continue
				}
				if !held {
					s.clientMu.Lock()
					held = true
				}
				_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
				var clientWriteFailed bool
				var upErr error
				if _, werr := s.client.Write(hdr); werr != nil {
					clientWriteFailed = true
				} else if _, werr = s.client.Write(head); werr != nil {
					clientWriteFailed = true
				}
				if clientWriteFailed {
					_, upErr = io.CopyN(io.Discard, s.upR, int64(f.length-headLen))
				} else {
					clientWriteFailed, upErr = copyUpToClientOrDrain(s.client, s.upR, int64(f.length-headLen))
				}
				if clientWriteFailed {
					s.closeClient()
					if held {
						s.clientMu.Unlock()
						held = false
					}
				}
				if upErr != nil {
					return
				}
				if !f.fin {
					inFragment = true
					if clientWriteFailed && !s.hasPendingABCI() && oversizedPending == nil {
						return
					}
					continue
				}
				if held {
					s.clientMu.Unlock()
					held = false
				}
				if oversizedPending != nil {
					s.releasePendingABCI(oversizedPending)
					oversizedPending = nil
				}
				if clientWriteFailed && !s.hasPendingABCI() {
					return
				}
				continue
			}
		}

		// Continuation frame for a message currently being buffered.
		if buffering {
			if uint64(replyBuf.Len())+f.length <= maxWSMessage {
				if _, err = io.CopyN(&replyBuf, s.upR, int64(f.length)); err != nil {
					return
				}
				if !f.fin {
					continue
				}
				buffering = false
				out := s.processNodeReply(replyBuf.Bytes())
				replyBuf.Reset()
				if s.clientClosed.Load() {
					if !s.hasPendingABCI() {
						return
					}
					continue
				}
				if err = s.writeClient(encodeFrame(replyOp, out, false)); err != nil {
					s.closeClient()
					if s.hasPendingABCI() {
						continue
					}
					return
				}
				continue
			}
			// Fragmented message crossed maxWSMessage: flush buffered prefix
			// (restoring nonce and scheduling release ONLY on exact nonce match).
			prefix := replyBuf.Bytes()
			if matchedActive, qn, origID, ok := s.matchOversizedPrefixNonce(prefix); ok {
				prefix = bytes.Replace(prefix, qn, origID, 1)
				oversizedPending = matchedActive
			}
			buffering = false
			if s.clientClosed.Load() {
				replyBuf.Reset()
				if _, err = io.CopyN(io.Discard, s.upR, int64(f.length)); err != nil {
					return
				}
				if !f.fin {
					inFragment = true
					continue
				}
				inFragment = false
				if oversizedPending != nil {
					s.releasePendingABCI(oversizedPending)
					oversizedPending = nil
				}
				if !s.hasPendingABCI() {
					return
				}
				continue
			}
			if !held {
				s.clientMu.Lock()
				held = true
			}
			_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
			var clientWriteFailed bool
			var upErr error
			if _, werr := s.client.Write(encodeFrameHeader(false, replyOp, uint64(len(prefix)))); werr != nil {
				clientWriteFailed = true
			} else if _, werr = s.client.Write(prefix); werr != nil {
				clientWriteFailed = true
			}
			replyBuf.Reset()
			if !clientWriteFailed {
				if _, werr := s.client.Write(f.header); werr != nil {
					clientWriteFailed = true
				}
			}
			if clientWriteFailed {
				_, upErr = io.CopyN(io.Discard, s.upR, int64(f.length))
			} else {
				clientWriteFailed, upErr = copyUpToClientOrDrain(s.client, s.upR, int64(f.length))
			}
			if clientWriteFailed {
				s.closeClient()
				if held {
					s.clientMu.Unlock()
					held = false
				}
			}
			if upErr != nil {
				return
			}
			if !f.fin {
				inFragment = true
				if clientWriteFailed && !s.hasPendingABCI() && oversizedPending == nil {
					return
				}
				continue
			}
			inFragment = false
			if held {
				s.clientMu.Unlock()
				held = false
			}
			if oversizedPending != nil {
				s.releasePendingABCI(oversizedPending)
				oversizedPending = nil
			}
			if clientWriteFailed && !s.hasPendingABCI() {
				return
			}
			continue
		}

		// Fast path: no pending gated call (or streaming remainder of oversized message).
		if s.clientClosed.Load() {
			if _, err = io.CopyN(io.Discard, s.upR, int64(f.length)); err != nil {
				return
			}
			if !f.fin {
				inFragment = true
				continue
			}
			inFragment = false
			if oversizedPending != nil {
				s.releasePendingABCI(oversizedPending)
				oversizedPending = nil
			}
			if !s.hasPendingABCI() {
				return
			}
			continue
		}
		if !held {
			s.clientMu.Lock()
			held = true
		}
		_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
		var clientWriteFailed bool
		var upErr error
		if _, werr := s.client.Write(f.header); werr != nil {
			clientWriteFailed = true
			_, upErr = io.CopyN(io.Discard, s.upR, int64(f.length))
		} else {
			clientWriteFailed, upErr = copyUpToClientOrDrain(s.client, s.upR, int64(f.length))
		}
		if clientWriteFailed {
			s.closeClient()
			if held {
				s.clientMu.Unlock()
				held = false
			}
		}
		if upErr != nil {
			return
		}
		if !f.fin {
			inFragment = true
			if clientWriteFailed && !s.hasPendingABCI() && oversizedPending == nil {
				return
			}
			if !clientWriteFailed && s.fragmentWait != nil {
				s.fragmentWait()
			}
			continue
		}
		inFragment = false
		if held {
			s.clientMu.Unlock()
			held = false
		}
		if oversizedPending != nil {
			s.releasePendingABCI(oversizedPending)
			oversizedPending = nil
		}
		if clientWriteFailed && !s.hasPendingABCI() {
			return
		}
	}
}

func (s *wsSession) writeClient(frame []byte) error {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.client.Write(frame)
	return err
}

func (s *wsSession) writeNode(frame []byte) error {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	_ = s.up.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.up.Write(frame)
	return err
}

func (s *wsSession) failClient(code int, reason string) {
	s.failOnce.Do(func() {
		_ = s.writeClient(encodeFrame(opClose, closePayload(code, reason), false))
		if !s.hasPendingABCI() {
			_ = s.writeNode(encodeFrame(opClose, closePayload(code, reason), true))
		}
	})
}

func (s *wsSession) clientToNode() {
	var (
		msgOp       byte
		msg         []byte
		inMsg       bool
		closed      bool
		heldBody    int64
		msgDeadline time.Time
		chunk       [bodyReadChunkBytes]byte
	)
	releaseMsg := func() {
		if heldBody > 0 {
			s.g.bodyBudget.release(s.clientIP, heldBody)
			heldBody = 0
		}
		msg = nil
	}
	defer releaseMsg()

	msgTimeout := s.msgReadTimeout
	if msgTimeout <= 0 {
		msgTimeout = defaultWSMsgReadTimeout
	}

	clampDeadline := func(now time.Time, capDL time.Time) time.Time {
		dl := s.nextReadDeadline(now)
		if !capDL.IsZero() && (dl.IsZero() || capDL.Before(dl)) {
			dl = capDL
		}
		return dl
	}

	for {
		now := time.Now()
		var hdrCap time.Time
		if inMsg {
			hdrCap = msgDeadline
		}
		if dl := clampDeadline(now, hdrCap); !dl.IsZero() {
			_ = s.client.SetReadDeadline(dl)
		}
		f, err := readFrameHeader(s.clientR)
		if err != nil {
			if isTimeoutErr(err) {
				if inMsg && !msgDeadline.IsZero() && !time.Now().Before(msgDeadline) {
					s.failClient(closePolicyViolation, "message read timeout")
					return
				}
				if s.appIdleExpired() {
					s.failClient(closePolicyViolation, "idle timeout")
					return
				}
				if s.recentlyActive() {
					continue
				}
			}
			if errors.Is(err, errWSProtocol) {
				s.failClient(closeProtocol, "protocol error")
			}
			return
		}
		s.refreshActivity()
		if !f.masked || f.rsv != 0 {
			s.failClient(closeProtocol, "protocol error")
			return
		}
		ctl := isControl(f.opcode)
		switch {
		case ctl && (f.opcode != opClose && f.opcode != opPing && f.opcode != opPong):
			s.failClient(closeProtocol, "protocol error")
			return
		case ctl && (!f.fin || f.length > 125):
			s.failClient(closeProtocol, "protocol error")
			return
		case !ctl && f.opcode != opContinue && f.opcode != opText && f.opcode != opBinary:
			s.failClient(closeProtocol, "protocol error")
			return
		case f.opcode == opContinue && !inMsg, (f.opcode == opText || f.opcode == opBinary) && inMsg:
			s.failClient(closeProtocol, "protocol error")
			return
		}
		if f.opcode != opClose && !s.allowClientFrame() {
			s.g.wsBlocked.Add(1)
			s.failClient(closePolicyViolation, "rate limit exceeded")
			return
		}
		if !ctl && uint64(len(msg))+f.length > maxWSMessage {
			s.failClient(closeTooBig, "message too big")
			return
		}

		if ctl {
			var ctlBuf [125]byte
			payload := ctlBuf[:f.length]
			if f.length > 0 {
				if dl := clampDeadline(time.Now(), time.Now().Add(msgTimeout)); !dl.IsZero() {
					_ = s.client.SetReadDeadline(dl)
				}
				if _, err := io.ReadFull(s.clientR, payload); err != nil {
					if isTimeoutErr(err) {
						s.failClient(closePolicyViolation, "message read timeout")
					}
					return
				}
				for i := range payload {
					payload[i] ^= f.mask[i%4]
				}
			}
			if f.opcode != opClose && s.appIdleExpired() {
				s.failClient(closePolicyViolation, "idle timeout")
				return
			}
			if f.opcode == opPong {
				s.refreshActivity()
			}
			if closed {
				continue
			}
			if f.opcode == opClose && s.hasPendingABCI() {
				// Do not close upstream while a gated call is still running;
				// return so run() keeps draining upstream until reply/timeout.
				return
			}
			if err := s.writeNode(encodeFrame(f.opcode, payload, true)); err != nil {
				return
			}
			if f.opcode == opClose {
				closed = true
			}
			continue
		}

		if !inMsg {
			msgOp = f.opcode
			inMsg = true
			msgDeadline = time.Now().Add(msgTimeout)
		}

		limit := s.g.config().maxInflightBodyBytes
		if limit <= 0 {
			limit = defaultMaxInflightBodyBytes
		}
		ipLimit := perIPBodyLimit(limit)

		if f.length > 0 {
			if dl := clampDeadline(time.Now(), msgDeadline); !dl.IsZero() {
				_ = s.client.SetReadDeadline(dl)
			}
			rem := f.length
			maskOff := 0
			for rem > 0 {
				want := rem
				if want > uint64(len(chunk)) {
					want = uint64(len(chunk))
				}
				n, err := s.clientR.Read(chunk[:want])
				if n > 0 {
					if !s.g.bodyBudget.tryAcquire(s.clientIP, int64(n), limit, ipLimit) {
						releaseMsg()
						s.failClient(closeTryAgainLater, "request body memory budget exhausted")
						return
					}
					heldBody += int64(n)
					for i := 0; i < n; i++ {
						chunk[i] ^= f.mask[(maskOff+i)&3]
					}
					msg = append(msg, chunk[:n]...)
					maskOff += n
					rem -= uint64(n)
				}
				if err != nil {
					if isTimeoutErr(err) {
						s.failClient(closePolicyViolation, "message read timeout")
					}
					return
				}
			}
		}

		s.refreshAppActivity()
		if !f.fin {
			continue
		}
		inMsg = false
		msgDeadline = time.Time{}
		if closed {
			releaseMsg()
			continue
		}
		v := CheckJSONRPC(msg)
		if v.Reason == allow && len(msg) == 0 {
			v.Reason = reasonParse
		}
		if v.Reason == allow && hasReservedWSNonceID(v.IDs) {
			v.Reason = reasonParse
		}
		if v.Reason == allow && (v.HasABCIQuery || v.HasSearch || v.HasHeavyRPC) && (v.Batch || v.TotalReqs != 1 || v.HasSubOp) {
			v.Reason = reasonParse
		}
		if v.Reason == allow && v.HasSubOp && (v.Batch || v.TotalReqs != 1) {
			v.Reason = reasonParse
		}
		if v.Reason == allow && v.HasSubOp {
			ops := v.SubOps
			if unsubOp, ok := parseCanonicalWSUnsubOp(msg); ok {
				ops = append(ops, unsubOp)
			}
			if len(ops) > 0 && !s.applySubOps(ops) {
				v.Reason = reasonSubscribeCap
			}
		}
		if v.Reason != allow {
			releaseMsg()
			s.g.wsBlocked.Add(1)
			s.g.countBlock(v.Reason, "websocket")
			if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
				return
			}
			continue
		}
		var pending *wsPendingABCI
		forwardMsg := msg
		if (v.HasABCIQuery || v.HasSearch || v.HasHeavyRPC) && s.ps != nil && s.backendKey != "" {
			if v.Batch || len(v.IDs) != 1 {
				releaseMsg()
				v.Reason = reasonParse
				if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
					return
				}
				continue
			}
			origID, jsonrpcVer, rpcMethod, params, ok := parseCanonicalWSGatedRPC(msg)
			if !ok {
				releaseMsg()
				v.Reason = reasonParse
				if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
					return
				}
				continue
			}
			if s.hasPendingABCI() {
				releaseMsg()
				if err := s.writeClient(encodeFrame(opText, jsonRPCBusyError(&v, "abci_query already in flight, retry"), false)); err != nil {
					return
				}
				continue
			}
			nonce, err := newWSNonce()
			if err != nil {
				releaseMsg()
				v.Reason = reasonParse
				if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
					return
				}
				continue
			}
			rewritten, err := json.Marshal(wsABCIWireReq{
				JSONRPC: jsonrpcVer,
				ID:      nonce,
				Method:  rpcMethod,
				Params:  params,
			})
			if err != nil {
				releaseMsg()
				v.Reason = reasonParse
				if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
					return
				}
				continue
			}
			var contractRel func()
			computeCap := 0
			isCompute := v.HasComputeABCI
			isSimulate := v.HasSimulateABCI
			gate := s.ps.abciGate
			gateIsHostPooled := false
			if isSimulate {
				rel, ok, simCfg := s.ps.simulateGate.acquireLimits(s.clientIP)
				if !ok {
					releaseMsg()
					if err := s.writeClient(encodeFrame(opText, jsonRPCBusyError(&v, "simulate rate limit exceeded, retry"), false)); err != nil {
						return
					}
					continue
				}
				contractRel = rel
				computeCap = simCfg.perNodeMax
				gate = s.ps.rpcSimulateGate
				gateIsHostPooled = true
			} else if isCompute {
				pc := s.ps.computeGate.getConfig()
				if pc.perContractMax > 0 || pc.perContractRPS > 0 {
					contracts := v.ComputeContracts
					if len(contracts) == 0 {
						contracts = []string{syntheticUnknownContractBucket}
					}
					rel, ok := s.ps.computeGate.contracts.acquireMany(contracts, pc.perContractMax, pc.perContractRPS, pc.perContractBurst)
					if !ok {
						releaseMsg()
						if err := s.writeClient(encodeFrame(opText, jsonRPCBusyError(&v, "per-contract compute limit exceeded, retry"), false)); err != nil {
							return
						}
						continue
					}
					contractRel = rel
				}
				computeCap = pc.perNodeMax
				gateIsHostPooled = true
			}
			acqCtx, acqCancel := context.WithCancel(context.Background())
			stopWatcher := make(chan struct{})
			go func() {
				select {
				case <-s.stop:
					acqCancel()
				case <-stopWatcher:
				}
			}()
			var b *gatedBackend
			var status int
			if gateIsHostPooled {
				b, status = gate.acquireForBackendCompute(acqCtx, s.clientIP, s.backendKey, computeCap)
			} else {
				b, status = gate.acquireForBackend(acqCtx, s.clientIP, s.backendKey, 0)
			}
			close(stopWatcher)
			acqCancel()
			if status != 0 {
				releaseMsg()
				if contractRel != nil {
					contractRel()
				}
				if status == 499 {
					return
				}
				errMsg := "abci_query queue full, retry"
				if isSimulate {
					errMsg = "simulate queue full, retry"
				}
				if status == http.StatusServiceUnavailable {
					errMsg = "no healthy backend"
				}
				if err := s.writeClient(encodeFrame(opText, jsonRPCBusyError(&v, errMsg), false)); err != nil {
					return
				}
				continue
			}
			quotedNonce := []byte(strconv.Quote(nonce))
			forwardMsg = rewritten
			timeout := gate.backendTimeout()
			var relOnce sync.Once
			pending = &wsPendingABCI{
				deadline:    time.Now().Add(timeout),
				nonce:       nonce,
				quotedNonce: quotedNonce,
				origID:      origID,
				release: func() {
					relOnce.Do(func() {
						gate.releaseCompute(b, gateIsHostPooled, s.clientIP)
						if contractRel != nil {
							contractRel()
						}
					})
				},
			}
			s.abciMu.Lock()
			if s.clientClosed.Load() {
				s.abciMu.Unlock()
				pending.release()
				return
			}
			pending.timer = time.AfterFunc(timeout, func() {
				s.expirePendingABCI(pending)
			})
			s.abciActive = pending
			s.abciMu.Unlock()
		}
		err = s.writeNode(encodeFrame(msgOp, forwardMsg, true))
		releaseMsg()
		if err != nil {
			if pending != nil {
				s.releasePendingABCI(pending)
			}
			return
		}
	}
}
