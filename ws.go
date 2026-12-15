package main

// WebSocket proxy: an RFC 6455 relay that inspects every client frame,
// checks it with the JSON-RPC policy, and forwards only allowed ones.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSMessage      = 1 << 20
	defaultPingInterval = 45 * time.Second
	opContinue        = 0x0
	opText            = 0x1
	opBinary          = 0x2
	opClose           = 0x8
	opPing            = 0x9
	opPong            = 0xA
	closeProtocol     = 1002
	closeTooBig       = 1009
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
var errWSTooBig = errors.New("websocket message too big")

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

// ---- per-IP and total websocket slots -------------------------------------

type wsSlots struct {
	mu    sync.Mutex
	perIP map[string]int
	total int
}

func (s *wsSlots) acquire(ip string, perIP, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP == nil {
		s.perIP = map[string]int{}
	}
	if s.total >= max || s.perIP[ip] >= perIP {
		return false
	}
	s.perIP[ip]++
	s.total++
	return true
}

func (s *wsSlots) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

func (s *wsSlots) count() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total, len(s.perIP)
}

// ---- the handler ----------------------------------------------------------

func (g *Guard) serveWebSocket(w http.ResponseWriter, r *http.Request) {
	cfg := g.config()
	if len(cfg.rpcBackends) == 0 {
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
	if !g.ws.acquire(ip, cfg.wsPerIP, cfg.wsMax) {
		g.wsRefused.Add(1)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many websocket connections", http.StatusTooManyRequests)
		return
	}
	defer g.ws.release(ip)

	up, upBR, resp, err := g.dialWebSocket(r, key)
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
	s := &wsSession{
		g:            g,
		client:       conn,
		clientR:      brw.Reader,
		up:           up,
		upR:          upBR,
		idle:         g.wsIdle,
		pingInterval: pingInterval,
		stop:         make(chan struct{}),
	}
	s.lastActivity.Store(time.Now().UnixNano())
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

func (g *Guard) dialWebSocket(r *http.Request, key string) (net.Conn, *bufio.Reader, *http.Response, error) {
	backends := g.pickRPCBackends(3)
	var lastErr error = errors.New("no healthy backend")
	for _, b := range backends {
		addr := backendHostPort(b)
		dialer := &net.Dialer{Timeout: g.dialTimeout}
		var conn net.Conn
		var err error
		if b.Scheme == "https" {
			conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: b.Hostname()})
		} else {
			conn, err = dialer.Dial("tcp", addr)
		}
		if err != nil {
			lastErr = err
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
		return conn, br, resp, nil
	}
	return nil, nil, nil, lastErr
}

// ---- the session ----------------------------------------------------------

type wsSession struct {
	g            *Guard
	client       net.Conn
	clientR      *bufio.Reader
	up           net.Conn
	upR          *bufio.Reader
	idle         time.Duration
	pingInterval time.Duration

	clientMu     clientWriteLock
	upMu         sync.Mutex
	stop         chan struct{}
	closeOnce    sync.Once
	fragmentWait func()
	lastActivity atomic.Int64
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

func (s *wsSession) closeBoth() {
	s.closeOnce.Do(func() {
		if s.stop != nil {
			close(s.stop)
		}
		s.client.Close()
		s.up.Close()
	})
}

func (s *wsSession) refreshActivity() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *wsSession) recentlyActive() bool {
	if s.idle <= 0 {
		return false
	}
	last := s.lastActivity.Load()
	return last > 0 && time.Since(time.Unix(0, last)) < s.idle
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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
	s.closeBoth()
	<-done
	<-pingDone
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

func (s *wsSession) nodeToClient() {
	held := false
	inFragment := false
	defer func() {
		if held {
			s.clientMu.Unlock()
		}
	}()
	for {
		if s.idle > 0 {
			_ = s.up.SetReadDeadline(time.Now().Add(s.idle))
		}
		f, err := readFrameHeader(s.upR)
		if err == nil {
			s.refreshActivity()
		}
		if err != nil {
			if isTimeoutErr(err) && s.recentlyActive() {
				continue
			}
			return
		}
		if f.masked || f.rsv != 0 {
			return
		}
		if !held {
			s.clientMu.Lock()
			held = true
		}
		_ = s.client.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, err = s.client.Write(f.header)
		if err == nil {
			_, err = io.CopyN(s.client, s.upR, int64(f.length))
		}
		if err != nil {
			return
		}
		if !isControl(f.opcode) && !f.fin {
			inFragment = true
			if s.fragmentWait != nil {
				s.fragmentWait()
			}
			continue
		}
		if isControl(f.opcode) && inFragment {
			continue
		}
		inFragment = false
		s.clientMu.Unlock()
		held = false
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
	_ = s.writeClient(encodeFrame(opClose, closePayload(code, reason), false))
	_ = s.writeNode(encodeFrame(opClose, closePayload(code, reason), true))
}

func (s *wsSession) clientToNode() {
	var (
		msgOp  byte
		msg    []byte
		inMsg  bool
		closed bool
	)
	for {
		if s.idle > 0 {
			_ = s.client.SetReadDeadline(time.Now().Add(s.idle))
		}
		f, err := readFrameHeader(s.clientR)
		if err != nil {
			if isTimeoutErr(err) && s.recentlyActive() {
				continue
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
		if !ctl && uint64(len(msg))+f.length > maxWSMessage {
			s.failClient(closeTooBig, "message too big")
			return
		}
		payload := make([]byte, f.length)
		if _, err := io.ReadFull(s.clientR, payload); err != nil {
			return
		}
		for i := range payload {
			payload[i] ^= f.mask[i%4]
		}
		if ctl {
			if f.opcode == opPong {
				s.refreshActivity()
			}
			if closed {
				continue
			}
			if err := s.writeNode(encodeFrame(f.opcode, payload, true)); err != nil {
				return
			}
			if f.opcode == opClose {
				closed = true
			}
			continue
		}
		s.refreshActivity()
		if f.opcode != opContinue {
			msgOp, msg, inMsg = f.opcode, payload, true
		} else {
			msg = append(msg, payload...)
		}
		if !f.fin {
			continue
		}
		inMsg = false
		if closed {
			msg = nil
			continue
		}
		v := CheckJSONRPC(msg)
		if v.Reason == allow && len(msg) == 0 {
			v.Reason = reasonParse
		}
		if v.Reason != allow {
			s.g.wsBlocked.Add(1)
			s.g.countBlock(v.Reason, "websocket")
			if err := s.writeClient(encodeFrame(opText, JSONRPCError(v), false)); err != nil {
				return
			}
			msg = nil
			continue
		}
		if err := s.writeNode(encodeFrame(msgOp, msg, true)); err != nil {
			return
		}
		msg = nil
	}
}

