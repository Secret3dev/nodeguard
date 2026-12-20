package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- fake backends --------------------------------------------------------

type fakeRPC struct {
	srv      *httptest.Server
	health   atomic.Int32
	upgrades atomic.Int32
	mu       sync.Mutex
	got      []string
	silent   bool
}

func newFakeRPC(t *testing.T) *fakeRPC {
	f := &fakeRPC{}
	f.health.Store(200)
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRPC) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.got...)
}

func (f *fakeRPC) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		w.WriteHeader(int(f.health.Load()))
		return
	}
	if r.URL.Path == "/status" {
		w.WriteHeader(int(f.health.Load()))
		fmt.Fprint(w, `{"result":{"sync_info":{"catching_up":false}}}`)
		return
	}
	if r.URL.Path == "/websocket" {
		f.upgrades.Add(1)
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if f.silent {
			time.Sleep(2 * time.Second)
			return
		}
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		brw.Flush()
		var msg []byte
		var op byte
		for {
			frame, err := readFrameHeader(brw)
			if err != nil {
				return
			}
			if !frame.masked {
				return
			}
			p := make([]byte, frame.length)
			if _, err := io.ReadFull(brw, p); err != nil {
				return
			}
			for i := range p {
				p[i] ^= frame.mask[i%4]
			}
			switch frame.opcode {
			case opClose:
				conn.Write(encodeFrame(opClose, p, false))
				return
			case opPing:
				conn.Write(encodeFrame(opPong, p, false))
				continue
			case opPong:
				continue
			case opContinue:
				msg = append(msg, p...)
			default:
				op, msg = frame.opcode, p
			}
			if !frame.fin {
				continue
			}
			f.mu.Lock()
			f.got = append(f.got, string(msg))
			f.mu.Unlock()
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			json.Unmarshal(msg, &req)
			out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"method": req.Method, "op": op}})
			conn.Write(encodeFrame(opText, out, false))
		}
	}

	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	if len(body) > 0 {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","result":{"echo":%q}}`, string(body))
	} else {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","result":{"path":%q}}`, r.URL.RequestURI())
	}
}

type fakeLCD struct {
	name     string
	srv      *httptest.Server
	cur      atomic.Int64
	max      atomic.Int64
	hits     atomic.Int64
	health   atomic.Int64
	delay    time.Duration
	holdCh   atomic.Pointer[chan struct{}]
	canceled atomic.Int64
	lastReq  atomic.Value
	lastBody atomic.Value
}

func newFakeLCD(t *testing.T, name string, delay time.Duration) *fakeLCD {
	f := &fakeLCD{name: name, delay: delay}
	f.health.Store(http.StatusOK)
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeLCD) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		w.WriteHeader(int(f.health.Load()))
		return
	}
	n := f.cur.Add(1)
	defer f.cur.Add(-1)
	for {
		m := f.max.Load()
		if n <= m || f.max.CompareAndSwap(m, n) {
			break
		}
	}
	f.hits.Add(1)
	body, _ := io.ReadAll(r.Body)
	f.lastReq.Store(r.Clone(context.Background()))
	f.lastBody.Store(string(body))
	if p := f.holdCh.Load(); p != nil {
		select {
		case <-*p:
		case <-r.Context().Done():
			f.canceled.Add(1)
			return
		}
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-r.Context().Done():
			f.canceled.Add(1)
			return
		}
	}
	w.Header().Set("X-Backend", f.name)
	fmt.Fprintf(w, `{"backend":%q}`, f.name)
}

func (f *fakeLCD) holdAll() chan struct{} {
	ch := make(chan struct{})
	f.holdCh.Store(&ch)
	return ch
}

func (f *fakeLCD) stopHolding() { f.holdCh.Store(nil) }

// ---- test helpers ---------------------------------------------------------

func testConfig(t *testing.T, rpcURLs []string, lcdURLs []string) *settings {
	t.Helper()
	var rpc []BackendEntry
	for i, u := range rpcURLs {
		rpc = append(rpc, BackendEntry{Name: fmt.Sprintf("rpc%d", i), URL: u, HealthURL: u + "/health"})
	}
	var lcd []BackendEntry
	for i, u := range lcdURLs {
		lcd = append(lcd, BackendEntry{Name: fmt.Sprintf("lcd%d", i), URL: u, HealthURL: u + "/health"})
	}
	raw, _ := json.Marshal(Config{
		RPCBackends: rpc,
		LCDBackends: lcd,
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func testConfigCompute(t *testing.T, lcdURLs []string, perNode, queueMax, queueTimeoutMS int) *settings {
	t.Helper()
	var lcd []BackendEntry
	for i, u := range lcdURLs {
		lcd = append(lcd, BackendEntry{Name: fmt.Sprintf("lcd%d", i), URL: u, HealthURL: u + "/health"})
	}
	c := Config{
		LCDBackends: lcd,
		Compute: ComputeConfig{
			PerNodeMax:     perNode,
			QueueTimeoutMS: queueTimeoutMS,
		},
		HealthIntervalMS: 25,
		HealthTimeoutMS:  500,
	}
	q := queueMax
	c.Compute.QueueMax = &q
	raw, _ := json.Marshal(c)
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func startGuard(t *testing.T, cfg *settings) (*Guard, string, string) {
	t.Helper()
	g := NewGuard(cfg, t.Logf)
	g.wsIdle = 10 * time.Second
	g.handshakeTimeout = 2 * time.Second
	g.ProbeAll(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	go g.HealthLoop(ctx)

	rpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lcdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rpcSrv := NewServer(&RPCHandler{guard: g})
	lcdSrv := NewServer(&LCDHandler{guard: g})
	go rpcSrv.Serve(rpcLn)
	go lcdSrv.Serve(lcdLn)
	t.Cleanup(func() {
		cancel()
		rpcSrv.Close()
		lcdSrv.Close()
	})
	return g, rpcLn.Addr().String(), lcdLn.Addr().String()
}

func httpGet(t *testing.T, url string) (int, http.Header, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func httpGetIP(t *testing.T, rawURL, ip string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ip != "" {
		req.Header.Set("X-Forwarded-For", ip)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func httpPostIP(t *testing.T, rawURL, contentType, ip string, body []byte) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if ip != "" {
		req.Header.Set("X-Forwarded-For", ip)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func testBech32Addr(hrp string, seed uint64) string {
	var data5 [32]byte
	for i := 0; i < 12; i++ {
		data5[31-i] = byte((seed >> uint(i*5)) & 31)
	}
	vals := append(bech32HRPExpand(hrp), data5[:]...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(vals) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, b := range data5 {
		sb.WriteByte(bech32Charset[b])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Charset[(mod>>uint(5*(5-i)))&31])
	}
	return sb.String()
}

func dialGuard(t *testing.T, addr, host, ip string) (*wsClient, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(conn, "GET /websocket HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"+
		"X-Forwarded-For: %s\r\n\r\n", host, key, ip)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == 101 && resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		t.Fatalf("accept header %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}
	if resp.StatusCode == 101 && resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		t.Fatal("an extension was agreed")
	}
	c := &wsClient{t: t, conn: conn, br: br}
	t.Cleanup(func() { conn.Close() })
	return c, resp
}

// ---- RPC proxy tests ------------------------------------------------------

func TestRPCProxyAllowedGET(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	code, _, body := httpGet(t, "http://"+rpcAddr+"/status")
	if code != 200 || !strings.Contains(body, "catching_up") {
		t.Fatalf("GET /status: %d %s", code, body)
	}
}

func TestRPCProxyAllowedPOST(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "echo") {
		t.Fatalf("POST /: %d %s", resp.StatusCode, string(b))
	}
}

func TestRPCProxyBlockedMethod(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	code, _, body := httpGet(t, "http://"+rpcAddr+"/net_info")
	if code != 403 || !strings.Contains(body, "error") {
		t.Fatalf("GET /net_info: %d %s", code, body)
	}
}

func TestRPCProxyBlockedPOST(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"genesis"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(b), `"id":3`) {
		t.Fatalf("blocked POST: %d %s", resp.StatusCode, string(b))
	}
}

func TestRPCProxySubspaceBlocked(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/subspace"`)
	if code != 403 {
		t.Fatalf("subspace GET: %d", code)
	}
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"abci_query","params":["/store/acc/subspace"]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("subspace POST: %d", resp.StatusCode)
	}
}

func TestRPCProxyOversizeBody(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(strings.Repeat(" ", maxBodyBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: %d", resp.StatusCode)
	}
}

func TestRPCProxyNoBackend(t *testing.T) {
	_, rpcAddr, _ := startGuard(t, testConfig(t, nil, nil))
	code, _, _ := httpGet(t, "http://"+rpcAddr+"/status")
	if code != http.StatusBadGateway {
		t.Fatalf("no backend: %d", code)
	}
}

// ---- LCD proxy tests ------------------------------------------------------

func TestLCDProxyAllowed(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))
	code, _, body := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc")
	if code != 200 || !strings.Contains(body, "lcd0") {
		t.Fatalf("LCD allowed: %d %s", code, body)
	}
}

func TestLCDProxyBlockedPageLimit(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))
	code, _, body := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.limit=10000")
	if code != 400 || !strings.Contains(body, "code") {
		t.Fatalf("LCD page limit: %d %s", code, body)
	}
	if lcd.hits.Load() != 0 {
		t.Fatal("blocked request reached backend")
	}
}

func TestLCDProxyUnboundedTxSearch(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))
	code, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs?query=tx.height%3E0")
	if code != 403 {
		t.Fatalf("unbounded txs: %d", code)
	}
}

// ---- Compute gate tests ---------------------------------------------------

func TestComputePerNodeCap(t *testing.T) {
	fakes := []*fakeLCD{
		newFakeLCD(t, "a", 15*time.Millisecond),
		newFakeLCD(t, "b", 15*time.Millisecond),
		newFakeLCD(t, "c", 15*time.Millisecond),
	}
	var urls []string
	for _, f := range fakes {
		urls = append(urls, f.srv.URL)
	}
	cfg := testConfigCompute(t, urls, 5, 200, 20000)
	_, _, lcdAddr := startGuard(t, cfg)

	const clients = 100
	const rounds = 3
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := fmt.Sprintf("203.0.113.%d", (i%200)+1)
			for r := 0; r < rounds; r++ {
				code, _, _ := httpGetIP(t, fmt.Sprintf("http://"+lcdAddr+"/compute/v1beta1/query/x?i=%d", i), ip)
				if code != http.StatusOK {
					bad.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d queries failed", n)
	}
	for _, f := range fakes {
		if m := f.max.Load(); m > 5 {
			t.Fatalf("backend %s saw %d concurrent queries; per_node_max is 5", f.name, m)
		}
	}
}

func TestComputeSecretPrefix(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	code, _, body := httpGet(t, "http://"+lcdAddr+"/secret/compute/v1beta1/query/secret1contract/abcd")
	if code != 200 || !strings.Contains(body, `"a"`) {
		t.Fatalf("/secret/compute: %d %s", code, body)
	}
}

func TestComputeQueueOverflow429(t *testing.T) {
	f := newFakeLCD(t, "a", 0)
	hold := f.holdAll()
	cfg := testConfigCompute(t, []string{f.srv.URL}, 1, 2, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	codes := make(chan int, 3)
	for i := 0; i < 3; i++ {
		go func(idx int) {
			c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/q", fmt.Sprintf("198.51.100.%d", idx+1))
			codes <- c
		}(i)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if f.cur.Load() == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	code, hdr, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/q", "198.51.100.99")
	if code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "1" {
		t.Fatalf("overflow: %d Retry-After=%q", code, hdr.Get("Retry-After"))
	}
	close(hold)
	for i := 0; i < 3; i++ {
		<-codes
	}
}

func TestComputeNoHealthy503(t *testing.T) {
	f := newFakeLCD(t, "a", 0)
	f.health.Store(http.StatusServiceUnavailable)
	cfg := testConfigCompute(t, []string{f.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/q")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", code)
	}
}

func TestComputePathEscapeDoesNotUseGate(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)

	// Paths containing dot segments are rejected before reaching backends.
	code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/../cosmos/bank/v1beta1/balances/x")
	if code != http.StatusBadRequest {
		t.Fatalf("dot-segment path: got %d, want 400", code)
	}
}

// ---- WebSocket tests ------------------------------------------------------

func TestWebSocketKeyPassesSubspaceBlocked(t *testing.T) {
	rpc := newFakeRPC(t)
	g, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	c, resp := dialGuard(t, rpcAddr, "localhost", "192.0.2.10")
	if resp.StatusCode != 101 {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}

	key := `{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`
	if out := c.call(key); out["result"] == nil {
		t.Fatalf("key query: %v", out)
	}
	sub := `{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/store/acc/subspace","data":"01"}}`
	if out := c.call(sub); out["error"] == nil || out["id"] != float64(2) {
		t.Fatalf("subspace: %v", out)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":4,"method":"tx_search","params":{"query":"tx.height>0"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"net_info"}`,
		`not json`,
	} {
		if out := c.call(body); out["error"] == nil {
			t.Fatalf("not refused: %v", out)
		}
	}
	for _, m := range rpc.messages() {
		if strings.Contains(m, "subspace") || strings.Contains(m, "net_info") || strings.Contains(m, "not json") {
			t.Fatalf("blocked message reached node: %s", m)
		}
	}
	if g.wsBlocked.Load() < 3 {
		t.Fatalf("ws_blocked %d", g.wsBlocked.Load())
	}
}

func TestWebSocketPerIPCap(t *testing.T) {
	rpc := newFakeRPC(t)
	g, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	for i := 0; i < 16; i++ {
		_, resp := dialGuard(t, rpcAddr, "localhost", "198.51.100.7")
		if resp.StatusCode != 101 {
			t.Fatalf("conn %d: %d", i, resp.StatusCode)
		}
	}
	_, resp := dialGuard(t, rpcAddr, "localhost", "198.51.100.7")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("17th: %d", resp.StatusCode)
	}
	c, resp := dialGuard(t, rpcAddr, "localhost", "198.51.100.8")
	if resp.StatusCode != 101 {
		t.Fatalf("another IP: %d", resp.StatusCode)
	}
	if out := c.call(`{"jsonrpc":"2.0","id":1,"method":"status"}`); out["result"] == nil {
		t.Fatal(out)
	}
	if g.wsRefused.Load() < 1 {
		t.Fatalf("refused %d", g.wsRefused.Load())
	}
}

func TestWebSocketProtocolErrors(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	expectClose := func(c *wsClient, code int) {
		t.Helper()
		op, p := c.read()
		if op != opClose || len(p) < 2 || int(binary.BigEndian.Uint16(p)) != code {
			t.Fatalf("want close %d, got op %d %v", code, op, p)
		}
	}
	c, _ := dialGuard(t, rpcAddr, "localhost", "192.0.2.12")
	c.conn.Write(encodeFrame(opText, []byte(`{"method":"genesis"}`), false))
	expectClose(c, closeProtocol)

	c, _ = dialGuard(t, rpcAddr, "localhost", "192.0.2.12")
	c.send(opContinue, []byte("x"))
	expectClose(c, closeProtocol)

	c, _ = dialGuard(t, rpcAddr, "localhost", "192.0.2.12")
	c.sendFrame(false, opText, bytes.Repeat([]byte(" "), maxWSMessage))
	c.sendFrame(true, opContinue, []byte("  "))
	expectClose(c, closeTooBig)
}

func TestWebSocketFragmentsAndControl(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	c, _ := dialGuard(t, rpcAddr, "localhost", "192.0.2.11")

	body := `{"jsonrpc":"2.0","id":1,"method":"abci_query","params":["/store/acc/subspace"]}`
	c.sendFrame(false, opText, []byte(body[:20]))
	c.sendFrame(false, opContinue, []byte(body[20:50]))
	c.send(opPing, []byte("hi"))
	if op, p := c.read(); op != opPong || string(p) != "hi" {
		t.Fatalf("pong: %d %q", op, p)
	}
	c.sendFrame(true, opContinue, []byte(body[50:]))
	if _, p := c.read(); !strings.Contains(string(p), `"error"`) {
		t.Fatalf("fragmented subspace: %s", p)
	}

	ok := `{"jsonrpc":"2.0","id":2,"method":"abci_query","params":["/store/acc/key"]}`
	c.sendFrame(false, opText, []byte(ok[:10]))
	c.sendFrame(true, opContinue, []byte(ok[10:]))
	if _, p := c.read(); !strings.Contains(string(p), `"result"`) {
		t.Fatalf("fragmented key: %s", p)
	}

	c.send(opClose, closePayload(1000, "bye"))
	if op, _ := c.read(); op != opClose {
		t.Fatalf("close reply op %d", op)
	}
}

// ---- health endpoint ------------------------------------------------------

func TestHealthEndpoint(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	_, rpcAddr, lcdAddr := startGuard(t, testConfig(t, []string{rpc.srv.URL}, []string{lcd.srv.URL}))

	code, _, body := httpGet(t, "http://"+rpcAddr+"/_health")
	if code != 200 {
		t.Fatalf("health on RPC: %d", code)
	}
	var h HealthStatus
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatal(err)
	}
	if h.Status != "ok" || h.RPC.Backends != 1 || h.LCD.Backends != 1 {
		t.Fatalf("health: %+v", h)
	}

	code2, _, _ := httpGet(t, "http://"+lcdAddr+"/_health")
	if code2 != 200 {
		t.Fatalf("health on LCD: %d", code2)
	}
}

// ---- hot reload -----------------------------------------------------------

func TestWatchReloads(t *testing.T) {
	rpc := newFakeRPC(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	write := func(rpcURL string) {
		c, _ := json.Marshal(Config{
			RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcURL, HealthURL: rpcURL + "/health"}},
		})
		tmp := file + ".tmp"
		os.WriteFile(tmp, c, 0o600)
		os.Rename(tmp, file)
	}
	write(rpc.srv.URL)
	data, _ := os.ReadFile(file)
	cfg, _ := ParseConfig(data)
	g := NewGuard(cfg, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.Watch(ctx, file, 20*time.Millisecond)

	time.Sleep(50 * time.Millisecond)
	rpc2 := newFakeRPC(t)
	write(rpc2.srv.URL)
	deadline := time.Now().Add(3 * time.Second)
	for {
		cfg := g.config()
		if len(cfg.rpcBackends) == 1 && cfg.rpcBackends[0].url.String() == rpc2.srv.URL {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("config not reloaded")
		}
		time.Sleep(20 * time.Millisecond)
	}

	os.WriteFile(file, []byte("{broken"), 0o600)
	time.Sleep(100 * time.Millisecond)
	cfg2 := g.config()
	if len(cfg2.rpcBackends) != 1 || cfg2.rpcBackends[0].url.String() != rpc2.srv.URL {
		t.Fatal("broken file replaced config")
	}
}

func TestServerTimeouts(t *testing.T) {
	s := NewServer(http.NotFoundHandler())
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 30*time.Second ||
		s.WriteTimeout != 0 || s.IdleTimeout != 120*time.Second {
		t.Fatalf("timeouts: %+v", s)
	}
}

// ---- health loopback vs proxied 404 -----------------------------------------

func TestHealthLoopbackOnly(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	code, _, _ := httpGet(t, "http://"+rpcAddr+"/_health")
	if code != 200 {
		t.Fatalf("loopback health: %d", code)
	}
	req, _ := http.NewRequest("GET", "http://"+rpcAddr+"/_health", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("proxied health: %d, want 404", resp.StatusCode)
	}
}

// ---- GET / and empty-body POST ---------------------------------------------

func TestRPCGetRoot(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	code, _, body := httpGet(t, "http://"+rpcAddr+"/")
	if code != 200 {
		t.Fatalf("GET /: %d %s", code, body)
	}
}

func TestRPCEmptyBodyPostBroadcast(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	resp, err := http.Post("http://"+rpcAddr+"/broadcast_tx_sync?tx=0x0102", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("empty-body POST /broadcast_tx_sync: %d %s", resp.StatusCode, string(b))
	}
}

// ---- probeURL catching_up / syncing tests -----------------------------------

func TestProbeCatchingUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"sync_info":{"catching_up":true}}}`)
	}))
	defer srv.Close()
	g := NewGuard(testConfig(t, nil, nil), t.Logf)
	if g.probeURL(context.Background(), srv.URL) {
		t.Fatal("catching_up=true should be unhealthy")
	}
}

func TestProbeSyncing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"syncing":true}`)
	}))
	defer srv.Close()
	g := NewGuard(testConfig(t, nil, nil), t.Logf)
	if g.probeURL(context.Background(), srv.URL) {
		t.Fatal("syncing=true should be unhealthy")
	}
}

func TestProbeHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":{"sync_info":{"catching_up":false}}}`)
	}))
	defer srv.Close()
	g := NewGuard(testConfig(t, nil, nil), t.Logf)
	if !g.probeURL(context.Background(), srv.URL) {
		t.Fatal("healthy probe should return true")
	}
}

// ---- /secret.compute. and /COMPUTE/ and >4MiB 413 on compute ----------------

func TestComputeGRPCWebDotPath(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	code, _, body := httpGet(t, "http://"+lcdAddr+"/secret.compute.v1beta1.Query/QuerySecretContract")
	if code != 200 || !strings.Contains(body, `"a"`) {
		t.Fatalf("/secret.compute.: %d %s", code, body)
	}
}

func TestComputeUppercasePath(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	code, _, body := httpGet(t, "http://"+lcdAddr+"/COMPUTE/v1beta1/query/x")
	if code != 200 || !strings.Contains(body, `"a"`) {
		t.Fatalf("/COMPUTE/: %d %s", code, body)
	}
}

func TestComputeOversizeBody413(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	resp, err := http.Post("http://"+lcdAddr+"/compute/v1beta1/query/x", "application/json",
		strings.NewReader(strings.Repeat("x", maxBodyBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize compute: %d", resp.StatusCode)
	}
}

func TestComputePaginationLimitBlocked(t *testing.T) {
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfigCompute(t, []string{lcd.srv.URL}, 5, 64, 10000)
	_, _, lcdAddr := startGuard(t, cfg)
	code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x?pagination.limit=10000")
	if code != 400 {
		t.Fatalf("compute pagination.limit: %d", code)
	}
}

// ---- hop-by-hop stripping and base path join ---------------------------------

func TestHopByHopStripping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization hop-by-hop header reached backend")
		}
		w.Header().Set("Connection", "X-Custom")
		w.Header().Set("X-Custom", "should-be-stripped")
		w.Header().Set("X-Good", "kept")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	cfg := testConfig(t, []string{srv.URL}, nil)
	_, rpcAddr, _ := startGuard(t, cfg)
	req, _ := http.NewRequest("GET", "http://"+rpcAddr+"/status", nil)
	req.Header.Set("Proxy-Authorization", "Basic dGVzdA==")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Custom") != "" {
		t.Error("Connection-listed header not stripped from response")
	}
	if resp.Header.Get("X-Good") != "kept" {
		t.Error("non-hop header stripped from response")
	}
}

func TestBasePathJoin(t *testing.T) {
	cases := []struct {
		base, suffix, want string
	}{
		{"", "/status", "/status"},
		{"/", "/status", "/status"},
		{"/v1", "/status", "/v1/status"},
		{"/v1/", "/status", "/v1/status"},
	}
	for _, c := range cases {
		got := joinPath(c.base, c.suffix)
		if got != c.want {
			t.Errorf("joinPath(%q, %q) = %q, want %q", c.base, c.suffix, got, c.want)
		}
	}
}

// ---- multi-header XFF and unparseable token fail-closed ---------------------

func TestClientIPMultiHeaderXFF(t *testing.T) {
	cfg := testConfig(t, nil, nil)
	g := NewGuard(cfg, t.Logf)
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Add("X-Forwarded-For", "198.51.100.1")
	r.Header.Add("X-Forwarded-For", "192.0.2.1, 203.0.113.5")
	ip := g.clientIP(r)
	if ip != "203.0.113.5" {
		t.Fatalf("multi-header XFF: got %q, want 203.0.113.5", ip)
	}
}

func TestClientIPUnparseableFailClosed(t *testing.T) {
	cfg := testConfig(t, nil, nil)
	g := NewGuard(cfg, t.Logf)
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.1, not-an-ip")
	ip := g.clientIP(r)
	if ip != "127.0.0.1" {
		t.Fatalf("unparseable XFF: got %q, want peer (127.0.0.1)", ip)
	}
}

// ---- config check rejecting 0.0.0.0 and listen collision -------------------

func TestConfigRejectsNonLoopback(t *testing.T) {
	raw := `{
		"rpc_listen": "0.0.0.0:26657",
		"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}],
		"lcd_backends":[{"name":"b","url":"http://127.0.0.1:1317","health_url":"http://127.0.0.1:1317/health"}]
	}`
	if _, err := ParseConfig([]byte(raw)); err == nil {
		t.Fatal("accepted 0.0.0.0 rpc_listen")
	}
}

func TestConfigRejectsListenCollision(t *testing.T) {
	raw := `{
		"rpc_listen": "127.0.0.1:9999",
		"lcd_listen": "127.0.0.1:9999",
		"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}],
		"lcd_backends":[{"name":"b","url":"http://127.0.0.1:1317","health_url":"http://127.0.0.1:1317/health"}]
	}`
	if _, err := ParseConfig([]byte(raw)); err == nil {
		t.Fatal("accepted same rpc_listen and lcd_listen")
	}
}

func TestWSSlotReleasedImmediatelyOnClose(t *testing.T) {
	rpc := newFakeRPC(t)
	cfg := testConfig(t, []string{rpc.srv.URL}, nil)
	cfg.wsPerIP = 1
	g, rpcAddr, _ := startGuard(t, cfg)
	g.wsIdle = 2 * time.Minute // pingInterval stays 45s

	c1, resp := dialGuard(t, rpcAddr, "localhost", "198.51.100.77")
	if resp.StatusCode != 101 {
		t.Fatalf("first ws upgrade: %d", resp.StatusCode)
	}
	c1.conn.Close()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		c2, resp2 := dialGuard(t, rpcAddr, "localhost", "198.51.100.77")
		if resp2.StatusCode == 101 {
			c2.conn.Close()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("ws slot was not released immediately after disconnect")
}

func TestWSPassiveSubscriberSurvivesIdleViaPing(t *testing.T) {
	rpc := newFakeRPC(t)
	g, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	g.wsIdle = 150 * time.Millisecond

	c, resp := dialGuard(t, rpcAddr, "localhost", "198.51.100.88")
	if resp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	defer c.conn.Close()

	gotReply := make(chan error, 1)
	go func() {
		for {
			_ = c.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
			f, err := readFrameHeader(c.br)
			if err != nil {
				gotReply <- err
				return
			}
			p := make([]byte, f.length)
			if _, err := io.ReadFull(c.br, p); err != nil {
				gotReply <- err
				return
			}
			if f.opcode == opPing {
				if _, werr := c.conn.Write(encodeFrame(opPong, p, true)); werr != nil {
					gotReply <- werr
					return
				}
				continue
			}
			if f.opcode == opText {
				gotReply <- nil
				return
			}
		}
	}()

	time.Sleep(340 * time.Millisecond)
	if _, err := c.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`), true)); err != nil {
		t.Fatalf("write after passive idle failed: %v", err)
	}
	select {
	case err := <-gotReply:
		if err != nil {
			t.Fatalf("passive subscriber dropped: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reply after passive idle")
	}
}

func TestKeepAliveWriteDeadlineReset(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "a", 0)
	cfg := testConfig(t, []string{rpc.srv.URL}, []string{lcd.srv.URL})
	cfg.backendTimeout = 100 * time.Millisecond
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	tr := &http.Transport{MaxIdleConnsPerHost: 1, DisableKeepAlives: false}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr}

	r1, err := cl.Get("http://" + rpcAddr + "/status")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r1.Body)
	r1.Body.Close()

	time.Sleep(150 * time.Millisecond)

	r2, err := cl.Get("http://" + rpcAddr + "/_health")
	if err != nil {
		t.Fatalf("keep-alive RPC /_health failed after backendTimeout: %v", err)
	}
	io.Copy(io.Discard, r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("keep-alive RPC /_health: %d", r2.StatusCode)
	}

	r3, err := cl.Get("http://" + lcdAddr + "/compute/v1beta1/query/x")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r3.Body)
	r3.Body.Close()

	time.Sleep(150 * time.Millisecond)

	r4, err := cl.Get("http://" + lcdAddr + "/_health")
	if err != nil {
		t.Fatalf("keep-alive LCD /_health failed after backendTimeout: %v", err)
	}
	io.Copy(io.Discard, r4.Body)
	r4.Body.Close()
	if r4.StatusCode != 200 {
		t.Fatalf("keep-alive LCD /_health: %d", r4.StatusCode)
	}
}

func TestFormEncodedBroadcastTxSyncAllowed(t *testing.T) {
	why, _ := CheckRPC(true, http.MethodPost, "/broadcast_tx_sync", "application/x-www-form-urlencoded", []byte("tx=0x0102"))
	if why != allow {
		t.Fatalf("form POST /broadcast_tx_sync blocked: %s", why)
	}
}
