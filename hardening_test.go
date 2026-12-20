package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startGuardWithDial starts a Guard whose outbound HTTP and WebSocket dials
// route through dialFn (used to map RFC 5737 test host:port addresses to local
// httptest.Server listeners).
func startGuardWithDial(t *testing.T, cfg *settings, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*Guard, string, string) {
	t.Helper()
	g := NewGuard(cfg, t.Logf)
	g.dialFunc = dialFn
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

// ---- 1. Unified per-physical-node SGX compute concurrency gate -------------

func TestUnifiedPhysicalNodeComputeGateLCDAndRPC(t *testing.T) {
	var curSGX, peakSGX atomic.Int64
	recordSGX := func(delay time.Duration, ctx context.Context) {
		n := curSGX.Add(1)
		defer curSGX.Add(-1)
		for {
			m := peakSGX.Load()
			if n <= m || peakSGX.CompareAndSwap(m, n) {
				break
			}
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
		}
	}

	// Fake LCD on physical node 192.0.2.10:1317.
	lcdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		recordSGX(25*time.Millisecond, r.Context())
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":"lcd"}`)
	}))
	defer lcdSrv.Close()

	// Fake RPC (HTTP + WebSocket) on the SAME physical node 192.0.2.10:26657.
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/websocket" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
				wsAccept(r.Header.Get("Sec-WebSocket-Key")))
			brw.Flush()
			var writeMu sync.Mutex
			for {
				f, err := readFrameHeader(brw)
				if err != nil {
					return
				}
				p := make([]byte, f.length)
				if _, err := io.ReadFull(brw, p); err != nil {
					return
				}
				for i := range p {
					p[i] ^= f.mask[i%4]
				}
				switch f.opcode {
				case opClose:
					return
				case opPing:
					writeMu.Lock()
					conn.Write(encodeFrame(opPong, p, false))
					writeMu.Unlock()
					continue
				case opPong:
					continue
				}
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.Unmarshal(p, &req)
				go func(id json.RawMessage, method string) {
					if method == "abci_query" {
						recordSGX(25*time.Millisecond, context.Background())
					}
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"ok": "ws"}})
					writeMu.Lock()
					conn.Write(encodeFrame(opText, out, false))
					writeMu.Unlock()
				}(append(json.RawMessage(nil), req.ID...), req.Method)
			}
		}
		_, _ = io.ReadAll(r.Body)
		recordSGX(25*time.Millisecond, r.Context())
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":"rpc"}}`)
	}))
	defer rpcSrv.Close()

	lcdAddr := strings.TrimPrefix(lcdSrv.URL, "http://")
	rpcAddrLocal := strings.TrimPrefix(rpcSrv.URL, "http://")
	dialMap := map[string]string{
		"192.0.2.10:1317":  lcdAddr,
		"192.0.2.10:26657": rpcAddrLocal,
	}
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if target, ok := dialMap[addr]; ok {
			addr = target
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	}

	const perNodeComputeMax = 5
	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{
			Name:      "node0-lcd",
			URL:       "http://192.0.2.10:1317",
			HealthURL: "http://192.0.2.10:1317/health",
		}},
		RPCBackends: []BackendEntry{{
			Name:      "node0-rpc",
			URL:       "http://192.0.2.10:26657",
			HealthURL: "http://192.0.2.10:26657/health",
		}},
		Compute: ComputeConfig{
			PerNodeMax:     perNodeComputeMax,
			QueueMax:       intPtr(256),
			QueueTimeoutMS: 15000,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(256),
			QueueTimeoutMS: 15000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcProxyAddr, lcdProxyAddr := startGuardWithDial(t, cfg, dialFn)

	contract := testBech32Addr("secret", 50)
	hexData := hex.EncodeToString(pbString(1, contract))

	var wg sync.WaitGroup
	var failed atomic.Int64

	// Simultaneous LCD compute workers.
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			for r := 0; r < 2; r++ {
				code, _, _ := httpGetIP(t, fmt.Sprintf("http://%s/compute/v1beta1/query/%s/abcd?i=%d", lcdProxyAddr, contract, i), ip)
				if code != http.StatusOK {
					failed.Add(1)
				}
			}
		}(i)
	}

	// Simultaneous RPC GET /abci_query compute workers.
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", i+31)
			for r := 0; r < 2; r++ {
				uri := fmt.Sprintf("http://%s/abci_query?path=%%22/secret.compute.v1beta1.Query/QuerySecretContract%%22&data=0x%s", rpcProxyAddr, hexData)
				code, _, _ := httpGetIP(t, uri, ip)
				if code != http.StatusOK {
					failed.Add(1)
				}
			}
		}(i)
	}

	// Simultaneous RPC JSON-RPC POST / compute workers.
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, i+1, hexData)
			for r := 0; r < 2; r++ {
				resp, err := http.Post("http://"+rpcProxyAddr+"/", "application/json", strings.NewReader(payload))
				if err != nil {
					failed.Add(1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failed.Add(1)
				}
			}
		}(i)
	}

	// Simultaneous WebSocket abci_query compute workers.
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, resp := dialGuard(t, rpcProxyAddr, "rpc.example.com", fmt.Sprintf("198.51.100.%d", 10+i))
			if resp.StatusCode != 101 {
				failed.Add(1)
				return
			}
			defer c.conn.Close()
			q := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, i+100, hexData)
			for r := 0; r < 2; r++ {
				out := c.call(q)
				if out["result"] == nil {
					failed.Add(1)
				}
			}
		}(i)
	}

	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d compute queries failed", n)
	}
	if peak := peakSGX.Load(); peak > perNodeComputeMax {
		t.Fatalf("physical node 192.0.2.10 saw %d simultaneous SGX compute calls; per_node_max is %d", peak, perNodeComputeMax)
	}
	if peak := peakSGX.Load(); peak < 2 {
		t.Fatalf("expected concurrent SGX load during test, got peak=%d", peak)
	}
	if cur := curSGX.Load(); cur != 0 {
		t.Fatalf("leaked in-flight SGX count=%d", cur)
	}
	if hostSnap := g.computeHosts.snapshot(); len(hostSnap) != 0 {
		t.Fatalf("leaked compute host pool counts: %v", hostSnap)
	}
}

func TestUnifiedPhysicalNodeComputeGateSaturatedBlocksRPCAndWSAllowsPlainABCI(t *testing.T) {
	lcd := newFakeLCD(t, "node0-lcd", 0)
	holdLCD := lcd.holdAll()
	rpc := newFakeRPC(t)

	dialMap := map[string]string{
		"192.0.2.20:1317":  strings.TrimPrefix(lcd.srv.URL, "http://"),
		"192.0.2.20:26657": strings.TrimPrefix(rpc.srv.URL, "http://"),
	}
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if target, ok := dialMap[addr]; ok {
			addr = target
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	}

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{
			Name:      "node0-lcd",
			URL:       "http://192.0.2.20:1317",
			HealthURL: "http://192.0.2.20:1317/health",
		}},
		RPCBackends: []BackendEntry{{
			Name:      "node0-rpc",
			URL:       "http://192.0.2.20:26657",
			HealthURL: "http://192.0.2.20:26657/health",
		}},
		Compute: ComputeConfig{PerNodeMax: 2, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
		ABCI:    ABCIConfig{PerNodeMax: 4, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcProxyAddr, lcdProxyAddr := startGuardWithDial(t, cfg, dialFn)

	// Fill both SGX compute slots on 192.0.2.20 via LCD compute.
	lcdDone := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func(idx int) {
			c, _, _ := httpGetIP(t, "http://"+lcdProxyAddr+"/compute/v1beta1/query/"+testBech32Addr("secret", 51)+"/abcd", fmt.Sprintf("198.51.100.%d", idx+61))
			lcdDone <- c
		}(i)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 2 {
		t.Fatalf("expected 2 held LCD compute queries, got %d", lcd.cur.Load())
	}

	// RPC GET /abci_query compute MUST be rejected (429) because 192.0.2.20's SGX slots are full!
	getCompute := "http://" + rpcProxyAddr + `/abci_query?path="/secret.compute.v1beta1.Query/QuerySecretContract"`
	if c, _, _ := httpGet(t, getCompute); c != http.StatusTooManyRequests {
		t.Fatalf("RPC GET compute abci_query while LCD filled node SGX slots: got %d, want 429", c)
	}

	// RPC JSON-RPC POST / compute MUST also be rejected (429)!
	postPayload := `{"jsonrpc":"2.0","id":7,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract"}}`
	resp, err := http.Post("http://"+rpcProxyAddr+"/", "application/json", strings.NewReader(postPayload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("RPC POST compute abci_query while LCD filled node SGX slots: got %d, want 429", resp.StatusCode)
	}

	// WebSocket compute abci_query MUST also be rejected (-32005)!
	wsCli, wsResp := dialGuard(t, rpcProxyAddr, "rpc.example.com", "198.51.100.30")
	if wsResp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", wsResp.StatusCode)
	}
	defer wsCli.conn.Close()
	if out := wsCli.call(postPayload); out["error"] == nil {
		t.Fatalf("WS compute abci_query admitted while LCD filled node SGX slots: %v", out)
	}

	// Non-compute plain abci_query (/store/acc/key) on the same RPC node MUST STILL SUCCEED!
	if c, _, _ := httpGet(t, "http://"+rpcProxyAddr+`/abci_query?path="/store/acc/key"`); c != http.StatusOK {
		t.Fatalf("plain non-compute abci_query blocked by compute saturation: got %d, want 200", c)
	}

	close(holdLCD)
	for i := 0; i < 2; i++ {
		if c := <-lcdDone; c != http.StatusOK {
			t.Fatalf("held LCD compute failed: %d", c)
		}
	}

	// Once released, RPC compute abci_query succeeds immediately!
	if c, _, _ := httpGet(t, getCompute); c != http.StatusOK {
		t.Fatalf("RPC GET compute abci_query after release: got %d, want 200", c)
	}
}

// ---- 2. LCD pagination cap fail-closed on non-decimal literals -------------

func TestLCDPaginationLimitStrictFailClosed(t *testing.T) {
	badLiterals := []string{
		"0x1000",
		"0x100000",
		"0X1000",
		"0x10",
		"0x0",
		"0o7777",
		"0O7777",
		"0o10",
		"0b111111111111",
		"0B111111111111",
		"0b10",
		"010000",
		"0101",
		"010",
		"00",
		"1_000_000",
		"1_00",
		"5_0",
		"-1",
		"-100",
		"+10",
		"+500",
		" 501",
		" 10",
		"10 ",
		"   ",
		"\t10",
		"abc",
		"1e5",
		"10.0",
		"NaN",
		"18446744073709551616",
		"99999999999999999999999999",
	}

	for _, lit := range badLiterals {
		esc := url.QueryEscape(lit)
		uris := []string{
			"/cosmos/auth/v1beta1/accounts?pagination.limit=" + esc,
			"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=" + esc,
			"/cosmos/bank/v1beta1/denoms_metadata?PAGINATION.LIMIT=" + esc,
			"/cosmos/bank/v1beta1/denoms_metadata?pagination.limit=10&pagination.limit=" + esc,
			"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=" + esc,
			"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&pagination.limit=" + esc,
			"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&LIMIT=" + esc,
		}
		for _, uri := range uris {
			why := CheckLCD(false, http.MethodGet, uri, "", nil)
			if why != reasonPageLimit {
				t.Errorf("literal %q on %s: got %q, want %q", lit, uri, why, reasonPageLimit)
			}
			if why.Status() != http.StatusBadRequest {
				t.Errorf("literal %q status: got %d, want 400", lit, why.Status())
			}
		}
	}

	// Valid strict ASCII decimal limits remain allowed (empty/zero only on bounded paths).
	for _, uri := range []string{
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=0",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=1",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=500",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=10000",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=100",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=",
	} {
		if why := CheckLCD(false, http.MethodGet, uri, "", nil); why != allow {
			t.Errorf("valid decimal %s refused: %q", uri, why)
		}
	}

	// Live HTTP proxy returns 400 and never forwards non-decimal values to backend.
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))
	for _, lit := range []string{"0x1000", "0o7777", "0b111111111111", "010000", "1_000_000", "-1", " 501", "abc"} {
		code, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.limit="+url.QueryEscape(lit))
		if code != http.StatusBadRequest {
			t.Fatalf("live LCD pagination.limit=%q: got %d, want 400", lit, code)
		}
		code2, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit="+url.QueryEscape(lit))
		if code2 != http.StatusBadRequest {
			t.Fatalf("live LCD txs limit=%q: got %d, want 400", lit, code2)
		}
	}
	if hits := lcd.hits.Load(); hits != 0 {
		t.Fatalf("blocked non-decimal pagination requests reached backend: hits=%d", hits)
	}
}

func TestLCDBracketQueryKeysRejected(t *testing.T) {
	bracketURIs := []string{
		"/cosmos/auth/v1beta1/accounts?pagination.limit[1000000]=1",
		"/cosmos/auth/v1beta1/accounts?pagination.limit%5B1000000%5D=1",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit[999999]=1",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit[1000000]=1",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit%5B1000000%5D=1",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit%255B1%255D=1",
		"/cosmos/base/tendermint/v1beta1/abci_query?path[/store/acc/subspace]=",
		"/cosmos/base/tendermint/v1beta1/abci_query?path%5B/store/acc/subspace%5D=",
	}
	for _, uri := range bracketURIs {
		why := CheckLCD(false, http.MethodGet, uri, "", nil)
		if why != reasonParse || why.Status() != http.StatusBadRequest {
			t.Errorf("bracket query %s: got reason=%q status=%d, want %q/400", uri, why, why.Status(), reasonParse)
		}
	}

	// Brackets inside query parameter values (not keys) remain valid.
	if why := CheckLCD(false, http.MethodGet, "/cosmos/tx/v1beta1/txs?events=tx.height%3D5&events=wasm.arr%3D%27%5B1%2C2%5D%27", "", nil); why != allow {
		t.Fatalf("brackets in query value unexpectedly rejected: %q", why)
	}

	// Live LCD proxy rejects bracket query keys with 400 and never forwards them.
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))
	for _, uri := range bracketURIs {
		code, _, _ := httpGet(t, "http://"+lcdAddr+uri)
		if code != http.StatusBadRequest {
			t.Fatalf("live LCD bracket query %s: got %d, want 400", uri, code)
		}
	}
	if hits := lcd.hits.Load(); hits != 0 {
		t.Fatalf("blocked bracket query requests reached backend: hits=%d", hits)
	}
}

// ---- 3. Per-pool WS quotas, post-handshake frame rate limiting & app idle --

func TestWebSocketPerPoolQuotaIsolation(t *testing.T) {
	t.Run("explicit per-pool ws_max enforces per-pool quota", func(t *testing.T) {
		rpcPub := newFakeRPC(t)
		rpcPartner := newFakeRPC(t)
		raw, _ := json.Marshal(map[string]any{
			"pools": map[string]any{
				"public": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "pub", URL: rpcPub.srv.URL, HealthURL: rpcPub.srv.URL + "/health"}},
					"ws_max":       2,
				},
				"partner": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "part", URL: rpcPartner.srv.URL, HealthURL: rpcPartner.srv.URL + "/health"}},
					"ws_max":       2,
					"ws_per_ip":    1,
				},
			},
			"hosts": map[string]any{
				"public-rpc.example.com":  "public",
				"partner-rpc.example.com": map[string]any{"pool": "partner", "exempt_ws_per_ip": true},
			},
			"ws_per_ip": 2,
			"ws_max":    4,
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		g, rpcAddr, _ := startGuard(t, cfg)

		// Saturate public pool (ws_max=2) with 2 distinct IPs.
		c1, r1 := dialGuard(t, rpcAddr, "public-rpc.example.com", "192.0.2.1")
		c2, r2 := dialGuard(t, rpcAddr, "public-rpc.example.com", "192.0.2.2")
		if r1.StatusCode != 101 || r2.StatusCode != 101 {
			t.Fatalf("public pool initial connects: %d %d", r1.StatusCode, r2.StatusCode)
		}
		defer c1.conn.Close()
		defer c2.conn.Close()

		// 3rd connection to public pool is refused (pool ws_max=2).
		_, r3 := dialGuard(t, rpcAddr, "public-rpc.example.com", "192.0.2.3")
		if r3.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("public pool 3rd connect: got %d, want 429", r3.StatusCode)
		}

		// Partner pool keeps its own per-pool quota and admits connections cleanly.
		p1, rp1 := dialGuard(t, rpcAddr, "partner-rpc.example.com", "198.51.100.1")
		if rp1.StatusCode != 101 {
			t.Fatalf("partner pool #1 rejected under separate per-pool quota: got %d, want 101", rp1.StatusCode)
		}
		defer p1.conn.Close()

		// Partner pool has explicit ws_per_ip=1, so even with exempt_ws_per_ip=true,
		// a 2nd connection from the same IP is capped at 1.
		_, rpDup := dialGuard(t, rpcAddr, "partner-rpc.example.com", "198.51.100.1")
		if rpDup.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("partner pool explicit ws_per_ip=1 not enforced: got %d, want 429", rpDup.StatusCode)
		}

		// A 2nd distinct IP on partner pool succeeds cleanly!
		p2, rp2 := dialGuard(t, rpcAddr, "partner-rpc.example.com", "198.51.100.2")
		if rp2.StatusCode != 101 {
			t.Fatalf("partner pool #2: got %d, want 101", rp2.StatusCode)
		}
		defer p2.conn.Close()

		snap := g.Snapshot()
		if snap.Pools["public"].WSOpen != 2 || snap.Pools["partner"].WSOpen != 2 {
			t.Fatalf("unexpected per-pool ws counts: pub=%d part=%d", snap.Pools["public"].WSOpen, snap.Pools["partner"].WSOpen)
		}
	})

	t.Run("implicit multi-pool fallback reserves slots for peer pools", func(t *testing.T) {
		rpcA := newFakeRPC(t)
		rpcB := newFakeRPC(t)
		raw, _ := json.Marshal(map[string]any{
			"pools": map[string]any{
				"pool-a": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "a", URL: rpcA.srv.URL, HealthURL: rpcA.srv.URL + "/health"}},
				},
				"pool-b": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "b", URL: rpcB.srv.URL, HealthURL: rpcB.srv.URL + "/health"}},
				},
			},
			"hosts": map[string]any{
				"a.example.com": "pool-a",
				"b.example.com": "pool-b",
			},
			"ws_per_ip": 8,
			"ws_max":    8,
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, rpcAddr, _ := startGuard(t, cfg)

		// Open connections on pool-a up to global ws_max (8) from distinct IPs;
		// pool-a must stop below 8 to preserve pool-b's reserved floor.
		admittedA := 0
		for i := 0; i < 8; i++ {
			c, r := dialGuard(t, rpcAddr, "a.example.com", fmt.Sprintf("203.0.113.%d", i+1))
			if r.StatusCode == 101 {
				admittedA++
				defer c.conn.Close()
			}
		}
		if admittedA >= 8 {
			t.Fatalf("pool-a consumed %d of 8 global WS slots, exceeding reserved floor cap", admittedA)
		}
		// Pool-b admits connections within its reserved floor.
		cB, rB := dialGuard(t, rpcAddr, "b.example.com", "203.0.113.100")
		if rB.StatusCode != 101 {
			t.Fatalf("pool-b reserved floor connection refused: got %d, want 101", rB.StatusCode)
		}
		defer cB.conn.Close()
	})

	t.Run("three implicit pools reserve minimum floor for third pool", func(t *testing.T) {
		rpcA := newFakeRPC(t)
		rpcB := newFakeRPC(t)
		rpcC := newFakeRPC(t)
		raw, _ := json.Marshal(map[string]any{
			"pools": map[string]any{
				"pool-a": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "a", URL: rpcA.srv.URL, HealthURL: rpcA.srv.URL + "/health"}},
				},
				"pool-b": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "b", URL: rpcB.srv.URL, HealthURL: rpcB.srv.URL + "/health"}},
				},
				"pool-c": map[string]any{
					"rpc_backends": []BackendEntry{{Name: "c", URL: rpcC.srv.URL, HealthURL: rpcC.srv.URL + "/health"}},
				},
			},
			"hosts": map[string]any{
				"a.example.com": "pool-a",
				"b.example.com": "pool-b",
				"c.example.com": "pool-c",
			},
			"ws_per_ip": 12,
			"ws_max":    12,
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, rpcAddr, _ := startGuard(t, cfg)

		// Fill pool-a and pool-b as much as allowed; combined they must leave
		// pool-c's guaranteed floor (2 slots for N=3, ws_max=12) available.
		admittedAB := 0
		for i := 0; i < 6; i++ {
			cA, rA := dialGuard(t, rpcAddr, "a.example.com", fmt.Sprintf("192.0.2.%d", 100+i))
			if rA.StatusCode == 101 {
				admittedAB++
				defer cA.conn.Close()
			}
			cB, rB := dialGuard(t, rpcAddr, "b.example.com", fmt.Sprintf("198.51.100.%d", 100+i))
			if rB.StatusCode == 101 {
				admittedAB++
				defer cB.conn.Close()
			}
		}
		if admittedAB > 10 {
			t.Fatalf("pool-a + pool-b admitted %d slots out of 12, violating pool-c floor of 2", admittedAB)
		}
		for i := 0; i < 2; i++ {
			cC, rC := dialGuard(t, rpcAddr, "c.example.com", fmt.Sprintf("203.0.113.%d", 200+i))
			if rC.StatusCode != 101 {
				t.Fatalf("pool-c reserved slot #%d refused: got %d, want 101", i, rC.StatusCode)
			}
			defer cC.conn.Close()
		}
	})
}

func TestWSClientCancelDoesNotDrainBackends(t *testing.T) {
	rpc0 := newFakeRPC(t)
	rpc1 := newFakeRPC(t)

	dialMap := map[string]string{
		"192.0.2.30:26657": strings.TrimPrefix(rpc0.srv.URL, "http://"),
		"192.0.2.31:26657": strings.TrimPrefix(rpc1.srv.URL, "http://"),
	}
	var blockWS atomic.Bool
	dialStarted := make(chan struct{}, 2)

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if blockWS.Load() {
			select {
			case dialStarted <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
		}
		if target, ok := dialMap[addr]; ok {
			addr = target
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
	}

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{
			{Name: "rpc0", URL: "http://192.0.2.30:26657", HealthURL: "http://192.0.2.30:26657/health"},
			{Name: "rpc1", URL: "http://192.0.2.31:26657", HealthURL: "http://192.0.2.31:26657/health"},
		},
		HealthIntervalMS: 60000,
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuardWithDial(t, cfg, dialFn)
	if snap := g.Snapshot(); snap.RPC.Healthy != 2 {
		t.Fatalf("expected 2 healthy RPC backends initially, got %d", snap.RPC.Healthy)
	}

	// Block WS dials on ctx.Done(), open a WS upgrade request, then drop the client TCP connection.
	blockWS.Store(true)
	conn, err := net.Dial("tcp", rpcAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /websocket HTTP/1.1\r\nHost: rpc.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\nSec-WebSocket-Version: 13\r\n\r\n")

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		conn.Close()
		t.Fatal("timed out waiting for backend WS dial to start")
	}
	conn.Close()

	// Wait for handler cleanup; WS slot must be released and neither backend marked unhealthy.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().WS.Open != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	snap := g.Snapshot()
	if snap.WS.Open != 0 {
		t.Fatalf("ws slot not released after client cancel: open=%d", snap.WS.Open)
	}
	if snap.RPC.Healthy != 2 || snap.ABCI.HealthyBackends != 2 {
		t.Fatalf("client cancel drained healthy RPC backends: rpc.healthy=%d abci.healthy=%d", snap.RPC.Healthy, snap.ABCI.HealthyBackends)
	}
}

func TestWebSocketPostHandshakeFrameRateLimit(t *testing.T) {
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends:  []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		WSMsgsPerSec: 10.0,
		WSMsgsBurst:  5,
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	expectClose1008 := func(c *wsClient) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			_ = c.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			f, err := readFrameHeader(c.br)
			if err != nil {
				t.Fatalf("expected close 1008 frame before EOF/err: %v", err)
			}
			p := make([]byte, f.length)
			if _, err := io.ReadFull(c.br, p); err != nil {
				t.Fatalf("read payload: %v", err)
			}
			if f.opcode == opClose {
				if len(p) < 2 || int(binary.BigEndian.Uint16(p)) != closePolicyViolation {
					t.Fatalf("want close code %d, got %v", closePolicyViolation, p)
				}
				return
			}
		}
		t.Fatal("timed out waiting for close 1008")
	}

	// 1) Text frames above burst=5 close with 1008 Policy Violation.
	c1, resp1 := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.61")
	if resp1.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp1.StatusCode)
	}
	for i := 0; i < 8; i++ {
		_, _ = c1.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`), true))
	}
	expectClose1008(c1)
	c1.conn.Close()

	// 2) Ping frames above burst=5 also close with 1008 Policy Violation.
	c2, resp2 := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.62")
	if resp2.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp2.StatusCode)
	}
	for i := 0; i < 8; i++ {
		_, _ = c2.conn.Write(encodeFrame(opPing, []byte("x"), true))
	}
	expectClose1008(c2)
	c2.conn.Close()

	// Slots must be cleanly released back to 0.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().WS.Open != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if open := g.Snapshot().WS.Open; open != 0 {
		t.Fatalf("ws slots leaked after rate-limit close: open=%d", open)
	}
}

func TestWebSocketApplicationIdleTimeout(t *testing.T) {
	rpc := newFakeRPC(t)
	g, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	g.wsIdle = 120 * time.Millisecond
	g.wsAppIdle = 220 * time.Millisecond

	// Client A sends only control frames (Ping/Pong) with no application frames
	// and is closed with 1008 once wsAppIdle elapses.
	cIdle, resp := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.71")
	if resp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	defer cIdle.conn.Close()

	closedCh := make(chan int, 1)
	go func() {
		for {
			_ = cIdle.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			f, err := readFrameHeader(cIdle.br)
			if err != nil {
				closedCh <- -1
				return
			}
			p := make([]byte, f.length)
			if _, err := io.ReadFull(cIdle.br, p); err != nil {
				closedCh <- -1
				return
			}
			if f.opcode == opPing {
				_, _ = cIdle.conn.Write(encodeFrame(opPong, p, true))
				continue
			}
			if f.opcode == opClose {
				code := 0
				if len(p) >= 2 {
					code = int(binary.BigEndian.Uint16(p))
				}
				closedCh <- code
				return
			}
		}
	}()

	// Send periodic client pings every 50ms while sending no application frames.
	stopPing := make(chan struct{})
	go func() {
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-tk.C:
				_, _ = cIdle.conn.Write(encodeFrame(opPing, []byte("keepalive"), true))
			}
		}
	}()

	select {
	case code := <-closedCh:
		close(stopPing)
		if code != closePolicyViolation {
			t.Fatalf("idle client close code=%d, want %d", code, closePolicyViolation)
		}
	case <-time.After(2 * time.Second):
		close(stopPing)
		t.Fatal("idle client was not closed after wsAppIdle")
	}

	cIdle.conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().WS.Open != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if open := g.Snapshot().WS.Open; open != 0 {
		t.Fatalf("ws slot not released after app idle timeout: open=%d", open)
	}

	// Client B sending application frames survives past wsAppIdle.
	cActive, respB := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.72")
	if respB.StatusCode != 101 {
		t.Fatalf("active ws upgrade: %d", respB.StatusCode)
	}
	defer cActive.conn.Close()
	for i := 0; i < 4; i++ {
		time.Sleep(80 * time.Millisecond)
		cActive.send(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
		for {
			op, p := cActive.read()
			if op == opPing {
				cActive.send(opPong, p)
				continue
			}
			if op == opPong {
				continue
			}
			if op == opText {
				var out map[string]any
				if err := json.Unmarshal(p, &out); err != nil || out["result"] == nil {
					t.Fatalf("active client failed on round %d: %s (%v)", i, string(p), err)
				}
				break
			}
			t.Fatalf("active client unexpected opcode %d on round %d", op, i)
		}
	}
}

// ---- 4. Global request-body byte semaphore ---------------------------------

func TestGlobalRequestBodyByteBudget503AndCleanRelease(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	holdLCD := lcd.holdAll()

	rpcHold := make(chan struct{})
	var rpcInFlight atomic.Int64
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.ReadAll(r.Body)
		rpcInFlight.Add(1)
		defer rpcInFlight.Add(-1)
		select {
		case <-rpcHold:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer rpcSrv.Close()

	const budget = 256 * 1024 // 256 KiB global in-flight body budget (per-IP cap = 32 KiB = 1/8)
	raw, _ := json.Marshal(Config{
		RPCBackends:          []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		LCDBackends:          []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		MaxInflightBodyBytes: budget,
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	postFromIP := func(urlStr, ip string, body io.Reader, contentLen int64) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPost, urlStr, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", ip)
		req.ContentLength = contentLen
		return http.DefaultClient.Do(req)
	}

	// Build ~30 KiB bodies (under the 32 KiB per-IP limit); 8 concurrent requests
	// across 8 distinct IPs consume ~240 KiB of the 256 KiB global budget.
	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"status","params":{"pad":"` + strings.Repeat("a", 30*1024) + `"}}`
	lcdBody := `{"tx_bytes":"` + strings.Repeat("A", 30*1024) + `","mode":"BROADCAST_MODE_SYNC"}`

	rpcDone := make(chan int, 4)
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.11", "192.0.2.12"} {
		go func(idx int, ip string) {
			resp, err := postFromIP("http://"+rpcAddr+"/", ip, strings.NewReader(rpcBody), int64(len(rpcBody)))
			if err != nil {
				rpcDone <- 0
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			rpcDone <- resp.StatusCode
		}(i, ip)
	}
	lcdDone := make(chan int, 4)
	for i, ip := range []string{"192.0.2.3", "192.0.2.4", "192.0.2.13", "192.0.2.14"} {
		go func(idx int, ip string) {
			resp, err := postFromIP("http://"+lcdAddr+"/cosmos/tx/v1beta1/txs", ip, strings.NewReader(lcdBody), int64(len(lcdBody)))
			if err != nil {
				lcdDone <- 0
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			lcdDone <- resp.StatusCode
		}(i, ip)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (rpcInFlight.Load() < 4 || lcd.cur.Load() < 4) {
		time.Sleep(5 * time.Millisecond)
	}
	if rpcInFlight.Load() != 4 || lcd.cur.Load() != 4 {
		t.Fatalf("expected 4 RPC and 4 LCD requests in flight: rpc=%d lcd=%d", rpcInFlight.Load(), lcd.cur.Load())
	}

	// 1) Known Content-Length request from a fresh IP exceeding remaining ~16 KiB global budget -> 503 Retry-After: 1.
	overflowBody := `{"jsonrpc":"2.0","id":2,"method":"status","params":{"pad":"` + strings.Repeat("b", 24*1024) + `"}}`
	resp, err := postFromIP("http://"+rpcAddr+"/", "192.0.2.5", strings.NewReader(overflowBody), int64(len(overflowBody)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("global budget exhaustion on RPC: got %d Retry-After=%q, want 503/1", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	// 2) Chunked (Content-Length: -1) request on LCD exceeding remaining ~16 KiB -> 503.
	resp2, err := postFromIP("http://"+lcdAddr+"/cosmos/tx/v1beta1/txs", "192.0.2.6",
		io.NopCloser(bytes.NewReader([]byte(strings.Repeat("x", 24*1024)))), -1)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("chunked budget exhaustion on LCD: got %d, want 503", resp2.StatusCode)
	}

	// 3) Per-IP ceiling check: IP 192.0.2.1 already holds ~30 KiB (cap = 32 KiB), so even a 4 KiB
	// body from 192.0.2.1 returns 503 while a 4 KiB body from fresh IP 192.0.2.7 fits in remaining ~16 KiB!
	smallBody := `{"jsonrpc":"2.0","id":9,"method":"status","params":{"pad":"` + strings.Repeat("c", 4*1024) + `"}}`
	respIP, err := postFromIP("http://"+rpcAddr+"/", "192.0.2.1", strings.NewReader(smallBody), int64(len(smallBody)))
	if err != nil {
		t.Fatal(err)
	}
	respIP.Body.Close()
	if respIP.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("per-IP body budget cap not enforced: got %d, want 503", respIP.StatusCode)
	}

	// 4) Bodyless GET request still succeeds while body budget is nearly full.
	if c, _, _ := httpGet(t, "http://"+rpcAddr+"/_health"); c != http.StatusOK {
		t.Fatalf("health GET failed while body budget tight: %d", c)
	}

	// Release held requests and verify clean budget release to 0.
	close(rpcHold)
	close(holdLCD)
	for i := 0; i < 4; i++ {
		if c := <-rpcDone; c != http.StatusOK {
			t.Fatalf("held RPC request #%d failed: %d", i, c)
		}
		if c := <-lcdDone; c != http.StatusOK {
			t.Fatalf("held LCD request #%d failed: %d", i, c)
		}
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().BodyBudget.InFlightBytes != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	snap := g.Snapshot()
	if snap.BodyBudget.InFlightBytes != 0 {
		t.Fatalf("body budget leaked %d bytes after completion", snap.BodyBudget.InFlightBytes)
	}
	if snap.BodyBudget.Rejected503 < 3 {
		t.Fatalf("expected >= 3 body budget 503 rejections, got %d", snap.BodyBudget.Rejected503)
	}

	// 5) Error paths (policy-blocked 403, abrupt client disconnect) release cleanly.
	respBlocked, err := postFromIP("http://"+rpcAddr+"/", "192.0.2.8",
		strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"genesis","params":{"pad":"`+strings.Repeat("z", 16*1024)+`"}}`), -1)
	if err != nil {
		t.Fatal(err)
	}
	respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for genesis, got %d", respBlocked.StatusCode)
	}

	// Abrupt mid-body disconnect with declared Content-Length: 32768.
	rawConn, err := net.Dial("tcp", rpcAddr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(rawConn, "POST / HTTP/1.1\r\nHost: rpc.example.com\r\nContent-Type: application/json\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\"")
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, rawConn)
	}
	rawConn.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().BodyBudget.InFlightBytes != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if used := g.Snapshot().BodyBudget.InFlightBytes; used != 0 {
		t.Fatalf("body budget leaked %d bytes after error/disconnect paths", used)
	}

	// Post-release 30 KiB request succeeds cleanly.
	respOK, err := postFromIP("http://"+rpcAddr+"/", "192.0.2.1", strings.NewReader(rpcBody), int64(len(rpcBody)))
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("post-release request failed: %d", respOK.StatusCode)
	}
}

func TestBodyBudgetCountsReceivedBytesOnly(t *testing.T) {
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends:          []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		MaxInflightBodyBytes: 256 << 20, // 256 MiB global budget
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	// Open POST connections declaring Content-Length without sending body bytes;
	// the byte budget accounts only for bytes actually received.
	conns := make([]net.Conn, 0, 64)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 64; i++ {
		c, err := net.Dial("tcp", rpcAddr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 198.51.100.%d\r\nContent-Type: application/json\r\nContent-Length: 4194304\r\n\r\n", i+1)
	}
	time.Sleep(50 * time.Millisecond)

	if used := g.Snapshot().BodyBudget.InFlightBytes; used != 0 {
		t.Fatalf("expected 0 in-flight bytes before body data arrives, got %d", used)
	}

	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("small POST failed: got %d, want 200", resp.StatusCode)
	}
}

func TestHardeningConfigValidation(t *testing.T) {
	bad := []string{
		`{"ws_msgs_per_sec":-1}`,
		`{"ws_msgs_burst":-1}`,
		`{"ws_app_idle_timeout_ms":-5}`,
		`{"ws_app_idle_timeout_ms":999999999}`,
		`{"max_inflight_body_bytes":-1}`,
		`{"max_inflight_body_bytes":999999999999999}`,
		`{"ws_max":10,"pools":{"p1":{"rpc_backends":[{"name":"a","url":"http://192.0.2.1:26657","health_url":"http://192.0.2.1:26657/health"}],"ws_max":11}}}`,
		`{"ws_max":10,"pools":{"p1":{"rpc_backends":[{"name":"a","url":"http://192.0.2.1:26657","health_url":"http://192.0.2.1:26657/health"}],"ws_max":4,"ws_per_ip":5}}}`,
		`{"ws_max":10,"pools":{"p1":{"rpc_backends":[{"name":"a","url":"http://192.0.2.1:26657","health_url":"http://192.0.2.1:26657/health"}]}},"hosts":{"a.example.com":{"pool":"p1","ws_per_ip":11}}}`,
	}
	for _, raw := range bad {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("ParseConfig unexpectedly accepted: %s", raw)
		}
	}

	// Verify defaults are applied cleanly when omitted.
	cfg, err := ParseConfig([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.wsMsgsPerSec != defaultWSMsgsPerSec || cfg.wsMsgsBurst != defaultWSMsgsBurst {
		t.Fatalf("unexpected ws frame rate defaults: rps=%v burst=%d", cfg.wsMsgsPerSec, cfg.wsMsgsBurst)
	}
	if cfg.wsAppIdleTimeout != time.Duration(defaultWSAppIdleTimeoutMS)*time.Millisecond {
		t.Fatalf("unexpected ws app idle timeout default: %v", cfg.wsAppIdleTimeout)
	}
	if cfg.maxInflightBodyBytes != defaultMaxInflightBodyBytes {
		t.Fatalf("unexpected body budget default: %d", cfg.maxInflightBodyBytes)
	}
}
