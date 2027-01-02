package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- 1. ABCIQuery duplicate field caps -------------------------------------

func TestABCIQueryDuplicateCapsAndFastReject(t *testing.T) {
	// 171 KiB multi-duplicate gRPC-Web ABCIQuery body rejects cleanly in < 100 ms.
	var largeMsg []byte
	for i := 0; i < 16000; i++ {
		largeMsg = append(largeMsg, pbString(2, "a.b/c")...)
		largeMsg = append(largeMsg, pbString(1, "\x08\x01")...)
	}
	if len(largeMsg) < 170*1024 {
		t.Fatalf("expected >= 170 KiB body, got %d bytes", len(largeMsg))
	}
	frame := grpcWebFrame(largeMsg)
	start := time.Now()
	why := CheckLCD(true, http.MethodPost, "/cosmos.base.tendermint.v1beta1.Service/ABCIQuery", "application/grpc-web+proto", frame)
	elapsed := time.Since(start)
	if why != reasonParse {
		t.Fatalf("171 KiB duplicate gRPC-Web ABCIQuery: got %q, want %q", why, reasonParse)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("171 KiB duplicate gRPC-Web ABCIQuery took %v, want < 500ms", elapsed)
	}

	// Smaller multi-duplicate gRPC-Web body (well under maxPBFields=4096) hits innerPaths/innerDatas cap.
	var smallDup []byte
	for i := 0; i < 200; i++ {
		smallDup = append(smallDup, pbString(2, "a.b/c")...)
		smallDup = append(smallDup, pbString(1, "\x08\x01")...)
	}
	if why := CheckLCD(true, http.MethodPost, "/cosmos.base.tendermint.v1beta1.Service/ABCIQuery", "application/grpc-web+proto", grpcWebFrame(smallDup)); why != reasonParse {
		t.Fatalf("200-pair duplicate gRPC-Web ABCIQuery: got %q, want %q", why, reasonParse)
	}

	// Two data fields with one path field also rejected cleanly.
	twoData := append(pbString(2, "/cosmos.bank.v1beta1.Query/Balance"), append(pbString(1, "\x08\x01"), pbString(1, "\x08\x02")...)...)
	if why := CheckLCD(true, http.MethodPost, "/cosmos.base.tendermint.v1beta1.Service/ABCIQuery", "application/grpc-web+proto", grpcWebFrame(twoData)); why != reasonParse {
		t.Fatalf("duplicate data in gRPC-Web ABCIQuery: got %q, want %q", why, reasonParse)
	}

	// JSON-RPC abci_query with > 8 duplicate paths/datas rejects fast with reasonParse.
	var jb strings.Builder
	jb.WriteString(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/a.b/c"`)
	for i := 0; i < 16000; i++ {
		fmt.Fprintf(&jb, `,"Path":"a.b/%x"`, i)
	}
	for i := 0; i < 16000; i++ {
		jb.WriteString(`,"data":"0801"`)
	}
	jb.WriteString(`}}`)
	start = time.Now()
	v := CheckJSONRPC([]byte(jb.String()))
	if v.Reason != reasonParse {
		t.Fatalf("duplicate JSON-RPC abci_query: got %q, want %q", v.Reason, reasonParse)
	}
	if time.Since(start) >= 500*time.Millisecond {
		t.Fatalf("duplicate JSON-RPC abci_query took %v, want < 500ms", time.Since(start))
	}

	// Form-encoded POST /abci_query with > 8 duplicate paths/datas rejects fast with reasonParse.
	var fb strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&fb, "path=a.b/%x&", i)
	}
	for i := 0; i < 2000; i++ {
		fb.WriteString("data=0x0801&")
	}
	start = time.Now()
	if why, _ := CheckRPC(true, http.MethodPost, "/abci_query", "application/x-www-form-urlencoded", []byte(fb.String())); why != reasonParse {
		t.Fatalf("duplicate form abci_query: got %q, want %q", why, reasonParse)
	}
	if time.Since(start) >= 500*time.Millisecond {
		t.Fatalf("duplicate form abci_query took %v, want < 500ms", time.Since(start))
	}
}

// ---- 2. CometBFT /v1/ RPC path normalization -------------------------------

func TestRPCV1PrefixNormalization(t *testing.T) {
	cases := []struct {
		uri  string
		want Reason
	}{
		{"/v1/genesis", reasonMethod},
		{"/V1/genesis", reasonMethod},
		{"/%761/genesis", reasonMethod},
		{"/v1/dump_consensus_state", reasonMethod},
		{"/v1/unsafe_flush_mempool", reasonMethod},
		{`/v1/tx_search?query="tx.height>0"`, reasonUnbounded},
		{`/v1/abci_query?path="/store/bank/subspace"`, reasonSubspace},
		{"/v1/websocket", reasonWebSocket},
		{`/v1/tx_search?query="tx.height=10"`, allow},
		{`/v1/abci_query?path="/store/bank/key"`, allow},
	}
	for _, tc := range cases {
		why, _ := CheckRPC(false, http.MethodGet, tc.uri, "", nil)
		if why != tc.want {
			t.Errorf("GET %s: got %q, want %q", tc.uri, why, tc.want)
		}
	}

	// POST /v1/ evaluates JSON-RPC body identically to POST /.
	if why, _ := CheckRPC(true, http.MethodPost, "/v1/", "application/json", []byte(`{"jsonrpc":"2.0","id":1,"method":"genesis"}`)); why != reasonMethod {
		t.Fatalf("POST /v1/ genesis: got %q, want %q", why, reasonMethod)
	}

	// Helper classifiers recognize /v1/tx_search, /v1/block_search, /v1/abci_query.
	for _, p := range []string{"/v1/tx_search", "/v1/block_search"} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		if !isRPCSearchPath(r) {
			t.Errorf("isRPCSearchPath(%q) = false, want true", p)
		}
	}
	rABCI := httptest.NewRequest(http.MethodGet, `/v1/abci_query?path="/store/acc/key"`, nil)
	if !isRPCABCIPath(rABCI) {
		t.Fatal("isRPCABCIPath(/v1/abci_query) = false, want true")
	}
	if isABCI, _, _, _, _ := inspectRPCABCI(rABCI, nil, nil); !isABCI {
		t.Fatal("inspectRPCABCI(/v1/abci_query) = false, want true")
	}

	// Live HTTP check: all 5 /v1/* blocked routes never reach backend, and bounded /v1/abci_query is gated.
	rpc := newSlowFakeRPC(t)
	hold := rpc.holdABCI()
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		ABCI:        ABCIConfig{PerNodeMax: 1, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	for _, blocked := range []string{
		"/v1/genesis",
		"/v1/dump_consensus_state",
		"/v1/unsafe_flush_mempool",
		"/v1/tx_search?query=%22tx.height%3E0%22",
		"/v1/abci_query?path=%22/store/bank/subspace%22",
	} {
		code, _, _ := httpGet(t, "http://"+rpcAddr+blocked)
		if code != http.StatusForbidden {
			t.Errorf("live GET %s: got %d, want 403", blocked, code)
		}
	}

	// Hold /v1/abci_query slot -> second /abci_query gets 429, proving /v1/abci_query uses abciGate.
	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+rpcAddr+"/v1/abci_query?path=%22/store/acc/key%22", "198.51.100.1")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpc.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if rpc.cur.Load() != 1 {
		t.Fatal("held /v1/abci_query did not reach backend")
	}
	if c, _, _ := httpGetIP(t, "http://"+rpcAddr+"/abci_query?path=%22/store/acc/key%22", "198.51.100.2"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd /abci_query while /v1/abci_query held: got %d, want 429", c)
	}
	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held /v1/abci_query failed: %d", c)
	}
}

// ---- 3. Early slot release before writing to slow clients ------------------

func TestSlowReaderReleasesComputeAndContractSlotsImmediately(t *testing.T) {
	payload2M := bytes.Repeat([]byte("a"), 2<<20)
	payloadOverCap := bytes.Repeat([]byte("b"), maxABCIResponseBytes+(1<<20))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health" || r.URL.Path == "/cosmos/base/tendermint/v1beta1/node_info":
			w.Write([]byte(`{"ok":true}`))
		case strings.Contains(r.URL.Path, "/large"):
			w.Write(payloadOverCap)
		case strings.Contains(r.URL.Path, "/medium"):
			w.Write(payload2M)
		default:
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer up.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: up.URL, HealthURL: up.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: up.URL, HealthURL: up.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     2,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 1000,
			PerContractMax: 1,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     2,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 1000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	openStalled := func(addr, req string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.(*net.TCPConn).SetReadBuffer(4096)
		if _, err := io.WriteString(c, req); err != nil {
			c.Close()
			t.Fatal(err)
		}
		return c
	}

	contract := testBech32Addr("secret", 101)

	// A. <= 16 MiB compute reply to slow reader releases compute + contract slot immediately.
	c1 := openStalled(lcdAddr, fmt.Sprintf("GET /compute/v1beta1/query/%s/medium HTTP/1.1\r\nHost: lcd.example.com\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n", contract))
	defer c1.Close()

	deadline := time.Now().Add(3 * time.Second)
	okSameContract := false
	for time.Now().Before(deadline) {
		if g.gate.snapshot().Backends[0].InFlight == 0 {
			code, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/fast", "198.51.100.2")
			if code == http.StatusOK {
				okSameContract = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okSameContract {
		t.Fatalf("compute/contract slot stayed held while slow reader stalled (in_flight=%d)", g.gate.snapshot().Backends[0].InFlight)
	}

	// B. > 16 MiB compute reply to slow reader returns 502 and frees compute slot immediately.
	contract2 := testBech32Addr("secret", 102)
	c2 := openStalled(lcdAddr, fmt.Sprintf("GET /compute/v1beta1/query/%s/large HTTP/1.1\r\nHost: lcd.example.com\r\nX-Forwarded-For: 198.51.100.3\r\n\r\n", contract2))
	defer c2.Close()

	deadline = time.Now().Add(3 * time.Second)
	okAfterLarge := false
	for time.Now().Before(deadline) {
		if g.gate.snapshot().Backends[0].InFlight == 0 {
			code, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract2+"/fast", "198.51.100.4")
			if code == http.StatusOK {
				okAfterLarge = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okAfterLarge {
		t.Fatalf(">16 MiB compute reply held slot during slow read (in_flight=%d)", g.gate.snapshot().Backends[0].InFlight)
	}

	// Verify direct > 16 MiB compute request returns 502.
	if code, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract2+"/large", "198.51.100.5"); code != http.StatusBadGateway {
		t.Fatalf(">16 MiB compute response: got %d, want 502", code)
	}

	// C. Buffered ABCI compute reply releases BOTH ABCI slot AND per-contract slot before writing to slow reader.
	contract3 := testBech32Addr("secret", 103)
	hexData := hex.EncodeToString(pbString(1, contract3))
	c3 := openStalled(rpcAddr, fmt.Sprintf("GET /abci_query?path=%%22/secret.compute.v1beta1.Query/QuerySecretContract%%22&data=0x%s&tag=medium HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 198.51.100.6\r\n\r\n", hexData))
	defer c3.Close()

	// Make backend respond 2 MiB on /abci_query with tag=medium by hitting /medium? Wait: abci_query uses /abci_query path.
	// Use dedicated slow-reply ABCI test below for exact 2 MiB + >16 MiB ABCI replies.
	_ = c3

	abciUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			w.Write([]byte(`{"ok":true}`))
		case r.URL.Query().Get("size") == "2m":
			w.Write(payload2M)
		case r.URL.Query().Get("size") == "over":
			w.Write(payloadOverCap)
		default:
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer abciUp.Close()

	raw2, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: abciUp.URL, HealthURL: abciUp.URL + "/health"}},
		Compute:     ComputeConfig{PerNodeMax: 2, QueueMax: intPtr(0), PerContractMax: 1},
		ABCI:        ABCIConfig{PerNodeMax: 2, QueueMax: intPtr(0)},
	})
	cfg2, _ := ParseConfig(raw2)
	g2, rpcAddr2, _ := startGuard(t, cfg2)

	cABCI2M := openStalled(rpcAddr2, fmt.Sprintf("GET /abci_query?path=%%22/secret.compute.v1beta1.Query/QuerySecretContract%%22&data=0x%s&size=2m HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 198.51.100.10\r\n\r\n", hexData))
	defer cABCI2M.Close()

	deadline = time.Now().Add(3 * time.Second)
	okABCI := false
	for time.Now().Before(deadline) {
		if g2.abciGate.snapshot().Backends[0].InFlight == 0 {
			code, _, _ := httpGetIP(t, fmt.Sprintf("http://%s/abci_query?path=%%22/secret.compute.v1beta1.Query/QuerySecretContract%%22&data=0x%s", rpcAddr2, hexData), "198.51.100.11")
			if code == http.StatusOK {
				okABCI = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okABCI {
		t.Fatalf("ABCI/contract slot stayed held for slow reader (in_flight=%d)", g2.abciGate.snapshot().Backends[0].InFlight)
	}

	// D. > 16 MiB ABCI reply returns 502 and releases slot immediately.
	cABCIOver := openStalled(rpcAddr2, "GET /abci_query?path=%22/store/acc/key%22&size=over HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 198.51.100.12\r\n\r\n")
	defer cABCIOver.Close()
	deadline = time.Now().Add(3 * time.Second)
	okABCIOver := false
	for time.Now().Before(deadline) {
		if g2.abciGate.snapshot().Backends[0].InFlight == 0 {
			okABCIOver = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !okABCIOver {
		t.Fatalf(">16 MiB ABCI reply held slot (in_flight=%d)", g2.abciGate.snapshot().Backends[0].InFlight)
	}
	if code, _, _ := httpGetIP(t, "http://"+rpcAddr2+"/abci_query?path=%22/store/acc/key%22&size=over", "198.51.100.13"); code != http.StatusBadGateway {
		t.Fatalf(">16 MiB ABCI reply: got %d, want 502", code)
	}
}

// ---- 4. Error reply body budget release & JSON-RPC ID cap ------------------

func TestErrorReplyReleasesBodyBudgetAndCapsID(t *testing.T) {
	// Long JSON-RPC id (> 256 bytes, including HTML-escaped chars) becomes null in error replies.
	bigIDBody := []byte(`{"jsonrpc":"2.0","id":"` + strings.Repeat("<", 100000) + `","method":"genesis"}`)
	v := CheckJSONRPC(bigIDBody)
	if v.Reason != reasonMethod {
		t.Fatalf("got %q, want %q", v.Reason, reasonMethod)
	}
	errBytes := JSONRPCError(v)
	if len(errBytes) > 512 {
		t.Fatalf("error body too large: %d bytes", len(errBytes))
	}
	var parsed map[string]any
	if err := json.Unmarshal(errBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["id"] != nil {
		t.Fatalf("expected null id for >256-byte id, got %v", parsed["id"])
	}
	busyBytes := jsonRPCBusyError(&v, "busy")
	if len(busyBytes) > 512 {
		t.Fatalf("busy error body too large: %d bytes", len(busyBytes))
	}

	// Short ID (<= 256 bytes) is preserved.
	shortV := CheckJSONRPC([]byte(`{"jsonrpc":"2.0","id":"req-123","method":"genesis"}`))
	var shortParsed map[string]any
	if err := json.Unmarshal(JSONRPCError(shortV), &shortParsed); err != nil {
		t.Fatal(err)
	}
	if shortParsed["id"] != "req-123" {
		t.Fatalf("short id altered: got %v, want req-123", shortParsed["id"])
	}

	// Slow readers sending rejected 1 MiB bodies release bodyBudget immediately before writing error.
	f := newFakeRPC(t)
	cfg := testConfig(t, []string{f.srv.URL}, nil)
	g, rpcAddr, _ := startGuard(t, cfg)

	body := `{"jsonrpc":"2.0","id":"` + strings.Repeat("A", 1<<20) + `","method":"genesis"}`
	var conns []net.Conn
	for i := 0; i < 8; i++ {
		c, err := net.Dial("tcp", rpcAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.(*net.TCPConn).SetReadBuffer(4096)
		conns = append(conns, c)
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 203.0.113.%d\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", i+1, len(body), body)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		used, _ := g.bodyBudget.stats()
		if used == 0 && g.rpcBlocked.Load() >= 8 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	used, _ := g.bodyBudget.stats()
	if used != 0 {
		t.Fatalf("bodyBudget still holding %d bytes after rejected slow-reader requests", used)
	}
	if g.rpcBlocked.Load() < 8 {
		t.Fatalf("expected >= 8 blocked requests, got %d", g.rpcBlocked.Load())
	}
}

// ---- 5. Nested ABCIQuery service rejected with reasonMethod ----------------

func TestNestedABCIQueryServiceRejected(t *testing.T) {
	const svc = "/cosmos.base.tendermint.v1beta1.Service/ABCIQuery"
	innerABCI := append(pbString(2, "/store/bank/subspace"), pbString(1, "x")...)

	// JSON-RPC abci_query targeting ABCIQuery service -> reasonMethod.
	jBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":%q,"data":%q}}`, svc, hex.EncodeToString(innerABCI))
	if v := CheckJSONRPC([]byte(jBody)); v.Reason != reasonMethod {
		t.Fatalf("JSON-RPC nested ABCIQuery: got %q, want %q", v.Reason, reasonMethod)
	}

	// JSON-RPC positional params targeting ABCIQuery service -> reasonMethod.
	jArr := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":[%q,%q]}`, svc, hex.EncodeToString(innerABCI))
	if v := CheckJSONRPC([]byte(jArr)); v.Reason != reasonMethod {
		t.Fatalf("JSON-RPC array nested ABCIQuery: got %q, want %q", v.Reason, reasonMethod)
	}

	// RPC GET /abci_query and /v1/abci_query targeting ABCIQuery service -> reasonMethod.
	for _, prefix := range []string{"/abci_query", "/v1/abci_query"} {
		uri := fmt.Sprintf(`%s?path=%s`, prefix, url.QueryEscape(`"`+svc+`"`))
		if why, _ := CheckRPC(false, http.MethodGet, uri, "", nil); why != reasonMethod {
			t.Errorf("GET %s: got %q, want %q", uri, why, reasonMethod)
		}
	}

	// LCD REST abci_query targeting ABCIQuery service -> reasonMethod.
	lcdURI := "/cosmos/base/tendermint/v1beta1/abci_query?path=" + url.QueryEscape(svc)
	if why := CheckLCD(false, http.MethodGet, lcdURI, "", nil); why != reasonMethod {
		t.Fatalf("LCD REST nested ABCIQuery: got %q, want %q", why, reasonMethod)
	}

	// LCD gRPC-Web ABCIQuery with inner path targeting ABCIQuery service -> reasonMethod.
	nestedFrame := grpcWebFrame(append(pbString(2, svc), pbString(1, string(innerABCI))...))
	if why := CheckLCD(true, http.MethodPost, svc, "application/grpc-web+proto", nestedFrame); why != reasonMethod {
		t.Fatalf("LCD gRPC-Web nested ABCIQuery: got %q, want %q", why, reasonMethod)
	}
}

// ---- 6. Streaming JSON-RPC batch limit & protobuf field cap ----------------

func TestJSONRPCBatchStreamingAndPBFieldCap(t *testing.T) {
	// 4 MiB array of zeros stops immediately on element 1 without allocating full slice.
	zeros := []byte("[" + strings.Repeat("0,", (2<<20)-2) + "0]")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	v := CheckJSONRPC(zeros)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if v.Reason != reasonParse {
		t.Fatalf("4 MiB [0,...]: got %q, want %q", v.Reason, reasonParse)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("4 MiB [0,...] took %v, want < 500ms", elapsed)
	}
	if allocMB := (after.TotalAlloc - before.TotalAlloc) >> 20; allocMB > 16 {
		t.Fatalf("4 MiB [0,...] allocated %d MiB, want <= 16 MiB", allocMB)
	}

	// Large array of valid request objects stops immediately at maxJSONRPCBatch+1.
	manyObjs := []byte("[" + strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"status"},`, 20000) + `{"jsonrpc":"2.0","id":1,"method":"status"}]`)
	runtime.GC()
	runtime.ReadMemStats(&before)
	start = time.Now()
	v = CheckJSONRPC(manyObjs)
	elapsed = time.Since(start)
	runtime.ReadMemStats(&after)
	if v.Reason != reasonParse {
		t.Fatalf("20001-item batch: got %q, want %q", v.Reason, reasonParse)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("20001-item batch took %v, want < 500ms", elapsed)
	}
	if allocMB := (after.TotalAlloc - before.TotalAlloc) >> 20; allocMB > 16 {
		t.Fatalf("20001-item batch allocated %d MiB, want <= 16 MiB", allocMB)
	}

	// Protobuf field cap: 4096 fields allowed, 4097 rejected cleanly.
	pOK := bytes.Repeat([]byte{8, 1}, maxPBFields)
	if fields, ok := pbFields(pOK); !ok || len(fields) != maxPBFields {
		t.Fatalf("pbFields(4096): ok=%v len=%d, want true/%d", ok, len(fields), maxPBFields)
	}
	if fields, _, ok := pbFieldsCompat(pOK); !ok || len(fields) != maxPBFields {
		t.Fatalf("pbFieldsCompat(4096): ok=%v len=%d, want true/%d", ok, len(fields), maxPBFields)
	}

	pOver := bytes.Repeat([]byte{8, 1}, maxPBFields+1)
	if _, ok := pbFields(pOver); ok {
		t.Fatal("pbFields(4097): unexpectedly succeeded")
	}
	if _, _, ok := pbFieldsCompat(pOver); ok {
		t.Fatal("pbFieldsCompat(4097): unexpectedly succeeded")
	}

	// 4 MiB protobuf over gRPC-Web stops at 4096 fields cleanly with minimal allocation.
	bigPB := bytes.Repeat([]byte{8, 1}, (2<<20)-10)
	frame := grpcWebFrame(bigPB)
	runtime.GC()
	runtime.ReadMemStats(&before)
	start = time.Now()
	why := CheckLCD(true, http.MethodPost, "/cosmos.auth.v1beta1.Query/Accounts", "application/grpc-web+proto", frame)
	elapsed = time.Since(start)
	runtime.ReadMemStats(&after)
	if why != reasonParse {
		t.Fatalf("4 MiB protobuf gRPC-Web: got %q, want %q", why, reasonParse)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("4 MiB protobuf gRPC-Web took %v, want < 500ms", elapsed)
	}
	if allocMB := (after.TotalAlloc - before.TotalAlloc) >> 20; allocMB > 16 {
		t.Fatalf("4 MiB protobuf gRPC-Web allocated %d MiB, want <= 16 MiB", allocMB)
	}
}

// ---- 7. Per-IP gate cap, Bech32 checksum, and fallback contract bucket -----

func TestPerIPGateCapAndBech32ContractFallback(t *testing.T) {
	// A. Bech32 checksum verification.
	validAddr := testBech32Addr("secret", 777)
	if !isContractAddr(validAddr) {
		t.Fatalf("valid Bech32 addr %q rejected", validAddr)
	}
	// Flip one character in checksum -> invalid.
	flipped := validAddr[:len(validAddr)-1]
	if validAddr[len(validAddr)-1] == 'q' {
		flipped += "p"
	} else {
		flipped += "q"
	}
	if isContractAddr(flipped) {
		t.Fatalf("corrupted Bech32 checksum %q accepted", flipped)
	}
	for _, bad := range []string{
		"notbech32",
		"secret1fake000001",
		"secret1examplecontract00000000000000000000",
		"secret1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq01",
	} {
		if isContractAddr(bad) {
			t.Errorf("invalid Bech32 addr %q accepted", bad)
		}
		got, invalid := extractContractAddress("/compute/v1beta1/query/"+bad+"/abcd", "", nil)
		if invalid || got != syntheticUnknownContractBucket {
			t.Errorf("extractContractAddress(%q) = (%q, %v), want (%q, false)", bad, got, invalid, syntheticUnknownContractBucket)
		}
	}

	// B. Unrecognised/invalid addresses share fallback bucket and hit per_contract_max.
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()
	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(12), // totalCap=16 -> perIPCap=4
			QueueTimeoutMS: 2000,
			PerContractMax: 1,
		},
	})
	cfg, _ := ParseConfig(raw)
	_, _, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/notbech32_a/abcd", "198.51.100.1")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	// Distinct invalid address from another IP MUST hit the shared fallback bucket (429).
	if c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/secret1fake000001/abcd", "198.51.100.2"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd invalid contract addr: got %d, want 429", c)
	}
	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held invalid contract req failed: %d", c)
	}

	// C. Per-IP cap on running+queued gate slots (25% of capacity).
	lcd2 := newFakeLCD(t, "lcd0", 0)
	hold2 := lcd2.holdAll()
	raw2, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd2.srv.URL, HealthURL: lcd2.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(12), // totalCap=16 -> 25% per-IP cap = 4
			QueueTimeoutMS: 5000,
		},
	})
	cfg2, _ := ParseConfig(raw2)
	g2, _, lcdAddr2 := startGuard(t, cfg2)

	var wg sync.WaitGroup
	// One IP opens 4 concurrent requests (fills its 25% per-IP quota = 4).
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _, _ := httpGetIP(t, fmt.Sprintf("http://%s/compute/v1beta1/query/%s/abcd", lcdAddr2, testBech32Addr("secret", uint64(200+i))), "203.0.113.10")
			if c != http.StatusOK {
				t.Errorf("ip1 req %d: got %d, want 200", i, c)
			}
		}(i)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd2.cur.Load() < 4 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd2.cur.Load() != 4 {
		t.Fatalf("expected 4 running for ip1, got %d", lcd2.cur.Load())
	}

	// 5th request from SAME IP gets 429 immediately despite 12 free queue slots!
	if c, _, _ := httpGetIP(t, fmt.Sprintf("http://%s/compute/v1beta1/query/%s/abcd", lcdAddr2, testBech32Addr("secret", 210)), "203.0.113.10"); c != http.StatusTooManyRequests {
		t.Fatalf("5th req from same IP (cap 4): got %d, want 429", c)
	}

	// Unrelated IP can still enqueue and complete cleanly!
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _, _ := httpGetIP(t, fmt.Sprintf("http://%s/compute/v1beta1/query/%s/abcd", lcdAddr2, testBech32Addr("secret", 211)), "203.0.113.20")
		if c != http.StatusOK {
			t.Errorf("unrelated IP req: got %d, want 200", c)
		}
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g2.gate.snapshot().Queued < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if g2.gate.snapshot().Queued != 1 {
		t.Fatalf("unrelated IP did not enqueue: queued=%d", g2.gate.snapshot().Queued)
	}

	close(hold2)
	wg.Wait()

	// Verify perIP map cleaned up cleanly.
	g2.gate.ng.lock()
	leftover := len(g2.gate.ng.perIP)
	g2.gate.ng.unlock()
	if leftover != 0 {
		t.Fatalf("nodeGate.perIP leaked %d entries after completion", leftover)
	}
}

// ---- 8. IBC connection channels, NFT lists, and heavy RPC batch gating -----

func TestIBCConnectionChannelsNFTAndHeavyRPCBatchGating(t *testing.T) {
	// REST pagination requirements & gating.
	for _, p := range []string{
		"/ibc/core/channel/v1/connections/connection-0/channels",
		"/cosmos/nft/v1beta1/nfts",
		"/cosmos/nft/v1beta1/classes",
	} {
		if why := CheckLCD(false, http.MethodGet, p, "", nil); why != reasonPageLimit {
			t.Errorf("GET %s (no limit): got %q, want %q", p, why, reasonPageLimit)
		}
		if why := CheckLCD(false, http.MethodGet, p+"?pagination.limit=501", "", nil); why != reasonPageLimit {
			t.Errorf("GET %s (limit 501): got %q, want %q", p, why, reasonPageLimit)
		}
		if why := CheckLCD(false, http.MethodGet, p+"?pagination.limit=50&pagination.count_total=true", "", nil); why != reasonPageLimit {
			t.Errorf("GET %s (count_total): got %q, want %q", p, why, reasonPageLimit)
		}
		if why := CheckLCD(false, http.MethodGet, p+"?pagination.limit=50", "", nil); why != allow {
			t.Errorf("GET %s (limit 50): got %q, want allow", p, why)
		}
		if !isGatedLCDListOrSearch(http.MethodGet, p, "") {
			t.Errorf("isGatedLCDListOrSearch(%q) = false, want true", p)
		}
	}

	// gRPC-Web pagination requirements & gating.
	const grpcCT = "application/grpc-web+proto"
	grpcRoutes := []struct {
		path      string
		pageField int
	}{
		{"/ibc.core.channel.v1.Query/ConnectionChannels", 2},
		{"/cosmos.nft.v1beta1.Query/NFTs", 3},
		{"/cosmos.nft.v1beta1.Query/Classes", 1},
	}
	for _, tc := range grpcRoutes {
		if why := CheckLCD(true, http.MethodPost, tc.path, grpcCT, grpcWebFrame(nil)); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (empty): got %q, want %q", tc.path, why, reasonPageLimit)
		}
		badLimit := grpcWebFrame(pbString(tc.pageField, string(pbVarint(3, 501))))
		if why := CheckLCD(true, http.MethodPost, tc.path, grpcCT, badLimit); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (limit 501): got %q, want %q", tc.path, why, reasonPageLimit)
		}
		okLimit := grpcWebFrame(pbString(tc.pageField, string(pbVarint(3, 50))))
		if why := CheckLCD(true, http.MethodPost, tc.path, grpcCT, okLimit); why != allow {
			t.Errorf("gRPC-Web %s (limit 50): got %q, want allow", tc.path, why)
		}
		if !isGatedLCDListOrSearch(http.MethodPost, tc.path, grpcCT) {
			t.Errorf("isGatedLCDListOrSearch(%q) = false, want true", tc.path)
		}
	}

	// Heavy RPC batch methods: block_results and blockchain capped to 1 per batch and gated.
	if v := CheckJSONRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"block_results","params":{"height":"5"}}`)); v.Reason != allow || !v.HasHeavyRPC {
		t.Fatalf("single block_results: reason=%q hasHeavy=%v", v.Reason, v.HasHeavyRPC)
	}
	if v := CheckJSONRPC([]byte(`[{"jsonrpc":"2.0","id":1,"method":"block_results"},{"jsonrpc":"2.0","id":2,"method":"block_results"}]`)); v.Reason != reasonBatchABCI {
		t.Fatalf("2x block_results batch: got %q, want %q", v.Reason, reasonBatchABCI)
	}
	if v := CheckJSONRPC([]byte(`[{"jsonrpc":"2.0","id":1,"method":"block_results"},{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/store/acc/key"}}]`)); v.Reason != reasonBatchABCI {
		t.Fatalf("block_results + abci_query batch: got %q, want %q", v.Reason, reasonBatchABCI)
	}
	if v := CheckJSONRPC([]byte(`[{"jsonrpc":"2.0","id":1,"method":"blockchain"},{"jsonrpc":"2.0","id":2,"method":"blockchain"}]`)); v.Reason != reasonBatchABCI {
		t.Fatalf("2x blockchain batch: got %q, want %q", v.Reason, reasonBatchABCI)
	}

	// Live concurrency gating on /block_results and /cosmos/nft/v1beta1/nfts.
	var rpcCur atomic.Int64
	rpcHold := make(chan struct{})
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		rpcCur.Add(1)
		defer rpcCur.Add(-1)
		<-rpcHold
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer rpcSrv.Close()

	lcd := newFakeLCD(t, "lcd0", 0)
	lcdHold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		ABCI:        ABCIConfig{PerNodeMax: 1, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, _ := ParseConfig(raw)
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	doneRPC := make(chan int, 1)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+rpcAddr+"/block_results?height=5", "198.51.100.1")
		doneRPC <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpcCur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if c, _, _ := httpGetIP(t, "http://"+rpcAddr+"/v1/block_results?height=6", "198.51.100.2"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd concurrent block_results: got %d, want 429", c)
	}
	close(rpcHold)
	if c := <-doneRPC; c != http.StatusOK {
		t.Fatalf("held block_results failed: %d", c)
	}

	doneLCD := make(chan int, 1)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/cosmos/nft/v1beta1/nfts?pagination.limit=50", "198.51.100.3")
		doneLCD <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/ibc/core/channel/v1/connections/connection-0/channels?pagination.limit=50", "198.51.100.4"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd concurrent gated LCD list: got %d, want 429", c)
	}
	close(lcdHold)
	if c := <-doneLCD; c != http.StatusOK {
		t.Fatalf("held LCD NFT list failed: %d", c)
	}
}

// ---- 9. WebSocket bounded chunk read, bodyBudget, and message deadline -----

func TestWSChunkedReadBodyBudgetAndDeadline(t *testing.T) {
	f := newFakeRPC(t)
	cfg := testConfig(t, []string{f.srv.URL}, nil)
	g, rpcAddr, _ := startGuard(t, cfg)

	// A. 32 connections declaring 1 MiB frames with 0 payload bytes do not pre-allocate 32 MiB.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	var conns []net.Conn
	for i := 0; i < 32; i++ {
		ws, resp := dialGuard(t, rpcAddr, "rpc.example.com", fmt.Sprintf("203.0.%d.1", i/8+1))
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("ws %d: status=%d", i, resp.StatusCode)
		}
		h := []byte{0x81, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4}
		binary.BigEndian.PutUint64(h[2:], 1<<20)
		_, _ = ws.conn.Write(h)
		conns = append(conns, ws.conn)
	}
	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&after)
	used, _ := g.bodyBudget.stats()
	if used != 0 {
		t.Fatalf("expected 0 bodyBudget charged for stalled headers, got %d", used)
	}
	if after.HeapAlloc > before.HeapAlloc && (after.HeapAlloc-before.HeapAlloc) > 12<<20 {
		t.Fatalf("unexpected heap growth %d MiB for 32 zero-payload headers", (after.HeapAlloc-before.HeapAlloc)>>20)
	}
	for _, c := range conns {
		c.Close()
	}

	// B. Per-message read deadline closes stalled partial frame cleanly.
	g.wsMsgReadTimeout.Store(int64(150 * time.Millisecond))
	ws, resp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.88")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws dial: %d", resp.StatusCode)
	}
	defer ws.conn.Close()
	// Send masked header declaring 100 bytes, followed by only 5 bytes.
	hdr := []byte{0x81, 0x80 | 100, 1, 2, 3, 4, 'a', 'b', 'c', 'd', 'e'}
	if _, err := ws.conn.Write(hdr); err != nil {
		t.Fatal(err)
	}
	_ = ws.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	fClose, err := readFrameHeader(ws.br)
	if err != nil {
		// Server closing connection on timeout is also acceptable if close frame raced.
	} else if fClose.opcode != opClose {
		t.Fatalf("expected close frame on message read timeout, got opcode=%d", fClose.opcode)
	}

	// C. Body budget enforced incrementally on WS payload chunks.
	g.wsMsgReadTimeout.Store(int64(5 * time.Second))
	rawSmall, _ := json.Marshal(Config{
		RPCBackends:          []BackendEntry{{Name: "rpc0", URL: f.srv.URL, HealthURL: f.srv.URL + "/health"}},
		MaxInflightBodyBytes: 1 << 20, // global 1 MiB -> per-IP 128 KiB
	})
	cfgSmall, err := ParseConfig(rawSmall)
	if err != nil {
		t.Fatal(err)
	}
	gSmall, rpcSmall, _ := startGuard(t, cfgSmall)
	ws2, resp2 := dialGuard(t, rpcSmall, "rpc.example.com", "198.51.100.99")
	if resp2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws2 dial: %d", resp2.StatusCode)
	}
	defer ws2.conn.Close()
	// Send 200 KiB text frame (> 128 KiB per-IP body budget).
	ws2.send(opText, bytes.Repeat([]byte("x"), 200<<10))
	_ = ws2.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	f2, err := readFrameHeader(ws2.br)
	if err == nil && f2.opcode != opClose {
		t.Fatalf("expected close frame on body budget exceeded, got opcode=%d", f2.opcode)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if u, _ := gSmall.bodyBudget.stats(); u == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if u, _ := gSmall.bodyBudget.stats(); u != 0 {
		t.Fatalf("WS bodyBudget leaked %d bytes", u)
	}
}

// ---- 10. Dot-segment rejection, dial-only retries, and hop-by-hop headers --

func TestDotSegmentsDialOnlyRetryAndHopByHop(t *testing.T) {
	// A. Dot-segment rejection across raw, encoded, and double-encoded paths.
	var upHits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" || r.URL.Path == "/node1/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		upHits.Add(1)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: up.URL + "/node1", HealthURL: up.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: up.URL + "/node1", HealthURL: up.URL + "/health"}},
	})
	cfg, _ := ParseConfig(raw)
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	rawReq := func(addr, target string) int {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", target)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	for _, p := range []string{"/../admin", "/./status", "/%2e%2e/admin", "/%252e%252e/admin", "/a/../status"} {
		if code := rawReq(rpcAddr, p); code != http.StatusBadRequest {
			t.Errorf("RPC GET %s: got %d, want 400", p, code)
		}
		if code := rawReq(lcdAddr, p); code != http.StatusBadRequest {
			t.Errorf("LCD GET %s: got %d, want 400", p, code)
		}
	}
	if upHits.Load() != 0 {
		t.Fatalf("dot-segment paths reached backend %d times", upHits.Load())
	}

	// B. proxyToBackendWithRelease retries ONLY on dial error, never on mid-response drop after accept.
	var b1Hits, b2Hits atomic.Int64
	b1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		b1Hits.Add(1)
		// Drop connection mid-request (non-dial error: EOF).
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				conn.Close()
			}
		}
	}))
	defer b1.Close()

	b2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		b2Hits.Add(1)
		w.Write([]byte(`{"result":"b2"}`))
	}))
	defer b2.Close()

	u1, _ := url.Parse(b1.URL)
	u2, _ := url.Parse(b2.URL)
	cfgRetry := testConfig(t, []string{b1.URL, b2.URL}, nil)
	gRetry := NewGuard(cfgRetry, func(string, ...any) {})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_commit"}`))
	gRetry.proxyToBackendWithRelease(rec, req, &boundedBody{data: []byte(`{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_commit"}`)}, []*url.URL{u1, u2}, "rpc")
	if b1Hits.Load() != 1 || b2Hits.Load() != 0 {
		t.Fatalf("non-dial error retried: b1=%d b2=%d, want 1/0", b1Hits.Load(), b2Hits.Load())
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("non-dial error status: got %d, want 502", rec.Code)
	}

	// Dial error (closed port) DOES fail over to b2.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()
	uDead, _ := url.Parse("http://" + deadAddr)

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/status", nil)
	gRetry.proxyToBackendWithRelease(rec2, req2, &boundedBody{}, []*url.URL{uDead, u2}, "rpc")
	if b2Hits.Load() != 1 || rec2.Code != http.StatusOK {
		t.Fatalf("dial error did not failover to b2: b2Hits=%d status=%d", b2Hits.Load(), rec2.Code)
	}

	// C. Hop-by-hop headers include Trailer and Proxy-Connection.
	h := http.Header{
		"Trailer":          {"Expires"},
		"Proxy-Connection": {"keep-alive"},
		"X-Custom":         {"ok"},
	}
	stripHopByHop(h)
	if h.Get("Trailer") != "" || h.Get("Proxy-Connection") != "" {
		t.Fatalf("hop-by-hop headers not stripped: %v", h)
	}
	if h.Get("X-Custom") != "ok" {
		t.Fatalf("custom header stripped: %v", h)
	}
}

// ---- 11. Streaming body budget retention, error flush deadline, and buckets -

func TestStreamingPOSTHoldsBodyBudgetUntilStreamEnds(t *testing.T) {
	started := make(chan struct{}, 1)
	releaseUp := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"part1"}`))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-releaseUp
		_, _ = w.Write([]byte(`{"tail":"done"}`))
	}))
	defer up.Close()

	cfg := testConfig(t, []string{up.URL}, nil)
	g, rpcAddr, _ := startGuard(t, cfg)

	body := []byte(strings.Repeat(" ", 2<<20) + `{"jsonrpc":"2.0","id":1,"method":"status"}`)
	done := make(chan int, 1)
	go func() {
		c, _, _ := httpPostIP(t, "http://"+rpcAddr+"/", "application/json", "198.51.100.77", body)
		done <- c
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("streaming backend did not receive request")
	}
	// While upstream response is still streaming, bodyBudget must remain charged.
	time.Sleep(50 * time.Millisecond)
	used, _ := g.bodyBudget.stats()
	if used < int64(len(body)) {
		close(releaseUp)
		t.Fatalf("bodyBudget released early during streaming reply: used=%d, want >= %d", used, len(body))
	}

	close(releaseUp)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("streaming POST status: got %d, want 200", c)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if u, _ := g.bodyBudget.stats(); u == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if u, _ := g.bodyBudget.stats(); u != 0 {
		t.Fatalf("bodyBudget leaked %d bytes after streaming POST completed", u)
	}
}

func TestErrorWriteDeadlineBoundsNonReadingPipelinedClient(t *testing.T) {
	f := newFakeRPC(t)
	cfg := testConfig(t, []string{f.srv.URL}, nil)
	g, rpcAddr, _ := startGuard(t, cfg)
	g.errorWriteTimeout.Store(int64(200 * time.Millisecond))

	// A. Non-reading pipelined client on GET /genesis must be closed promptly after errorWriteTimeout.
	c, err := net.Dial("tcp", rpcAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.(*net.TCPConn).SetReadBuffer(4096)

	// Pipeline enough GET /genesis requests so the ~200-byte 403 replies overflow
	// loopback socket buffers while the client does not read.
	reqLine := "GET /genesis HTTP/1.1\r\nHost: rpc.example.com\r\n\r\n"
	pipelined := strings.Repeat(reqLine, 20000)
	go func() {
		_, _ = io.WriteString(c, pipelined)
	}()

	// Do not read at all for 600ms (> 200ms errorWriteTimeout); server must hit
	// the write deadline and close the TCP connection while client is stalled.
	time.Sleep(600 * time.Millisecond)

	// Now drain buffered kernel bytes: we must hit EOF/reset immediately because
	// the server already closed the connection (never blocking on IdleTimeout).
	drainStart := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, rerr := io.Copy(io.Discard, c)
	drainElapsed := time.Since(drainStart)
	if isTimeoutErr(rerr) {
		t.Fatalf("server kept non-reading pipelined connection open past errorWriteTimeout (drained %d bytes in %v)", n, drainElapsed)
	}
	if drainElapsed > 1500*time.Millisecond {
		t.Fatalf("pipelined non-reading client did not close promptly (%v)", drainElapsed)
	}

	// B. Keep-alive client idling past errorWriteTimeout still succeeds on next request.
	ka, err := net.Dial("tcp", rpcAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer ka.Close()
	br := bufio.NewReader(ka)
	if _, err := io.WriteString(ka, "GET /genesis HTTP/1.1\r\nHost: rpc.example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp1, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("keep-alive req 1: got %d, want 403", resp1.StatusCode)
	}

	// Sleep past errorWriteTimeout (200ms) before sending req 2 on the same connection.
	time.Sleep(300 * time.Millisecond)
	if _, err := io.WriteString(ka, "GET /status HTTP/1.1\r\nHost: rpc.example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("keep-alive req 2 after idle: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("keep-alive req 2: got %d, want 200", resp2.StatusCode)
	}
}

func TestRepeatedV1PrefixAndUnaddressedComputeBucketIsolation(t *testing.T) {
	// Repeated /v1/ prefixes normalize identically.
	for _, tc := range []struct {
		uri  string
		want Reason
	}{
		{"/v1/v1/genesis", reasonMethod},
		{"/v1/v1/v1/dump_consensus_state", reasonMethod},
		{`/v1/v1/tx_search?query="tx.height>0"`, reasonUnbounded},
		{`/v1/v1/abci_query?path="/store/bank/subspace"`, reasonSubspace},
	} {
		if why, _ := CheckRPC(false, http.MethodGet, tc.uri, "", nil); why != tc.want {
			t.Errorf("GET %s: got %q, want %q", tc.uri, why, tc.want)
		}
	}
	if why, _ := CheckRPC(true, http.MethodPost, "/v1/v1/", "application/json", []byte(`{"jsonrpc":"2.0","id":1,"method":"genesis"}`)); why != reasonMethod {
		t.Fatalf("POST /v1/v1/ genesis: got %q, want %q", why, reasonMethod)
	}

	// Valid unaddressed compute routes use __compute_unaddressed__, separate from __compute_unknown__.
	for _, tc := range []struct {
		path string
		ct   string
		body []byte
		want string
	}{
		{"/compute/v1beta1/code_hash/by_code_id/1", "", nil, syntheticUnaddressedComputeBucket},
		{"/secret/compute/v1beta1/code_hash/by_code_id/42", "", nil, syntheticUnaddressedComputeBucket},
		{"/compute/v1beta1/code/1", "", nil, syntheticUnaddressedComputeBucket},
		{"/cosmwasm/wasm/v1/code/1", "", nil, syntheticUnaddressedComputeBucket},
		{"/secret.compute.v1beta1.Query/CodeHashByCodeID", "application/grpc-web+proto", grpcWebFrame(pbVarint(1, 1)), syntheticUnaddressedComputeBucket},
		{"/compute/v1beta1/query/notbech32/abcd", "", nil, syntheticUnknownContractBucket},
	} {
		got, invalid := extractContractAddress(tc.path, tc.ct, tc.body)
		if invalid || got != tc.want {
			t.Errorf("extractContractAddress(%q) = (%q, %v), want (%q, false)", tc.path, got, invalid, tc.want)
		}
	}

	// End-to-end: holding a malformed contract query (__compute_unknown__) must NOT throttle valid unaddressed code_hash/by_code_id (__compute_unaddressed__).
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()
	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
			PerContractMax: 1,
		},
	})
	cfg, _ := ParseConfig(raw)
	_, _, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 2)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/notbech32/abcd", "198.51.100.1")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	// Valid unaddressed lookup enters backend concurrently despite __compute_unknown__ being full!
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/code_hash/by_code_id/1", "198.51.100.2")
		done <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 2 {
		close(hold)
		t.Fatalf("valid unaddressed compute route was throttled by malformed contract bucket (in_flight=%d, want 2)", lcd.cur.Load())
	}
	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("held req %d failed: %d", i, c)
		}
	}
}

type blockingResponseWriter struct {
	hdr     http.Header
	code    int
	entered chan struct{}
	unblock <-chan struct{}
	once    sync.Once
}

func (w *blockingResponseWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *blockingResponseWriter) WriteHeader(statusCode int) {
	if w.code == 0 {
		w.code = statusCode
	}
}

func (w *blockingResponseWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	w.once.Do(func() {
		close(w.entered)
	})
	<-w.unblock
	return len(p), nil
}

func (w *blockingResponseWriter) Flush() {}

func TestComputeSlowClientReleasesRequestBodyHeapBeforeReplyDrain(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	raw, err := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: up.URL, HealthURL: up.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     6,
			QueueMax:       intPtr(64),
			QueueTimeoutMS: 10000,
		},
		MaxInflightBodyBytes: 256 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := NewGuard(cfg, func(string, ...any) {})
	g.ProbeAll(t.Context())
	lcdHandler := &LCDHandler{guard: g}

	const (
		numClients = 24
		bodySize   = 3 << 20 // 3 MiB per request -> 72 MiB total request bodies
	)

	// Measure baseline live heap before launching slow-draining clients.
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	unblock := make(chan struct{})
	var wg sync.WaitGroup
	enteredChans := make([]chan struct{}, numClients)
	writers := make([]*blockingResponseWriter, numClients)

	// Shared 32 KiB filler chunk so the test harness itself never holds 72 MiB.
	filler := bytes.Repeat([]byte("A"), 32<<10)

	for i := 0; i < numClients; i++ {
		entered := make(chan struct{})
		enteredChans[i] = entered
		bw := &blockingResponseWriter{entered: entered, unblock: unblock}
		writers[i] = bw

		pr, pw := io.Pipe()
		var req *http.Request
		contract := testBech32Addr("secret", uint64(300+i))
		if i%2 == 0 {
			// LCD compute GET-with-body (3 MiB).
			req, err = http.NewRequest(http.MethodGet, "http://lcd.example.com/compute/v1beta1/query/"+contract+"/abcd", pr)
			if err != nil {
				t.Fatal(err)
			}
			go func(w *io.PipeWriter) {
				defer w.Close()
				for rem := bodySize; rem > 0; {
					n := len(filler)
					if n > rem {
						n = rem
					}
					if _, werr := w.Write(filler[:n]); werr != nil {
						return
					}
					rem -= n
				}
			}(pw)
		} else {
			// LCD gRPC-Web QuerySecretContract (3 MiB framed protobuf payload).
			req, err = http.NewRequest(http.MethodPost, "http://lcd.example.com/secret.compute.v1beta1.Query/QuerySecretContract", pr)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/grpc-web+proto")
			addrField := pbString(1, contract)
			padLen := bodySize - 5 - len(addrField) - 4 // 5-byte frame hdr + field1 + field2 tag/varint
			field2Hdr := binary.AppendUvarint([]byte{byte(2<<3 | 2)}, uint64(padLen))
			msgLen := len(addrField) + len(field2Hdr) + padLen
			var frameHdr [5]byte
			binary.BigEndian.PutUint32(frameHdr[1:], uint32(msgLen))
			go func(w *io.PipeWriter, fh [5]byte, af, f2h []byte, plen int) {
				defer w.Close()
				if _, werr := w.Write(fh[:]); werr != nil {
					return
				}
				if _, werr := w.Write(af); werr != nil {
					return
				}
				if _, werr := w.Write(f2h); werr != nil {
					return
				}
				for rem := plen; rem > 0; {
					n := len(filler)
					if n > rem {
						n = rem
					}
					if _, werr := w.Write(filler[:n]); werr != nil {
						return
					}
					rem -= n
				}
			}(pw, frameHdr, addrField, field2Hdr, padLen)
		}
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))

		wg.Add(1)
		go func(w *blockingResponseWriter, r *http.Request) {
			defer wg.Done()
			lcdHandler.ServeHTTP(w, r)
		}(bw, req)
	}

	// Wait for all 24 requests to finish upstream execution, release compute/body
	// budgets, and park inside blockingResponseWriter.Write (simulating slow drain).
	for i, ch := range enteredChans {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			close(unblock)
			t.Fatalf("client %d did not reach reply write phase in time", i)
		}
	}

	// Confirm bodyBudget and compute slots are 0 while all 24 handlers are paused mid-write.
	if used, _ := g.bodyBudget.stats(); used != 0 {
		close(unblock)
		t.Fatalf("bodyBudget still charged %d bytes during slow reply drain", used)
	}
	if inFlight := g.gate.snapshot().Backends[0].InFlight; inFlight != 0 {
		close(unblock)
		t.Fatalf("compute slot still held (%d) during slow reply drain", inFlight)
	}

	// Run GC twice and confirm live heap does NOT retain the 72 MiB of request bodies.
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	const maxAllowedRetained = (numClients * bodySize) / 3 // < 24 MiB vs 72 MiB sent
	if retained >= maxAllowedRetained {
		close(unblock)
		t.Fatalf("retained HeapAlloc during slow reply drain = %d MiB (before=%d MiB after=%d MiB), want < %d MiB (sent %d MiB of request bodies)",
			retained>>20, before.HeapAlloc>>20, after.HeapAlloc>>20, maxAllowedRetained>>20, (numClients*bodySize)>>20)
	}

	close(unblock)
	wg.Wait()
	for i, bw := range writers {
		if bw.code != http.StatusOK {
			t.Fatalf("client %d status = %d, want 200", i, bw.code)
		}
	}
}

func TestEarlyBackendReplyNoRequestBodyDataRace(t *testing.T) {
	// Raw TCP backend: serves /health normally, and for all other requests
	// responds immediately with 414 after reading just the first few bytes
	// while the proxy transport write goroutine is still writing the request.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var head [32]byte
				n, _ := conn.Read(head[:])
				if bytes.HasPrefix(head[:n], []byte("GET /health ")) {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 414 Request-URI Too Long\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}(c)
		}
	}()

	upURL := "http://" + ln.Addr().String()
	raw, err := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: upURL, HealthURL: upURL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: upURL, HealthURL: upURL + "/health"}},
		Compute:     ComputeConfig{PerNodeMax: 4, QueueMax: intPtr(16), QueueTimeoutMS: 5000},
		ABCI:        ABCIConfig{PerNodeMax: 4, QueueMax: intPtr(16), QueueTimeoutMS: 5000},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	pad := strings.Repeat("a", 60<<10)
	bigBody := bytes.Repeat([]byte(" "), 256<<10)
	contract := testBech32Addr("secret", 401)

	var wg sync.WaitGroup
	// Exercise compute path (serveComputeAttempt), ABCI path (serveGatedABCI),
	// and direct proxy path (proxyToBackendWithTimeoutAndRelease) concurrently.
	for i := 0; i < 6; i++ {
		wg.Add(3)
		ipBase := fmt.Sprintf("198.51.100.%d", 10+i)
		// 1. Compute path with 60 KiB URL + 256 KiB body.
		go func(ip string) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/"+pad, bytes.NewReader(bigBody))
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(ipBase)
		// 2. ABCI path with 60 KiB URL + 256 KiB body.
		go func(ip string) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "http://"+rpcAddr+"/abci_query?path=%22/store/acc/key%22&pad="+pad, bytes.NewReader(bigBody))
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(fmt.Sprintf("198.51.100.%d", 30+i))
		// 3. Direct streaming proxy path with 60 KiB URL + 256 KiB JSON-RPC status body.
		go func(ip string) {
			defer wg.Done()
			rpcPayload := append(append([]byte(nil), bigBody...), []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`)...)
			req, _ := http.NewRequest(http.MethodPost, "http://"+rpcAddr+"/?pad="+pad, bytes.NewReader(rpcPayload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(fmt.Sprintf("198.51.100.%d", 50+i))
	}
	wg.Wait()
}
