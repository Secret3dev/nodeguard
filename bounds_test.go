package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---- Batch ABCI / compute gating and per-contract concurrency counts --------

func TestJSONRPCBatchABCIAndComputeBounds(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))

	contract := "secret1examplecontractbatch00000000000000001"
	hexData := hex.EncodeToString(pbString(1, contract))
	computeObj := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, hexData)
	plainABCIObj := `{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`
	statusObj := `{"jsonrpc":"2.0","id":3,"method":"status"}`

	// Single-object compute abci_query is allowed.
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(computeObj))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("single compute abci_query: got %d, want 200", resp.StatusCode)
	}

	// Non-ABCI batch is allowed.
	nonABCIBatch := `[` + statusObj + `,{"jsonrpc":"2.0","id":4,"method":"block","params":{"height":"1"}}]`
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(nonABCIBatch))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-ABCI batch: got %d, want 200", resp.StatusCode)
	}

	// Batch with 1 non-compute abci_query + status is allowed.
	oneNonComputeBatch := `[` + statusObj + `,` + plainABCIObj + `]`
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(oneNonComputeBatch))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch with 1 non-compute abci_query: got %d, want 200", resp.StatusCode)
	}

	// Batches containing any compute abci_query or >1 non-compute abci_query are rejected with 400.
	rejected := []struct {
		name string
		body string
	}{
		{"single-element compute batch", `[` + computeObj + `]`},
		{"mixed status and compute batch", `[` + statusObj + `,` + computeObj + `]`},
		{"concatenated status and compute objects", statusObj + ` ` + computeObj},
		{"batch with two non-compute abci_query", `[` + plainABCIObj + `,{"jsonrpc":"2.0","id":5,"method":"abci_query","params":{"path":"/store/bank/key","data":"02"}}]`},
		{"concatenated non-compute abci_query objects", plainABCIObj + ` ` + plainABCIObj},
	}
	for _, tc := range rejected {
		v := CheckJSONRPC([]byte(tc.body))
		if v.Reason != reasonBatchABCI {
			t.Errorf("%s: CheckJSONRPC got %q, want %q", tc.name, v.Reason, reasonBatchABCI)
		}
		resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: HTTP got %d, want 400 (%s)", tc.name, resp.StatusCode, string(b))
		}
	}
}

func TestContractLimiterAcquireManyConcurrencyCounting(t *testing.T) {
	cl := newContractLimiter(128, time.Minute)
	cA := "secret1examplecontractconc000000000000000001"
	cB := "secret1examplecontractconc000000000000000002"

	// Duplicate contract count exceeds maxConc=2 even with RPS disabled -> denied.
	if _, ok := cl.acquireMany([]string{cA, cA, cA}, 2, 0, 0); ok {
		t.Fatal("acquireMany with 3x cA exceeded maxConc=2 yet succeeded")
	}

	// Failure on second contract rolls back inFlight slots acquired for first contract.
	if _, ok := cl.acquireMany([]string{cA, cA, cB, cB, cB}, 2, 0, 0); ok {
		t.Fatal("acquireMany with 3x cB exceeded maxConc=2 yet succeeded")
	}

	// Acquiring 2x cA takes 2 concurrency slots; a concurrent acquire on cA is denied until release.
	rel2, ok := cl.acquireMany([]string{cA, cA}, 2, 0, 0)
	if !ok || rel2 == nil {
		t.Fatal("acquireMany with 2x cA failed after clean rollback")
	}
	if _, ok := cl.acquire(cA, 2, 0, 0); ok {
		t.Fatal("single acquire succeeded while 2x acquireMany held both slots")
	}
	rel2()

	// After release, both slots are available again; holding 1 blocks a 2x acquireMany (1+2 > 2).
	rel1, ok := cl.acquire(cA, 2, 0, 0)
	if !ok || rel1 == nil {
		t.Fatal("first single acquire after release failed")
	}
	if _, ok := cl.acquireMany([]string{cA, cA}, 2, 0, 0); ok {
		t.Fatal("acquireMany with 2x cA succeeded when 1 of 2 slots was already held")
	}
	relOther, ok := cl.acquire(cA, 2, 0, 0)
	if !ok || relOther == nil {
		t.Fatal("second single acquire should fill remaining slot")
	}
	rel1()
	relOther()
}

// ---- gRPC-Web bounds, REST pagination limits, and compute listing buckets ---

func TestLCDGRPCWebAndPaginationEndToEnd(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))

	const grpcCT = "application/grpc-web+proto"

	// Compressed gRPC-Web frame on a generic query service returns 400.
	compressed := append([]byte{grpcWebFlagCompr, 0, 0, 0, 2}, 0x0a, 0x00)
	resp, err := http.Post("http://"+lcdAddr+"/cosmos.auth.v1beta1.Query/Accounts", grpcCT, bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("compressed gRPC-Web Accounts: got %d, want 400", resp.StatusCode)
	}

	// Oversized PageRequest limit, offset, and count_total on unbounded gRPC-Web query return 400.
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"limit 501", grpcWebFrame(pbString(1, string(pbVarint(3, 501))))},
		{"offset 10001", grpcWebFrame(pbString(1, string(pbVarint(2, 10001))))},
		{"count_total true", grpcWebFrame(pbString(1, string(pbVarint(4, 1))))},
	} {
		resp, err := http.Post("http://"+lcdAddr+"/cosmos.auth.v1beta1.Query/Accounts", grpcCT, bytes.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("gRPC-Web Accounts %s: got %d, want 400", tc.name, resp.StatusCode)
		}
	}

	// Valid PageRequest on Accounts and bounded AllBalances (with count_total=true) return 200.
	okAccounts := grpcWebFrame(pbString(1, string(pbVarint(3, 100))))
	resp, err = http.Post("http://"+lcdAddr+"/cosmos.auth.v1beta1.Query/Accounts", grpcCT, bytes.NewReader(okAccounts))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid gRPC-Web Accounts: got %d, want 200", resp.StatusCode)
	}

	okBalances := grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, string(append(pbVarint(3, 1000), pbVarint(4, 1)...)))...))
	resp, err = http.Post("http://"+lcdAddr+"/cosmos.bank.v1beta1.Query/AllBalances", grpcCT, bytes.NewReader(okBalances))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid bounded gRPC-Web AllBalances: got %d, want 200", resp.StatusCode)
	}

	// Unexpected non-gRPC-Web POST on LCD is rejected (403); broadcast/simulate remain allowed (200).
	resp, err = http.Post("http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected LCD POST: got %d, want 403", resp.StatusCode)
	}
	for _, allowedPost := range []string{
		"/cosmos/tx/v1beta1/txs",
		"/cosmos/tx/v1beta1/simulate",
		"/cosmos/tx/v1beta1/encode",
		"/cosmos/tx/v1beta1/decode",
		"/cosmos/tx/v1beta1/encode/amino",
		"/cosmos/tx/v1beta1/decode/amino",
	} {
		resp, err = http.Post("http://"+lcdAddr+allowedPost, "application/json", strings.NewReader(`{"tx_bytes":"AQI="}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("allowed LCD POST %s: got %d, want 200", allowedPost, resp.StatusCode)
		}
	}

	// REST pagination.count_total, pagination.countTotal, and pagination.offset enforcement.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.count_total=true"); c != http.StatusBadRequest {
		t.Fatalf("REST count_total on unbounded path: got %d, want 400", c)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.countTotal=true"); c != http.StatusBadRequest {
		t.Fatalf("REST countTotal camelCase on unbounded path: got %d, want 400", c)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc?pagination.count_total=true&pagination.offset=10000"); c != http.StatusOK {
		t.Fatalf("REST count_total on bounded path: got %d, want 200", c)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc?pagination.offset=10001"); c != http.StatusBadRequest {
		t.Fatalf("REST offset=10001: got %d, want 400", c)
	}
}

func TestComputeListingSyntheticBuckets(t *testing.T) {
	// Verify fixed synthetic bucket extraction across REST and gRPC-Web listing routes.
	cases := []struct {
		path string
		ct   string
		body []byte
		want string
	}{
		{"/compute/v1beta1/codes", "", nil, syntheticComputeCodesBucket},
		{"/secret/compute/v1beta1/codes", "", nil, syntheticComputeCodesBucket},
		{"/compute/v1beta1/contracts/1", "", nil, syntheticComputeContractsByCodeBucket},
		{"/compute/v1beta1/contracts/999999", "", nil, syntheticComputeContractsByCodeBucket},
		{"/secret/compute/v1beta1/contracts/42", "", nil, syntheticComputeContractsByCodeBucket},
		{"/compute/v1beta1/code/42/contracts", "", nil, syntheticComputeContractsByCodeBucket},
		{"/secret.compute.v1beta1.Query/Codes", "application/grpc-web+proto", grpcWebFrame(nil), syntheticComputeCodesBucket},
		{"/secret.compute.v1beta1.Query/Codes", "application/grpc-web+proto", grpcWebFrame(pbString(1, "secret1examplecontract00000000000000000000")), syntheticComputeCodesBucket},
		{"/secret.compute.v1beta1.Query/ContractsByCodeId", "application/grpc-web+proto", grpcWebFrame(pbVarint(1, 42)), syntheticComputeContractsByCodeBucket},
	}
	for _, tc := range cases {
		got, invalid := extractContractAddress(tc.path, tc.ct, tc.body)
		if invalid || got != tc.want {
			t.Errorf("extractContractAddress(%q) = (%q, %v), want (%q, false)", tc.path, got, invalid, tc.want)
		}
	}

	// End-to-end: per_contract_max=1 bounds /compute/v1beta1/contracts/{code_id} under one shared bucket.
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
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 2)
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/contracts/1", "198.51.100.31")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// Different code_id shares the same synthetic bucket and gets 429.
	if c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/contracts/2", "198.51.100.32"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd contracts/{code_id} across different code_id: got %d, want 429", c)
	}

	// /compute/v1beta1/codes uses its own synthetic bucket: 1st succeeds (held), 2nd gets 429.
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/codes", "198.51.100.33")
		done <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/codes", "198.51.100.34"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd concurrent /compute/v1beta1/codes: got %d, want 429", c)
	}

	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("held compute listing request #%d failed: %d", i, c)
		}
	}

	// Mixed PATH/path in BOTH directions must charge every applicable bucket and real contract.
	hasAll := func(got []string, wants ...string) bool {
		set := map[string]bool{}
		for _, g := range got {
			set[g] = true
		}
		for _, w := range wants {
			if !set[w] {
				return false
			}
		}
		return true
	}

	realContract := testBech32Addr("secret", 30)
	pbData := pbString(1, realContract)
	hexData := hex.EncodeToString(pbData)
	b64Data := base64.StdEncoding.EncodeToString(pbData)

	// Direction 1: PATH=/Codes + path=/QuerySecretContract + data -> charges both synthetic bucket and real contract.
	rpcReq, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1/abci_query?PATH=%s&path=%s&data=0x%s",
			url.QueryEscape(`"/secret.compute.v1beta1.Query/Codes"`),
			url.QueryEscape(`"/secret.compute.v1beta1.Query/QuerySecretContract"`),
			hexData),
		nil)
	isABCI, isCompute, isSim, inv, contracts := inspectRPCABCI(rpcReq, nil, nil)
	if !isABCI || !isCompute || isSim || inv || !hasAll(contracts, syntheticComputeCodesBucket, realContract) {
		t.Fatalf("inspectRPCABCI mixed PATH/path = (%v,%v,%v,%v,%v), want both %q and %q", isABCI, isCompute, isSim, inv, contracts, syntheticComputeCodesBucket, realContract)
	}

	lcdQuery := fmt.Sprintf("PATH=%s&path=%s&data=%s",
		url.QueryEscape("/secret.compute.v1beta1.Query/Codes"),
		url.QueryEscape("/secret.compute.v1beta1.Query/QuerySecretContract"),
		url.QueryEscape(b64Data))
	isABCI, isCompute, isSim, inv, contracts = inspectLCDABCI(lcdABCIQueryPath, lcdQuery, "", nil)
	if !isABCI || !isCompute || isSim || inv || !hasAll(contracts, syntheticComputeCodesBucket, realContract) {
		t.Fatalf("inspectLCDABCI mixed PATH/path = (%v,%v,%v,%v,%v), want both %q and %q", isABCI, isCompute, isSim, inv, contracts, syntheticComputeCodesBucket, realContract)
	}

	jsonBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"PATH":"/secret.compute.v1beta1.Query/Codes","path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, hexData)
	v := CheckJSONRPC([]byte(jsonBody))
	if !v.HasComputeABCI || !hasAll(v.ComputeContracts, syntheticComputeCodesBucket, realContract) {
		t.Fatalf("CheckJSONRPC mixed PATH/path contracts = %v, want both %q and %q", v.ComputeContracts, syntheticComputeCodesBucket, realContract)
	}

	// Direction 2: path=/Codes + PATH=/QuerySecretContract with no data -> still charges synthetic bucket.
	rpcReqRev, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf("http://127.0.0.1/abci_query?path=%s&PATH=%s",
			url.QueryEscape(`"/secret.compute.v1beta1.Query/Codes"`),
			url.QueryEscape(`"/secret.compute.v1beta1.Query/QuerySecretContract"`)),
		nil)
	isABCI, isCompute, isSim, inv, contracts = inspectRPCABCI(rpcReqRev, nil, nil)
	if !isABCI || !isCompute || isSim || inv || !hasAll(contracts, syntheticComputeCodesBucket) {
		t.Fatalf("inspectRPCABCI reverse path/PATH = (%v,%v,%v,%v,%v), want %q", isABCI, isCompute, isSim, inv, contracts, syntheticComputeCodesBucket)
	}

	lcdQueryRev := fmt.Sprintf("path=%s&PATH=%s",
		url.QueryEscape("/secret.compute.v1beta1.Query/Codes"),
		url.QueryEscape("/secret.compute.v1beta1.Query/QuerySecretContract"))
	isABCI, isCompute, isSim, inv, contracts = inspectLCDABCI(lcdABCIQueryPath, lcdQueryRev, "", nil)
	if !isABCI || !isCompute || isSim || inv || !hasAll(contracts, syntheticComputeCodesBucket) {
		t.Fatalf("inspectLCDABCI reverse path/PATH = (%v,%v,%v,%v,%v), want %q", isABCI, isCompute, isSim, inv, contracts, syntheticComputeCodesBucket)
	}

	jsonBodyRev := `{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/Codes","PATH":"/secret.compute.v1beta1.Query/QuerySecretContract"}}`
	vRev := CheckJSONRPC([]byte(jsonBodyRev))
	if !vRev.HasComputeABCI || !hasAll(vRev.ComputeContracts, syntheticComputeCodesBucket) {
		t.Fatalf("CheckJSONRPC reverse path/PATH contracts = %v, want %q", vRev.ComputeContracts, syntheticComputeCodesBucket)
	}
}

// ---- IPv6 /64 prefix normalization and IPv4-mapped IPv6 unwrapping ----------

func TestClientIPIPv6Prefix64AndIPv4Mapped(t *testing.T) {
	cfg := testConfig(t, nil, nil)
	g := NewGuard(cfg, t.Logf)

	cases := []struct {
		name   string
		remote string
		xff    string
		xri    string
		want   string
	}{
		{"ipv4 xff", "127.0.0.1:1234", "203.0.113.5", "", "203.0.113.5"},
		{"ipv4-mapped ipv6 xff", "127.0.0.1:1234", "::ffff:203.0.113.5", "", "203.0.113.5"},
		{"ipv6 /64 host 1", "127.0.0.1:1234", "2001:db8:abcd:1234::1", "", "2001:db8:abcd:1234::"},
		{"ipv6 /64 host 2 same prefix", "127.0.0.1:1234", "2001:db8:abcd:1234:ffff:eeee:dddd:cccc", "", "2001:db8:abcd:1234::"},
		{"ipv6 different /64", "127.0.0.1:1234", "2001:db8:abcd:1235::1", "", "2001:db8:abcd:1235::"},
		{"ipv6 loopback preserved", "[::1]:1234", "", "", "::1"},
		{"ipv6 x-real-ip", "127.0.0.1:1234", "", "2001:db8:cafe:9::42", "2001:db8:cafe:9::"},
		{"ipv4-mapped x-real-ip", "127.0.0.1:1234", "", "::ffff:198.51.100.7", "198.51.100.7"},
		{"untrusted direct ipv6 peer", "[2001:db8:1:2::77]:54321", "198.51.100.1", "", "2001:db8:1:2::"},
	}
	for _, tc := range cases {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if tc.xri != "" {
			r.Header.Set("X-Real-Ip", tc.xri)
		}
		if got := g.clientIP(r); got != tc.want {
			t.Errorf("%s: clientIP = %q, want %q", tc.name, got, tc.want)
		}
	}

	// End-to-end: WS per-IP cap groups distinct /128s within one /64 and unwraps IPv4-mapped IPv6.
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		WSPerIP:     1,
		WSMax:       8,
	})
	wsCfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, wsCfg)

	c1, resp1 := dialGuard(t, rpcAddr, "rpc.example.com", "2001:db8:abcd:1234::1")
	if resp1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("first IPv6 WS: %d", resp1.StatusCode)
	}
	defer c1.conn.Close()

	_, resp2 := dialGuard(t, rpcAddr, "rpc.example.com", "2001:db8:abcd:1234:dead:beef::2")
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second IPv6 WS in same /64: got %d, want 429", resp2.StatusCode)
	}

	c3, resp3 := dialGuard(t, rpcAddr, "rpc.example.com", "2001:db8:abcd:1235::1")
	if resp3.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("IPv6 WS in different /64: got %d, want 101", resp3.StatusCode)
	}
	defer c3.conn.Close()

	c4, resp4 := dialGuard(t, rpcAddr, "rpc.example.com", "203.0.113.9")
	if resp4.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("IPv4 WS: %d", resp4.StatusCode)
	}
	defer c4.conn.Close()

	_, resp5 := dialGuard(t, rpcAddr, "rpc.example.com", "::ffff:203.0.113.9")
	if resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("IPv4-mapped IPv6 WS for same IPv4: got %d, want 429", resp5.StatusCode)
	}

	// Body byte budget groups distinct /128s within one /64 under the same per-IP ceiling.
	r1, _ := http.NewRequest("POST", "/", nil)
	r1.RemoteAddr = "127.0.0.1:1234"
	r1.Header.Set("X-Forwarded-For", "2001:db8:feed:1::10")
	r2, _ := http.NewRequest("POST", "/", nil)
	r2.RemoteAddr = "127.0.0.1:1234"
	r2.Header.Set("X-Forwarded-For", "2001:db8:feed:1:abcd::20")
	ip1 := g.clientIP(r1)
	ip2 := g.clientIP(r2)
	if ip1 != ip2 {
		t.Fatalf("same /64 yielded different keys: %q vs %q", ip1, ip2)
	}
	var bb bodyByteBudget
	if !bb.tryAcquire(ip1, 64, 256, 100) {
		t.Fatal("first /64 body budget acquire failed")
	}
	if bb.tryAcquire(ip2, 64, 256, 100) {
		t.Fatal("second /128 in same /64 exceeded per-IP body budget yet succeeded")
	}
	bb.release(ip1, 64)
}

// ---- WebSocket subscribe query bounds and per-session subscription cap ------

func TestWebSocketSubscribeBoundsAndActiveCap(t *testing.T) {
	// Unit checks for query length (<= 512) and predicate count (<= 8).
	exact512 := "tm.event='Tx' AND tx.hash='" + strings.Repeat("a", 512-len("tm.event='Tx' AND tx.hash=''")) + "'"
	if len(exact512) != 512 {
		t.Fatalf("test setup error: len=%d", len(exact512))
	}
	if why := checkSubscribeQuery(exact512); why != allow {
		t.Fatalf("512-byte subscribe query rejected: %s", why)
	}
	if why := checkSubscribeQuery(exact512 + " "); why != reasonSubscribe {
		t.Fatalf("513-byte subscribe query: got %q, want %q", why, reasonSubscribe)
	}

	preds8 := "k1='1' AND k2='2' AND k3='3' AND k4='4' AND k5='5' AND k6='6' AND k7='7' AND k8='8'"
	if why := checkSubscribeQuery(preds8); why != allow {
		t.Fatalf("8-predicate subscribe query rejected: %s", why)
	}
	if why := checkSubscribeQuery(preds8 + " AND k9='9'"); why != reasonSubscribe {
		t.Fatalf("9-predicate subscribe query: got %q, want %q", why, reasonSubscribe)
	}
	for _, bad := range []string{
		"",
		"tm.event='Tx' AND message.sender EXISTS",
		"tm.event='Tx' AND transfer.recipient CONTAINS 'secret1'",
		"tm.event='Tx' AND tx.height > 10",
		"tm.event='Tx' AND tx.height <= 10",
		"tm.event='Tx' AND tx.height < 10",
		"tm.event='Tx' AND tx.height >= 10",
	} {
		if why := checkSubscribeQuery(bad); why != reasonSubscribe {
			t.Errorf("subscribe %q: got %q, want %q", bad, why, reasonSubscribe)
		}
	}

	// End-to-end WS session subscription tracking: cap=5, unsubscribe, unsubscribe_all, batch rollback.
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))

	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.25")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	defer c.conn.Close()

	// Rejected subscribe query does not reach backend and keeps session open.
	badReply := c.call(`{"jsonrpc":"2.0","id":100,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.sender EXISTS"}}`)
	if badReply["error"] == nil {
		t.Fatalf("expected error for EXISTS subscribe: %v", badReply)
	}

	// Batched subscribe message is rejected with reasonParse and leaves active set empty.
	batch6 := `[` +
		`{"jsonrpc":"2.0","id":201,"method":"subscribe","params":{"query":"tm.event='Tx' AND k='1'"}},` +
		`{"jsonrpc":"2.0","id":202,"method":"subscribe","params":{"query":"tm.event='Tx' AND k='2'"}}` +
		`]`
	c.send(opText, []byte(batch6))
	_, batchResp := c.read()
	if !strings.Contains(string(batchResp), string(reasonParse)) {
		t.Fatalf("batched subscribe expected %q, got %s", reasonParse, string(batchResp))
	}

	// 5 distinct subscribes succeed.
	for i := 1; i <= 5; i++ {
		q := fmt.Sprintf("tm.event='Tx' AND message.action='a%d'", i)
		reply := c.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"subscribe","params":{"query":%q}}`, i, q))
		if reply["error"] != nil {
			t.Fatalf("subscribe #%d failed: %v", i, reply)
		}
	}

	// Non-canonical unsubscribe / unsubscribe_all variants must NOT free any slots.
	nonCanonicalUnsubs := []struct {
		name     string
		msg      string
		rejected bool
	}{
		{"uppercase UNSUBSCRIBE_ALL", `{"jsonrpc":"2.0","id":301,"method":"UNSUBSCRIBE_ALL"}`, false},
		{"missing id unsubscribe_all", `{"jsonrpc":"2.0","method":"unsubscribe_all"}`, false},
		{"null id unsubscribe_all", `{"jsonrpc":"2.0","id":null,"method":"unsubscribe_all"}`, false},
		{"empty string id unsubscribe_all", `{"jsonrpc":"2.0","id":"","method":"unsubscribe_all"}`, false},
		{"uppercase QUERY param key", `{"jsonrpc":"2.0","id":302,"method":"unsubscribe","params":{"QUERY":"tm.event='Tx' AND message.action='a1'"}}`, false},
		{"uppercase METHOD key", `{"jsonrpc":"2.0","id":303,"METHOD":"unsubscribe_all"}`, false},
		{"batch array unsubscribe_all", `[{"jsonrpc":"2.0","id":304,"method":"unsubscribe_all"}]`, true},
		{"concatenated status and unsubscribe_all", `{"jsonrpc":"2.0","id":305,"method":"status"} {"jsonrpc":"2.0","id":306,"method":"unsubscribe_all"}`, true},
	}
	for _, tc := range nonCanonicalUnsubs {
		c.send(opText, []byte(tc.msg))
		_, rawReply := c.read()
		if tc.rejected && !strings.Contains(string(rawReply), string(reasonParse)) {
			t.Fatalf("%s: expected %q, got %s", tc.name, reasonParse, string(rawReply))
		}
		// 6th subscribe must still be rejected with reasonSubscribeCap.
		checkCap := c.call(`{"jsonrpc":"2.0","id":399,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.action='a6'"}}`)
		errObj, _ := checkCap["error"].(map[string]any)
		if errObj == nil || errObj["data"] != string(reasonSubscribeCap) {
			t.Fatalf("after %s, 6th subscribe should be rejected with %q, got %v", tc.name, reasonSubscribeCap, checkCap)
		}
	}

	// Re-subscribing to an already-tracked query does not consume an extra slot.
	dupReply := c.call(`{"jsonrpc":"2.0","id":10,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.action='a1'"}}`)
	if dupReply["error"] != nil {
		t.Fatalf("duplicate subscribe should pass proxy cap check: %v", dupReply)
	}

	// 6th distinct subscribe is rejected with reasonSubscribeCap.
	overReply := c.call(`{"jsonrpc":"2.0","id":6,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.action='a6'"}}`)
	errObj, _ := overReply["error"].(map[string]any)
	if errObj == nil || errObj["data"] != string(reasonSubscribeCap) {
		t.Fatalf("6th subscribe: got %v, want error %q", overReply, reasonSubscribeCap)
	}

	// Unsubscribing one frees a slot so a new subscribe succeeds.
	unsubReply := c.call(`{"jsonrpc":"2.0","id":7,"method":"unsubscribe","params":{"query":"tm.event='Tx' AND message.action='a1'"}}`)
	if unsubReply["error"] != nil {
		t.Fatalf("unsubscribe failed: %v", unsubReply)
	}
	slotFreed := c.call(`{"jsonrpc":"2.0","id":8,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.action='a6'"}}`)
	if slotFreed["error"] != nil {
		t.Fatalf("subscribe after unsubscribe failed: %v", slotFreed)
	}

	// Still at 5/5 -> another distinct subscribe is rejected.
	overAgain := c.call(`{"jsonrpc":"2.0","id":9,"method":"subscribe","params":{"query":"tm.event='Tx' AND message.action='a7'"}}`)
	if overAgain["error"] == nil {
		t.Fatalf("expected cap rejection at 5/5, got %v", overAgain)
	}

	// unsubscribe_all clears all slots so 5 fresh subscribes succeed.
	unsubAll := c.call(`{"jsonrpc":"2.0","id":11,"method":"unsubscribe_all","params":{}}`)
	if unsubAll["error"] != nil {
		t.Fatalf("unsubscribe_all failed: %v", unsubAll)
	}
	for i := 1; i <= 5; i++ {
		q := fmt.Sprintf("tm.event='Tx' AND message.action='b%d'", i)
		reply := c.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"subscribe","params":[%q]}`, 20+i, q))
		if reply["error"] != nil {
			t.Fatalf("post-unsubscribe_all subscribe #%d failed: %v", i, reply)
		}
	}

	// Confirm the rejected queries never reached the backend.
	for _, seen := range rpc.messages() {
		if strings.Contains(seen, "EXISTS") || strings.Contains(seen, "a7") || strings.Contains(seen, "k='6'") {
			t.Fatalf("blocked subscribe message reached backend: %s", seen)
		}
	}
}
