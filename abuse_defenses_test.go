package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

// ---- 1. Per-contract extraction & abuse defenses ---------------------------

func TestExtractContractAddress(t *testing.T) {
	want := "secret1examplecontract00000000000000000000"
	cases := []struct {
		name string
		path string
		ct   string
		body []byte
		want string
	}{
		{
			name: "standard compute query",
			path: "/compute/v1beta1/query/" + want + "/eyJ0b2tlbl9pbmZvIjp7fX0=",
			want: want,
		},
		{
			name: "secret compute query",
			path: "/secret/compute/v1beta1/query/" + want + "/abcd",
			want: want,
		},
		{
			name: "uppercase normalization",
			path: "/COMPUTE/V1BETA1/QUERY/" + strings.ToUpper(want) + "/",
			want: want,
		},
		{
			name: "trailing and double slashes",
			path: "/secret//compute//v1beta1//query//" + want + "///",
			want: want,
		},
		{
			name: "percent encoded contract prefix",
			path: "/compute/v1beta1/query/%73ecret1examplecontract00000000000000000000/abcd",
			want: want,
		},
		{
			name: "double percent encoded contract prefix",
			path: "/compute/v1beta1/query/%2573ecret1examplecontract00000000000000000000/abcd",
			want: want,
		},
		{
			name: "invalid percent escape in query payload still decodes contract",
			path: "/compute/v1beta1/query/%73ecret1examplecontract00000000000000000000/%ZZ",
			want: want,
		},
		{
			name: "contract info path",
			path: "/compute/v1beta1/contract/" + want,
			want: want,
		},
		{
			name: "code_hash by_contract_address",
			path: "/compute/v1beta1/code_hash/by_contract_address/" + want,
			want: want,
		},
		{
			name: "contract_history path",
			path: "/secret/compute/v1beta1/contract_history/" + want,
			want: want,
		},
		{
			name: "grpc-web binary field 1",
			path: "/secret.compute.v1beta1.Query/QuerySecretContract",
			ct:   "application/grpc-web+proto",
			body: grpcWebFrame(append(pbString(1, strings.ToUpper(want)), pbString(2, `{}`)...)),
			want: want,
		},
		{
			name: "contract info v1beta1/info path",
			path: "/compute/v1beta1/info/" + want,
			want: want,
		},
		{
			name: "secret compute v1beta1/info path",
			path: "/secret/compute/v1beta1/info/" + want,
			want: want,
		},
		{
			name: "grpc-web binary field 1 last-value-wins",
			path: "/secret.compute.v1beta1.Query/QuerySecretContract",
			ct:   "application/grpc-web+proto",
			body: grpcWebFrame(append(pbString(1, "secret1decoycontract000000000000000000000000"), pbString(1, strings.ToUpper(want))...)),
			want: want,
		},
		{
			name: "grpc-web text field 1",
			path: "/secret.compute.v1beta1.Query/QuerySecretContract",
			ct:   "application/grpc-web-text+proto",
			body: []byte(base64.StdEncoding.EncodeToString(grpcWebFrame(pbString(1, want)))),
			want: want,
		},
		{
			name: "short non-bech32 segment ignored",
			path: "/compute/v1beta1/query/x/abcd",
			want: "",
		},
		{
			name: "non-compute path ignored",
			path: "/cosmos/bank/v1beta1/balances/" + want,
			want: "",
		},
	}
	for _, tc := range cases {
		got, invalid := extractContractAddress(tc.path, tc.ct, tc.body)
		if invalid {
			t.Errorf("%s: unexpectedly marked invalid", tc.name)
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestPerContractConcurrencyCapAndIsolation(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	raw, err := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     5,
			QueueMax:       intPtr(16),
			QueueTimeoutMS: 5000,
			PerContractMax: 2,
		},
		HealthIntervalMS: 500,
		HealthTimeoutMS:  500,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	contractA := "secret1examplecontractaaaaaaaaaaaaaaaaaaaaaa"
	contractB := "secret1examplecontractbbbbbbbbbbbbbbbbbbbbbb"

	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() {
			code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contractA+"/abcd")
			done <- code
		}()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 2 {
		t.Fatalf("expected 2 in-flight for contractA, got %d", lcd.cur.Load())
	}

	// 3rd request for contractA (even uppercase and on /secret/compute/) gets 429 immediately.
	code, hdr, _ := httpGet(t, "http://"+lcdAddr+"/secret/compute/v1beta1/query/"+strings.ToUpper(contractA)+"/abcd")
	if code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "1" {
		t.Fatalf("3rd contractA query: got %d Retry-After=%q, want 429/1", code, hdr.Get("Retry-After"))
	}

	// Contract B is completely unaffected and enters the backend concurrently.
	doneB := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contractB+"/abcd")
		doneB <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 3 {
		t.Fatalf("contractB was blocked by contractA: inFlight=%d, want 3", lcd.cur.Load())
	}

	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("contractA request failed: %d", c)
		}
	}
	if c := <-doneB; c != http.StatusOK {
		t.Fatalf("contractB request failed: %d", c)
	}

	// Slots released: contractA works again immediately.
	lcd.stopHolding()
	code, _, _ = httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contractA+"/abcd")
	if code != http.StatusOK {
		t.Fatalf("contractA after release: %d, want 200", code)
	}
}

func TestPerContractRPSAndBurst(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:       5,
			PerContractRPS:   20.0,
			PerContractBurst: 3,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	contract := "secret1examplecontractratelimit000000000000"
	for i := 0; i < 3; i++ {
		code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd")
		if code != http.StatusOK {
			t.Fatalf("burst req %d: got %d, want 200", i, code)
		}
	}
	code, hdr, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd")
	if code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "1" {
		t.Fatalf("over-burst req: got %d Retry-After=%q, want 429/1", code, hdr.Get("Retry-After"))
	}

	// Wait > 1/20s for a token to refill.
	time.Sleep(80 * time.Millisecond)
	code, _, _ = httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd")
	if code != http.StatusOK {
		t.Fatalf("post-refill req: got %d, want 200", code)
	}
}

func TestContractLimiterBoundedMemoryUnderSpray(t *testing.T) {
	const maxEntries = 128
	cl := newContractLimiter(maxEntries, 5*time.Minute)

	// Hold 2 active contracts to prove active entries are never evicted.
	rel1, ok := cl.acquire("secret1activecontract0000000000000000000001", 2, 0, 0)
	if !ok || rel1 == nil {
		t.Fatal("failed to acquire active contract 1")
	}
	defer rel1()
	rel2, ok := cl.acquire("secret1activecontract0000000000000000000002", 2, 0, 0)
	if !ok || rel2 == nil {
		t.Fatal("failed to acquire active contract 2")
	}
	defer rel2()

	// Spray 5,000 unique random-looking contract addresses concurrently.
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				addr := fmt.Sprintf("secret1spray%02d%06d000000000000000000000", g, i)
				rel, ok := cl.acquire(addr, 2, 100, 10)
				if ok && rel != nil {
					rel()
				}
			}
		}(g)
	}
	wg.Wait()

	tracked, _ := cl.stats()
	if tracked > maxEntries {
		t.Fatalf("tracked contracts=%d exceeds maxEntries=%d", tracked, maxEntries)
	}
	if cl.evictions.Load() == 0 {
		t.Fatal("expected LRU evictions under spray, got 0")
	}

	// Active entries must still be present with inFlight=1.
	cl.mu.Lock()
	e1 := cl.entries["secret1activecontract0000000000000000000001"]
	e2 := cl.entries["secret1activecontract0000000000000000000002"]
	cl.mu.Unlock()
	if e1 == nil || e1.inFlight != 1 || e2 == nil || e2.inFlight != 1 {
		t.Fatalf("active entries disturbed during spray: e1=%v e2=%v", e1, e2)
	}

	// Fail closed when all maxEntries slots are actively in-flight (no idle entry to evict).
	tiny := newContractLimiter(2, time.Minute)
	rA, okA := tiny.acquire("secret1tinycontract00000000000000000000000a", 1, 0, 0)
	rB, okB := tiny.acquire("secret1tinycontract00000000000000000000000b", 1, 0, 0)
	if !okA || !okB {
		t.Fatal("tiny initial acquires failed")
	}
	defer rA()
	defer rB()
	if _, okC := tiny.acquire("secret1tinycontract00000000000000000000000c", 1, 0, 0); okC {
		t.Fatal("expected fail-closed when all tracked slots are active")
	}
	if tracked, _ := tiny.stats(); tracked != 2 {
		t.Fatalf("tiny tracked=%d, want 2", tracked)
	}
}

// ---- 2. Heavy abci_query concurrency gating --------------------------------

type slowFakeRPC struct {
	srv    *httptest.Server
	cur    atomic.Int64
	max    atomic.Int64
	holdCh atomic.Pointer[chan struct{}]
}

func newSlowFakeRPC(t *testing.T) *slowFakeRPC {
	f := &slowFakeRPC{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		if r.URL.Path == "/status" || r.URL.Path == "/block" || r.URL.Path == "/tx" || r.URL.Path == "/broadcast_tx_sync" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","result":{"fast":true,"path":%q}}`, r.URL.Path)
			return
		}
		body, _ := io.ReadAll(r.Body)
		isABCI := strings.Contains(strings.ToLower(r.URL.Path), "abci_query") || strings.Contains(strings.ToLower(string(body)), "abci_query")
		if isABCI {
			n := f.cur.Add(1)
			defer f.cur.Add(-1)
			for {
				m := f.max.Load()
				if n <= m || f.max.CompareAndSwap(m, n) {
					break
				}
			}
			if p := f.holdCh.Load(); p != nil {
				select {
				case <-*p:
				case <-r.Context().Done():
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if len(body) > 0 {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","result":{"echo":%q}}`, string(body))
		} else {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","result":{"uri":%q}}`, r.URL.RequestURI())
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *slowFakeRPC) holdABCI() chan struct{} {
	ch := make(chan struct{})
	f.holdCh.Store(&ch)
	return ch
}

func TestABCIGateGETAndJSONRPCSingleBatchAndFastPath(t *testing.T) {
	rpc := newSlowFakeRPC(t)
	hold := rpc.holdABCI()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     2,
			QueueMax:       intPtr(1),
			QueueTimeoutMS: 5000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	// Fill 2 in-flight slots + 1 queue slot with GET, JSON-RPC single, and JSON-RPC batch abci_query.
	results := make(chan struct {
		status int
		body   string
	}, 3)

	// 1) GET /abci_query
	go func() {
		c, _, b := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"&data=0x01`)
		results <- struct {
			status int
			body   string
		}{c, b}
	}()
	// 2) JSON-RPC single POST /
	singlePayload := `{"jsonrpc":"2.0","id":11,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`
	go func() {
		resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(singlePayload))
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		results <- struct {
			status int
			body   string
		}{resp.StatusCode, string(b)}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpc.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if rpc.cur.Load() != 2 {
		t.Fatalf("expected 2 in-flight abci_query, got %d", rpc.cur.Load())
	}

	// 3) JSON-RPC batch POST / fills the single queue slot.
	batchPayload := `[{"jsonrpc":"2.0","id":21,"method":"status"},{"jsonrpc":"2.0","id":22,"method":"abci_query","params":["/store/acc/key","01"]}]`
	go func() {
		resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(batchPayload))
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		results <- struct {
			status int
			body   string
		}{resp.StatusCode, string(b)}
	}()
	time.Sleep(60 * time.Millisecond)

	// 4) Overflow GET /abci_query -> 429 + Retry-After: 1
	code, hdr, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`)
	if code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "1" {
		t.Fatalf("GET abci_query overflow: %d Retry-After=%q", code, hdr.Get("Retry-After"))
	}

	// 5) Overflow JSON-RPC batch -> 429 + Retry-After: 1 + JSON-RPC batch error keeping IDs
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(batchPayload))
	if err != nil {
		t.Fatal(err)
	}
	ovBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("POST batch overflow: %d Retry-After=%q body=%s", resp.StatusCode, resp.Header.Get("Retry-After"), string(ovBody))
	}
	if !strings.Contains(string(ovBody), `"id":21`) || !strings.Contains(string(ovBody), `"id":22`) {
		t.Fatalf("POST batch overflow missing IDs: %s", string(ovBody))
	}

	// 6) Non-ABCI fast paths do not wait on the saturated ABCI gate and return 200 immediately.
	startFast := time.Now()
	for _, uri := range []string{"/status", "/health", "/block?height=5", "/tx?hash=0xAA", "/broadcast_tx_sync?tx=0x01"} {
		c, _, _ := httpGet(t, "http://"+rpcAddr+uri)
		if c != http.StatusOK {
			t.Fatalf("fast path %s failed while ABCI saturated: %d", uri, c)
		}
	}
	respFast, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"broadcast_tx_sync","params":{"tx":"AQI="}}`))
	if err != nil {
		t.Fatal(err)
	}
	respFast.Body.Close()
	if respFast.StatusCode != http.StatusOK {
		t.Fatalf("fast JSON-RPC broadcast_tx_sync failed: %d", respFast.StatusCode)
	}
	if elapsed := time.Since(startFast); elapsed > 500*time.Millisecond {
		t.Fatalf("fast path was delayed while ABCI saturated: %v", elapsed)
	}

	// Release held ABCI queries and verify all 3 complete with intact body replay.
	close(hold)
	seenSingleEcho, seenBatchEcho := false, false
	for i := 0; i < 3; i++ {
		res := <-results
		if res.status != http.StatusOK {
			t.Fatalf("gated abci_query #%d failed: %d %s", i, res.status, res.body)
		}
		if strings.Contains(res.body, `"id\":11`) {
			seenSingleEcho = true
		}
		if strings.Contains(res.body, `"id\":22`) {
			seenBatchEcho = true
		}
	}
	if !seenSingleEcho || !seenBatchEcho {
		t.Fatalf("body replay failed: single=%v batch=%v", seenSingleEcho, seenBatchEcho)
	}
	if rpc.max.Load() > 2 {
		t.Fatalf("backend saw %d concurrent abci_query, cap is 2", rpc.max.Load())
	}
}

func TestABCIGateHotReloadPreservesInFlight(t *testing.T) {
	rpc1 := newSlowFakeRPC(t)
	rpc2 := newSlowFakeRPC(t)
	hold1 := rpc1.holdABCI()

	mkCfg := func(urls []string) *settings {
		var bs []BackendEntry
		for i, u := range urls {
			bs = append(bs, BackendEntry{Name: fmt.Sprintf("r%d", i), URL: u, HealthURL: u + "/health"})
		}
		raw, _ := json.Marshal(Config{
			RPCBackends: bs,
			ABCI:        ABCIConfig{PerNodeMax: 2, QueueMax: intPtr(4), QueueTimeoutMS: 5000},
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	g, rpcAddr, _ := startGuard(t, mkCfg([]string{rpc1.srv.URL}))

	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`)
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpc1.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// Hot-reload from rpc1 -> rpc2 while rpc1 has an in-flight abci_query.
	g.Apply(mkCfg([]string{rpc2.srv.URL}))
	g.ProbeAll(context.Background())

	// New abci_query goes to rpc2 and succeeds immediately.
	code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`)
	if code != http.StatusOK {
		t.Fatalf("post-reload abci_query on rpc2: %d", code)
	}

	// Old in-flight query on rpc1 finishes cleanly.
	close(hold1)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("draining in-flight abci_query failed: %d", c)
	}
}

// ---- 3. Config-driven User-Agent rate limits -------------------------------

func TestUARateLimitsMatchingAndHotReload(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)

	mkCfg := func(rules []UARateLimitRule) *settings {
		raw, _ := json.Marshal(Config{
			RPCBackends:  []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
			LCDBackends:  []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
			UARateLimits: rules,
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	rules := []UARateLimitRule{
		{
			Name:     "host-prefix-rule",
			Hosts:    []string{"rpc.example.com"},
			Prefixes: []string{"CustomBot/"},
			RPS:      10.0,
			Burst:    2,
		},
		{
			Name:     "global-exact-contains",
			Exact:    []string{"Scraper"},
			Contains: []string{"crawler"},
			RPS:      10.0,
			Burst:    1,
		},
	}

	g, rpcAddr, lcdAddr := startGuard(t, mkCfg(rules))

	doReq := func(addr, path, host, ua string) (int, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		if host != "" {
			req.Host = host
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}

	// Case-insensitive prefix match on rpc.example.com: 2 burst pass, 3rd gets 429.
	for i := 0; i < 2; i++ {
		if c, _ := doReq(rpcAddr, "/status", "rpc.example.com", "custombot/1.2"); c != 200 {
			t.Fatalf("burst %d: got %d, want 200", i, c)
		}
	}
	if c, h := doReq(rpcAddr, "/status", "RPC.EXAMPLE.COM:443", "CUSTOMBOT/2.0"); c != 429 || h.Get("Retry-After") != "1" {
		t.Fatalf("over-burst prefix: got %d Retry-After=%q, want 429/1", c, h.Get("Retry-After"))
	}

	// Same UA on a different host NOT in rule.Hosts passes freely!
	for i := 0; i < 5; i++ {
		if c, _ := doReq(rpcAddr, "/status", "other.example.com", "CustomBot/1.2"); c != 200 {
			t.Fatalf("non-matching host %d: got %d, want 200", i, c)
		}
	}

	// Exact + contains rule on LCD listener.
	if c, _ := doReq(lcdAddr, "/cosmos/bank/v1beta1/balances/secret1abc", "lcd.example.com", "SCRAPER"); c != 200 {
		t.Fatalf("exact first: got %d, want 200", c)
	}
	if c, h := doReq(lcdAddr, "/cosmos/bank/v1beta1/balances/secret1abc", "lcd.example.com", "my-CRAWLER-v1"); c != 429 || h.Get("Retry-After") != "1" {
		t.Fatalf("contains over-burst: got %d Retry-After=%q, want 429/1", c, h.Get("Retry-After"))
	}

	// Unmatched User-Agent passes at full speed.
	for i := 0; i < 10; i++ {
		if c, _ := doReq(rpcAddr, "/status", "rpc.example.com", "Mozilla/5.0"); c != 200 {
			t.Fatalf("unmatched UA %d: got %d, want 200", i, c)
		}
	}

	// Hot reload keeping rule name preserves drained bucket state; removing rules disables limiting.
	g.Apply(mkCfg(rules))
	if c, _ := doReq(rpcAddr, "/status", "rpc.example.com", "custombot/3.0"); c != 429 {
		t.Fatalf("hot-reload unexpectedly reset drained bucket: got %d, want 429", c)
	}
	g.Apply(mkCfg(nil))
	if c, _ := doReq(rpcAddr, "/status", "rpc.example.com", "custombot/3.0"); c != 200 {
		t.Fatalf("after removing rules: got %d, want 200", c)
	}
}

func TestUARateLimitValidation(t *testing.T) {
	badConfigs := []string{
		`{"ua_rate_limits":[{"name":"","prefixes":["a"],"rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","prefixes":["a"],"rps":1,"burst":1},{"name":"r1","prefixes":["b"],"rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","prefixes":["a"],"rps":0,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","prefixes":["a"],"rps":-2,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","prefixes":["a"],"rps":1,"burst":-1}]}`,
		`{"ua_rate_limits":[{"name":"r1","rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","prefixes":[""],"rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","contains":["  "],"rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","exact":[""],"rps":1,"burst":1}]}`,
		`{"ua_rate_limits":[{"name":"r1","hosts":["bad/host"],"prefixes":["a"],"rps":1,"burst":1}]}`,
		`{"compute":{"per_contract_max":-1}}`,
		`{"compute":{"per_contract_rps":-0.5}}`,
		`{"compute":{"per_contract_burst":5}}`,
		`{"health_fail_threshold":0}`,
		`{"health_fail_threshold":-1}`,
		`{"health_fail_threshold":11}`,
		`{"abci":{"per_node_max":33}}`,
		`{"abci":{"per_node_max":-1}}`,
	}
	for _, raw := range badConfigs {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("ParseConfig unexpectedly accepted: %s", raw)
		}
	}

	// Direct NaN / Inf checks on parseUARateLimits and parseComputeConfig.
	if _, err := parseUARateLimits([]UARateLimitRule{{Name: "nan", Prefixes: []string{"a"}, RPS: math.NaN(), Burst: 1}}); err == nil {
		t.Error("accepted NaN UA rps")
	}
	if _, err := parseUARateLimits([]UARateLimitRule{{Name: "inf", Prefixes: []string{"a"}, RPS: math.Inf(1), Burst: 1}}); err == nil {
		t.Error("accepted Inf UA rps")
	}
	if _, err := parseComputeConfig("compute", ComputeConfig{PerContractRPS: math.NaN()}); err == nil {
		t.Error("accepted NaN per_contract_rps")
	}
	if _, err := parseComputeConfig("compute", ComputeConfig{PerContractRPS: math.Inf(1)}); err == nil {
		t.Error("accepted Inf per_contract_rps")
	}

	// Oversized rule count (> 64) rejected.
	tooMany := make([]UARateLimitRule, maxUARateLimitRules+1)
	for i := range tooMany {
		tooMany[i] = UARateLimitRule{Name: fmt.Sprintf("r%d", i), Prefixes: []string{"bot/"}, RPS: 1, Burst: 1}
	}
	if _, err := parseUARateLimits(tooMany); err == nil {
		t.Error("accepted oversized ua_rate_limits count")
	}
}

// ---- 4. Health-check consecutive-failure hysteresis ------------------------

func TestHealthFailThresholdHysteresis(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)

	raw, _ := json.Marshal(Config{
		RPCBackends:         []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends:         []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		HealthIntervalMS:    60000, // manual ProbeAll control
		HealthTimeoutMS:     500,
		HealthFailThreshold: intPtr(3),
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)
	ctx := context.Background()

	// Start healthy after initial ProbeAll.
	if s := g.Snapshot(); s.RPC.Healthy != 1 || s.LCD.Healthy != 1 || s.Compute.HealthyBackends != 1 || s.ABCI.HealthyBackends != 1 {
		t.Fatalf("initial snapshot not healthy: %+v", s)
	}

	// Fail 1 & Fail 2: must STAY healthy!
	rpc.health.Store(http.StatusServiceUnavailable)
	lcd.health.Store(http.StatusServiceUnavailable)
	for fail := 1; fail <= 2; fail++ {
		g.ProbeAll(ctx)
		s := g.Snapshot()
		if s.RPC.Healthy != 1 || s.LCD.Healthy != 1 || s.Compute.HealthyBackends != 1 || s.ABCI.HealthyBackends != 1 {
			t.Fatalf("drained prematurely on transient failure %d: %+v", fail, s)
		}
		if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x"); c != 200 {
			t.Fatalf("compute failed during transient failure %d: %d", fail, c)
		}
		if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`); c != 200 {
			t.Fatalf("abci_query failed during transient failure %d: %d", fail, c)
		}
	}

	// Single healthy probe resets consecutive failure count to 0.
	rpc.health.Store(http.StatusOK)
	lcd.health.Store(http.StatusOK)
	g.ProbeAll(ctx)

	// Two more consecutive failures STILL stay healthy because counter was reset!
	rpc.health.Store(http.StatusServiceUnavailable)
	lcd.health.Store(http.StatusServiceUnavailable)
	g.ProbeAll(ctx)
	g.ProbeAll(ctx)
	if s := g.Snapshot(); s.RPC.Healthy != 1 || s.LCD.Healthy != 1 {
		t.Fatalf("counter did not reset after recovery: %+v", s)
	}

	// 3rd consecutive failure drains both RPC and LCD!
	g.ProbeAll(ctx)
	if s := g.Snapshot(); s.RPC.Healthy != 0 || s.LCD.Healthy != 0 || s.Compute.HealthyBackends != 0 || s.ABCI.HealthyBackends != 0 || s.Status != "degraded" {
		t.Fatalf("not drained on 3rd consecutive failure: %+v", s)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x"); c != http.StatusServiceUnavailable {
		t.Fatalf("drained compute: got %d, want 503", c)
	}
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`); c != http.StatusServiceUnavailable {
		t.Fatalf("drained abci_query: got %d, want 503", c)
	}

	// Single healthy probe recovers immediately!
	rpc.health.Store(http.StatusOK)
	lcd.health.Store(http.StatusOK)
	g.ProbeAll(ctx)
	if s := g.Snapshot(); s.RPC.Healthy != 1 || s.LCD.Healthy != 1 || s.Compute.HealthyBackends != 1 || s.ABCI.HealthyBackends != 1 || s.Status != "ok" {
		t.Fatalf("did not recover immediately on healthy probe: %+v", s)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x"); c != 200 {
		t.Fatalf("recovered compute: got %d, want 200", c)
	}
}

// ---- 5. Multi-pool & host-routing parity -----------------------------------

func TestMultiPoolHostRoutingAndWSExempt(t *testing.T) {
	rpcA := newFakeRPC(t)
	rpcB := newFakeRPC(t)
	lcdA := newFakeLCD(t, "pool-a-lcd", 0)
	lcdB := newFakeLCD(t, "pool-b-lcd", 0)

	raw, _ := json.Marshal(map[string]any{
		"pools": map[string]any{
			"pool-a": map[string]any{
				"rpc_backends": []BackendEntry{{Name: "rpc-a", URL: rpcA.srv.URL, HealthURL: rpcA.srv.URL + "/health"}},
				"lcd_backends": []BackendEntry{{Name: "lcd-a", URL: lcdA.srv.URL, HealthURL: lcdA.srv.URL + "/health"}},
				"compute":      map[string]any{"per_node_max": 1, "queue_max": 0, "queue_timeout_ms": 1000},
			},
			"pool-b": map[string]any{
				"rpc_backends": []BackendEntry{{Name: "rpc-b", URL: rpcB.srv.URL, HealthURL: rpcB.srv.URL + "/health"}},
				"lcd_backends": []BackendEntry{{Name: "lcd-b", URL: lcdB.srv.URL, HealthURL: lcdB.srv.URL + "/health"}},
				"compute":      map[string]any{"per_node_max": 2, "queue_max": 4, "queue_timeout_ms": 1000},
			},
		},
		"hosts": map[string]any{
			"rpc-a.example.com":         "pool-a",
			"lcd-a.example.com":         "pool-a",
			"partner-rpc-a.example.com": map[string]any{"pool": "pool-a", "exempt_ws_per_ip": true},
			"rpc-b.example.com":         "pool-b",
			"lcd-b.example.com":         "pool-b",
		},
		"ws_per_ip": 1,
		"ws_max":    6,
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	hostGet := func(addr, path, host string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// LCD routing splits cleanly by Host (including uppercase & :port).
	if c, b := hostGet(lcdAddr, "/cosmos/bank/v1beta1/balances/secret1abc", "LCD-A.EXAMPLE.COM:443"); c != 200 || !strings.Contains(b, "pool-a-lcd") {
		t.Fatalf("lcd-a route: %d %s", c, b)
	}
	if c, b := hostGet(lcdAddr, "/cosmos/bank/v1beta1/balances/secret1abc", "lcd-b.example.com"); c != 200 || !strings.Contains(b, "pool-b-lcd") {
		t.Fatalf("lcd-b route: %d %s", c, b)
	}

	// Unknown host fails closed with 502 when no default pool exists.
	if c, _ := hostGet(lcdAddr, "/cosmos/bank/v1beta1/balances/secret1abc", "unknown.example.com"); c != http.StatusBadGateway {
		t.Fatalf("unknown LCD host: got %d, want 502", c)
	}
	if c, _ := hostGet(rpcAddr, "/status", "unknown.example.com"); c != http.StatusBadGateway {
		t.Fatalf("unknown RPC host: got %d, want 502", c)
	}

	// Saturating pool-a compute gate does NOT affect pool-b!
	holdA := lcdA.holdAll()
	doneA := make(chan int, 1)
	go func() {
		c, _ := hostGet(lcdAddr, "/compute/v1beta1/query/x", "lcd-a.example.com")
		doneA <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcdA.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if c, _ := hostGet(lcdAddr, "/compute/v1beta1/query/x", "lcd-a.example.com"); c != http.StatusTooManyRequests {
		t.Fatalf("pool-a saturated compute: got %d, want 429", c)
	}
	if c, b := hostGet(lcdAddr, "/compute/v1beta1/query/x", "lcd-b.example.com"); c != 200 || !strings.Contains(b, "pool-b-lcd") {
		t.Fatalf("pool-b compute blocked by pool-a: %d %s", c, b)
	}
	close(holdA)
	if c := <-doneA; c != 200 {
		t.Fatalf("pool-a held compute: %d", c)
	}

	// WebSocket routing + exempt_ws_per_ip parity.
	c1, resp1 := dialGuard(t, rpcAddr, "rpc-a.example.com", "198.51.100.20")
	if resp1.StatusCode != 101 {
		t.Fatalf("ws rpc-a #1: %d", resp1.StatusCode)
	}
	defer c1.conn.Close()
	// 2nd WS from same IP on non-exempt host refused (ws_per_ip=1).
	_, resp2 := dialGuard(t, rpcAddr, "rpc-a.example.com", "198.51.100.20")
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("ws rpc-a #2: got %d, want 429", resp2.StatusCode)
	}
	// Exempt partner host allows > ws_per_ip from same IP, up to ws_max/2 ceiling (3).
	c3, resp3 := dialGuard(t, rpcAddr, "partner-rpc-a.example.com", "198.51.100.20")
	if resp3.StatusCode != 101 {
		t.Fatalf("ws exempt partner #1: %d", resp3.StatusCode)
	}
	defer c3.conn.Close()
	c4, resp4 := dialGuard(t, rpcAddr, "partner-rpc-a.example.com", "198.51.100.20")
	if resp4.StatusCode != 101 {
		t.Fatalf("ws exempt partner #2: %d", resp4.StatusCode)
	}
	defer c4.conn.Close()
	// 4th WS from same IP on exempt host without explicit override hits ws_max/2 ceiling (3).
	_, resp5 := dialGuard(t, rpcAddr, "partner-rpc-a.example.com", "198.51.100.20")
	if resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("ws exempt partner over ceiling: got %d, want 429", resp5.StatusCode)
	}
	// Verify pool-b WS routes to rpcB, not rpcA.
	cB, respB := dialGuard(t, rpcAddr, "rpc-b.example.com", "198.51.100.21")
	if respB.StatusCode != 101 {
		t.Fatalf("ws rpc-b: %d", respB.StatusCode)
	}
	defer cB.conn.Close()
	if out := cB.call(`{"jsonrpc":"2.0","id":1,"method":"status"}`); out["result"] == nil {
		t.Fatalf("ws rpc-b call failed: %v", out)
	}
	if rpcB.upgrades.Load() != 1 || rpcA.upgrades.Load() != 3 {
		t.Fatalf("unexpected WS pool routing: rpcA=%d rpcB=%d", rpcA.upgrades.Load(), rpcB.upgrades.Load())
	}

	// Health snapshot exposes per-pool status.
	snap := g.Snapshot()
	if len(snap.Pools) != 2 || snap.Pools["pool-a"].RPCHealthy != 1 || snap.Pools["pool-b"].LCDHealthy != 1 {
		t.Fatalf("multi-pool health snapshot: %+v", snap)
	}
}

func TestMultiPoolConfigValidation(t *testing.T) {
	bad := []string{
		`{"pools":{"empty":{}}}`,
		`{"pools":{"p1":{"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}]}},"hosts":{"rpc.example.com":"unknown"}}`,
		`{"pools":{"p1":{"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}]}},"hosts":{"bad/host":"p1"}}`,
		`{"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}],"pools":{"default":{"rpc_backends":[{"name":"b","url":"http://127.0.0.1:26658","health_url":"http://127.0.0.1:26658/health"}]}}}`,
	}
	for _, raw := range bad {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("multi-pool ParseConfig unexpectedly accepted: %s", raw)
		}
	}
}

func TestHealthFailThresholdOneDrainsImmediately(t *testing.T) {
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends:         []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		HealthIntervalMS:    60000,
		HealthTimeoutMS:     500,
		HealthFailThreshold: intPtr(1),
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, _, _ := startGuard(t, cfg)
	if g.Snapshot().RPC.Healthy != 1 {
		t.Fatal("expected initially healthy")
	}
	rpc.health.Store(http.StatusServiceUnavailable)
	g.ProbeAll(context.Background())
	if g.Snapshot().RPC.Healthy != 0 {
		t.Fatal("threshold=1 should drain on 1st failure")
	}
}

func TestUARateLimitWebSocketUpgrade(t *testing.T) {
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		UARateLimits: []UARateLimitRule{{
			Name:     "ws-bot",
			Prefixes: []string{"wsbot/"},
			RPS:      1.0,
			Burst:    1,
		}},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	dialUA := func(ua string) int {
		conn, err := net.Dial("tcp", rpcAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
		fmt.Fprintf(conn, "GET /websocket HTTP/1.1\r\nHost: rpc.example.com\r\nUser-Agent: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", ua, key)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	if c := dialUA("wsbot/1.0"); c != 101 {
		t.Fatalf("first wsbot upgrade: got %d, want 101", c)
	}
	if c := dialUA("WSBOT/2.0"); c != http.StatusTooManyRequests {
		t.Fatalf("second wsbot upgrade: got %d, want 429", c)
	}
	if c := dialUA("normal-client/1.0"); c != 101 {
		t.Fatalf("normal client ws upgrade: got %d, want 101", c)
	}
}

func TestABCIGateMultiBackendConcurrencyStress(t *testing.T) {
	fakes := []*slowFakeRPC{newSlowFakeRPC(t), newSlowFakeRPC(t)}
	var bs []BackendEntry
	for i, f := range fakes {
		bs = append(bs, BackendEntry{Name: fmt.Sprintf("r%d", i), URL: f.srv.URL, HealthURL: f.srv.URL + "/health"})
	}
	raw, _ := json.Marshal(Config{
		RPCBackends: bs,
		ABCI:        ABCIConfig{PerNodeMax: 3, QueueMax: intPtr(128), QueueTimeoutMS: 10000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	var wg sync.WaitGroup
	var failed atomic.Int64
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for r := 0; r < 3; r++ {
				var code int
				if (i+r)%2 == 0 {
					code, _, _ = httpGet(t, fmt.Sprintf("http://%s/abci_query?path=%%22/store/acc/key%%22&data=0x%02x", rpcAddr, i))
				} else {
					resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
						strings.NewReader(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"abci_query","params":{"path":"/store/acc/key"}}`, i)))
					if err != nil {
						failed.Add(1)
						return
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					code = resp.StatusCode
				}
				if code != http.StatusOK {
					failed.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d abci_query requests failed", n)
	}
	for i, f := range fakes {
		if m := f.max.Load(); m > 3 {
			t.Fatalf("rpc backend %d saw %d concurrent abci_query; cap is 3", i, m)
		}
	}
}

// ---- Percent-encoded compute path normalization ----------------------------

func TestPercentEncodedComputePathGated(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/secret1examplecontract00000000000000000000/abcd")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	rawRequest := func(reqLine string) int {
		t.Helper()
		conn, err := net.Dial("tcp", lcdAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: lcd.example.com\r\nConnection: close\r\n\r\n", reqLine)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	for _, encoded := range []string{
		"/%63ompute/v1beta1/query/secret1examplecontract00000000000000000000/abcd",
		"/compute%2fv1beta1/query/secret1examplecontract00000000000000000000/abcd",
		"/%73ecret.compute.v1beta1.Query/QuerySecretContract",
	} {
		if c := rawRequest(encoded); c != http.StatusTooManyRequests {
			t.Errorf("encoded compute path %s: got %d, want 429", encoded, c)
		}
	}

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held compute request failed: %d", c)
	}
	if lcd.max.Load() > 1 {
		t.Fatalf("peak backend concurrency=%d, want <= 1", lcd.max.Load())
	}
}

// ---- gRPC-Web compute extraction and frame validation ----------------------

func TestGRPCWebComputeLastFieldWinsAndRejectsInvalid(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     5,
			PerContractMax: 1,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	realAddr := "secret1realcontract00000000000000000000000"
	decoyAddr := "secret1decoycontract0000000000000000000000"

	// Hold 1 query for realAddr via REST.
	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+realAddr+"/abcd")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// gRPC-Web with decoy field 1 followed by realAddr field 1 MUST extract realAddr and get 429!
	body := grpcWebFrame(append(pbString(1, decoyAddr), pbString(1, realAddr)...))
	resp, err := http.Post("http://"+lcdAddr+"/secret.compute.v1beta1.Query/QuerySecretContract",
		"application/grpc-web+proto", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("gRPC-Web last-field-wins: got %d, want 429", resp.StatusCode)
	}

	// Compressed gRPC-Web compute frame MUST return 400 (never fail open).
	compressed := append([]byte{grpcWebFlagCompr, 0, 0, 0, 2}, 0x0a, 0x00)
	resp, err = http.Post("http://"+lcdAddr+"/secret.compute.v1beta1.Query/QuerySecretContract",
		"application/grpc-web+proto", bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("compressed gRPC-Web compute: got %d, want 400", resp.StatusCode)
	}

	// Malformed protobuf (wire type 3 group tag 0x0b) MUST return 400.
	badProto := grpcWebFrame([]byte{0x0b, 0x0c})
	resp, err = http.Post("http://"+lcdAddr+"/secret.compute.v1beta1.Query/QuerySecretContract",
		"application/grpc-web+proto", bytes.NewReader(badProto))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed protobuf gRPC-Web compute: got %d, want 400", resp.StatusCode)
	}

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held request failed: %d", c)
	}
}

// ---- Compute queries inside abci_query and LCD abci_query gating -----------

func TestComputeInsideABCIQueryEnforcesPerContractAndComputeCaps(t *testing.T) {
	rpc := newSlowFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	holdRPC := rpc.holdABCI()
	holdLCD := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     2,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
			PerContractMax: 1,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     5,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	contractA := "secret1examplecontractabci000000000000000001"
	pbPayload := pbString(1, contractA)
	hexData := hex.EncodeToString(pbPayload)
	b64Data := base64.StdEncoding.EncodeToString(pbPayload)

	// Hold 1 RPC JSON-RPC compute abci_query for contractA.
	rpcDone := make(chan int, 1)
	go func() {
		payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, hexData)
		resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(payload))
		if err != nil {
			t.Error(err)
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rpcDone <- resp.StatusCode
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpc.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// 2nd RPC GET /abci_query for same contractA MUST hit per_contract_max (429)!
	getURI := fmt.Sprintf("http://%s/abci_query?path=%%22/secret.compute.v1beta1.Query/QuerySecretContract%%22&data=0x%s", rpcAddr, hexData)
	if c, _, _ := httpGet(t, getURI); c != http.StatusTooManyRequests {
		t.Fatalf("2nd RPC GET compute abci_query: got %d, want 429", c)
	}

	// LCD REST abci_query for same contractA MUST also hit per_contract_max (429)!
	lcdABCIURI := fmt.Sprintf("http://%s/cosmos/base/tendermint/v1beta1/abci_query?path=%s&data=%s",
		lcdAddr, url.QueryEscape("/secret.compute.v1beta1.Query/QuerySecretContract"), url.QueryEscape(b64Data))
	if c, _, _ := httpGet(t, lcdABCIURI); c != http.StatusTooManyRequests {
		t.Fatalf("LCD REST compute abci_query: got %d, want 429", c)
	}

	// LCD gRPC-Web ABCIQuery for same contractA MUST also hit per_contract_max (429)!
	grpcBody := grpcWebFrame(append(pbString(2, "/secret.compute.v1beta1.Query/QuerySecretContract"), pbString(1, string(pbPayload))...))
	resp, err := http.Post("http://"+lcdAddr+"/cosmos.base.tendermint.v1beta1.Service/ABCIQuery",
		"application/grpc-web+proto", bytes.NewReader(grpcBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("LCD gRPC-Web compute ABCIQuery: got %d, want 429", resp.StatusCode)
	}

	// Malformed protobuf data in compute abci_query MUST return 400!
	badPayload := `{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"0b0c"}}`
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(badPayload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed compute abci_query data: got %d, want 400", resp.StatusCode)
	}

	close(holdRPC)
	close(holdLCD)
	if c := <-rpcDone; c != http.StatusOK {
		t.Fatalf("held RPC compute abci_query failed: %d", c)
	}
}

func TestLCDNonComputeABCIQueryGated(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/base/tendermint/v1beta1/abci_query?path=/store/acc/key&data=AQ==")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if c, hdr, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/base/tendermint/v1beta1/abci_query?path=/store/acc/key&data=AQ=="); c != http.StatusTooManyRequests || hdr.Get("Retry-After") != "1" {
		t.Fatalf("2nd LCD abci_query: got %d Retry-After=%q, want 429/1", c, hdr.Get("Retry-After"))
	}
	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held LCD abci_query: %d", c)
	}
}

// ---- WebSocket abci_query concurrency and per-contract gating --------------

func TestWebSocketABCIGateConcurrencyAndCompute(t *testing.T) {
	holdCh := make(chan struct{})
	var cur, peak atomic.Int64
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		if r.URL.Path != "/websocket" {
			w.WriteHeader(200)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		brw.Flush()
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
			if f.opcode == opClose {
				return
			}
			if f.opcode == opPing {
				conn.Write(encodeFrame(opPong, p, false))
				continue
			}
			if f.opcode == opPong {
				continue
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			json.Unmarshal(p, &req)
			if req.Method == "abci_query" {
				n := cur.Add(1)
				for {
					m := peak.Load()
					if n <= m || peak.CompareAndSwap(m, n) {
						break
					}
				}
				<-holdCh
				cur.Add(-1)
			}
			out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"ok": true}})
			conn.Write(encodeFrame(opText, out, false))
		}
	}))
	defer wsSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		ABCI:        ABCIConfig{PerNodeMax: 2, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
		Compute:     ComputeConfig{PerNodeMax: 2, PerContractMax: 1},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	c1, r1 := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.31")
	c2, r2 := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.32")
	c3, r3 := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.33")
	if r1.StatusCode != 101 || r2.StatusCode != 101 || r3.StatusCode != 101 {
		t.Fatalf("ws upgrades: %d %d %d", r1.StatusCode, r2.StatusCode, r3.StatusCode)
	}

	contractA := "secret1examplecontractws00000000000000000001"
	hexA := hex.EncodeToString(pbString(1, contractA))
	qCompute := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/secret.compute.v1beta1.Query/QuerySecretContract","data":"%s"}}`, hexA)
	qPlain := `{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`

	// c1 takes slot 1 (and contractA's single per-contract slot).
	c1.send(opText, []byte(qCompute))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// c2 sending compute abci_query for SAME contractA MUST be rejected by per-contract cap (-32005)!
	out := c2.call(qCompute)
	if out["error"] == nil {
		t.Fatalf("WS compute per-contract limit not enforced: %v", out)
	}

	// c2 sending plain abci_query takes slot 2 (now at per_node_max=2).
	c2.send(opText, []byte(qPlain))
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}

	// c3 sending plain abci_query MUST be rejected by ABCI per_node_max=2 (-32005)!
	out3 := c3.call(qPlain)
	if out3["error"] == nil {
		t.Fatalf("WS abci_query per_node_max not enforced: %v", out3)
	}

	// Release held queries; c1 & c2 get their results and slots release cleanly.
	close(holdCh)
	if _, p := c1.read(); !strings.Contains(string(p), `"result"`) {
		t.Fatalf("c1 reply: %s", p)
	}
	if _, p := c2.read(); !strings.Contains(string(p), `"result"`) {
		t.Fatalf("c2 reply: %s", p)
	}
	if peak.Load() > 2 {
		t.Fatalf("WS abci_query peak concurrency=%d, want <= 2", peak.Load())
	}

	// Slot was released on reply: c3 succeeds now.
	if outAfter := c3.call(qPlain); outAfter["result"] == nil {
		t.Fatalf("c3 after release failed: %v", outAfter)
	}
}

// ---- Dial-failure failover across healthy peers ----------------------------

func TestDialFailureInstantFailoverABCIAndCompute(t *testing.T) {
	rpcDead := newFakeRPC(t)
	rpcLive := newFakeRPC(t)
	lcdDead := newFakeLCD(t, "lcd-dead", 0)
	lcdLive := newFakeLCD(t, "lcd-live", 0)

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{
			{Name: "rpc-dead", URL: rpcDead.srv.URL, HealthURL: rpcDead.srv.URL + "/health"},
			{Name: "rpc-live", URL: rpcLive.srv.URL, HealthURL: rpcLive.srv.URL + "/health"},
		},
		LCDBackends: []BackendEntry{
			{Name: "lcd-dead", URL: lcdDead.srv.URL, HealthURL: lcdDead.srv.URL + "/health"},
			{Name: "lcd-live", URL: lcdLive.srv.URL, HealthURL: lcdLive.srv.URL + "/health"},
		},
		HealthIntervalMS:    60000, // do NOT run another health probe during test
		HealthFailThreshold: intPtr(3),
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	// Kill one RPC and one LCD backend immediately without running ProbeAll!
	rpcDead.srv.Close()
	lcdDead.srv.Close()

	// Send abci_query and /compute/ requests: every single one MUST return 200 OK
	// from the surviving peer (zero 502s), and each dead peer must be drained
	// immediately on its first dial failure (Errors == 1, never retried again).
	for i := 0; i < 40; i++ {
		if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`); c != http.StatusOK {
			t.Fatalf("abci_query #%d after peer death: got %d, want 200", i, c)
		}
		if c, _, b := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x"); c != http.StatusOK || !strings.Contains(b, "lcd-live") {
			t.Fatalf("compute #%d after peer death: got %d %s, want 200 lcd-live", i, c, b)
		}
	}

	snap := g.Snapshot()
	if snap.RPC.Healthy != 1 || snap.LCD.Healthy != 1 {
		t.Fatalf("dead peers not drained immediately on dial failure: %+v", snap)
	}
	for _, b := range snap.ABCI.Backends {
		if b.Name == "rpc-dead" && b.Errors != 1 {
			t.Fatalf("rpc-dead errors=%d, want 1 (immediate drain after first dial failure)", b.Errors)
		}
	}
	for _, b := range snap.Compute.Backends {
		if b.Name == "lcd-dead" && b.Errors != 1 {
			t.Fatalf("lcd-dead errors=%d, want 1 (immediate drain after first dial failure)", b.Errors)
		}
	}
}

// ---- Batch caps, config validation, preflight, reload, and response limits -

func TestJSONRPCBatchCap64(t *testing.T) {
	makeBatch := func(n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"status"}`, i+1)
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	if v := CheckJSONRPC([]byte(makeBatch(64))); v.Reason != allow {
		t.Fatalf("64-item batch rejected: %s", v.Reason)
	}
	if v := CheckJSONRPC([]byte(makeBatch(65))); v.Reason != reasonParse {
		t.Fatalf("65-item batch: got %q, want %q", v.Reason, reasonParse)
	}

	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(makeBatch(65)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("HTTP 65-item batch: got %d, want 400", resp.StatusCode)
	}
}

func TestDuplicateBackendURLAcrossPoolsAndDuplicateHostsRejected(t *testing.T) {
	bad := []string{
		// Same RPC backend URL in two named pools.
		`{"pools":{"a":{"rpc_backends":[{"name":"r1","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}]},"b":{"rpc_backends":[{"name":"r2","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}]}}}`,
		// Same LCD backend URL in default pool and named pool.
		`{"lcd_backends":[{"name":"l1","url":"http://127.0.0.1:1317","health_url":"http://127.0.0.1:1317/health"}],"pools":{"a":{"lcd_backends":[{"name":"l2","url":"http://127.0.0.1:1317","health_url":"http://127.0.0.1:1317/health"}]}}}`,
		// Duplicate normalized hostnames in hosts map.
		`{"pools":{"a":{"rpc_backends":[{"name":"r1","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}]}},"hosts":{"rpc.example.com":"a","RPC.EXAMPLE.COM.":"a"}}`,
	}
	for _, raw := range bad {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("ParseConfig unexpectedly accepted: %s", raw)
		}
	}
}

func TestOptionsCORSPreflightAndNonPreflightOptions(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	rpc := newSlowFakeRPC(t)
	holdRPC := rpc.holdABCI()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   2000,
			PerContractMax:   1,
			PerContractRPS:   1.0,
			PerContractBurst: 1,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 2000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	contract := "secret1examplecontractoptions000000000000000"
	// Consume the single contract burst token.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd"); c != http.StatusOK {
		t.Fatalf("initial compute GET: got %d, want 200", c)
	}
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd"); c != http.StatusTooManyRequests {
		t.Fatalf("2nd GET after burst exhausted: got %d, want 429", c)
	}

	// Genuine bodyless CORS preflight on LCD compute path is allowed without consuming slots.
	preflight, _ := http.NewRequest(http.MethodOptions, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd", nil)
	preflight.Header.Set("Origin", "https://app.example.com")
	preflight.Header.Set("Access-Control-Request-Method", "GET")
	resp, err := http.DefaultClient.Do(preflight)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("genuine CORS preflight on LCD: got %d, want 200", resp.StatusCode)
	}

	// Bare OPTIONS without CORS preflight headers still goes through compute/contract gate.
	bareOpt, _ := http.NewRequest(http.MethodOptions, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd", nil)
	resp, err = http.DefaultClient.Do(bareOpt)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("bare OPTIONS on LCD compute: got %d, want 429", resp.StatusCode)
	}

	// Fill RPC ABCI gate (per_node_max=1, queue_max=0).
	rpcDone := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`)
		rpcDone <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rpc.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}

	// OPTIONS /abci_query (even with CORS preflight headers) MUST be gated -> 429.
	optABCI, _ := http.NewRequest(http.MethodOptions, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`, nil)
	optABCI.Header.Set("Origin", "https://app.example.com")
	optABCI.Header.Set("Access-Control-Request-Method", "GET")
	resp, err = http.DefaultClient.Do(optABCI)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("OPTIONS /abci_query while saturated: got %d, want 429", resp.StatusCode)
	}

	// OPTIONS / with JSON-RPC abci_query body MUST be gated -> 429.
	optJSON, _ := http.NewRequest(http.MethodOptions, "http://"+rpcAddr+"/",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key"}}`))
	optJSON.Header.Set("Content-Type", "application/json")
	optJSON.Header.Set("Origin", "https://app.example.com")
	optJSON.Header.Set("Access-Control-Request-Method", "POST")
	resp, err = http.DefaultClient.Do(optJSON)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("OPTIONS / with abci_query body while saturated: got %d, want 429", resp.StatusCode)
	}

	close(holdRPC)
	if c := <-rpcDone; c != http.StatusOK {
		t.Fatalf("held RPC abci_query: %d", c)
	}
}

func TestHotReloadPreservesHealthAndSerializesConcurrentApply(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	mkCfg := func(poolName string) *settings {
		raw, _ := json.Marshal(map[string]any{
			"pools": map[string]any{
				poolName: map[string]any{
					"lcd_backends": []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
				},
			},
			"hosts": map[string]any{"lcd.example.com": poolName},
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	g, _, lcdAddr := startGuard(t, mkCfg("pool-1"))

	// Rename pool from pool-1 to pool-2 with the SAME already-healthy LCD backend.
	// Without calling ProbeAll again, pool-2 MUST inherit healthy=true (zero 503 window!).
	g.Apply(mkCfg("pool-2"))
	req, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/compute/v1beta1/query/x", nil)
	req.Host = "lcd.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("compute after pool rename reload: got %d, want 200", resp.StatusCode)
	}

	// Concurrent Apply calls must serialize cleanly under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g.Apply(mkCfg(fmt.Sprintf("pool-%d", i%2+1)))
		}(i)
	}
	wg.Wait()
}

func TestUARateLimitLongHeaderCapped(t *testing.T) {
	l := newUALimiter([]parsedUARule{{
		name:     "suffix-bot",
		contains: []string{"needle"},
		rps:      1,
		burst:    1,
	}})
	// "needle" placed past the 512-byte cap is ignored; prefix within 512 bytes matches.
	longNoMatch := strings.Repeat("a", 600) + "needle"
	if rule, ok := l.allow("rpc.example.com", longNoMatch); !ok || rule != "" {
		t.Fatalf("expected UA past 512-byte cap to be ignored, got rule=%q ok=%v", rule, ok)
	}
	if rule, ok := l.allow("rpc.example.com", "prefix-needle-ua"); !ok || rule != "suffix-bot" {
		t.Fatalf("expected match within cap: rule=%q ok=%v", rule, ok)
	}
	if _, ok := l.allow("rpc.example.com", "prefix-needle-ua"); ok {
		t.Fatal("expected 2nd request to be rate-limited")
	}
}

func TestABCISlotReleasedBeforeSlowClientFinishesReading(t *testing.T) {
	payload := strings.Repeat("x", 256*1024)
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, payload)
	}))
	defer rpcSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		ABCI:        ABCIConfig{PerNodeMax: 1, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	// Client 1 reads ONLY response headers and stalls before reading body.
	conn, err := net.Dial("tcp", rpcAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /abci_query?path=%%22/store/acc/key%%22 HTTP/1.1\r\nHost: rpc.example.com\r\nConnection: close\r\n\r\n")
	br := bufio.NewReader(conn)
	resp1, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("client 1 status: %d", resp1.StatusCode)
	}

	// Verify ABCI slot is ALREADY released while Client 1 hasn't drained resp1.Body!
	if snap := g.Snapshot(); snap.ABCI.Backends[0].InFlight != 0 {
		t.Fatalf("ABCI slot still pinned (%d) before slow client drained body", snap.ABCI.Backends[0].InFlight)
	}
	// Client 2 succeeds immediately with per_node_max=1, queue_max=0!
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`); c != http.StatusOK {
		t.Fatalf("client 2 blocked by slow client 1: got %d, want 200", c)
	}
	io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()
}

func TestComputeReverseProxyAbortReleasesSlot(t *testing.T) {
	var abortNext atomic.Bool
	abortNext.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		if abortNext.Load() {
			w.Header().Set("Content-Length", "10000")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("partial"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Drop connection mid-body to trigger http.ErrAbortHandler in ReverseProxy.
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: srv.URL, HealthURL: srv.URL + "/health"}},
		Compute:     ComputeConfig{PerNodeMax: 2, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, _, lcdAddr := startGuard(t, cfg)

	// Repeat aborted mid-body responses > per_node_max times.
	for i := 0; i < 4; i++ {
		resp, err := http.Get("http://" + lcdAddr + "/compute/v1beta1/query/x")
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if g.Snapshot().Compute.Backends[0].InFlight == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if inf := g.Snapshot().Compute.Backends[0].InFlight; inf != 0 {
		t.Fatalf("compute gate leaked in_flight=%d after ReverseProxy abort", inf)
	}

	abortNext.Store(false)
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/x"); c != http.StatusOK {
		t.Fatalf("post-abort compute request: got %d, want 200", c)
	}
}

func TestWebSocketABCIIDReuseBatchNullIDAndOversizedReply(t *testing.T) {
	statusRelease := make(chan struct{})
	abciRelease := make(chan struct{})
	var oversizedMode atomic.Bool

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		brw.Flush()
		var writeMu sync.Mutex
		sendText := func(b []byte) {
			writeMu.Lock()
			defer writeMu.Unlock()
			conn.Write(encodeFrame(opText, b, false))
		}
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
			if f.opcode == opClose {
				return
			}
			if f.opcode == opPing {
				writeMu.Lock()
				conn.Write(encodeFrame(opPong, p, false))
				writeMu.Unlock()
				continue
			}
			if f.opcode == opPong {
				continue
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			json.Unmarshal(p, &req)
			switch req.Method {
			case "status":
				go func(id json.RawMessage) {
					<-statusRelease
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"kind": "status"}})
					sendText(out)
				}(append(json.RawMessage(nil), req.ID...))
			case "abci_query":
				go func(id json.RawMessage) {
					if oversizedMode.Load() {
						bigVal := strings.Repeat("Z", maxWSMessage+65536)
						out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"value": bigVal}})
						sendText(out)
						return
					}
					<-abciRelease
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"kind": "abci"}})
					sendText(out)
				}(append(json.RawMessage(nil), req.ID...))
			}
		}
	}))
	defer wsSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		ABCI:        ABCIConfig{PerNodeMax: 1, QueueMax: intPtr(0), QueueTimeoutMS: 2000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.40")
	if resp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}

	// (a) Batch containing abci_query and null-ID abci_query are rejected without holding slots.
	c.send(opText, []byte(`[{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key"}}]`))
	if _, p := c.read(); !strings.Contains(string(p), `"error"`) {
		t.Fatalf("ws batch abci_query expected error: %s", p)
	}
	c.send(opText, []byte(`{"jsonrpc":"2.0","id":null,"method":"abci_query","params":{"path":"/store/acc/key"}}`))
	if _, p := c.read(); !strings.Contains(string(p), `"error"`) {
		t.Fatalf("ws null-id abci_query expected error: %s", p)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("rejected ws frames left in_flight=%d", inf)
	}

	// (b) Delayed status with id:1 followed by abci_query with same id:1.
	c.send(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
	c.send(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key"}}`))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if g.Snapshot().ABCI.Backends[0].InFlight != 1 {
		t.Fatalf("expected in_flight=1 for pending ws abci_query")
	}

	// Release status first: client gets status reply with id:1, and abci_query slot MUST remain held!
	close(statusRelease)
	_, statusReply := c.read()
	if !strings.Contains(string(statusReply), `"kind":"status"`) || !strings.Contains(string(statusReply), `"id":1`) {
		t.Fatalf("unexpected status reply: %s", statusReply)
	}
	if g.Snapshot().ABCI.Backends[0].InFlight != 1 {
		t.Fatalf("status reply with matching client id released abci_query slot prematurely")
	}

	// Release abci_query: client receives restored id:1 and slot releases cleanly!
	close(abciRelease)
	_, abciReply := c.read()
	if !strings.Contains(string(abciReply), `"kind":"abci"`) || !strings.Contains(string(abciReply), `"id":1`) {
		t.Fatalf("abci_query reply did not restore client id:1: %s", abciReply)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("abci_query slot not released after reply: in_flight=%d", inf)
	}

	// (c) Oversized (> 1 MiB) reply restores original ID and releases slot cleanly.
	oversizedMode.Store(true)
	c.send(opText, []byte(`{"jsonrpc":"2.0","id":42,"method":"abci_query","params":{"path":"/store/acc/key"}}`))
	_, bigReply := c.read()
	if len(bigReply) <= maxWSMessage || !strings.Contains(string(bigReply[:256]), `"id":42`) {
		t.Fatalf("oversized reply len=%d prefix=%q", len(bigReply), string(bigReply[:min(len(bigReply), 128)]))
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("oversized reply leaked abci_query slot: in_flight=%d", inf)
	}
}

func TestQueuedPinnedWSWaiterDoesNotBlockIdlePeer(t *testing.T) {
	rpcA := newSlowFakeRPC(t)
	rpcB := newSlowFakeRPC(t)
	holdA := rpcA.holdABCI()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{
			{Name: "rpc-a", URL: rpcA.srv.URL, HealthURL: rpcA.srv.URL + "/health"},
			{Name: "rpc-b", URL: rpcB.srv.URL, HealthURL: rpcB.srv.URL + "/health"},
		},
		ABCI: ABCIConfig{PerNodeMax: 1, QueueMax: intPtr(4), QueueTimeoutMS: 5000},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	// Acquire backend A's single slot directly so A is full and B is idle.
	bA, st := g.abciGate.acquireForBackend(context.Background(), rpcA.srv.URL, 0)
	if st != 0 || bA == nil {
		t.Fatalf("failed to occupy backend A: status=%d", st)
	}
	defer g.abciGate.release(bA)

	// Queue a pinned waiter on full backend A.
	pinCtx, pinCancel := context.WithCancel(context.Background())
	defer pinCancel()
	pinDone := make(chan int, 1)
	go func() {
		b, s := g.abciGate.acquireForBackend(pinCtx, rpcA.srv.URL, 0)
		if b != nil {
			g.abciGate.release(b)
		}
		pinDone <- s
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Queued < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if g.Snapshot().ABCI.Queued != 1 {
		t.Fatalf("expected 1 queued pinned waiter on A, got %d", g.Snapshot().ABCI.Queued)
	}

	// HTTP abci_query MUST immediately use idle backend B rather than waiting behind A's pinned waiter!
	start := time.Now()
	code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"`)
	if code != http.StatusOK {
		t.Fatalf("HTTP abci_query with idle peer B: got %d, want 200", code)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("HTTP abci_query stalled behind pinned waiter on A: %v", time.Since(start))
	}

	pinCancel()
	<-pinDone
	close(holdA)
}

func TestLCDMethodOverrideAndFormPostRejected(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))

	// X-HTTP-Method-Override header rejected with 400.
	req, _ := http.NewRequest(http.MethodPost, "http://"+lcdAddr+"/cosmos/base/tendermint/v1beta1/abci_query?path=/store/acc/key", nil)
	req.Header.Set("X-HTTP-Method-Override", "GET")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("X-HTTP-Method-Override: got %d, want 400", resp.StatusCode)
	}

	// Form-encoded POST to LCD abci_query rejected with 400.
	resp, err = http.Post("http://"+lcdAddr+"/cosmos/base/tendermint/v1beta1/abci_query",
		"application/x-www-form-urlencoded", strings.NewReader("path=/store/acc/subspace"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("form POST LCD abci_query: got %d, want 400", resp.StatusCode)
	}

	// Form-encoded POST to LCD /cosmos/tx/v1beta1/txs rejected with 400.
	resp, err = http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/txs",
		"application/x-www-form-urlencoded", strings.NewReader("query=tx.height>0"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("form POST LCD txs: got %d, want 400", resp.StatusCode)
	}

	// JSON POST broadcast to /cosmos/tx/v1beta1/txs remains allowed.
	resp, err = http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/txs",
		"application/json", strings.NewReader(`{"tx_bytes":"AQI=","mode":"BROADCAST_MODE_SYNC"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("JSON POST broadcast txs: got %d, want 200", resp.StatusCode)
	}
}

func TestContractLimiterBatchChargesPerItemTokens(t *testing.T) {
	cl := newContractLimiter(128, time.Minute)
	cA := "secret1examplecontractbatch00000000000000001"
	cB := "secret1examplecontractbatch00000000000000002"

	// Burst is 2: a 3-item batch targeting cA needs 3 tokens -> rejected, and no tokens consumed.
	if _, ok := cl.acquireMany([]string{cA, cA, cA}, 2, 1.0, 2); ok {
		t.Fatal("3-item batch exceeded burst=2 yet succeeded")
	}

	// Multi-contract batch where cB fails rolls back cA's tentative token deduction.
	if _, ok := cl.acquireMany([]string{cA, cB, cB, cB}, 2, 1.0, 2); ok {
		t.Fatal("batch with 3x cB exceeded burst=2 yet succeeded")
	}

	// Full burst of 2 for cA is still intact after rollback!
	rel, ok := cl.acquireMany([]string{cA, cA}, 2, 1.0, 2)
	if !ok {
		t.Fatal("valid 2-item batch for cA failed after rollback")
	}
	if rel != nil {
		rel()
	}
	// Now cA's burst=2 is exhausted.
	if _, ok := cl.acquireMany([]string{cA}, 2, 1.0, 2); ok {
		t.Fatal("extra call after 2-item batch should be rate-limited")
	}
}

func TestIsDialErrorClassification(t *testing.T) {
	for _, err := range []error{
		syscall.ECONNREFUSED,
		syscall.EHOSTUNREACH,
		syscall.ENETUNREACH,
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		&net.DNSError{Err: "no such host", Name: "rpc.example.com"},
	} {
		if !isDialError(err) {
			t.Errorf("expected isDialError(%v) = true", err)
		}
	}
	for _, err := range []error{
		nil,
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.ENOBUFS,
		syscall.ENOMEM,
		syscall.EADDRNOTAVAIL,
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.EMFILE},
		&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
	} {
		if isDialError(err) {
			t.Errorf("expected isDialError(%v) = false", err)
		}
	}
}

func TestWebSocketABCICanonicalStructAndStrictValidation(t *testing.T) {
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.50")
	if resp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}

	rejected := []string{
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","METHOD":"status","params":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key"},"PARAMS":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":true,"method":"abci_query","params":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":false,"method":"abci_query","params":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":{},"method":"abci_query","params":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":[],"method":"abci_query","params":{"path":"/store/acc/key"}}`,
		`{"jsonrpc":"2.0","id":"__ng_abci_client","method":"status"}`,
		`{"jsonrpc":"2.0","id":"__ng_abci_client","method":"abci_query","params":{"path":"/store/acc/key"}}`,
	}
	for _, body := range rejected {
		out := c.call(body)
		if out["error"] == nil {
			t.Fatalf("expected error for %s, got %v", body, out)
		}
	}
	if got := rpc.messages(); len(got) != 0 {
		t.Fatalf("rejected frames reached upstream: %v", got)
	}

	// Valid abci_query is forwarded as a canonical 4-field object with random hex nonce.
	out := c.call(`{"jsonrpc":"2.0","id":"req-9","method":"abci_query","params":{"path":"/store/acc/key"}}`)
	if out["result"] == nil || out["id"] != "req-9" {
		t.Fatalf("valid ws abci_query reply: %v", out)
	}
	msgs := rpc.messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 upstream message, got %d", len(msgs))
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal([]byte(msgs[0]), &sent); err != nil {
		t.Fatalf("upstream JSON invalid: %v", err)
	}
	var sentID string
	if err := json.Unmarshal(sent["id"], &sentID); err != nil || !strings.HasPrefix(sentID, wsNoncePrefix) || len(sentID) != len(wsNoncePrefix)+32 {
		t.Fatalf("unexpected upstream nonce id: %q", sentID)
	}
}

func TestWebSocketABCIStrictNonceReleaseAndExpiredRestore(t *testing.T) {
	abciRelease := make(chan struct{})
	sendNoise := make(chan struct{})
	noiseDone := make(chan struct{})

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(200)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		brw.Flush()
		var writeMu sync.Mutex
		sendText := func(b []byte) {
			writeMu.Lock()
			defer writeMu.Unlock()
			conn.Write(encodeFrame(opText, b, false))
		}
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
			if f.opcode == opClose {
				return
			}
			if f.opcode == opPing {
				writeMu.Lock()
				conn.Write(encodeFrame(opPong, p, false))
				writeMu.Unlock()
				continue
			}
			if f.opcode == opPong {
				continue
			}
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			json.Unmarshal(p, &req)
			if req.Method == "abci_query" {
				go func(id json.RawMessage) {
					<-sendNoise
					// 1) Null-ID error must NOT release active slot.
					sendText([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`))
					// 2) Unrelated oversized (> 1 MiB) message without nonce must NOT release active slot.
					bigEvent := fmt.Sprintf(`{"jsonrpc":"2.0","id":999,"result":{"data":%q}}`, strings.Repeat("E", maxWSMessage+4096))
					sendText([]byte(bigEvent))
					close(noiseDone)
					// 3) Wait until timeout expires, then send late reply carrying the expired nonce.
					<-abciRelease
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"late": true}})
					sendText(out)
				}(append(json.RawMessage(nil), req.ID...))
			}
		}
	}))
	defer wsSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   1000,
			BackendTimeoutMS: 180,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "192.0.2.51")
	if resp.StatusCode != 101 {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}

	c.send(opText, []byte(`{"jsonrpc":"2.0","id":77,"method":"abci_query","params":{"path":"/store/acc/key"}}`))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	close(sendNoise)
	<-noiseDone

	// Read both unrelated frames (null-ID error and oversized >1 MiB non-nonce frame).
	_, p1 := c.read()
	_, p2 := c.read()
	if !strings.Contains(string(p1), `"error"`) || len(p2) <= maxWSMessage {
		t.Fatalf("unexpected noise frames: p1=%s len(p2)=%d", p1, len(p2))
	}
	// Active slot MUST still be held (neither null-ID error nor oversized non-nonce frame released it).
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 1 {
		t.Fatalf("unrelated frames released abci_query slot prematurely: in_flight=%d", inf)
	}

	// Wait for backend timeout (180ms) to expire the active slot cleanly.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("abci_query slot did not expire on timeout: in_flight=%d", inf)
	}

	// Release late reply: expired nonce table MUST still restore client's original id:77.
	close(abciRelease)
	_, late := c.read()
	if !strings.Contains(string(late), `"id":77`) || strings.Contains(string(late), wsNoncePrefix) {
		t.Fatalf("late reply leaked nonce or lost original id: %s", late)
	}
}

func TestLCDFormContentTypeRejectedAllPaths(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	_, _, lcdAddr := startGuard(t, testConfig(t, nil, []string{lcd.srv.URL}))

	resp, err := http.Post("http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc",
		"application/x-www-form-urlencoded", strings.NewReader("pagination.limit=10"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("form POST on generic LCD path: got %d, want 400", resp.StatusCode)
	}
}
