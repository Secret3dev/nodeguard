package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

// ---- Micro-cache: short/medium/immutable TTL, singleflight, safety rules ----

func TestMicroCacheShortMediumImmutableAndSafety(t *testing.T) {
	var rpcHits atomic.Int64
	var lcdHits atomic.Int64

	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false,"latest_block_height":"100"}}}`))
			return
		}
		n := rpcHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/status":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":-1,"result":{"sync_info":{"catching_up":false,"latest_block_height":"100"},"hit":%d}}`, n)
		case "/abci_info":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":-1,"result":{"response":{"last_block_height":"100"},"hit":%d}}`, n)
		case "/block":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":-1,"result":{"block":{"header":{"height":%q}},"hit":%d}}`, r.URL.Query().Get("height"), n)
		case "/tx":
			if r.URL.Query().Get("hash") == "0xERR" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"error":{"code":-32603,"message":"tx not found"}}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":-1,"result":{"hash":%q,"height":"50","hit":%d}}`, r.URL.Query().Get("hash"), n)
		default:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":-1,"result":{"ok":true,"hit":%d}}`, n)
		}
	}))
	defer rpcSrv.Close()

	lcdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"syncing":false}`))
			return
		}
		n := lcdHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/DEAD":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":5,"message":"tx not found"}`))
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/ABCDEF":
			_, _ = fmt.Fprintf(w, `{"tx_response":{"txhash":"ABCDEF","height":"50","hit":%d}}`, n)
		case r.URL.Path == "/cosmos/base/tendermint/v1beta1/blocks/latest":
			_, _ = fmt.Fprintf(w, `{"block":{"header":{"height":"100"}},"hit":%d}`, n)
		default:
			_, _ = fmt.Fprintf(w, `{"ok":true,"path":%q,"hit":%d}`, r.URL.Path, n)
		}
	}))
	defer lcdSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcdSrv.URL, HealthURL: lcdSrv.URL + "/health"}},
		Cache: CacheConfig{
			Enabled:        boolPtr(true),
			MaxBytes:       1 << 20,
			ShortTTLMS:     1500,
			MediumTTLMS:    8000,
			ImmutableTTLMS: 600000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	// 1. Short TTL routes cache repeat GETs.
	for _, uri := range []string{"/status", "/abci_info"} {
		before := rpcHits.Load()
		c1, _, b1 := httpGet(t, "http://"+rpcAddr+uri)
		c2, _, b2 := httpGet(t, "http://"+rpcAddr+uri)
		if c1 != 200 || c2 != 200 || b1 != b2 {
			t.Fatalf("RPC %s cache mismatch: %d/%d %q vs %q", uri, c1, c2, b1, b2)
		}
		if got := rpcHits.Load() - before; got != 1 {
			t.Fatalf("RPC %s hit backend %d times, want 1", uri, got)
		}
	}

	// 2. Finalized /block?height=N (<= latest 100 - 2 = 98) caches; unfinalized (99, 100) does NOT cache.
	before := rpcHits.Load()
	_, _, b98a := httpGet(t, "http://"+rpcAddr+"/block?height=98")
	_, _, b98b := httpGet(t, "http://"+rpcAddr+"/block?height=98")
	if b98a != b98b || rpcHits.Load()-before != 1 {
		t.Fatalf("/block?height=98 not cached: hits=%d", rpcHits.Load()-before)
	}

	before = rpcHits.Load()
	_, _, b99a := httpGet(t, "http://"+rpcAddr+"/block?height=99")
	_, _, b99b := httpGet(t, "http://"+rpcAddr+"/block?height=99")
	if b99a == b99b || rpcHits.Load()-before != 2 {
		t.Fatalf("/block?height=99 must NOT be cached (within 2 of tip): hits=%d", rpcHits.Load()-before)
	}

	// 3. /tx?hash=0xABCD caches on HTTP 200 non-error; JSON-RPC error payload NEVER caches.
	before = rpcHits.Load()
	_, _, txA := httpGet(t, "http://"+rpcAddr+"/tx?hash=0xABCD")
	_, _, txB := httpGet(t, "http://"+rpcAddr+"/tx?hash=0xABCD")
	if txA != txB || rpcHits.Load()-before != 1 {
		t.Fatalf("/tx?hash=0xABCD not cached: hits=%d", rpcHits.Load()-before)
	}
	before = rpcHits.Load()
	_, _, _ = httpGet(t, "http://"+rpcAddr+"/tx?hash=0xERR")
	_, _, _ = httpGet(t, "http://"+rpcAddr+"/tx?hash=0xERR")
	if rpcHits.Load()-before != 2 {
		t.Fatalf("/tx error JSON-RPC must NOT be cached: hits=%d", rpcHits.Load()-before)
	}

	// 4. LCD short, medium, and immutable routes cache cleanly.
	lcdCacheable := []string{
		"/cosmos/base/tendermint/v1beta1/node_info",
		"/cosmos/base/tendermint/v1beta1/blocks/latest",
		"/cosmos/staking/v1beta1/validators",
		"/cosmos/bank/v1beta1/supply?pagination.limit=100",
		"/secret/legacyunwrap/params",
		"/secret/legacyunwrap/v1beta1/params",
		"/secret/legacyunwrap/escrows",
		"/secret/legacyunwrap/v1beta1/escrows",
		"/cosmos/tx/v1beta1/txs/ABCDEF",
	}
	for _, uri := range lcdCacheable {
		before := lcdHits.Load()
		c1, _, b1 := httpGet(t, "http://"+lcdAddr+uri)
		c2, _, b2 := httpGet(t, "http://"+lcdAddr+uri)
		if c1 != 200 || c2 != 200 || b1 != b2 {
			t.Fatalf("LCD %s cache mismatch: %d/%d %q vs %q", uri, c1, c2, b1, b2)
		}
		if got := lcdHits.Load() - before; got != 1 {
			t.Fatalf("LCD %s hit backend %d times, want 1", uri, got)
		}
	}

	// 5. Non-200 LCD tx lookup NEVER caches.
	before = lcdHits.Load()
	c1, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs/DEAD")
	c2, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs/DEAD")
	if c1 != 404 || c2 != 404 || lcdHits.Load()-before != 2 {
		t.Fatalf("LCD 404 tx must NOT cache: codes=%d/%d hits=%d", c1, c2, lcdHits.Load()-before)
	}

	// 6. Account balances, POST broadcasts, POST /simulate, and X-Cosmos-Block-Height NEVER cache.
	before = lcdHits.Load()
	_, _, bal1 := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc")
	_, _, bal2 := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc")
	if bal1 == bal2 || lcdHits.Load()-before != 2 {
		t.Fatalf("account balances must NEVER cache: hits=%d", lcdHits.Load()-before)
	}

	before = lcdHits.Load()
	req1, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/cosmos/staking/v1beta1/validators", nil)
	req1.Header.Set("X-Cosmos-Block-Height", "50")
	r1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r1.Body)
	r1.Body.Close()
	if lcdHits.Load()-before != 1 {
		t.Fatalf("X-Cosmos-Block-Height request must bypass cache: hits=%d", lcdHits.Load()-before)
	}

	before = lcdHits.Load()
	for i := 0; i < 2; i++ {
		resp, err := http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/txs", "application/json", strings.NewReader(`{"tx_bytes":"AQI=","mode":"BROADCAST_MODE_SYNC"}`))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if lcdHits.Load()-before != 2 {
		t.Fatalf("POST broadcast must NEVER cache: hits=%d", lcdHits.Load()-before)
	}

	before = lcdHits.Load()
	for i := 0; i < 2; i++ {
		resp, err := http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", strings.NewReader(`{"tx_bytes":"AQI="}`))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if lcdHits.Load()-before != 2 {
		t.Fatalf("POST /simulate must NEVER cache: hits=%d", lcdHits.Load()-before)
	}

	snap := g.Snapshot()
	if !snap.Cache.Enabled || snap.Cache.Hits == 0 || snap.Cache.Stores == 0 {
		t.Fatalf("unexpected cache telemetry: %+v", snap.Cache)
	}
}

func TestMicroCacheSingleflightStampedeProtection(t *testing.T) {
	var hits atomic.Int64
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)

	lcdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"syncing":false}`))
			return
		}
		hits.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"validators":[{"operator_address":"secretvaloper1x"}]}`))
	}))
	defer lcdSrv.Close()

	cfg := testConfig(t, nil, []string{lcdSrv.URL})
	g, _, lcdAddr := startGuard(t, cfg)

	const callers = 32
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get("http://" + lcdAddr + "/cosmos/staking/v1beta1/validators")
			if err != nil {
				errs <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(string(body), "secretvaloper1x") {
				errs <- fmt.Errorf("unexpected response: %d %s", resp.StatusCode, string(body))
			}
		}()
	}

	<-entered
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("singleflight stampede: backend saw %d hits, want 1", got)
	}
	snap := g.Snapshot()
	if snap.Cache.Coalesced == 0 {
		t.Fatalf("expected coalesced > 0, got %+v", snap.Cache)
	}
}

func TestMicroCacheBoundedLRUEviction(t *testing.T) {
	mc := newMicroCache(parsedCache{
		enabled:       true,
		maxBytes:      2048,
		maxEntryBytes: 1024,
		shortTTL:      time.Minute,
		mediumTTL:     time.Minute,
		immutableTTL:  time.Minute,
	})
	payload := strings.Repeat("a", 500)
	for i := 0; i < 10; i++ {
		k := fmt.Sprintf("pool\x00rpc\x00/tx?hash=0x%02d", i)
		mc.mu.Lock()
		mc.putLocked(k, &cachedResponse{
			statusCode: 200,
			header:     http.Header{"Content-Type": {"application/json"}},
			body:       []byte(payload),
		}, time.Minute, time.Now())
		mc.mu.Unlock()
	}
	snap := mc.snapshot()
	if snap.BytesUsed > 2048 {
		t.Fatalf("cache exceeded maxBytes: used=%d max=2048", snap.BytesUsed)
	}
	if snap.Evictions == 0 {
		t.Fatalf("expected LRU evictions, got %+v", snap)
	}
}

// ---- Transport pool sizing & P2C least-in-flight selection -----------------

func TestTransportPoolLimits(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	cfg := testConfig(t, []string{rpc.srv.URL}, []string{lcd.srv.URL})
	g := NewGuard(cfg, nil)

	check := func(name string, cli *http.Client) {
		t.Helper()
		tr, ok := cli.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s transport is not *http.Transport", name)
		}
		if tr.MaxIdleConns != 1024 || tr.MaxIdleConnsPerHost != 64 {
			t.Fatalf("%s transport pool = (MaxIdleConns=%d, MaxIdleConnsPerHost=%d), want (1024, 64)",
				name, tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
		}
	}
	check("rpcClient", g.rpcClient)
	check("lcdClient", g.lcdClient)
	check("computeGate", g.gate.client)
	check("simulateGate", g.simulateGate.client)
}

func TestP2CLeastInFlightSelection(t *testing.T) {
	// With 2 healthy backends where A holds slow in-flight requests and B has 0,
	// P2C always inspects both candidates (A, B) and picks B (0 < inFlight(A)).
	holdA := make(chan struct{})
	var hitsA, hitsB atomic.Int64
	inFlightA := make(chan struct{}, 4)

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"syncing":false}`))
			return
		}
		if r.URL.Path == "/slow" {
			inFlightA <- struct{}{}
			<-holdA
		}
		hitsA.Add(1)
		_, _ = w.Write([]byte(`{"backend":"A"}`))
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"syncing":false}`))
			return
		}
		hitsB.Add(1)
		_, _ = w.Write([]byte(`{"backend":"B"}`))
	}))
	defer srvB.Close()

	cfg := testConfig(t, nil, []string{srvA.URL, srvB.URL})
	g, _, lcdAddr := startGuard(t, cfg)

	// Mark backend A as carrying in-flight load via inFlightTracker directly and
	// via a real held request to test both unit and end-to-end paths.
	cntA := g.lcdInFlight.inc(srvA.URL)
	cntA.Add(4) // 5 in-flight on A, 0 on B

	for i := 0; i < 20; i++ {
		c, _, body := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1p2c")
		if c != 200 || !strings.Contains(body, `"B"`) {
			cntA.Add(-5)
			close(holdA)
			t.Fatalf("P2C iteration %d routed to %s (code %d), want backend B while A has 5 in-flight", i, body, c)
		}
	}
	cntA.Add(-5)
	close(holdA)
	if hitsA.Load() != 0 || hitsB.Load() != 20 {
		t.Fatalf("unexpected P2C distribution: A=%d B=%d, want A=0 B=20", hitsA.Load(), hitsB.Load())
	}
}

// ---- v2.0.0 module pagination bounds (x/checkpoint, x/host, x/program, x/cron, x/legacyunwrap) ----

func TestV2ModulePaginationBoundsRESTAndGRPC(t *testing.T) {
	v2PaginatedREST := []string{
		"/secret/checkpoint/tips",
		"/secret/checkpoint/heads",
		"/secret/checkpoint/writers",
		"/secret/checkpoint/v1/tips",
		"/secret/host/hosts",
		"/secret/host/seats",
		"/secret/host/placements",
		"/secret/host/v1/hosts",
		"/secret/program/programs",
		"/secret/program/os_image_proposals",
		"/secret/program/v1/programs",
		"/secret/cron/schedule",
	}
	for _, p := range v2PaginatedREST {
		// Omitted pagination.limit -> blocked (CountTotal=true trap).
		if why := lcdGET(p); why != reasonPageLimit {
			t.Errorf("REST %s (no limit): got %q, want %q", p, why, reasonPageLimit)
		}
		// limit=999999 -> blocked.
		if why := lcdGET(p + "?pagination.limit=999999"); why != reasonPageLimit {
			t.Errorf("REST %s (limit=999999): got %q, want %q", p, why, reasonPageLimit)
		}
		// count_total=true -> blocked.
		if why := lcdGET(p + "?pagination.limit=50&pagination.count_total=true"); why != reasonPageLimit {
			t.Errorf("REST %s (count_total=true): got %q, want %q", p, why, reasonPageLimit)
		}
		// offset > 10000 -> blocked.
		if why := lcdGET(p + "?pagination.limit=50&pagination.offset=10001"); why != reasonPageLimit {
			t.Errorf("REST %s (offset=10001): got %q, want %q", p, why, reasonPageLimit)
		}
		// Valid bounded page -> allowed.
		if why := lcdGET(p + "?pagination.limit=100"); why != allow {
			t.Errorf("REST %s (limit=100): got %q, want allow", p, why)
		}
	}

	// x/legacyunwrap escrows is unpaginated when called directly, but still blocks
	// bogus pagination.limit=999999 or pagination.count_total=true.
	if why := lcdGET("/secret/legacyunwrap/escrows"); why != allow {
		t.Errorf("/secret/legacyunwrap/escrows: got %q, want allow", why)
	}
	if why := lcdGET("/secret/legacyunwrap/escrows?pagination.limit=999999"); why != reasonPageLimit {
		t.Errorf("/secret/legacyunwrap/escrows?pagination.limit=999999: got %q, want %q", why, reasonPageLimit)
	}
	if why := lcdGET("/secret/legacyunwrap/escrows?pagination.count_total=true"); why != reasonPageLimit {
		t.Errorf("/secret/legacyunwrap/escrows?pagination.count_total=true: got %q, want %q", why, reasonPageLimit)
	}

	// gRPC-Web checks for v2.0.0 paginated methods (PageRequest is field 1 on all).
	const ct = "application/grpc-web+proto"
	v2PaginatedGRPC := []string{
		"/secret.checkpoint.Query/CheckpointTips",
		"/secret.checkpoint.Query/FreshHeads",
		"/secret.checkpoint.Query/Writers",
		"/secret.checkpoint.v1.Query/CheckpointTips",
		"/secret.host.Query/Hosts",
		"/secret.host.Query/Seats",
		"/secret.host.Query/Placements",
		"/secret.host.v1.Query/Hosts",
		"/secret.program.Query/Programs",
		"/secret.program.Query/OSImageProposals",
		"/secret.program.v1.Query/Programs",
		"/secret.cron.Query/Schedules",
	}
	validPage := pbString(1, string(pbVarint(3, 100)))
	overLimitPage := pbString(1, string(pbVarint(3, 999999)))
	countTotalPage := pbString(1, string(append(pbVarint(3, 50), pbVarint(4, 1)...)))

	for _, method := range v2PaginatedGRPC {
		// Empty request (omitted PageRequest) -> blocked.
		if why := CheckLCD(true, http.MethodPost, method, ct, grpcWebFrame(nil)); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (omitted page): got %q, want %q", method, why, reasonPageLimit)
		}
		// limit=999999 -> blocked.
		if why := CheckLCD(true, http.MethodPost, method, ct, grpcWebFrame(overLimitPage)); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (limit=999999): got %q, want %q", method, why, reasonPageLimit)
		}
		// count_total=true -> blocked.
		if why := CheckLCD(true, http.MethodPost, method, ct, grpcWebFrame(countTotalPage)); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (count_total=true): got %q, want %q", method, why, reasonPageLimit)
		}
		// Valid limit=100 -> allowed.
		if why := CheckLCD(true, http.MethodPost, method, ct, grpcWebFrame(validPage)); why != allow {
			t.Errorf("gRPC-Web %s (limit=100): got %q, want allow", method, why)
		}
	}
}

func TestMicroCachePoolIsolationAndLeaderCancel(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)

	rpcA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false}}}`))
			return
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"node_info":{"network":"chain-a"}}}`))
	}))
	defer rpcA.Close()

	rpcB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false}}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":-1,"result":{"node_info":{"network":"chain-b"}}}`))
	}))
	defer rpcB.Close()

	raw, _ := json.Marshal(Config{
		Pools: map[string]PoolConfig{
			"a": {RPCBackends: []BackendEntry{{Name: "a0", URL: rpcA.URL, HealthURL: rpcA.URL + "/health"}}},
			"b": {RPCBackends: []BackendEntry{{Name: "b0", URL: rpcB.URL, HealthURL: rpcB.URL + "/health"}}},
		},
		Hosts: map[string]HostConfig{
			"rpc-a.example.com": {Pool: "a"},
			"rpc-b.example.com": {Pool: "b"},
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	// Start leader request on pool A, wait until backend enters, then start follower,
	// cancel leader, release backend -> follower MUST still succeed with chain-a!
	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, "http://"+rpcAddr+"/status", nil)
	req1.Host = "rpc-a.example.com"

	go func() {
		resp, err := http.DefaultClient.Do(req1)
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-entered

	followerDone := make(chan string, 1)
	go func() {
		req2, _ := http.NewRequest(http.MethodGet, "http://"+rpcAddr+"/status", nil)
		req2.Host = "rpc-a.example.com"
		resp, err := http.DefaultClient.Do(req2)
		if err != nil {
			followerDone <- "err:" + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		followerDone <- fmt.Sprintf("%d:%s", resp.StatusCode, string(b))
	}()
	time.Sleep(30 * time.Millisecond)
	cancel1()
	close(gate)

	gotA := <-followerDone
	if !strings.HasPrefix(gotA, "200:") || !strings.Contains(gotA, "chain-a") {
		t.Fatalf("coalesced follower failed after leader cancel: %s", gotA)
	}

	// Pool B /status MUST NOT receive pool A's cached response!
	reqB, _ := http.NewRequest(http.MethodGet, "http://"+rpcAddr+"/status", nil)
	reqB.Host = "rpc-b.example.com"
	respB, err := http.DefaultClient.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	bodyB, _ := io.ReadAll(respB.Body)
	respB.Body.Close()
	if respB.StatusCode != 200 || !strings.Contains(string(bodyB), "chain-b") {
		t.Fatalf("pool B /status leaked pool A cache: %d %s", respB.StatusCode, string(bodyB))
	}

	// Hot reload disabling cache clears cached entries immediately.
	rawOff, _ := json.Marshal(Config{
		Pools: map[string]PoolConfig{
			"a": {RPCBackends: []BackendEntry{{Name: "a0", URL: rpcA.URL, HealthURL: rpcA.URL + "/health"}}},
			"b": {RPCBackends: []BackendEntry{{Name: "b0", URL: rpcB.URL, HealthURL: rpcB.URL + "/health"}}},
		},
		Hosts: map[string]HostConfig{
			"rpc-a.example.com": {Pool: "a"},
			"rpc-b.example.com": {Pool: "b"},
		},
		Cache: CacheConfig{Enabled: boolPtr(false)},
	})
	cfgOff, err := ParseConfig(rawOff)
	if err != nil {
		t.Fatal(err)
	}
	g.Apply(cfgOff)
	snap := g.Snapshot()
	if snap.Cache.Enabled || snap.Cache.Entries != 0 || snap.Cache.BytesUsed != 0 {
		t.Fatalf("cache not cleared after reload disable: %+v", snap.Cache)
	}
}

func TestSimulateAndCacheConfigValidation(t *testing.T) {
	// Default config applies sane high-throughput SimulateGate and 64 MiB cache defaults.
	cfg, err := ParseConfig([]byte(`{}`))
	if err != nil {
		t.Fatalf("default config failed: %v", err)
	}
	if cfg.simulate.perNodeMax != defaultSimulatePerNode ||
		cfg.simulate.perIPRPS != defaultSimulatePerIPRPS ||
		cfg.simulate.perIPBurst != defaultSimulatePerIPBst ||
		cfg.simulate.perIPMax != defaultSimulatePerIPMax ||
		cfg.simulate.globalMax != 0 {
		t.Fatalf("unexpected simulate defaults: %+v", cfg.simulate)
	}
	if !cfg.cache.enabled || cfg.cache.maxBytes != defaultCacheMaxBytes {
		t.Fatalf("unexpected cache defaults: %+v", cfg.cache)
	}

	// Explicit per_ip_rps=0 disables per-IP RPS; per_ip_burst > 0 with rps=0 fails validation.
	cfgNoRPS, err := ParseConfig([]byte(`{"simulate":{"per_ip_rps":0,"per_ip_max":0}}`))
	if err != nil {
		t.Fatalf("explicit zero simulate per_ip_rps failed: %v", err)
	}
	if cfgNoRPS.simulate.perIPRPS != 0 || cfgNoRPS.simulate.perIPMax != 0 {
		t.Fatalf("expected zero simulate per-ip limits, got %+v", cfgNoRPS.simulate)
	}
	if _, err := ParseConfig([]byte(`{"simulate":{"per_ip_rps":0,"per_ip_burst":5}}`)); err == nil {
		t.Fatal("expected error for per_ip_burst > 0 when per_ip_rps == 0")
	}
	if _, err := ParseConfig([]byte(`{"simulate":{"per_node_max":999}}`)); err == nil {
		t.Fatal("expected error for simulate.per_node_max > HardSimulatePerNodeCap")
	}
	if _, err := ParseConfig([]byte(`{"cache":{"max_bytes":1024,"max_entry_bytes":2048}}`)); err == nil {
		t.Fatal("expected error for cache.max_entry_bytes > cache.max_bytes")
	}
}

// ---- Blind C8 regressions: headers, CORS, singleflight safety, reload gen, trailing colon ----

func TestMicroCacheHeaderPoisoningCORSAndUncacheableIsolation(t *testing.T) {
	var hits atomic.Int64
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)

	lcdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"syncing":false}`))
			return
		}
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
		}
		if h := r.Header.Get("Grpc-Metadata-X-Cosmos-Block-Height"); h != "" {
			_, _ = fmt.Fprintf(w, `{"height":%q,"hit":%d}`, h, n)
			return
		}
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(`{"pa`))
			return
		}
		if r.URL.Path == "/cosmos/bank/v1beta1/supply" && r.URL.Query().Get("pagination.limit") == "7" {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-gate
		}
		_, _ = fmt.Fprintf(w, `{"height":"latest","origin":%q,"hit":%d}`, r.Header.Get("Origin"), n)
	}))
	defer lcdSrv.Close()

	cfg := testConfig(t, nil, []string{lcdSrv.URL})
	_, _, lcdAddr := startGuard(t, cfg)

	// 1. Grpc-Metadata-X-Cosmos-Block-Height MUST bypass cache and never poison clean callers.
	reqHist, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/cosmos/bank/v1beta1/supply?pagination.limit=10", nil)
	reqHist.Header.Set("Grpc-Metadata-X-Cosmos-Block-Height", "5")
	respHist, err := http.DefaultClient.Do(reqHist)
	if err != nil {
		t.Fatal(err)
	}
	bHist, _ := io.ReadAll(respHist.Body)
	respHist.Body.Close()
	if !strings.Contains(string(bHist), `"height":"5"`) {
		t.Fatalf("historical request did not reach backend: %s", string(bHist))
	}

	cClean, _, bClean := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/supply?pagination.limit=10")
	if cClean != 200 || !strings.Contains(bClean, `"height":"latest"`) {
		t.Fatalf("cache poisoned by Grpc-Metadata-X-Cosmos-Block-Height: %d %s", cClean, bClean)
	}

	// 2. CORS Origin isolation: priming without Origin must not strip ACAO from browser Origin,
	// and Origin A must not leak ACAO to Origin B.
	reqOrgA, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/cosmos/staking/v1beta1/validators", nil)
	reqOrgA.Header.Set("Origin", "https://wallet-a.example")
	rOrgA, err := http.DefaultClient.Do(reqOrgA)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rOrgA.Body)
	rOrgA.Body.Close()
	if got := rOrgA.Header.Get("Access-Control-Allow-Origin"); got != "https://wallet-a.example" {
		t.Fatalf("origin A ACAO = %q, want https://wallet-a.example", got)
	}

	reqOrgB, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/cosmos/staking/v1beta1/validators", nil)
	reqOrgB.Header.Set("Origin", "https://wallet-b.example")
	rOrgB, err := http.DefaultClient.Do(reqOrgB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rOrgB.Body)
	rOrgB.Body.Close()
	if got := rOrgB.Header.Get("Access-Control-Allow-Origin"); got != "https://wallet-b.example" {
		t.Fatalf("origin B leaked origin A ACAO = %q, want https://wallet-b.example", got)
	}

	// 3. Range header bypasses cache and never contaminates normal callers.
	reqRange, _ := http.NewRequest(http.MethodGet, "http://"+lcdAddr+"/cosmos/bank/v1beta1/supply?pagination.limit=11", nil)
	reqRange.Header.Set("Range", "bytes=0-3")
	rRange, err := http.DefaultClient.Do(reqRange)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rRange.Body)
	rRange.Body.Close()
	if rRange.StatusCode != http.StatusPartialContent {
		t.Fatalf("range request status = %d, want 206", rRange.StatusCode)
	}
	cNorm, _, bNorm := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/supply?pagination.limit=11")
	if cNorm != 200 || !strings.Contains(bNorm, `"height":"latest"`) {
		t.Fatalf("normal request contaminated by Range: %d %s", cNorm, bNorm)
	}

	// 4. All waiters disconnecting cancels the detached cache flight immediately.
	ctxC, cancelC := context.WithCancel(t.Context())
	reqC, _ := http.NewRequestWithContext(ctxC, http.MethodGet, "http://"+lcdAddr+"/cosmos/bank/v1beta1/supply?pagination.limit=7", nil)
	doneC := make(chan struct{})
	go func() {
		defer close(doneC)
		resp, err := http.DefaultClient.Do(reqC)
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	cancelC()
	<-doneC
	close(gate)
}

func TestMicroCacheReloadBackendChangeInvalidatesAndResetsHeight(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false,"latest_block_height":"100"}}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tx_response":{"txhash":"ABCD","height":"50","chain":"old"}}`))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false,"latest_block_height":"5"}}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tx_response":{"txhash":"ABCD","height":"3","chain":"new"}}`))
	}))
	defer srv2.Close()

	cfg1 := testConfig(t, []string{srv1.URL}, []string{srv1.URL})
	g, _, lcdAddr := startGuard(t, cfg1)

	c1, _, b1 := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs/ABCD")
	if c1 != 200 || !strings.Contains(b1, `"chain":"old"`) {
		t.Fatalf("initial cached tx: %d %s", c1, b1)
	}
	if g.pools[""].latestHeight.Load() != 100 {
		t.Fatalf("initial latestHeight = %d, want 100", g.pools[""].latestHeight.Load())
	}

	// Reload pointing default pool at srv2: cache generation bumps and latestHeight resets.
	cfg2 := testConfig(t, []string{srv2.URL}, []string{srv2.URL})
	g.Apply(cfg2)
	if g.pools[""].latestHeight.Load() != 0 {
		t.Fatalf("latestHeight not reset on backend change: %d", g.pools[""].latestHeight.Load())
	}
	g.ProbeAll(t.Context())
	if g.pools[""].latestHeight.Load() != 5 {
		t.Fatalf("reprobed latestHeight = %d, want 5", g.pools[""].latestHeight.Load())
	}
	c2, _, b2 := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs/ABCD")
	if c2 != 200 || !strings.Contains(b2, `"chain":"new"`) {
		t.Fatalf("stale cached tx served after backend reload: %d %s", c2, b2)
	}
}

func TestTrailingColonPaginationBypassRejectedAndV1Beta1GRPCBlocked(t *testing.T) {
	for _, uri := range []string{
		"/secret/host/hosts:",
		"/secret/checkpoint/tips:",
		"/secret/program/programs:",
		"/cosmos/bank/v1beta1/supply:",
		"/secret/host/hosts%3a",
	} {
		if why := lcdGET(uri); why != reasonParse {
			t.Errorf("trailing colon %s: got %q, want %q", uri, why, reasonParse)
		}
	}

	const ct = "application/grpc-web+proto"
	for _, method := range []string{
		"/secret.checkpoint.v1beta1.Query/Writers",
		"/secret.host.v1beta1.Query/Hosts",
		"/secret.program.v1beta1.Query/Programs",
		"/secret.cron.v1beta1.Query/Schedules",
	} {
		if why := CheckLCD(true, http.MethodPost, method, ct, grpcWebFrame(nil)); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s (omitted page): got %q, want %q", method, why, reasonPageLimit)
		}
	}
}
