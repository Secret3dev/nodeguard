package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fetchHealth(t *testing.T, addr string) (HealthStatus, map[string]any) {
	t.Helper()
	code, _, body := httpGet(t, "http://"+addr+"/_health")
	if code != http.StatusOK {
		t.Fatalf("GET /_health: status=%d body=%s", code, body)
	}
	var h HealthStatus
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatalf("unmarshal HealthStatus: %v (body=%s)", err, body)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("unmarshal raw /_health JSON: %v", err)
	}
	return h, raw
}

func httpGetWithHost(t *testing.T, urlStr, host string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestHealthReportsReasonsUnderConcurrency(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	g, rpcAddr, lcdAddr := startGuard(t, testConfig(t, []string{rpc.srv.URL}, []string{lcd.srv.URL}))

	// Fresh guard exposes an empty non-nil reasons object on /_health.
	initHealth, initRaw := fetchHealth(t, rpcAddr)
	if initHealth.Reasons == nil || len(initHealth.Reasons) != 0 {
		t.Fatalf("initial reasons = %#v, want empty non-nil map", initHealth.Reasons)
	}
	if _, ok := initRaw["reasons"]; !ok {
		t.Fatalf("initial /_health JSON missing \"reasons\" key: %v", initRaw)
	}

	const (
		workers      = 6
		itersPerKind = 10
	)
	var stopPoll atomic.Bool
	var pollWG sync.WaitGroup
	for p := 0; p < 3; p++ {
		pollWG.Add(1)
		go func(id int) {
			defer pollWG.Done()
			for !stopPoll.Load() {
				snap := g.Snapshot()
				// Mutating the returned snapshot map must never race with or corrupt g.reasons.
				snap.Reasons["mutated-by-caller"] = 999
				if id == 0 {
					resp, err := http.Get("http://" + rpcAddr + "/_health")
					if err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}
			}
		}(p)
	}

	var reqWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		reqWG.Add(1)
		go func() {
			defer reqWG.Done()
			for i := 0; i < itersPerKind; i++ {
				if c, _, _ := httpGet(t, "http://"+rpcAddr+"/dump_consensus_state"); c != http.StatusForbidden {
					t.Errorf("dump_consensus_state: got %d, want 403", c)
				}
				if c, _, _ := httpGet(t, "http://"+rpcAddr+`/tx_search?query="tx.height>0"`); c != http.StatusForbidden {
					t.Errorf("unbounded tx_search: got %d, want 403", c)
				}
				if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=999999"); c != http.StatusBadRequest {
					t.Errorf("oversized LCD pagination limit: got %d, want 400", c)
				}
			}
		}()
	}
	reqWG.Wait()
	stopPoll.Store(true)
	pollWG.Wait()

	wantPerKind := uint64(workers * itersPerKind)
	finalHealth, _ := fetchHealth(t, lcdAddr)
	if _, leaked := finalHealth.Reasons["mutated-by-caller"]; leaked {
		t.Fatalf("caller mutation leaked into Guard.reasons: %#v", finalHealth.Reasons)
	}
	for _, reason := range []Reason{reasonMethod, reasonUnbounded, reasonPageLimit} {
		if got := finalHealth.Reasons[string(reason)]; got != wantPerKind {
			t.Fatalf("reasons[%q] = %d, want %d (full map: %#v)", reason, got, wantPerKind, finalHealth.Reasons)
		}
	}
	if finalHealth.RPC.Blocked != 2*wantPerKind {
		t.Fatalf("rpc.blocked = %d, want %d", finalHealth.RPC.Blocked, 2*wantPerKind)
	}
	if finalHealth.LCD.Blocked != wantPerKind {
		t.Fatalf("lcd.blocked = %d, want %d", finalHealth.LCD.Blocked, wantPerKind)
	}
}

func TestHealthReportsLCDABCIGateDefaultPool(t *testing.T) {
	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	rawCfg, err := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	if err != nil {
		close(hold)
		t.Fatal(err)
	}
	cfg, err := ParseConfig(rawCfg)
	if err != nil {
		close(hold)
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=50")
		done <- c
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 1 {
		close(hold)
		t.Fatal("held LCD ABCI request did not reach backend")
	}

	// While held, /_health must report top-level lcd_abci_gate with 1 in-flight.
	heldHealth, heldRaw := fetchHealth(t, rpcAddr)
	if _, ok := heldRaw["lcd_abci_gate"]; !ok {
		close(hold)
		t.Fatalf("/_health JSON missing \"lcd_abci_gate\" key: %v", heldRaw)
	}
	if heldHealth.LCDABCI.PerNodeMax != 1 || heldHealth.LCDABCI.HealthyBackends != 1 || len(heldHealth.LCDABCI.Backends) != 1 {
		close(hold)
		t.Fatalf("held lcd_abci_gate metadata unexpected: %+v", heldHealth.LCDABCI)
	}
	if heldHealth.LCDABCI.Backends[0].InFlight != 1 {
		close(hold)
		t.Fatalf("held lcd_abci_gate in_flight = %d, want 1", heldHealth.LCDABCI.Backends[0].InFlight)
	}

	// Fire concurrent requests that reject with 429 while polling /_health concurrently.
	const rejects = 8
	var wg sync.WaitGroup
	for i := 0; i < rejects; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, _, _ := httpGet(t, "http://"+lcdAddr+"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights?pagination.limit=50"); c != http.StatusTooManyRequests {
				t.Errorf("concurrent LCD ABCI request while full: got %d, want 429", c)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			fetchHealth(t, lcdAddr)
		}
	}()
	wg.Wait()

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held LCD ABCI request: got %d, want 200", c)
	}

	afterHealth, _ := fetchHealth(t, rpcAddr)
	if afterHealth.LCDABCI.Rejected429 != rejects {
		t.Fatalf("lcd_abci_gate.rejected_429 = %d, want %d", afterHealth.LCDABCI.Rejected429, rejects)
	}
	if len(afterHealth.LCDABCI.Backends) != 1 || afterHealth.LCDABCI.Backends[0].TotalServed != 1 || afterHealth.LCDABCI.Backends[0].InFlight != 0 {
		t.Fatalf("lcd_abci_gate backend stats after completion: %+v", afterHealth.LCDABCI.Backends)
	}
	if afterHealth.ABCI.Rejected429 != 0 {
		t.Fatalf("RPC abci gate unexpectedly recorded LCD rejections: %+v", afterHealth.ABCI)
	}
}

func TestHealthReportsLCDABCIGateMultiPool(t *testing.T) {
	lcdA := newFakeLCD(t, "lcd-a", 0)
	lcdB := newFakeLCD(t, "lcd-b", 0)
	holdA := lcdA.holdAll()

	rawCfg, err := json.Marshal(Config{
		Pools: map[string]PoolConfig{
			"pool-a": {
				LCDBackends: []BackendEntry{{Name: "lcd-a", URL: lcdA.srv.URL, HealthURL: lcdA.srv.URL + "/health"}},
				ABCI: &ABCIConfig{
					PerNodeMax:     1,
					QueueMax:       intPtr(0),
					QueueTimeoutMS: 500,
				},
			},
			"pool-b": {
				LCDBackends: []BackendEntry{{Name: "lcd-b", URL: lcdB.srv.URL, HealthURL: lcdB.srv.URL + "/health"}},
				ABCI: &ABCIConfig{
					PerNodeMax:     3,
					QueueMax:       intPtr(2),
					QueueTimeoutMS: 500,
				},
			},
		},
		Hosts: map[string]HostConfig{
			"a.example.com": {Pool: "pool-a"},
			"b.example.com": {Pool: "pool-b"},
		},
	})
	if err != nil {
		close(holdA)
		t.Fatal(err)
	}
	cfg, err := ParseConfig(rawCfg)
	if err != nil {
		close(holdA)
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	doneA := make(chan int, 1)
	go func() {
		c, _ := httpGetWithHost(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=50", "a.example.com")
		doneA <- c
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcdA.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcdA.cur.Load() != 1 {
		close(holdA)
		t.Fatal("held pool-a LCD ABCI request did not reach backend")
	}

	const rejectsA = 4
	var wg sync.WaitGroup
	for i := 0; i < rejectsA; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, _ := httpGetWithHost(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=50", "a.example.com"); c != http.StatusTooManyRequests {
				t.Errorf("pool-a overflow: got %d, want 429", c)
			}
		}()
	}
	// Pool B remains completely independent and serves its LCD ABCI request cleanly.
	if c, _ := httpGetWithHost(t, "http://"+lcdAddr+"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=50", "b.example.com"); c != http.StatusOK {
		close(holdA)
		t.Fatalf("pool-b LCD ABCI request: got %d, want 200", c)
	}
	wg.Wait()

	close(holdA)
	if c := <-doneA; c != http.StatusOK {
		t.Fatalf("held pool-a LCD ABCI request: got %d, want 200", c)
	}

	h, raw := fetchHealth(t, lcdAddr)
	poolsRaw, ok := raw["pools"].(map[string]any)
	if !ok {
		t.Fatalf("/_health JSON missing pools object: %v", raw)
	}
	for _, name := range []string{"pool-a", "pool-b"} {
		poolObj, ok := poolsRaw[name].(map[string]any)
		if !ok {
			t.Fatalf("pools[%q] missing in JSON", name)
		}
		if _, ok := poolObj["lcd_abci_gate"]; !ok {
			t.Fatalf("pools[%q] missing \"lcd_abci_gate\" key: %v", name, poolObj)
		}
	}

	pa := h.Pools["pool-a"].LCDABCI
	pb := h.Pools["pool-b"].LCDABCI
	if pa.PerNodeMax != 1 || pa.Rejected429 != rejectsA || len(pa.Backends) != 1 || pa.Backends[0].TotalServed != 1 {
		t.Fatalf("pool-a lcd_abci_gate = %+v, want per_node_max=1 rejected_429=%d total_served=1", pa, rejectsA)
	}
	if pb.PerNodeMax != 3 || pb.QueueMax != 2 || pb.Rejected429 != 0 || len(pb.Backends) != 1 || pb.Backends[0].TotalServed != 1 {
		t.Fatalf("pool-b lcd_abci_gate = %+v, want per_node_max=3 queue_max=2 rejected_429=0 total_served=1", pb)
	}
}

func TestContractLimiterStatsAndHealthEvictions(t *testing.T) {
	// Unit test: contractLimiter.stats() reports both LRU capacity and idle-TTL evictions.
	now := time.Now()
	cl := newContractLimiter(2, 10*time.Second)
	cl.now = func() time.Time { return now }

	for _, addr := range []string{
		"secret1evictunit000000000000000000000000001",
		"secret1evictunit000000000000000000000000002",
		"secret1evictunit000000000000000000000000003",
	} {
		rel, ok := cl.acquire(addr, 2, 0, 0)
		if !ok || rel == nil {
			t.Fatalf("acquire(%s) failed", addr)
		}
		rel()
	}
	tracked, rej, evict := cl.stats()
	if tracked != 2 || rej != 0 || evict != 1 {
		t.Fatalf("after capacity eviction: stats=(%d,%d,%d), want (2,0,1)", tracked, rej, evict)
	}

	// Advance past idleTTL and acquire a new contract to trigger idle expiry pruning.
	now = now.Add(20 * time.Second)
	rel, ok := cl.acquire("secret1evictunit000000000000000000000000004", 2, 0, 0)
	if !ok || rel == nil {
		t.Fatal("acquire after TTL failed")
	}
	rel()
	tracked, _, evict = cl.stats()
	if tracked != 1 || evict != 3 {
		t.Fatalf("after TTL eviction: stats=(tracked=%d, evictions=%d), want (1, 3)", tracked, evict)
	}

	// End-to-end HTTP test (default pool): verify contract_limiter_evictions on /_health under concurrency.
	lcd := newFakeLCD(t, "lcd0", 0)
	rawCfg, err := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(32),
			QueueTimeoutMS: 5000,
			PerContractMax: 2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	g, _, lcdAddr := startGuard(t, cfg)
	// Bound maxEntries low so a modest concurrent HTTP spray triggers real LRU evictions.
	const maxEntries = 8
	g.gate.contracts = newContractLimiter(maxEntries, time.Minute)

	var stopPoll atomic.Bool
	var pollWG sync.WaitGroup
	pollWG.Add(1)
	go func() {
		defer pollWG.Done()
		for !stopPoll.Load() {
			fetchHealth(t, lcdAddr)
		}
	}()

	const totalContracts = 40
	var reqWG sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		reqWG.Add(1)
		go func(worker int) {
			defer reqWG.Done()
			for i := 0; i < totalContracts/4; i++ {
				seed := uint64(worker*100 + i + 1)
				contract := testBech32Addr("secret", seed)
				if c, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+contract+"/abcd"); c != http.StatusOK {
					t.Errorf("compute query %s: got %d, want 200", contract, c)
				}
			}
		}(worker)
	}
	reqWG.Wait()
	stopPoll.Store(true)
	pollWG.Wait()

	h, raw := fetchHealth(t, lcdAddr)
	wantTracked, _, wantEvict := g.gate.contracts.stats()
	if wantEvict == 0 {
		t.Fatal("expected non-zero contract limiter evictions after spraying 40 contracts with maxEntries=8")
	}
	if h.Compute.TrackedContracts > maxEntries || h.Compute.TrackedContracts != wantTracked {
		t.Fatalf("compute.tracked_contracts = %d, want %d (<= %d)", h.Compute.TrackedContracts, wantTracked, maxEntries)
	}
	if h.Compute.ContractLimiterEvictions != wantEvict {
		t.Fatalf("compute.contract_limiter_evictions = %d, want %d", h.Compute.ContractLimiterEvictions, wantEvict)
	}
	compRaw, ok := raw["compute"].(map[string]any)
	if !ok {
		t.Fatalf("/_health JSON missing compute object: %v", raw)
	}
	if gotJSON, ok := compRaw["contract_limiter_evictions"].(float64); !ok || uint64(gotJSON) != wantEvict {
		t.Fatalf("JSON compute.contract_limiter_evictions = %v (ok=%v), want %d", compRaw["contract_limiter_evictions"], ok, wantEvict)
	}
}
