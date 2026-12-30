package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func floatPtr(v float64) *float64 { return &v }

// ---- tx simulate routing through dedicated SimulateGate --------------------

func TestSimulatePathClassificationAndBucket(t *testing.T) {
	for _, p := range []string{
		"/cosmos/tx/v1beta1/simulate",
		"/COSMOS/TX/V1BETA1/SIMULATE",
		"/cosmos/tx/v1beta1/simulate/",
		"/cosmos/tx/v1beta1/%73imulate",
		"/cosmos.tx.v1beta1.Service/Simulate",
		"/cosmos.tx.v1beta1.service/simulate",
		"/cosmos.tx.v1beta1.Service/%53imulate",
	} {
		if !isSimulatePath(p) {
			t.Errorf("isSimulatePath(%q) = false, want true", p)
		}
		if isComputePath(p) {
			t.Errorf("isComputePath(%q) = true, want false (decoupled into SimulateGate)", p)
		}
		if got := computeSyntheticBucket(p); got != "" {
			t.Errorf("computeSyntheticBucket(%q) = %q, want empty (decoupled from compute buckets)", p, got)
		}
	}

	for _, p := range []string{
		"/app/simulate",
		"/app/simulate/",
		"/app/simulate/tx",
		"/app/simulate/..",
		"/app/simulate/../../x",
		"/app/simulate/%2e%2e/x",
		"/app/simulate/../store/acc/key",
		"/APP/SIMULATE",
		"/app/%73imulate",
		"/cosmos.tx.v1beta1.Service/Simulate",
	} {
		if !isABCISimulatePath(p) {
			t.Errorf("isABCISimulatePath(%q) = false, want true", p)
		}
		if isABCIComputePath(p) {
			t.Errorf("isABCIComputePath(%q) = true, want false (decoupled into SimulateGate)", p)
		}
		if got := computeSyntheticBucket(p); got != "" {
			t.Errorf("computeSyntheticBucket(%q) = %q, want empty", p, got)
		}
	}

	for _, p := range []string{
		"/app/simulatex",
		"/cosmos/tx/v1beta1/txs",
		"/cosmos/tx/v1beta1/simulatex",
		"/cosmos.tx.v1beta1.Service/BroadcastTx",
	} {
		if isSimulatePath(p) || isComputePath(p) {
			t.Errorf("path %q matched simulate/compute unexpectedly", p)
		}
		if isABCISimulatePath(p) || isABCIComputePath(p) {
			t.Errorf("abci path %q matched simulate/compute unexpectedly", p)
		}
		if got := computeSyntheticBucket(p); got != "" {
			t.Errorf("computeSyntheticBucket(%q) = %q, want empty", p, got)
		}
	}

	// Non-protobuf tx bytes on /app/simulate and dot-segment trailing paths
	// route to SimulateGate without being rejected as malformed protobuf.
	for _, p := range []string{"/app/simulate", "/app/simulate/..", "/app/simulate/../../x", "/app/simulate/%2e%2e/x", "/app/simulate/../store/acc/key"} {
		v := CheckJSONRPC([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":%q,"data":"0102"}}`, p)))
		if v.Reason != allow || !v.HasABCIQuery || !v.HasSimulateABCI || v.HasComputeABCI || v.InvalidComputeData {
			t.Fatalf("JSON-RPC %s verdict = %+v, want allowed simulate abci_query", p, v)
		}
	}

	// Batch containing /app/simulate abci_query is rejected as a heavy/simulate batch.
	batchV := CheckJSONRPC([]byte(`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/app/simulate","data":"0102"}}]`))
	if batchV.Reason != reasonBatchABCI {
		t.Fatalf("batch /app/simulate verdict = %q, want %q", batchV.Reason, reasonBatchABCI)
	}
}

func TestSimulateDedicatedGateAndIsolationFromCompute(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	rpc := newFakeRPC(t)
	hold := lcd.holdAll()

	// Both RPC and LCD backends share host 127.0.0.1.
	// SimulateGate has per_node_max=1; ComputeGate has its own per_node_max=1
	// and restrictive per_contract_rps=0.01 (which must NOT choke simulate).
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   500,
			PerContractMax:   1,
			PerContractRPS:   0.01,
			PerContractBurst: 1,
		},
		Simulate: SimulateConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
			PerIPMax:       intPtr(4),
			PerIPRPS:       floatPtr(50),
			PerIPBurst:     50,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	// Hold an LCD REST /cosmos/tx/v1beta1/simulate request in flight.
	done := make(chan int, 2)
	go func() {
		resp, err := http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", strings.NewReader(`{"tx_bytes":"AQI="}`))
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 1 {
		t.Fatal("held LCD simulate did not reach backend")
	}

	// 1. Concurrent LCD REST simulate -> 429 (simulate per_node_max=1).
	resp, err := http.Post("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", strings.NewReader(`{"tx_bytes":"AQI="}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("2nd LCD REST simulate: got %d, want 429", resp.StatusCode)
	}

	// 2. Concurrent LCD gRPC-Web /cosmos.tx.v1beta1.Service/Simulate -> 429.
	grpcSimBody := grpcWebFrame(pbString(2, "\x01\x02"))
	resp, err = http.Post("http://"+lcdAddr+"/cosmos.tx.v1beta1.Service/Simulate", "application/grpc-web+proto", bytes.NewReader(grpcSimBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent gRPC-Web simulate: got %d, want 429", resp.StatusCode)
	}

	// 3. Concurrent LCD /compute/ query is NOT blocked by simulate (independent pools).
	go func() {
		c, _, _ := httpGetIP(t, "http://"+lcdAddr+"/compute/v1beta1/query/"+testBech32Addr("secret", 63)+"/abcd", "198.51.100.73")
		done <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 2 {
		t.Fatalf("concurrent LCD compute query was blocked by SimulateGate: in_flight=%d", lcd.cur.Load())
	}

	// 4. Concurrent LCD REST abci_query /app/simulate -> 429.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/base/tendermint/v1beta1/abci_query?path=/app/simulate&data=AQI="); c != http.StatusTooManyRequests {
		t.Fatalf("concurrent LCD REST abci_query /app/simulate: got %d, want 429", c)
	}

	// 5. Concurrent LCD gRPC-Web ABCIQuery /app/simulate -> 429.
	grpcABCISim := grpcWebFrame(append(pbString(1, "\x01\x02"), pbString(2, "/app/simulate")...))
	resp, err = http.Post("http://"+lcdAddr+"/cosmos.base.tendermint.v1beta1.Service/ABCIQuery", "application/grpc-web+proto", bytes.NewReader(grpcABCISim))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent LCD gRPC-Web ABCIQuery /app/simulate: got %d, want 429", resp.StatusCode)
	}

	// 6. Concurrent RPC GET /abci_query?path="/app/simulate" -> 429 (shared simulateHosts).
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/app/simulate"&data=0x0102`); c != http.StatusTooManyRequests {
		t.Fatalf("concurrent RPC GET /abci_query /app/simulate: got %d, want 429", c)
	}

	// 7. Concurrent RPC JSON-RPC abci_query /app/simulate -> 429.
	rpcSimJSON := `{"jsonrpc":"2.0","id":7,"method":"abci_query","params":{"path":"/app/simulate","data":"0102"}}`
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(rpcSimJSON))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent RPC JSON-RPC /app/simulate: got %d, want 429", resp.StatusCode)
	}

	// 8. Concurrent WebSocket abci_query /app/simulate -> JSON-RPC -32005.
	wsCli, wsResp := dialGuard(t, rpcAddr, "", "")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws dial status: %d", wsResp.StatusCode)
	}
	wsOut := wsCli.call(`{"jsonrpc":"2.0","id":8,"method":"abci_query","params":{"path":"/app/simulate","data":"0102"}}`)
	errObj, ok := wsOut["error"].(map[string]any)
	if !ok || errObj["code"] != float64(-32005) {
		t.Fatalf("concurrent WS /app/simulate = %v, want error -32005", wsOut)
	}

	// 9. Plain non-compute RPC abci_query still succeeds while simulate holds the simulate slot.
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"&data=0x01`); c != http.StatusOK {
		t.Fatalf("plain RPC abci_query while simulate held: got %d, want 200", c)
	}

	// Release held simulate + compute and confirm every simulate path now succeeds.
	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("held request #%d: got %d, want 200", i, c)
		}
	}

	resp, err = http.Post("http://"+lcdAddr+"/cosmos.tx.v1beta1.Service/Simulate", "application/grpc-web+proto", bytes.NewReader(grpcSimBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release gRPC-Web simulate: got %d, want 200", resp.StatusCode)
	}
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/app/simulate"&data=0x0102`); c != http.StatusOK {
		t.Fatalf("post-release RPC GET /app/simulate: got %d, want 200", c)
	}
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(rpcSimJSON))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release RPC JSON-RPC /app/simulate: got %d, want 200", resp.StatusCode)
	}
	wsOK := wsCli.call(`{"jsonrpc":"2.0","id":9,"method":"abci_query","params":{"path":"/app/simulate/tx","data":"0102"}}`)
	if _, hasErr := wsOK["error"]; hasErr {
		t.Fatalf("post-release WS /app/simulate/tx failed: %v", wsOK)
	}
}

func TestSimulatePerIPAndGlobalCapDecoupledFromPerContract(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	rpc := newFakeRPC(t)
	hold := lcd.holdAll()

	// per_node_max=16, per_ip_max=1, global_max=2, while Compute has tiny per_contract_max=1, per_contract_rps=0.01.
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:       4,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   500,
			PerContractMax:   1,
			PerContractRPS:   0.01,
			PerContractBurst: 1,
		},
		Simulate: SimulateConfig{
			PerNodeMax:     16,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
			PerIPMax:       intPtr(1),
			PerIPRPS:       floatPtr(50),
			PerIPBurst:     50,
			GlobalMax:      2,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	done := make(chan int, 2)
	// IP A holds 1 simulate slot on LCD.
	go func() {
		c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", "198.51.100.10", []byte(`{"tx_bytes":"AQI="}`))
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 1 {
		t.Fatal("IP A simulate did not reach backend")
	}

	// Same IP A via RPC /app/simulate hits per_ip_max=1 -> 429.
	if c, _, _ := httpGetIP(t, "http://"+rpcAddr+`/abci_query?path="/app/simulate"`, "198.51.100.10"); c != http.StatusTooManyRequests {
		t.Fatalf("same IP A RPC /app/simulate under per_ip_max=1: got %d, want 429", c)
	}

	// Distinct IP B succeeds concurrently (not blocked by IP A or per_contract_max=1).
	go func() {
		c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", "198.51.100.11", []byte(`{"tx_bytes":"AQI="}`))
		done <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 2 {
		t.Fatalf("distinct IP B simulate was blocked: in_flight=%d", lcd.cur.Load())
	}

	// Distinct IP C hits global_max=2 -> 429.
	if c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", "198.51.100.12", []byte(`{"tx_bytes":"AQI="}`)); c != http.StatusTooManyRequests {
		t.Fatalf("distinct IP C under global_max=2: got %d, want 429", c)
	}

	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("held simulate #%d: got %d, want 200", i, c)
		}
	}
}

// ---- LCD, gRPC-Web, RPC, and WS pagination page & per_page bounds ----------

func TestLCDTxSearchPageBounds(t *testing.T) {
	allowed := []string{
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=1",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=101",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=50&page=201",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=30&page=334",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=1&page=10001",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=0&page=101",
	}
	for _, uri := range allowed {
		if why := lcdGET(uri); why != allow {
			t.Errorf("LCD %s: got %q, want allow", uri, why)
		}
	}

	maxU64 := fmt.Sprintf("%d", uint64(math.MaxUint64))
	blocked := []string{
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=0",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=-1",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=abc",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=01",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=%20",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=102",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=50&page=202",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=30&page=335",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=1&page=10002",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&pagination.limit=1&page=10001",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&pagination.limit=50&page=201",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&pagination.limit=50&page=202",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&LIMIT=1&page=10001",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit%20=1&page=10001",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=1&limit=&page=10001",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=0&page=102",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=10&limit=100&page=102",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&PAGE=102",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=1&page=102",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=" + maxU64,
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&limit=1&page=" + maxU64,
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=99999999999999999999999999",
	}
	for _, uri := range blocked {
		if why := lcdGET(uri); why != reasonPageLimit {
			t.Errorf("LCD %s: got %q, want %q", uri, why, reasonPageLimit)
		}
	}
}

func TestGRPCWebGetTxsEventPageBounds(t *testing.T) {
	const txs = "/cosmos.tx.v1beta1.Service/GetTxsEvent"
	const ct = "application/grpc-web+proto"
	q := pbString(6, "tx.height=5")
	concat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	cases := []struct {
		name string
		msg  []byte
		want Reason
	}{
		{"page omitted", q, allow},
		{"page 1 default limit", concat(q, pbVarint(4, 1)), allow},
		{"page 101 default limit", concat(q, pbVarint(4, 101)), allow},
		{"page 201 limit 50", concat(q, pbVarint(5, 50), pbVarint(4, 201)), allow},
		{"page 201 before limit 50", concat(q, pbVarint(4, 201), pbVarint(5, 50)), allow},
		{"page 10001 limit 1", concat(q, pbVarint(4, 10001), pbVarint(5, 1)), allow},
		{"page 10001 pagination limit 1 without field 5", concat(q, pbVarint(4, 10001), pbString(2, string(pbVarint(3, 1)))), reasonPageLimit},
		{"page 201 pagination limit 50 without field 5", concat(q, pbVarint(4, 201), pbString(2, string(pbVarint(3, 50)))), reasonPageLimit},
		{"page 0 rejected", concat(q, pbVarint(4, 0)), reasonPageLimit},
		{"page 102 default limit", concat(q, pbVarint(4, 102)), reasonPageLimit},
		{"page 202 limit 50", concat(q, pbVarint(4, 202), pbVarint(5, 50)), reasonPageLimit},
		{"page 202 pagination limit 50", concat(q, pbVarint(4, 202), pbString(2, string(pbVarint(3, 50)))), reasonPageLimit},
		{"page 102 limit 0", concat(q, pbVarint(4, 102), pbVarint(5, 0)), reasonPageLimit},
		{"page 10002 limit 1", concat(q, pbVarint(4, 10002), pbVarint(5, 1)), reasonPageLimit},
		{"page MaxUint64 default limit", concat(q, pbVarint(4, math.MaxUint64)), reasonPageLimit},
		{"page MaxUint64 limit 1", concat(q, pbVarint(4, math.MaxUint64), pbVarint(5, 1)), reasonPageLimit},
		{"duplicate page field over max", concat(q, pbVarint(4, 1), pbVarint(4, 102)), reasonPageLimit},
		{"duplicate page field over max first", concat(q, pbVarint(4, 102), pbVarint(4, 1)), reasonPageLimit},
	}
	for _, tc := range cases {
		if got := CheckLCD(true, http.MethodPost, txs, ct, grpcWebFrame(tc.msg)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRPCTxAndBlockSearchPaginationBounds(t *testing.T) {
	maxU64 := fmt.Sprintf("%d", uint64(math.MaxUint64))

	// ---- RPC URI (GET) ----
	allowedURI := []string{
		`/tx_search?query="tx.height=5"&page=1&per_page=30`,
		`/tx_search?query="tx.height=5"&page="1"&per_page="100"`,
		`/tx_search?query="tx.height=5"&page=101`,
		`/tx_search?query="tx.height=5"&page=201&per_page=50`,
		`/tx_search?query="tx.height=5"&page=334&per_page=30`,
		`/tx_search?query="tx.height=5"&page=10001&per_page=1`,
		`/block_search?query="block.height=10"&page=1&per_page=100`,
		`/block_search?query="block.height=10"&page=101`,
		`/block_search?query="block.height=10"&page=201&per_page=50`,
		`/block_search?query="block.height=10"&page=10001&per_page=1`,
	}
	for _, uri := range allowedURI {
		if why := rpcGET(t, uri); why != allow {
			t.Errorf("RPC GET %s: got %q, want allow", uri, why)
		}
	}

	blockedURI := []string{
		`/tx_search?query="tx.height=5"&per_page=0`,
		`/tx_search?query="tx.height=5"&per_page=-1`,
		`/tx_search?query="tx.height=5"&per_page=101`,
		`/tx_search?query="tx.height=5"&per_page="101"`,
		`/tx_search?query="tx.height=5"&per_page=abc`,
		`/tx_search?query="tx.height=5"&per_page=01`,
		`/tx_search?query="tx.height=5"&per_page=`,
		`/tx_search?query="tx.height=5"&PER_PAGE=101`,
		`/tx_search?query="tx.height=5"&page=10001&PER_PAGE=1`,
		`/tx_search?query="tx.height=5"&page=10001&per_page%20=1`,
		`/tx_search?query="tx.height=5"&page=0`,
		`/tx_search?query="tx.height=5"&page=-1`,
		`/tx_search?query="tx.height=5"&page=abc`,
		`/tx_search?query="tx.height=5"&page=01`,
		`/tx_search?query="tx.height=5"&page=102`,
		`/tx_search?query="tx.height=5"&page="102"`,
		`/tx_search?query="tx.height=5"&PAGE=102`,
		`/tx_search?query="tx.height=5"&page=202&per_page=50`,
		`/tx_search?query="tx.height=5"&page=335&per_page=30`,
		`/tx_search?query="tx.height=5"&page=10002&per_page=1`,
		`/tx_search?query="tx.height=5"&page=` + maxU64,
		`/tx_search?query="tx.height=5"&page=` + maxU64 + `&per_page=1`,
		`/tx_search?query="tx.height=5"&page=99999999999999999999999999`,
		`/tx_search?query="tx.height=5"&per_page=` + maxU64,
		`/block_search?query="block.height=10"&per_page=0`,
		`/block_search?query="block.height=10"&per_page=101`,
		`/block_search?query="block.height=10"&page=0`,
		`/block_search?query="block.height=10"&page=102`,
		`/block_search?query="block.height=10"&page=202&per_page=50`,
		`/block_search?query="block.height=10"&page=10001&PER_PAGE=1`,
		`/block_search?query="block.height=10"&page=10001&per_page%20=1`,
		`/block_search?query="block.height=10"&page=` + maxU64 + `&per_page=1`,
	}
	for _, uri := range blockedURI {
		if why := rpcGET(t, uri); why != reasonPageLimit {
			t.Errorf("RPC GET %s: got %q, want %q", uri, why, reasonPageLimit)
		}
	}

	// Form-encoded POST /tx_search and /block_search.
	formCT := "application/x-www-form-urlencoded"
	if why, _ := CheckRPC(true, http.MethodPost, "/tx_search", formCT, []byte("query=tx.height%3D5&page=102")); why != reasonPageLimit {
		t.Fatalf("form POST tx_search page=102: got %q, want %q", why, reasonPageLimit)
	}
	if why, _ := CheckRPC(true, http.MethodPost, "/block_search", formCT, []byte("query=block.height%3D5&per_page=101")); why != reasonPageLimit {
		t.Fatalf("form POST block_search per_page=101: got %q, want %q", why, reasonPageLimit)
	}

	// ---- JSON-RPC (named object and positional array params) ----
	allowedJSON := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"1","per_page":"100"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":101,"per_page":100}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"201","per_page":"50"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"per_page":1}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":null,"per_page":null}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"201","50","desc"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,201,50,"desc"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",null,null,"100"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","page":"101"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","page":10001,"per_page":1}}`,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10","201","50","desc"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10",201,50]}`,
	}
	for _, body := range allowedJSON {
		if v := CheckJSONRPC([]byte(body)); v.Reason != allow {
			t.Errorf("JSON-RPC %s: got %q, want allow", body, v.Reason)
		}
	}

	blockedJSON := map[string]Reason{
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":"0"}}`:                                    reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":0}}`:                                      reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":"101"}}`:                                  reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":101}}`:                                    reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":"-5"}}`:                                   reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":"abc"}}`:                                  reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"0"}}`:                                        reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":0}}`:                                          reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"-1"}}`:                                       reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"102"}}`:                                      reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"202","per_page":"50"}}`:                      reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"1","PAGE":"102"}}`:                           reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"PER_PAGE":1}}`:                         reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"per_page ":1}}`:                        reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"per_page":1,"per_page":null}}`:         reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"102","page":"1"}}`:                           reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":"` + maxU64 + `","per_page":"1"}}`:            reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":` + maxU64 + `,"per_page":1}}`:                reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","page":{}}}`:                                         reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","per_page":true}}`:                                   reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"0","30"]}`:                                            reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"1","0"]}`:                                             reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"1","101"]}`:                                           reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"102"]}`:                                               reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"202","50"]}`:                                          reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"` + maxU64 + `","1"]}`:                                reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,1.5,"10"]}`:                                            reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,[],"10"]}`:                                             reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","per_page":"101"}}`:                           reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","page":"102"}}`:                               reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","page":10001,"PER_PAGE":1}}`:                  reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10","page":10001,"per_page ":1}}`:                 reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10","0","30"]}`:                                           reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10","1","101"]}`:                                          reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10","202","50"]}`:                                         reasonPageLimit,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height=10","` + maxU64 + `","1"]}`:                               reasonPageLimit,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"block_search","params":["block.height=10","102"]}]`: reasonPageLimit,
	}
	for body, want := range blockedJSON {
		if got := CheckJSONRPC([]byte(body)).Reason; got != want {
			t.Errorf("JSON-RPC %s: got %q, want %q", body, got, want)
		}
	}

	// ---- End-to-end WebSocket tx_search & block_search bounds ----
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	wsCli, wsResp := dialGuard(t, rpcAddr, "", "")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws dial status: %d", wsResp.StatusCode)
	}

	for _, msg := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height=5",false,"202","50"]}`,
		`{"jsonrpc":"2.0","id":2,"method":"block_search","params":{"query":"block.height=10","per_page":"101"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"PER_PAGE":1}}`,
		`{"jsonrpc":"2.0","id":4,"method":"block_search","params":{"query":"block.height=10","page":10001,"per_page ":1}}`,
	} {
		out := wsCli.call(msg)
		errObj, ok := out["error"].(map[string]any)
		if !ok || errObj["data"] != string(reasonPageLimit) {
			t.Fatalf("WS %s: got %v, want reasonPageLimit", msg, out)
		}
	}
	if got := rpc.messages(); len(got) != 0 {
		t.Fatalf("blocked WS search messages were forwarded upstream: %v", got)
	}
	for _, msg := range []string{
		`{"jsonrpc":"2.0","id":5,"method":"tx_search","params":["tx.height=5",false,"2","50"]}`,
		`{"jsonrpc":"2.0","id":6,"method":"tx_search","params":{"query":"tx.height=5","page":10001,"per_page":1}}`,
	} {
		okOut := wsCli.call(msg)
		if _, hasErr := okOut["error"]; hasErr {
			t.Fatalf("valid WS search %s failed: %v", msg, okOut)
		}
	}
}

// ---- cosmwasm.wasm.v1.Query and /cosmwasm/wasm/ compute routing ------------

func TestCosmWasmComputeGateAndContractLimiter(t *testing.T) {
	contractA := testBech32Addr("cosmos", 61)
	contractB := testBech32Addr("cosmos", 62)
	const grpcCT = "application/grpc-web+proto"

	// Unit checks for isComputePath, isABCIComputePath, computeSyntheticBucket, extractContractAddress.
	for _, p := range []string{
		"/cosmwasm/wasm/v1/contract/" + contractA + "/smart/e30=",
		"/cosmwasm/wasm/v1/contract/" + contractA + "/raw/01",
		"/cosmwasm/wasm/v1/code",
		"/cosmwasm/wasm/v1/code/42/contracts",
		"/cosmwasm.wasm.v1.Query/SmartContractState",
		"/cosmwasm.wasm.v1.Query/RawContractState",
		"/cosmwasm.wasm.v1.Query/Codes",
		"/cosmwasm.wasm.v1.Query/ContractsByCode",
	} {
		if !isComputePath(p) {
			t.Errorf("isComputePath(%q) = false, want true", p)
		}
		if !isABCIComputePath(p) {
			t.Errorf("isABCIComputePath(%q) = false, want true", p)
		}
	}
	if isComputePath("/cosmwasm/wasmx") || isABCIComputePath("/cosmwasm/wasmx") {
		t.Fatal("non-matching /cosmwasm/wasmx matched as compute")
	}

	extractCases := []struct {
		path string
		ct   string
		body []byte
		want string
	}{
		{"/cosmwasm/wasm/v1/contract/" + contractA + "/smart/e30=", "", nil, contractA},
		{"/cosmwasm/wasm/v1/contract/" + strings.ToUpper(contractA) + "/raw/01", "", nil, contractA},
		{"/cosmwasm/wasm/v1/code", "", nil, syntheticComputeCodesBucket},
		{"/cosmwasm/wasm/v1/code/42/contracts", "", nil, syntheticComputeContractsByCodeBucket},
		{"/cosmwasm.wasm.v1.Query/Codes", grpcCT, grpcWebFrame(nil), syntheticComputeCodesBucket},
		{"/cosmwasm.wasm.v1.Query/ContractsByCode", grpcCT, grpcWebFrame(pbVarint(1, 42)), syntheticComputeContractsByCodeBucket},
		{"/cosmwasm.wasm.v1.Query/SmartContractState", grpcCT, grpcWebFrame(append(pbString(1, contractA), pbString(2, `{}`)...)), contractA},
		{"/cosmwasm.wasm.v1.Query/RawContractState", grpcCT, grpcWebFrame(append(pbString(1, contractB), pbString(2, "key")...)), contractB},
	}
	for _, tc := range extractCases {
		got, invalid := extractContractAddress(tc.path, tc.ct, tc.body)
		if invalid || got != tc.want {
			t.Errorf("extractContractAddress(%q) = (%q, %v), want (%q, false)", tc.path, got, invalid, tc.want)
		}
	}

	// Malformed gRPC-Web frame on /cosmwasm.wasm.v1.Query/SmartContractState returns invalid=true.
	if _, invalid := extractContractAddress("/cosmwasm.wasm.v1.Query/SmartContractState", grpcCT, []byte{0, 0, 0, 0, 9, 1}); !invalid {
		t.Fatal("malformed gRPC-Web SmartContractState did not return invalid=true")
	}

	// End-to-end: per_contract_max=1 applies to CosmWasm gRPC-Web, REST, RPC abci_query, and WS abci_query.
	lcd := newFakeLCD(t, "lcd0", 0)
	rpc := newFakeRPC(t)
	hold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
			PerContractMax: 1,
		},
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	pbA := append(pbString(1, contractA), pbString(2, `{}`)...)
	pbB := append(pbString(1, contractB), pbString(2, `{}`)...)
	frameA := grpcWebFrame(pbA)
	frameB := grpcWebFrame(pbB)
	hexA := hex.EncodeToString(pbA)
	b64A := base64.StdEncoding.EncodeToString(pbA)

	// Hold gRPC-Web SmartContractState for contractA.
	done := make(chan int, 2)
	go func() {
		resp, err := http.Post("http://"+lcdAddr+"/cosmwasm.wasm.v1.Query/SmartContractState", grpcCT, bytes.NewReader(frameA))
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 1 {
		t.Fatal("held gRPC-Web SmartContractState did not reach backend")
	}

	// Same contractA via gRPC-Web RawContractState -> 429.
	resp, err := http.Post("http://"+lcdAddr+"/cosmwasm.wasm.v1.Query/RawContractState", grpcCT, bytes.NewReader(frameA))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent gRPC-Web RawContractState same contract: got %d, want 429", resp.StatusCode)
	}

	// Same contractA via REST /cosmwasm/wasm/v1/contract/{addr}/smart/... -> 429.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmwasm/wasm/v1/contract/"+contractA+"/smart/e30="); c != http.StatusTooManyRequests {
		t.Fatalf("concurrent REST cosmwasm query same contract: got %d, want 429", c)
	}

	// Same contractA via LCD REST abci_query -> 429.
	lcdABCIURI := fmt.Sprintf("http://%s/cosmos/base/tendermint/v1beta1/abci_query?path=%s&data=%s",
		lcdAddr,
		url.QueryEscape("/cosmwasm.wasm.v1.Query/SmartContractState"),
		url.QueryEscape(b64A))
	if c, _, _ := httpGet(t, lcdABCIURI); c != http.StatusTooManyRequests {
		t.Fatalf("concurrent LCD abci_query cosmwasm same contract: got %d, want 429", c)
	}

	// Same contractA via RPC JSON-RPC abci_query -> 429.
	rpcBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/cosmwasm.wasm.v1.Query/SmartContractState","data":"%s"}}`, hexA)
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(rpcBody))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent RPC abci_query cosmwasm same contract: got %d (%s), want 429", resp.StatusCode, string(b))
	}

	// Same contractA via WebSocket abci_query -> -32005.
	wsCli, wsResp := dialGuard(t, rpcAddr, "", "")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws dial status: %d", wsResp.StatusCode)
	}
	wsOut := wsCli.call(rpcBody)
	errObj, ok := wsOut["error"].(map[string]any)
	if !ok || errObj["code"] != float64(-32005) {
		t.Fatalf("concurrent WS abci_query cosmwasm same contract = %v, want error -32005", wsOut)
	}

	// Different contractB via gRPC-Web SmartContractState is admitted (reaches backend).
	go func() {
		c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmwasm.wasm.v1.Query/SmartContractState", grpcCT, "198.51.100.72", frameB)
		done <- c
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() < 2 {
		t.Fatalf("distinct CosmWasm contractB did not reach backend: in_flight=%d", lcd.cur.Load())
	}

	close(hold)
	for i := 0; i < 2; i++ {
		if c := <-done; c != http.StatusOK {
			t.Fatalf("held CosmWasm request #%d: got %d, want 200", i, c)
		}
	}
}

func TestSimulatePerIPRPSAndPaginationHTTP(t *testing.T) {
	lcd := newFakeLCD(t, "lcd0", 0)
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		Compute: ComputeConfig{
			PerNodeMax:       4,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   500,
			PerContractRPS:   0.01,
			PerContractBurst: 1,
		},
		Simulate: SimulateConfig{
			PerNodeMax:     16,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
			PerIPRPS:       floatPtr(0.01),
			PerIPBurst:     2,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, lcdAddr := startGuard(t, cfg)

	// Burst of 2 from IP A across LCD REST simulate + gRPC-Web simulate consumes IP A's bucket
	// (despite Compute.PerContractBurst=1, which no longer affects simulate).
	if c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", "198.51.100.31", []byte(`{"tx_bytes":"AQI="}`)); c != http.StatusOK {
		t.Fatalf("1st simulate IP A: got %d, want 200", c)
	}

	grpcSimBody := grpcWebFrame(pbString(2, "\x01\x02"))
	if c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos.tx.v1beta1.Service/Simulate", "application/grpc-web+proto", "198.51.100.31", grpcSimBody); c != http.StatusOK {
		t.Fatalf("2nd simulate IP A (gRPC-Web): got %d, want 200", c)
	}

	// 3rd simulate from same IP A via RPC /app/simulate hits per-IP RPS -> 429.
	if c, _, _ := httpGetIP(t, "http://"+rpcAddr+`/abci_query?path="/app/simulate"&data=0x0102`, "198.51.100.31"); c != http.StatusTooManyRequests {
		t.Fatalf("3rd simulate IP A (RPC /app/simulate) after burst exhausted: got %d, want 429", c)
	}

	// Distinct IP B immediately succeeds (independent per-IP token bucket).
	if c, _, _ := httpPostIP(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate", "application/json", "198.51.100.32", []byte(`{"tx_bytes":"AQI="}`)); c != http.StatusOK {
		t.Fatalf("simulate IP B while IP A limited: got %d, want 200", c)
	}

	// HTTP end-to-end 400 checks for LCD page bound and RPC search page/per_page bounds.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&page=102"); c != http.StatusBadRequest {
		t.Fatalf("LCD txs page=102: got %d, want 400", c)
	}
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/tx_search?query="tx.height=5"&per_page=101`); c != http.StatusBadRequest {
		t.Fatalf("RPC tx_search per_page=101: got %d, want 400", c)
	}
	if c, _, _ := httpGet(t, "http://"+rpcAddr+`/block_search?query="block.height=5"&page=102`); c != http.StatusBadRequest {
		t.Fatalf("RPC block_search page=102: got %d, want 400", c)
	}
}

func TestParamsArgsSubscribeLastExactQueryFirst(t *testing.T) {
	cases := []struct {
		name      string
		params    string
		wantFirst string
		wantLen   int
	}{
		{
			name:      "mixed case before exact query",
			params:    `{"Query":"tm.event='Tx'","query":"tm.event='NewBlock'"}`,
			wantFirst: "tm.event='NewBlock'",
			wantLen:   2,
		},
		{
			name:      "duplicate exact query last wins",
			params:    `{"query":"tm.event='Tx'","query":"tm.event='NewBlock'"}`,
			wantFirst: "tm.event='NewBlock'",
			wantLen:   2,
		},
		{
			name:      "exact query before mixed case",
			params:    `{"query":"tm.event='NewBlock'","Query":"tm.event='Tx'"}`,
			wantFirst: "tm.event='NewBlock'",
			wantLen:   2,
		},
	}
	for _, tc := range cases {
		args, ok := paramsArgs("subscribe", json.RawMessage(tc.params))
		if !ok {
			t.Fatalf("%s: paramsArgs returned ok=false", tc.name)
		}
		if len(args["query"]) != tc.wantLen || args["query"][0] != tc.wantFirst {
			t.Fatalf("%s: args[query] = %v, want len %d with first %q", tc.name, args["query"], tc.wantLen, tc.wantFirst)
		}
		v := CheckJSONRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":` + tc.params + `}`))
		if v.Reason != allow || len(v.SubOps) != 1 || v.SubOps[0].query != tc.wantFirst {
			t.Fatalf("%s: CheckJSONRPC = (reason=%q subOps=%+v), want allow and query %q", tc.name, v.Reason, v.SubOps, tc.wantFirst)
		}
	}

	// Unbounded earlier or mixed-case query values are still rejected.
	for _, params := range []string{
		`{"Query":"tx.height>0","query":"tm.event='NewBlock'"}`,
		`{"query":"tx.height>0","query":"tm.event='NewBlock'"}`,
	} {
		v := CheckJSONRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":` + params + `}`))
		if v.Reason != reasonSubscribe {
			t.Fatalf("subscribe %s: got %q, want %q", params, v.Reason, reasonSubscribe)
		}
	}

	// End-to-end WebSocket session enforces the per-session subscription cap
	// against the effective exact query even when a mixed-case or duplicate key precedes it.
	rpc := newFakeRPC(t)
	_, rpcAddr, _ := startGuard(t, testConfig(t, []string{rpc.srv.URL}, nil))
	wsCli, wsResp := dialGuard(t, rpcAddr, "", "")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws dial status: %d", wsResp.StatusCode)
	}
	for i := 1; i <= maxWSSubscriptionsPerSession; i++ {
		msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"subscribe","params":{"Query":"tm.event='Tx'","query":"tm.event='NewBlock' AND tx.height=%d"}}`, i, i)
		out := wsCli.call(msg)
		if _, hasErr := out["error"]; hasErr {
			t.Fatalf("subscribe #%d failed: %v", i, out)
		}
	}
	overMsg := fmt.Sprintf(`{"jsonrpc":"2.0","id":99,"method":"subscribe","params":{"query":"tm.event='Tx'","query":"tm.event='NewBlock' AND tx.height=%d"}}`, maxWSSubscriptionsPerSession+1)
	overOut := wsCli.call(overMsg)
	errObj, ok := overOut["error"].(map[string]any)
	if !ok || errObj["data"] != string(reasonSubscribeCap) {
		t.Fatalf("subscribe over cap = %v, want %q", overOut, reasonSubscribeCap)
	}
}
