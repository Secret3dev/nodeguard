package main

import (
	"bytes"
	"context"
	"encoding/base64"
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

// ---- 1. Client disconnect holds concurrency gate slots until backend finishes ----

func TestDroppedClientsCannotExceedRPCOrLCDOrWSConcurrencyCap(t *testing.T) {
	t.Run("RPC abci_query dropped connections stay within per_node_max", func(t *testing.T) {
		const perNodeMax = 2
		const droppedClients = 20

		var cur, peak, hits atomic.Int64
		workHold := make(chan struct{})

		// Backend simulates CometBFT continuing execution after client disconnect
		// (ignores r.Context().Done() until workHold closes).
		rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = io.ReadAll(r.Body)
			hits.Add(1)
			n := cur.Add(1)
			defer cur.Add(-1)
			for {
				m := peak.Load()
				if n <= m || peak.CompareAndSwap(m, n) {
					break
				}
			}
			<-workHold
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
		}))
		defer rpcSrv.Close()

		raw, _ := json.Marshal(Config{
			RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
			ABCI: ABCIConfig{
				PerNodeMax:       perNodeMax,
				QueueMax:         intPtr(0),
				QueueTimeoutMS:   1000,
				BackendTimeoutMS: 5000,
			},
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		g, rpcAddr, _ := startGuard(t, cfg)

		var wg sync.WaitGroup
		for i := 0; i < droppedClients; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", rpcAddr, 2*time.Second)
				if err != nil {
					return
				}
				if idx%2 == 0 {
					fmt.Fprintf(conn, "GET /abci_query?path=%%22/store/acc/key%%22&data=0x01 HTTP/1.1\r\nHost: rpc.example.com\r\nConnection: close\r\n\r\n")
				} else {
					body := `{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`
					fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: rpc.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				}
				time.Sleep(15 * time.Millisecond)
				conn.Close()
			}(i)
		}
		wg.Wait()

		// Allow any late arrivals to settle while backend work is still held.
		time.Sleep(50 * time.Millisecond)
		if p := peak.Load(); p > perNodeMax {
			close(workHold)
			t.Fatalf("RPC backend saw %d concurrent calls from %d dropped clients; cap is %d", p, droppedClients, perNodeMax)
		}
		if c := cur.Load(); c == 0 || c > perNodeMax {
			close(workHold)
			t.Fatalf("unexpected active RPC backend calls=%d, want 1..%d", c, perNodeMax)
		}

		// While backend is still executing the disconnected requests, new requests must get 429.
		if code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"&data=0x01`); code != http.StatusTooManyRequests {
			close(workHold)
			t.Fatalf("new RPC abci_query while dropped work still running: got %d, want 429", code)
		}

		close(workHold)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && (cur.Load() != 0 || g.Snapshot().ABCI.Backends[0].InFlight != 0) {
			time.Sleep(10 * time.Millisecond)
		}
		if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
			t.Fatalf("RPC ABCI gate leaked in_flight=%d after backend finished", inf)
		}
		if code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/store/acc/key"&data=0x01`); code != http.StatusOK {
			t.Fatalf("post-release RPC abci_query: got %d, want 200", code)
		}
	})

	t.Run("LCD compute dropped connections stay within per_node_max", func(t *testing.T) {
		const perNodeMax = 2
		const droppedClients = 20

		var cur, peak atomic.Int64
		workHold := make(chan struct{})

		lcdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = io.ReadAll(r.Body)
			n := cur.Add(1)
			defer cur.Add(-1)
			for {
				m := peak.Load()
				if n <= m || peak.CompareAndSwap(m, n) {
					break
				}
			}
			<-workHold
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":"ok"}`)
		}))
		defer lcdSrv.Close()

		raw, _ := json.Marshal(Config{
			LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcdSrv.URL, HealthURL: lcdSrv.URL + "/health"}},
			Compute: ComputeConfig{
				PerNodeMax:       perNodeMax,
				QueueMax:         intPtr(0),
				QueueTimeoutMS:   1000,
				BackendTimeoutMS: 5000,
			},
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		g, _, lcdAddr := startGuard(t, cfg)

		var wg sync.WaitGroup
		for i := 0; i < droppedClients; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", lcdAddr, 2*time.Second)
				if err != nil {
					return
				}
				fmt.Fprintf(conn, "GET /compute/v1beta1/query/secret1examplecontractdrop0000000000000000%02d/abcd HTTP/1.1\r\nHost: lcd.example.com\r\nConnection: close\r\n\r\n", idx)
				time.Sleep(15 * time.Millisecond)
				conn.Close()
			}(i)
		}
		wg.Wait()

		time.Sleep(50 * time.Millisecond)
		if p := peak.Load(); p > perNodeMax {
			close(workHold)
			t.Fatalf("LCD compute backend saw %d concurrent calls from %d dropped clients; cap is %d", p, droppedClients, perNodeMax)
		}
		if c := cur.Load(); c == 0 || c > perNodeMax {
			close(workHold)
			t.Fatalf("unexpected active LCD compute backend calls=%d, want 1..%d", c, perNodeMax)
		}
		if code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/secret1examplecontractprobe00000000000000001/abcd"); code != http.StatusTooManyRequests {
			close(workHold)
			t.Fatalf("new LCD compute while dropped work still running: got %d, want 429", code)
		}

		close(workHold)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && (cur.Load() != 0 || g.Snapshot().Compute.Backends[0].InFlight != 0) {
			time.Sleep(10 * time.Millisecond)
		}
		if inf := g.Snapshot().Compute.Backends[0].InFlight; inf != 0 {
			t.Fatalf("LCD compute gate leaked in_flight=%d after backend finished", inf)
		}
		if code, _, _ := httpGet(t, "http://"+lcdAddr+"/compute/v1beta1/query/secret1examplecontractprobe00000000000000001/abcd"); code != http.StatusOK {
			t.Fatalf("post-release LCD compute: got %d, want 200", code)
		}
	})

	t.Run("WebSocket dropped connections and close frames stay within per_node_max", func(t *testing.T) {
		const perNodeMax = 2
		const droppedClients = 20

		var cur, peak atomic.Int64
		workHold := make(chan struct{})

		wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.WriteHeader(http.StatusOK)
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
				_ = json.Unmarshal(p, &req)
				go func(id json.RawMessage, method string) {
					if method == "abci_query" {
						n := cur.Add(1)
						defer cur.Add(-1)
						for {
							m := peak.Load()
							if n <= m || peak.CompareAndSwap(m, n) {
								break
							}
						}
						<-workHold
					}
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"ok": true}})
					writeMu.Lock()
					conn.Write(encodeFrame(opText, out, false))
					writeMu.Unlock()
				}(append(json.RawMessage(nil), req.ID...), req.Method)
			}
		}))
		defer wsSrv.Close()

		raw, _ := json.Marshal(Config{
			RPCBackends: []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
			WSPerIP:     64,
			WSMax:       128,
			ABCI: ABCIConfig{
				PerNodeMax:       perNodeMax,
				QueueMax:         intPtr(0),
				QueueTimeoutMS:   1000,
				BackendTimeoutMS: 5000,
			},
		})
		cfg, err := ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		g, rpcAddr, _ := startGuard(t, cfg)

		var wg sync.WaitGroup
		for i := 0; i < droppedClients; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				c, resp := dialGuard(t, rpcAddr, "rpc.example.com", fmt.Sprintf("198.51.100.%d", 10+idx))
				if resp.StatusCode != http.StatusSwitchingProtocols {
					return
				}
				_, _ = c.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`), true))
				time.Sleep(15 * time.Millisecond)
				if idx%2 == 1 {
					_, _ = c.conn.Write(encodeFrame(opClose, closePayload(1000, "bye"), true))
					time.Sleep(5 * time.Millisecond)
				}
				c.conn.Close()
			}(i)
		}
		wg.Wait()

		time.Sleep(50 * time.Millisecond)
		if p := peak.Load(); p > perNodeMax {
			close(workHold)
			t.Fatalf("WS backend saw %d concurrent abci_query calls from %d dropped clients; cap is %d", p, droppedClients, perNodeMax)
		}
		if c := cur.Load(); c == 0 || c > perNodeMax {
			close(workHold)
			t.Fatalf("unexpected active WS backend calls=%d, want 1..%d", c, perNodeMax)
		}

		// Verify a fresh WS client gets -32005 while dropped backend work is still running.
		probe, resp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.200")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			close(workHold)
			t.Fatalf("probe ws upgrade: %d", resp.StatusCode)
		}
		out := probe.call(`{"jsonrpc":"2.0","id":99,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`)
		if errObj, _ := out["error"].(map[string]any); errObj == nil || errObj["code"] != float64(-32005) {
			close(workHold)
			t.Fatalf("probe ws abci_query while dropped work running = %v, want -32005", out)
		}

		close(workHold)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && (cur.Load() != 0 || g.Snapshot().ABCI.Backends[0].InFlight != 0) {
			time.Sleep(10 * time.Millisecond)
		}
		if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
			t.Fatalf("WS ABCI gate leaked in_flight=%d after backend replied", inf)
		}
		okOut := probe.call(`{"jsonrpc":"2.0","id":100,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`)
		if okOut["result"] == nil {
			t.Fatalf("post-release ws abci_query failed: %v", okOut)
		}
	})
}

// ---- 2. Missing/zero pagination.limit refusal and LCD list route gating ----

func TestDefaultZeroPaginationLimitRefusedAndListRoutesGated(t *testing.T) {
	const grpcCT = "application/grpc-web+proto"

	// REST policy checks: omitted/zero/empty limit and count_total=true refused on list routes.
	restBlocked := []string{
		"/cosmos/auth/v1beta1/accounts",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=0",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=1&pagination.count_total=true",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=1&pagination.countTotal=true",
		"/cosmos/auth/v1beta1/accounts?pagination.count_total=false",
		"/cosmos/auth/v1beta1/accounts?pagination.offset=10",
		"/cosmos/auth/v1beta1/accounts?PAGINATION.LIMIT=10",
		"/cosmos/bank/v1beta1/supply",
		"/cosmos/bank/v1beta1/supply?pagination.limit=0",
		"/cosmos/bank/v1beta1/denoms_metadata",
		"/cosmos/bank/v1beta1/denoms_metadata?pagination.limit=0",
		"/cosmos/staking/v1beta1/validators/secretvaloper1x/delegations",
		"/cosmos/slashing/v1beta1/signing_infos",
	}
	for _, uri := range restBlocked {
		if why := CheckLCD(false, http.MethodGet, uri, "", nil); why != reasonPageLimit {
			t.Errorf("REST %s: got %q, want %q", uri, why, reasonPageLimit)
		}
	}

	restAllowed := []string{
		"/cosmos/auth/v1beta1/accounts?pagination.limit=1",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=500",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=50&pagination.count_total=false",
		"/cosmos/auth/v1beta1/accounts/secret1abc",
		"/cosmos/bank/v1beta1/supply?pagination.limit=100",
		"/cosmos/bank/v1beta1/balances/secret1abc",
	}
	for _, uri := range restAllowed {
		if why := CheckLCD(false, http.MethodGet, uri, "", nil); why != allow {
			t.Errorf("REST %s: got %q, want allow", uri, why)
		}
	}

	// gRPC-Web policy checks: empty message, empty PageRequest, zero limit, merged zero limit, count_total=true.
	grpcBlocked := []struct {
		name string
		path string
		body []byte
	}{
		{"accounts empty msg", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(nil)},
		{"accounts empty PageRequest", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(pbString(1, ""))},
		{"accounts zero limit", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(pbString(1, string(pbVarint(3, 0))))},
		{"accounts count_total false omitted limit", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(pbString(1, string(pbVarint(4, 0))))},
		{"accounts merged limit 10 then 0", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(append(pbString(1, string(pbVarint(3, 10))), pbString(1, string(pbVarint(3, 0)))...))},
		{"accounts limit 1 count_total true", "/cosmos.auth.v1beta1.Query/Accounts", grpcWebFrame(pbString(1, string(append(pbVarint(3, 1), pbVarint(4, 1)...))))},
		{"totalsupply empty msg", "/cosmos.bank.v1beta1.Query/TotalSupply", grpcWebFrame(nil)},
		{"totalsupply zero limit", "/cosmos.bank.v1beta1.Query/TotalSupply", grpcWebFrame(pbString(1, string(pbVarint(3, 0))))},
		{"unlisted path PageRequest with zero limit", "/custom.mod.v1.Query/Items", grpcWebFrame(pbString(1, string(pbVarint(3, 0))))},
		{"unlisted path PageRequest with offset only", "/custom.mod.v1.Query/Items", grpcWebFrame(pbString(1, string(pbVarint(2, 10))))},
	}
	for _, tc := range grpcBlocked {
		if why := CheckLCD(true, http.MethodPost, tc.path, grpcCT, tc.body); why != reasonPageLimit {
			t.Errorf("gRPC-Web %s: got %q, want %q", tc.name, why, reasonPageLimit)
		}
	}

	// End-to-end: LCD list routes reject missing/zero limit with 400 and pass through lcdABCIGate.
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()

	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

	// Blocked requests never hit the backend.
	for _, uri := range []string{
		"/cosmos/auth/v1beta1/accounts",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=0",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=1&pagination.count_total=true",
	} {
		if code, _, _ := httpGet(t, "http://"+lcdAddr+uri); code != http.StatusBadRequest {
			close(hold)
			t.Fatalf("live LCD %s: got %d, want 400", uri, code)
		}
	}
	if lcd.hits.Load() != 0 {
		close(hold)
		t.Fatalf("blocked pagination requests reached backend: hits=%d", lcd.hits.Load())
	}

	// Hold one valid paginated list query in flight -> concurrent list queries get 429.
	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.limit=50")
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && lcd.cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if lcd.cur.Load() != 1 {
		close(hold)
		t.Fatal("held list route did not reach LCD backend")
	}

	if code, _, _ := httpGet(t, "http://"+lcdAddr+"/cosmos/auth/v1beta1/accounts?pagination.limit=50"); code != http.StatusTooManyRequests {
		close(hold)
		t.Fatalf("concurrent REST list route while gate full: got %d, want 429", code)
	}
	resp, err := http.Post("http://"+lcdAddr+"/cosmos.auth.v1beta1.Query/Accounts", grpcCT,
		bytes.NewReader(grpcWebFrame(pbString(1, string(pbVarint(3, 50))))))
	if err != nil {
		close(hold)
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		close(hold)
		t.Fatalf("concurrent gRPC-Web list route while gate full: got %d, want 429", resp.StatusCode)
	}

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held list route: got %d, want 200", c)
	}
}

// ---- 3. abci_query enforces protobuf PageRequest pagination caps ----

func TestABCIQueryPaginationCapsGETPOSTWSAndLCD(t *testing.T) {
	// Valid PageRequest{limit: MaxInt64, count_total: true} = 0a0c18ffffffffffffffff7f2001.
	const badHex = "0a0c18ffffffffffffffff7f2001"
	// Malformed/truncated PageRequest payload from raw query string -> also rejected with 400.
	const malformedHex = "0a0b18ffffffffffffffff7f2001"
	badBytes, err := hex.DecodeString(badHex)
	if err != nil {
		t.Fatal(err)
	}
	badB64 := base64.StdEncoding.EncodeToString(badBytes)

	// Valid PageRequest{limit: 50} -> 0a 02 18 32.
	okBytes := pbString(1, string(pbVarint(3, 50)))
	okHex := hex.EncodeToString(okBytes)
	okB64 := base64.StdEncoding.EncodeToString(okBytes)

	// Zero-limit PageRequest{limit: 0} -> 0a 02 18 00.
	zeroBytes := pbString(1, string(pbVarint(3, 0)))
	zeroHex := hex.EncodeToString(zeroBytes)

	// Limit=1 with count_total=true -> 0a 04 18 01 20 01.
	countTotalBytes := pbString(1, string(append(pbVarint(3, 1), pbVarint(4, 1)...)))
	countTotalHex := hex.EncodeToString(countTotalBytes)

	rpc := newFakeRPC(t)
	lcd := newFakeLCD(t, "lcd0", 0)
	_, rpcAddr, lcdAddr := startGuard(t, testConfig(t, []string{rpc.srv.URL}, []string{lcd.srv.URL}))

	// 1. RPC GET /abci_query with oversized limit, count_total=true, missing/zero limit -> 400 reasonPageLimit.
	for _, uri := range []string{
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x` + badHex,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x` + countTotalHex,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x` + zeroHex,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data="0a0218018d9e69fbf9fd86"`,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"`,
	} {
		if why, _ := CheckRPC(false, http.MethodGet, uri, "", nil); why != reasonPageLimit {
			t.Errorf("CheckRPC GET %s: got %q, want %q", uri, why, reasonPageLimit)
		}
		code, _, _ := httpGet(t, "http://"+rpcAddr+uri)
		if code != http.StatusBadRequest {
			t.Errorf("live RPC GET %s: got %d, want 400", uri, code)
		}
	}
	// Unquoted non-0x data on RPC GET /abci_query is rejected with 400 reasonParse.
	for _, uri := range []string{
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=` + badB64,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=` + okHex,
	} {
		if why, _ := CheckRPC(false, http.MethodGet, uri, "", nil); why != reasonParse {
			t.Errorf("CheckRPC GET unquoted data %s: got %q, want %q", uri, why, reasonParse)
		}
		if code, _, _ := httpGet(t, "http://"+rpcAddr+uri); code != http.StatusBadRequest {
			t.Errorf("live RPC GET unquoted data %s: got %d, want 400", uri, code)
		}
	}
	// Compute inspectRPCABCI treats quoted data="..." via JSON unquoting (matching CometBFT),
	// so hex-looking quoted strings do not decode as hex, while JSON-escaped protobuf strings
	// (e.g. \u000a) extract the true contract address cleanly.
	contract := testBech32Addr("secret", 45) // 45 bytes == 0x2d == '-'
	if len(contract) != 45 {
		t.Fatalf("test setup error: contract len=%d, want 45", len(contract))
	}
	quotedHexReq, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf(`http://127.0.0.1/abci_query?path="/secret.compute.v1beta1.Query/QuerySecretContract"&data="%s"`,
			hex.EncodeToString(pbString(1, contract))), nil)
	if isABCI, isCompute, isSim, invalid, _ := inspectRPCABCI(quotedHexReq, nil, nil); !isABCI || !isCompute || isSim || !invalid {
		t.Fatalf("inspectRPCABCI quoted hex data = (%v,%v,%v,%v), want (true,true,false,true)", isABCI, isCompute, isSim, invalid)
	}
	unquotedHexReq, _ := http.NewRequest(http.MethodGet,
		fmt.Sprintf(`http://127.0.0.1/abci_query?path="/secret.compute.v1beta1.Query/QuerySecretContract"&data=%s`,
			hex.EncodeToString(pbString(1, contract))), nil)
	if isABCI, isCompute, isSim, invalid, _ := inspectRPCABCI(unquotedHexReq, nil, nil); !isABCI || !isCompute || isSim || !invalid {
		t.Fatalf("inspectRPCABCI unquoted non-0x data = (%v,%v,%v,%v), want (true,true,false,true)", isABCI, isCompute, isSim, invalid)
	}
	// JSON-escaped quoted protobuf payload: field 5 (32 bytes) + field 1 (45-byte contract) + field 2 ("abcd").
	escapedComputeData := `"* \u0061` + strings.Repeat("a", 31) + `\u000a-` + contract + `\u0012\u0004abcd"`
	escapedComputeReq, _ := http.NewRequest(http.MethodGet,
		"http://127.0.0.1/abci_query?path="+url.QueryEscape(`"/secret.compute.v1beta1.Query/QuerySecretContract"`)+
			"&data="+url.QueryEscape(escapedComputeData), nil)
	isABCI, isCompute, isSim, inv, contracts := inspectRPCABCI(escapedComputeReq, nil, nil)
	if !isABCI || !isCompute || isSim || inv || len(contracts) != 1 || contracts[0] != contract {
		t.Fatalf("inspectRPCABCI JSON-escaped quoted data = (%v,%v,%v,%v,%v), want (true,true,false,false,[%s])",
			isABCI, isCompute, isSim, inv, contracts, contract)
	}
	// Legitimate JSON-escaped quoted protobuf starting with \u000a (PageRequest{limit: 50}) is allowed on GET /abci_query.
	escapedValidPageURI := `/abci_query?path=` + url.QueryEscape(`"/cosmos.auth.v1beta1.Query/Accounts"`) +
		`&data=` + url.QueryEscape(`"\u000a\u0002\u0018\u0032"`)
	if why, _ := CheckRPC(false, http.MethodGet, escapedValidPageURI, "", nil); why != allow {
		t.Fatalf("CheckRPC GET valid JSON-escaped quoted PageRequest: got %q, want allow", why)
	}
	if code, _, _ := httpGet(t, "http://"+rpcAddr+escapedValidPageURI); code != http.StatusOK {
		t.Fatalf("live RPC GET valid JSON-escaped quoted PageRequest: got %d, want 200", code)
	}
	// JSON-escaped quoted PageRequest with count_total=true is rejected with reasonPageLimit; invalid JSON escape is rejected with reasonParse.
	escapedCountTotalURI := `/abci_query?path=` + url.QueryEscape(`"/cosmos.auth.v1beta1.Query/Accounts"`) +
		`&data=` + url.QueryEscape(`"\u000a\u0004\u0018\u0001\u0020\u0001"`)
	if why, _ := CheckRPC(false, http.MethodGet, escapedCountTotalURI, "", nil); why != reasonPageLimit {
		t.Fatalf("CheckRPC GET JSON-escaped quoted count_total=true: got %q, want %q", why, reasonPageLimit)
	}
	badJSONEscapeURI := `/abci_query?path=` + url.QueryEscape(`"/cosmos.auth.v1beta1.Query/Accounts"`) +
		`&data=` + url.QueryEscape(`"\x0a\x02\x18\x32"`)
	if why, _ := CheckRPC(false, http.MethodGet, badJSONEscapeURI, "", nil); why != reasonParse {
		t.Fatalf("CheckRPC GET invalid JSON escape in quoted data: got %q, want %q", why, reasonParse)
	}
	// Malformed protobuf data on GET & JSON-RPC POST /abci_query also fails closed with 400.
	if why, _ := CheckRPC(false, http.MethodGet, `/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x`+malformedHex, "", nil); why == allow || why.Status() != http.StatusBadRequest {
		t.Errorf("CheckRPC GET malformed abci_query data: got %q (status %d), want 400", why, why.Status())
	}
	if code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x`+malformedHex); code != http.StatusBadRequest {
		t.Errorf("live RPC GET malformed abci_query data: got %d, want 400", code)
	}
	malformedPost := fmt.Sprintf(`{"jsonrpc":"2.0","id":99,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"0x%s"}}`, malformedHex)
	respMal, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(malformedPost))
	if err != nil {
		t.Fatal(err)
	}
	respMal.Body.Close()
	if respMal.StatusCode != http.StatusBadRequest {
		t.Errorf("live RPC POST malformed abci_query data: got %d, want 400", respMal.StatusCode)
	}

	// 2. RPC JSON-RPC POST (named params hex, 0x-hex, base64, and positional array) -> 400 reasonPageLimit.
	for _, body := range []string{
		fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"0x%s"}}`, badHex),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, badHex),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, badB64),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"abci_query","params":["/cosmos.auth.v1beta1.Query/Accounts","%s"]}`, badHex),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, zeroHex),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, countTotalHex),
		`{"jsonrpc":"2.0","id":7,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts"}}`,
	} {
		if v := CheckJSONRPC([]byte(body)); v.Reason != reasonPageLimit {
			t.Errorf("CheckJSONRPC %s: got %q, want %q", body, v.Reason, reasonPageLimit)
		}
		resp, err := http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("live RPC POST %s: got %d, want 400", body, resp.StatusCode)
		}
	}

	// 3. WebSocket abci_query with oversized PageRequest -> rejected before backend.
	wsCli, wsResp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.90")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", wsResp.StatusCode)
	}
	wsOut := wsCli.call(fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, badHex))
	if errObj, _ := wsOut["error"].(map[string]any); errObj == nil || errObj["data"] != string(reasonPageLimit) {
		t.Fatalf("WS abci_query bad PageRequest = %v, want %q", wsOut, reasonPageLimit)
	}
	if len(rpc.messages()) != 0 {
		t.Fatalf("blocked WS abci_query reached backend: %v", rpc.messages())
	}

	// 4. LCD REST abci_query and LCD gRPC-Web ABCIQuery -> 400 and never reach backend.
	lcdABCIURI := fmt.Sprintf("http://%s/cosmos/base/tendermint/v1beta1/abci_query?path=%s&data=%s",
		lcdAddr, url.QueryEscape("/cosmos.auth.v1beta1.Query/Accounts"), url.QueryEscape(badB64))
	if code, _, _ := httpGet(t, lcdABCIURI); code != http.StatusBadRequest {
		t.Fatalf("LCD REST abci_query bad PageRequest: got %d, want 400", code)
	}
	grpcABCI := grpcWebFrame(append(pbString(1, string(badBytes)), pbString(2, "/cosmos.auth.v1beta1.Query/Accounts")...))
	resp, err := http.Post("http://"+lcdAddr+"/cosmos.base.tendermint.v1beta1.Service/ABCIQuery", "application/grpc-web+proto", bytes.NewReader(grpcABCI))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("LCD gRPC-Web ABCIQuery bad PageRequest: got %d, want 400", resp.StatusCode)
	}
	if lcd.hits.Load() != 0 {
		t.Fatalf("blocked LCD abci_query reached backend: hits=%d", lcd.hits.Load())
	}

	// 5. Valid bounded PageRequest (limit=50) succeeds on GET, JSON-RPC POST, and LCD REST.
	if code, _, _ := httpGet(t, "http://"+rpcAddr+`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x`+okHex); code != http.StatusOK {
		t.Fatalf("valid RPC GET abci_query Accounts: got %d, want 200", code)
	}
	okPost := fmt.Sprintf(`{"jsonrpc":"2.0","id":8,"method":"abci_query","params":{"path":"/cosmos.auth.v1beta1.Query/Accounts","data":"%s"}}`, okHex)
	resp, err = http.Post("http://"+rpcAddr+"/", "application/json", strings.NewReader(okPost))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid RPC POST abci_query Accounts: got %d, want 200", resp.StatusCode)
	}
	okLCDURI := fmt.Sprintf("http://%s/cosmos/base/tendermint/v1beta1/abci_query?path=%s&data=%s",
		lcdAddr, url.QueryEscape("/cosmos.auth.v1beta1.Query/Accounts"), url.QueryEscape(okB64))
	if code, _, _ := httpGet(t, okLCDURI); code != http.StatusOK {
		t.Fatalf("valid LCD REST abci_query Accounts: got %d, want 200", code)
	}
}

// ---- 4. Slow readers bounded by shared in-flight reply memory budget ----

type stallingResponseWriter struct {
	hdr     http.Header
	code    int
	started chan struct{}
	release chan struct{}
	written int
}

func newStallingResponseWriter(release chan struct{}) *stallingResponseWriter {
	return &stallingResponseWriter{
		hdr:     http.Header{},
		started: make(chan struct{}, 1),
		release: release,
	}
}

func (w *stallingResponseWriter) Header() http.Header { return w.hdr }
func (w *stallingResponseWriter) WriteHeader(statusCode int) {
	if w.code == 0 {
		w.code = statusCode
	}
}
func (w *stallingResponseWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	select {
	case w.started <- struct{}{}:
	default:
	}
	<-w.release
	w.written += len(p)
	return len(p), nil
}

func TestStalledReadersBoundedByReplyMemoryBudget(t *testing.T) {
	payload := bytes.Repeat([]byte("R"), 256*1024) // 256 KiB reply
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer rpcSrv.Close()

	// Shared reply memory budget = 2 MiB -> per-IP cap = 256 KiB (1/8), holds 8 x 256 KiB replies across distinct IPs.
	raw, _ := json.Marshal(Config{
		RPCBackends:           []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		MaxInflightReplyBytes: 2 * 1024 * 1024,
		ABCI: ABCIConfig{
			PerNodeMax:     16,
			QueueMax:       intPtr(16),
			QueueTimeoutMS: 2000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := NewGuard(cfg, t.Logf)
	g.ProbeAll(context.Background())
	handler := &RPCHandler{guard: g}

	releases := make([]chan struct{}, 8)
	writers := make([]*stallingResponseWriter, 8)
	for i := range releases {
		releases[i] = make(chan struct{})
		writers[i] = newStallingResponseWriter(releases[i])
	}
	releaseAll := func() {
		for _, ch := range releases {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	}
	defer releaseAll()

	var wg sync.WaitGroup
	startStalled := func(sw *stallingResponseWriter, ip string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("X-Forwarded-For", ip)
			handler.ServeHTTP(sw, req)
		}()
		select {
		case <-sw.started:
		case <-time.After(2 * time.Second):
			releaseAll()
			t.Fatal("stalled writer did not begin writing reply")
		}
	}

	// Reader 1 from IP 192.0.2.1 stalls holding 256 KiB (its full 1/8 per-IP cap).
	startStalled(writers[0], "192.0.2.1")
	if snap := g.Snapshot(); snap.ReplyBudget.InFlightBytes != 256*1024 {
		t.Fatalf("after 1 stalled reader: reply in_flight=%d, want %d", snap.ReplyBudget.InFlightBytes, 256*1024)
	}
	// ABCI gate slot was released while reply memory budget remains charged.
	if snap := g.Snapshot(); snap.ABCI.Backends[0].InFlight != 0 {
		t.Fatalf("ABCI slot remained pinned (%d) after full buffer", snap.ABCI.Backends[0].InFlight)
	}

	// A 2nd request from the SAME IP 192.0.2.1 MUST be rejected with 503 Retry-After: 1
	// while unrelated IPs still succeed!
	recSameIP := httptest.NewRecorder()
	reqSameIP := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
	reqSameIP.RemoteAddr = "127.0.0.1:1234"
	reqSameIP.Header.Set("X-Forwarded-For", "192.0.2.1")
	handler.ServeHTTP(recSameIP, reqSameIP)
	if recSameIP.Code != http.StatusServiceUnavailable || recSameIP.Header().Get("Retry-After") != "1" {
		t.Fatalf("2nd reader from same IP exceeding 1/8 reply share: got %d Retry-After=%q, want 503/1", recSameIP.Code, recSameIP.Header().Get("Retry-After"))
	}

	// Readers 2..8 from 7 other distinct IPs stall holding 7 x 256 KiB -> total 2 MiB (global budget full).
	for i := 1; i < 8; i++ {
		startStalled(writers[i], fmt.Sprintf("192.0.2.%d", i+1))
	}
	if snap := g.Snapshot(); snap.ReplyBudget.InFlightBytes != 2*1024*1024 {
		t.Fatalf("after 8 stalled readers: reply in_flight=%d, want %d", snap.ReplyBudget.InFlightBytes, 2*1024*1024)
	}

	// Reader 9 from a fresh IP MUST be rejected with 503 Retry-After: 1 because global reply budget is exhausted.
	rec9 := httptest.NewRecorder()
	req9 := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
	req9.RemoteAddr = "127.0.0.1:1234"
	req9.Header.Set("X-Forwarded-For", "192.0.2.99")
	handler.ServeHTTP(rec9, req9)
	if rec9.Code != http.StatusServiceUnavailable || rec9.Header().Get("Retry-After") != "1" {
		t.Fatalf("9th reader under full global reply budget: got %d Retry-After=%q, want 503/1", rec9.Code, rec9.Header().Get("Retry-After"))
	}

	// Also test mid-read partial exhaustion: shrink global budget to 1920 KiB while 7 readers hold 1792 KiB
	// (128 KiB free global, 240 KiB per-IP) -> a fresh IP's 256 KiB reply hits 503 mid-read and releases cleanly.
	close(releases[7])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ReplyBudget.InFlightBytes != 7*256*1024 {
		time.Sleep(5 * time.Millisecond)
	}
	rawSmall, _ := json.Marshal(Config{
		RPCBackends:           []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		MaxInflightReplyBytes: 1920 * 1024,
		ABCI: ABCIConfig{
			PerNodeMax:     16,
			QueueMax:       intPtr(16),
			QueueTimeoutMS: 2000,
		},
	})
	cfgSmall, err := ParseConfig(rawSmall)
	if err != nil {
		t.Fatal(err)
	}
	g.Apply(cfgSmall)

	recMid := httptest.NewRecorder()
	reqMid := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
	reqMid.RemoteAddr = "127.0.0.1:1234"
	reqMid.Header.Set("X-Forwarded-For", "192.0.2.100")
	handler.ServeHTTP(recMid, reqMid)
	if recMid.Code != http.StatusServiceUnavailable || recMid.Header().Get("Retry-After") != "1" {
		t.Fatalf("mid-read reply budget overflow: got %d Retry-After=%q, want 503/1", recMid.Code, recMid.Header().Get("Retry-After"))
	}
	// Partial bytes from recMid must have been cleanly released back to 7 * 256 KiB.
	if used := g.Snapshot().ReplyBudget.InFlightBytes; used != 7*256*1024 {
		t.Fatalf("mid-read 503 leaked reply budget: in_flight=%d, want %d", used, 7*256*1024)
	}

	// Restore 2 MiB budget and release all stalled readers -> reply budget returns to 0 and request succeeds.
	g.Apply(cfg)
	releaseAll()
	wg.Wait()
	snap := g.Snapshot()
	if snap.ReplyBudget.InFlightBytes != 0 {
		t.Fatalf("reply budget leaked %d bytes after readers finished", snap.ReplyBudget.InFlightBytes)
	}
	if snap.ReplyBudget.Rejected503 < 3 {
		t.Fatalf("expected >= 3 reply budget 503 rejections, got %d", snap.ReplyBudget.Rejected503)
	}

	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
	reqOK.RemoteAddr = "127.0.0.1:1234"
	reqOK.Header.Set("X-Forwarded-For", "192.0.2.1")
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.Len() != len(payload) {
		t.Fatalf("post-release reader: code=%d len=%d, want 200/%d", recOK.Code, recOK.Body.Len(), len(payload))
	}
}

func TestReplyBudgetPerIPShare(t *testing.T) {
	if got := perIPReplyLimit(256 << 20); got != 32<<20 {
		t.Fatalf("perIPReplyLimit(256 MiB) = %d, want 32 MiB", got)
	}
	if got := perIPReplyLimit(256 * 1024); got != 32*1024 {
		t.Fatalf("perIPReplyLimit(256 KiB) = %d, want 32 KiB", got)
	}
	if got := perIPReplyLimit(1 << 30); got != maxPerIPInflightReplyBytes {
		t.Fatalf("perIPReplyLimit(1 GiB) = %d, want %d", got, maxPerIPInflightReplyBytes)
	}

	var rb replyByteBudget
	const globalLim int64 = 256 * 1024
	ipLim := perIPReplyLimit(globalLim) // 32 KiB
	if !rb.tryAcquire("198.51.100.1", ipLim, globalLim, ipLim) {
		t.Fatal("first IP acquire up to per-IP cap failed")
	}
	if !rb.exhausted("198.51.100.1", globalLim, ipLim) {
		t.Fatal("same IP at per-IP cap should report exhausted")
	}
	if rb.tryAcquire("198.51.100.1", 1, globalLim, ipLim) {
		t.Fatal("same IP exceeded 1/8 per-IP reply cap")
	}
	if rb.exhausted("198.51.100.2", globalLim, ipLim) {
		t.Fatal("unrelated IP should not report exhausted")
	}
	if !rb.tryAcquire("198.51.100.2", ipLim, globalLim, ipLim) {
		t.Fatal("unrelated IP acquire failed while first IP at per-IP cap")
	}
	rb.release("198.51.100.1", ipLim)
	rb.release("198.51.100.2", ipLim)
	if used, _ := rb.stats(); used != 0 {
		t.Fatalf("replyByteBudget leaked %d bytes after release", used)
	}
}

// ---- 5. Broad tx_search rejected and tx_search concurrency-gated ----

func TestBroadTxSearchRejectedAndNarrowTxSearchGated(t *testing.T) {
	// Policy: broad queries without narrow selector are rejected across RPC GET, JSON-RPC, LCD REST, gRPC-Web.
	broadRPCGET := []string{
		`/tx_search?query="message.module='compute'"`,
		`/tx_search?query="message.action='/cosmos.bank.v1beta1.MsgSend'"`,
		`/tx_search?query="transfer.amount='100uscrt'"`,
		`/tx_search?query="tx.height>=100 AND tx.height<=500"`,
		`/tx_search?query="tx.height=5 OR message.module='compute'"`,
		`/tx_search?query="tx.hash=''"`,
		`/tx_search?query="message.sender=''"`,
		`/block_search?query="begin_block.foo='bar'"`,
		`/block_search?query="block.height>=1 AND block.height<=500"`,
	}
	for _, uri := range broadRPCGET {
		if why, _ := CheckRPC(false, http.MethodGet, uri, "", nil); why != reasonUnbounded {
			t.Errorf("RPC GET %s: got %q, want %q", uri, why, reasonUnbounded)
		}
	}

	broadJSONRPC := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"message.module='compute'"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tx_search","params":["message.action='/cosmos.bank.v1beta1.MsgSend'"]}`,
		`{"jsonrpc":"2.0","id":3,"method":"tx_search","params":{"query":"tx.height >= 1 AND tx.height <= 1000"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"block_search","params":{"query":"begin_block.foo='bar'"}}`,
	}
	for _, body := range broadJSONRPC {
		if v := CheckJSONRPC([]byte(body)); v.Reason != reasonUnbounded {
			t.Errorf("JSON-RPC %s: got %q, want %q", body, v.Reason, reasonUnbounded)
		}
	}

	if why := CheckLCD(false, http.MethodGet, "/cosmos/tx/v1beta1/txs?query=message.module%3D%27compute%27", "", nil); why != reasonUnbounded {
		t.Errorf("LCD broad txs query: got %q, want %q", why, reasonUnbounded)
	}
	if why := CheckLCD(false, http.MethodGet, "/cosmos/tx/v1beta1/txs?events=message.module%3D%27compute%27", "", nil); why != reasonUnbounded {
		t.Errorf("LCD broad txs events: got %q, want %q", why, reasonUnbounded)
	}
	if why := CheckLCD(true, http.MethodPost, "/cosmos.tx.v1beta1.Service/GetTxsEvent", "application/grpc-web+proto",
		grpcWebFrame(pbString(6, "message.module='compute'"))); why != reasonUnbounded {
		t.Errorf("gRPC-Web broad GetTxsEvent: got %q, want %q", why, reasonUnbounded)
	}

	// Policy: narrow tx.hash, exact tx.height, and bounded two-sided tx.height range remain allowed.
	narrowRPCGET := []string{
		`/tx_search?query="tx.hash='ABCDEF0123456789'"`,
		`/tx_search?query="tx.height=42"`,
		`/tx_search?query="tx.height>=100 AND tx.height<=200"`,
		`/tx_search?query="tx.height>100 AND tx.height<150"`,
		`/tx_search?query="message.module='compute' AND tx.height>=100 AND tx.height<=150"`,
		`/block_search?query="block.height=42"`,
		`/block_search?query="block.height>=100 AND block.height<=150"`,
	}
	for _, uri := range narrowRPCGET {
		if why, _ := CheckRPC(false, http.MethodGet, uri, "", nil); why != allow {
			t.Errorf("narrow RPC GET %s: got %q, want allow", uri, why)
		}
	}

	// End-to-end: tx_search passes through the RPC concurrency gate (GET, JSON-RPC POST, WebSocket).
	var cur, peak atomic.Int64
	hold := make(chan struct{})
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
				var req struct {
					ID json.RawMessage `json:"id"`
				}
				_ = json.Unmarshal(p, &req)
				out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"txs": []any{}}})
				conn.Write(encodeFrame(opText, out, false))
			}
		}
		_, _ = io.ReadAll(r.Body)
		n := cur.Add(1)
		defer cur.Add(-1)
		for {
			m := peak.Load()
			if n <= m || peak.CompareAndSwap(m, n) {
				break
			}
		}
		<-hold
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"txs":[]}}`)
	}))
	defer rpcSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, rpcAddr, _ := startGuard(t, cfg)

	// Broad tx_search returns 403 immediately and never reaches backend.
	if code, _, _ := httpGet(t, "http://"+rpcAddr+`/tx_search?query="message.module='compute'"`); code != http.StatusForbidden {
		close(hold)
		t.Fatalf("live broad tx_search: got %d, want 403", code)
	}
	if peak.Load() != 0 {
		close(hold)
		t.Fatalf("broad tx_search reached backend: peak=%d", peak.Load())
	}

	// Hold one valid narrow tx_search in flight.
	done := make(chan int, 1)
	go func() {
		c, _, _ := httpGet(t, "http://"+rpcAddr+`/tx_search?query="tx.height=5"`)
		done <- c
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cur.Load() < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if cur.Load() != 1 {
		close(hold)
		t.Fatal("held tx_search did not reach backend")
	}

	// Concurrent GET tx_search -> 429.
	if code, _, _ := httpGet(t, "http://"+rpcAddr+`/tx_search?query="tx.hash='ABCDEF'"`); code != http.StatusTooManyRequests {
		close(hold)
		t.Fatalf("concurrent GET tx_search while gate full: got %d, want 429", code)
	}

	// Concurrent JSON-RPC POST tx_search -> 429 with JSON-RPC -32005 error.
	resp, err := http.Post("http://"+rpcAddr+"/", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tx_search","params":{"query":"tx.height=5"}}`))
	if err != nil {
		close(hold)
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(b), `-32005`) {
		close(hold)
		t.Fatalf("concurrent POST tx_search while gate full: got %d (%s), want 429/-32005", resp.StatusCode, string(b))
	}

	// Concurrent WebSocket tx_search -> -32005.
	wsCli, wsResp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.91")
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		close(hold)
		t.Fatalf("ws upgrade: %d", wsResp.StatusCode)
	}
	wsBusy := wsCli.call(`{"jsonrpc":"2.0","id":12,"method":"tx_search","params":{"query":"tx.height=5"}}`)
	if errObj, _ := wsBusy["error"].(map[string]any); errObj == nil || errObj["code"] != float64(-32005) {
		close(hold)
		t.Fatalf("concurrent WS tx_search while gate full = %v, want -32005", wsBusy)
	}

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held tx_search: got %d, want 200", c)
	}
	if peak.Load() > 1 {
		t.Fatalf("tx_search exceeded per_node_max=1: peak=%d", peak.Load())
	}

	// After release, WS tx_search succeeds cleanly.
	wsOK := wsCli.call(`{"jsonrpc":"2.0","id":13,"method":"tx_search","params":{"query":"tx.hash='ABCDEF'"}}`)
	if wsOK["result"] == nil || wsOK["id"] != float64(13) {
		t.Fatalf("post-release WS tx_search: %v", wsOK)
	}
}

// ---- 6. Per-IP share of request-body byte budget (1/8) ----

func TestPerIPBodyBudgetOneEighthShare(t *testing.T) {
	if got := perIPBodyLimit(256 << 20); got != 32<<20 {
		t.Fatalf("perIPBodyLimit(256 MiB) = %d, want 32 MiB", got)
	}
	if got := perIPBodyLimit(128 * 1024); got != 16*1024 {
		t.Fatalf("perIPBodyLimit(128 KiB) = %d, want 16 KiB", got)
	}
	if got := perIPBodyLimit(1 << 30); got != maxPerIPInflightBodyBytes {
		t.Fatalf("perIPBodyLimit(1 GiB) = %d, want %d", got, maxPerIPInflightBodyBytes)
	}

	// End-to-end: 4 slow uploaders each hitting their 1/8 per-IP ceiling consume
	// at most half the global budget, leaving unrelated POSTs unaffected.
	rpc := newFakeRPC(t)
	raw, _ := json.Marshal(Config{
		RPCBackends:          []BackendEntry{{Name: "rpc0", URL: rpc.srv.URL, HealthURL: rpc.srv.URL + "/health"}},
		MaxInflightBodyBytes: 256 * 1024, // 256 KiB global -> 32 KiB per-IP (1/8)
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	conns := make([]net.Conn, 0, 4)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	// 4 distinct IPs each upload 30 KiB (near the 32 KiB per-IP cap) and pause mid-body.
	partial := strings.Repeat("a", 30*1024)
	for i := 0; i < 4; i++ {
		c, err := net.Dial("tcp", rpcAddr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: rpc.example.com\r\nX-Forwarded-For: 203.0.113.%d\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			i+1, 32*1024, partial)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().BodyBudget.InFlightBytes < 4*30*1024 {
		time.Sleep(10 * time.Millisecond)
	}

	// 5th IP posting a 16 KiB request still succeeds cleanly because 4 IPs can use at most 4/8 = 50% of budget!
	body := `{"jsonrpc":"2.0","id":1,"method":"status","params":{"pad":"` + strings.Repeat("b", 16*1024) + `"}}`
	req, _ := http.NewRequest(http.MethodPost, "http://"+rpcAddr+"/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unrelated POST with 4 slow uploaders active: got %d, want 200", resp.StatusCode)
	}

	// One of the slow uploader IPs trying to exceed 32 KiB gets 503.
	reqSameIP, _ := http.NewRequest(http.MethodPost, "http://"+rpcAddr+"/", strings.NewReader(body))
	reqSameIP.Header.Set("Content-Type", "application/json")
	reqSameIP.Header.Set("X-Forwarded-For", "203.0.113.1")
	respSame, err := http.DefaultClient.Do(reqSameIP)
	if err != nil {
		t.Fatal(err)
	}
	respSame.Body.Close()
	if respSame.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("same slow uploader IP exceeding 1/8 share: got %d, want 503", respSame.StatusCode)
	}
}

func TestReplyBudgetConfigValidation(t *testing.T) {
	for _, raw := range []string{
		`{"max_inflight_reply_bytes":-1}`,
		`{"max_inflight_reply_bytes":999999999999999}`,
	} {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("ParseConfig unexpectedly accepted: %s", raw)
		}
	}
	cfg, err := ParseConfig([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.maxInflightReplyBytes != defaultMaxInflightReplyBytes {
		t.Fatalf("default maxInflightReplyBytes = %d, want %d", cfg.maxInflightReplyBytes, defaultMaxInflightReplyBytes)
	}
}

// ---- R2 regression tests: additional list routes & WS write-error race ----

func TestDenomOwnersByQueryAndConsensusStateHeightsBoundsAndGating(t *testing.T) {
	const grpcCT = "application/grpc-web+proto"

	// REST policy: missing/zero limit and count_total=true rejected; positive limit allowed.
	for _, uri := range []string{
		"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt",
		"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=0",
		"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=10&pagination.count_total=true",
		"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights",
		"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights?pagination.limit=0",
		"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights?pagination.limit=10&pagination.count_total=true",
	} {
		if why := CheckLCD(false, http.MethodGet, uri, "", nil); why != reasonPageLimit {
			t.Errorf("REST %s: got %q, want %q", uri, why, reasonPageLimit)
		}
	}
	for _, uri := range []string{
		"/cosmos/bank/v1beta1/denom_owners_by_query?denom=uscrt&pagination.limit=50",
		"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights?pagination.limit=50",
	} {
		if why := CheckLCD(false, http.MethodGet, uri, "", nil); why != allow {
			t.Errorf("REST %s: got %q, want allow", uri, why)
		}
	}

	// gRPC-Web & abci_query policy for DenomOwnersByQuery and ConsensusStateHeights (PageRequest at field 2).
	okPage2 := append(pbString(1, "uscrt"), pbString(2, string(pbVarint(3, 50)))...)
	zeroPage2 := append(pbString(1, "uscrt"), pbString(2, string(pbVarint(3, 0)))...)
	overPage2 := append(pbString(1, "uscrt"), pbString(2, string(pbVarint(3, 501)))...)
	countPage2 := append(pbString(1, "uscrt"), pbString(2, string(append(pbVarint(3, 10), pbVarint(4, 1)...)))...)

	for _, grpcPath := range []string{
		"/cosmos.bank.v1beta1.Query/DenomOwnersByQuery",
		"/ibc.core.client.v1.Query/ConsensusStateHeights",
	} {
		for _, tc := range []struct {
			name string
			msg  []byte
			want Reason
		}{
			{"empty msg", nil, reasonPageLimit},
			{"missing PageRequest", pbString(1, "uscrt"), reasonPageLimit},
			{"zero limit", zeroPage2, reasonPageLimit},
			{"limit > 500", overPage2, reasonPageLimit},
			{"count_total true", countPage2, reasonPageLimit},
			{"valid limit 50", okPage2, allow},
		} {
			if got := CheckLCD(true, http.MethodPost, grpcPath, grpcCT, grpcWebFrame(tc.msg)); got != tc.want {
				t.Errorf("gRPC-Web %s %s: got %q, want %q", grpcPath, tc.name, got, tc.want)
			}
			uri := fmt.Sprintf(`/abci_query?path=%q`, grpcPath)
			if len(tc.msg) > 0 {
				uri += "&data=0x" + hex.EncodeToString(tc.msg)
			}
			if got, _ := CheckRPC(false, http.MethodGet, uri, "", nil); got != tc.want {
				t.Errorf("RPC GET abci_query %s %s: got %q, want %q", grpcPath, tc.name, got, tc.want)
			}
			jBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":%q,"data":"%s"}}`,
				grpcPath, hex.EncodeToString(tc.msg))
			if got := CheckJSONRPC([]byte(jBody)).Reason; got != tc.want {
				t.Errorf("JSON-RPC abci_query %s %s: got %q, want %q", grpcPath, tc.name, got, tc.want)
			}
		}
	}

	// End-to-end: both routes pass through lcdABCIGate (per_node_max=1, queue_max=0).
	lcd := newFakeLCD(t, "lcd0", 0)
	hold := lcd.holdAll()
	raw, _ := json.Marshal(Config{
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcd.srv.URL, HealthURL: lcd.srv.URL + "/health"}},
		ABCI: ABCIConfig{
			PerNodeMax:     1,
			QueueMax:       intPtr(0),
			QueueTimeoutMS: 500,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		close(hold)
		t.Fatal(err)
	}
	_, _, lcdAddr := startGuard(t, cfg)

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
		t.Fatal("held denom_owners_by_query did not reach LCD backend")
	}

	// Concurrent consensus_states/{id}/heights REST + gRPC-Web DenomOwnersByQuery + ConsensusStateHeights -> 429.
	if c, _, _ := httpGet(t, "http://"+lcdAddr+"/ibc/core/client/v1/consensus_states/07-tendermint-0/heights?pagination.limit=50"); c != http.StatusTooManyRequests {
		close(hold)
		t.Fatalf("concurrent REST consensus_states/heights while gate full: got %d, want 429", c)
	}
	for _, gp := range []string{
		"/cosmos.bank.v1beta1.Query/DenomOwnersByQuery",
		"/ibc.core.client.v1.Query/ConsensusStateHeights",
	} {
		resp, err := http.Post("http://"+lcdAddr+gp, grpcCT, bytes.NewReader(grpcWebFrame(okPage2)))
		if err != nil {
			close(hold)
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			close(hold)
			t.Fatalf("concurrent gRPC-Web %s while gate full: got %d, want 429", gp, resp.StatusCode)
		}
	}

	close(hold)
	if c := <-done; c != http.StatusOK {
		t.Fatalf("held denom_owners_by_query: got %d, want 200", c)
	}
}

func TestWebSocketClientWriteErrorRaceHoldsGateSlot(t *testing.T) {
	// Reproduce the race where upstream streams continuous subscription events
	// (and pings) while an abci_query is pending and the client abruptly resets
	// its TCP connection so nodeToClient hits a client write error before
	// clientToNode observes EOF.
	var (
		holdMu   sync.Mutex
		workHold = make(chan struct{})
	)
	getHold := func() chan struct{} {
		holdMu.Lock()
		defer holdMu.Unlock()
		return workHold
	}
	resetHold := func() chan struct{} {
		holdMu.Lock()
		prev := workHold
		workHold = make(chan struct{})
		holdMu.Unlock()
		return prev
	}

	abciEntered := make(chan struct{}, 64)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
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
		stopEvents := make(chan struct{})
		defer close(stopEvents)

		// Stream subscription event frames and pings rapidly to trigger client
		// write errors inside nodeToClient immediately upon client reset.
		go func() {
			eventPayload := []byte(`{"jsonrpc":"2.0","id":10,"result":{"query":"tm.event='NewBlock'","data":{"pad":"` + strings.Repeat("E", 4096) + `"}}}`)
			eventFrame := encodeFrame(opText, eventPayload, false)
			pingFrame := encodeFrame(opPing, []byte("hb"), false)
			tk := time.NewTicker(1 * time.Millisecond)
			defer tk.Stop()
			tick := 0
			for {
				select {
				case <-stopEvents:
					return
				case <-tk.C:
					tick++
					writeMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
					if tick%5 == 0 {
						_, err := conn.Write(pingFrame)
						writeMu.Unlock()
						if err != nil {
							return
						}
						continue
					}
					_, err := conn.Write(eventFrame)
					writeMu.Unlock()
					if err != nil {
						return
					}
				}
			}
		}()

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
				_, _ = conn.Write(encodeFrame(opPong, p, false))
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
			_ = json.Unmarshal(p, &req)
			if req.Method == "abci_query" {
				ch := getHold()
				select {
				case abciEntered <- struct{}{}:
				default:
				}
				go func(id json.RawMessage, h chan struct{}) {
					<-h
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"ok": true}})
					writeMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
					_, _ = conn.Write(encodeFrame(opText, out, false))
					writeMu.Unlock()
				}(append(json.RawMessage(nil), req.ID...), ch)
			}
		}
	}))
	defer wsSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		WSPerIP:     64,
		WSMax:       128,
		ABCI: ABCIConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   1000,
			BackendTimeoutMS: 5000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)

	const rounds = 60
	for i := 0; i < rounds; i++ {
		c, resp := dialGuard(t, rpcAddr, "rpc.example.com", fmt.Sprintf("198.51.100.%d", 10+i%50))
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("round %d ws upgrade: %d", i, resp.StatusCode)
		}
		_, err := c.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`), true))
		if err != nil {
			t.Fatalf("round %d write abci_query: %v", i, err)
		}
		select {
		case <-abciEntered:
		case <-time.After(2 * time.Second):
			t.Fatalf("round %d: abci_query did not reach backend", i)
		}

		// Abrupt TCP reset while subscription events are actively being written to client.
		if tc, ok := c.conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		c.conn.Close()

		// Let nodeToClient hit multiple client write errors while workHold is still open.
		time.Sleep(10 * time.Millisecond)
		if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 1 {
			close(resetHold())
			t.Fatalf("round %d: client write error released ABCI gate slot early (in_flight=%d, want 1)", i, inf)
		}

		// Release backend work and verify the slot drains cleanly to 0 before next round.
		close(resetHold())
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
			time.Sleep(2 * time.Millisecond)
		}
		if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
			t.Fatalf("round %d: ABCI gate slot did not release after backend replied (in_flight=%d)", i, inf)
		}
	}
}

func TestWebSocketIdleTimeoutWhilePendingABCIHoldsGateSlot(t *testing.T) {
	workHold := make(chan struct{})
	abciEntered := make(chan struct{}, 1)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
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
				_, _ = conn.Write(encodeFrame(opPong, p, false))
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
			_ = json.Unmarshal(p, &req)
			if req.Method == "abci_query" {
				select {
				case abciEntered <- struct{}{}:
				default:
				}
				go func(id json.RawMessage) {
					<-workHold
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"ok": true}})
					writeMu.Lock()
					_, _ = conn.Write(encodeFrame(opText, out, false))
					writeMu.Unlock()
				}(append(json.RawMessage(nil), req.ID...))
			}
		}
	}))
	defer wsSrv.Close()

	// Configure ws_app_idle_timeout_ms (80ms) shorter than abci.backend_timeout_ms (3000ms).
	raw, _ := json.Marshal(Config{
		RPCBackends:        []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		WSAppIdleTimeoutMS: 80,
		ABCI: ABCIConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   1000,
			BackendTimeoutMS: 3000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)
	g.wsIdle = 120 * time.Millisecond

	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.77")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	if _, err := c.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`), true)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-abciEntered:
	case <-time.After(2 * time.Second):
		close(workHold)
		t.Fatal("abci_query did not reach backend")
	}

	// Wait past ws_app_idle_timeout_ms (80ms) while backend work is still held.
	time.Sleep(180 * time.Millisecond)
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 1 {
		close(workHold)
		t.Fatalf("ws app-idle timeout released ABCI gate slot early: in_flight=%d, want 1", inf)
	}

	// Release backend work and verify the gate slot releases cleanly once the reply arrives.
	close(workHold)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("ABCI gate slot leaked after backend reply post-idle-timeout: in_flight=%d", inf)
	}
}

func TestWebSocketClientDisconnectWithShorterIdleDeadlineReleasesOnReply(t *testing.T) {
	// Client disconnects while nodeToClient is already armed with a short idle
	// read deadline (60ms) while backend_timeout_ms is much longer (5000ms).
	// When that older read deadline fires after clientClosed becomes true,
	// nodeToClient must re-arm to p.deadline and keep draining so the slot
	// releases immediately when the backend reply arrives (not waiting 5s).
	workHold := make(chan struct{})
	abciEntered := make(chan struct{}, 1)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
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
				_, _ = conn.Write(encodeFrame(opPong, p, false))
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
			_ = json.Unmarshal(p, &req)
			if req.Method == "abci_query" {
				select {
				case abciEntered <- struct{}{}:
				default:
				}
				go func(id json.RawMessage) {
					<-workHold
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"ok": true}})
					writeMu.Lock()
					_, _ = conn.Write(encodeFrame(opText, out, false))
					writeMu.Unlock()
				}(append(json.RawMessage(nil), req.ID...))
			}
		}
	}))
	defer wsSrv.Close()

	raw, _ := json.Marshal(Config{
		RPCBackends:        []BackendEntry{{Name: "rpc0", URL: wsSrv.URL, HealthURL: wsSrv.URL + "/health"}},
		WSAppIdleTimeoutMS: 60,
		ABCI: ABCIConfig{
			PerNodeMax:       1,
			QueueMax:         intPtr(0),
			QueueTimeoutMS:   1000,
			BackendTimeoutMS: 5000,
		},
	})
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, _ := startGuard(t, cfg)
	g.wsIdle = 60 * time.Millisecond

	c, resp := dialGuard(t, rpcAddr, "rpc.example.com", "198.51.100.78")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	if _, err := c.conn.Write(encodeFrame(opText, []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01"}}`), true)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-abciEntered:
	case <-time.After(2 * time.Second):
		close(workHold)
		t.Fatal("abci_query did not reach backend")
	}

	// Disconnect client immediately so clientClosed=true before the older 60ms read deadline fires.
	c.conn.Close()

	// Wait past the older 60ms idle read deadline while backend work is still running.
	time.Sleep(150 * time.Millisecond)
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 1 {
		close(workHold)
		t.Fatalf("slot released before backend replied: in_flight=%d, want 1", inf)
	}

	// Release backend work: slot MUST release promptly (well under 5000ms backend_timeout_ms).
	startRelease := time.Now()
	close(workHold)
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && g.Snapshot().ABCI.Backends[0].InFlight != 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if inf := g.Snapshot().ABCI.Backends[0].InFlight; inf != 0 {
		t.Fatalf("ABCI gate slot stayed stuck after backend reply (in_flight=%d after %v, backend_timeout=5s)", inf, time.Since(startRelease))
	}
}
