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
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=` + badB64,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x` + countTotalHex,
		`/abci_query?path="/cosmos.auth.v1beta1.Query/Accounts"&data=0x` + zeroHex,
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

	// Shared reply memory budget = 512 KiB (holds 2 x 256 KiB replies).
	raw, _ := json.Marshal(Config{
		RPCBackends:           []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		MaxInflightReplyBytes: 512 * 1024,
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(4),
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

	release1 := make(chan struct{})
	release2 := make(chan struct{})
	w1 := newStallingResponseWriter(release1)
	w2 := newStallingResponseWriter(release2)

	var wg sync.WaitGroup
	startStalled := func(sw *stallingResponseWriter) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil)
			handler.ServeHTTP(sw, req)
		}()
		select {
		case <-sw.started:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled writer did not begin writing reply")
		}
	}

	// Reader 1 stalls holding 256 KiB.
	startStalled(w1)
	if snap := g.Snapshot(); snap.ReplyBudget.InFlightBytes != 256*1024 {
		close(release1)
		close(release2)
		t.Fatalf("after 1 stalled reader: reply in_flight=%d, want %d", snap.ReplyBudget.InFlightBytes, 256*1024)
	}
	// ABCI gate slot was released while reply memory budget remains charged.
	if snap := g.Snapshot(); snap.ABCI.Backends[0].InFlight != 0 {
		close(release1)
		close(release2)
		t.Fatalf("ABCI slot remained pinned (%d) after full buffer", snap.ABCI.Backends[0].InFlight)
	}

	// Reader 2 stalls holding another 256 KiB -> total 512 KiB (budget full).
	startStalled(w2)
	if snap := g.Snapshot(); snap.ReplyBudget.InFlightBytes != 512*1024 {
		close(release1)
		close(release2)
		t.Fatalf("after 2 stalled readers: reply in_flight=%d, want %d", snap.ReplyBudget.InFlightBytes, 512*1024)
	}

	// Reader 3 MUST be rejected with 503 Retry-After: 1 because reply budget is exhausted.
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil))
	if rec3.Code != http.StatusServiceUnavailable || rec3.Header().Get("Retry-After") != "1" {
		close(release1)
		close(release2)
		t.Fatalf("3rd reader under full reply budget: got %d Retry-After=%q, want 503/1", rec3.Code, rec3.Header().Get("Retry-After"))
	}

	// Also test partial-read exhaustion (384 KiB budget: 1 reader holds 256 KiB, 2nd reader's 256 KiB reply hits 503 mid-read).
	close(release2)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && g.Snapshot().ReplyBudget.InFlightBytes != 256*1024 {
		time.Sleep(5 * time.Millisecond)
	}
	rawSmall, _ := json.Marshal(Config{
		RPCBackends:           []BackendEntry{{Name: "rpc0", URL: rpcSrv.URL, HealthURL: rpcSrv.URL + "/health"}},
		MaxInflightReplyBytes: 384 * 1024,
		ABCI: ABCIConfig{
			PerNodeMax:     4,
			QueueMax:       intPtr(4),
			QueueTimeoutMS: 2000,
		},
	})
	cfgSmall, err := ParseConfig(rawSmall)
	if err != nil {
		close(release1)
		t.Fatal(err)
	}
	g.Apply(cfgSmall)

	recMid := httptest.NewRecorder()
	handler.ServeHTTP(recMid, httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil))
	if recMid.Code != http.StatusServiceUnavailable || recMid.Header().Get("Retry-After") != "1" {
		close(release1)
		t.Fatalf("mid-read reply budget overflow: got %d Retry-After=%q, want 503/1", recMid.Code, recMid.Header().Get("Retry-After"))
	}
	// Partial bytes from recMid must have been cleanly released back to 256 KiB.
	if used := g.Snapshot().ReplyBudget.InFlightBytes; used != 256*1024 {
		close(release1)
		t.Fatalf("mid-read 503 leaked reply budget: in_flight=%d, want %d", used, 256*1024)
	}

	// Release reader 1 -> reply budget returns to 0 and subsequent request succeeds with 200.
	close(release1)
	wg.Wait()
	snap := g.Snapshot()
	if snap.ReplyBudget.InFlightBytes != 0 {
		t.Fatalf("reply budget leaked %d bytes after readers finished", snap.ReplyBudget.InFlightBytes)
	}
	if snap.ReplyBudget.Rejected503 < 2 {
		t.Fatalf("expected >= 2 reply budget 503 rejections, got %d", snap.ReplyBudget.Rejected503)
	}

	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, `/abci_query?path="/store/acc/key"`, nil))
	if recOK.Code != http.StatusOK || recOK.Body.Len() != len(payload) {
		t.Fatalf("post-release reader: code=%d len=%d, want 200/%d", recOK.Code, recOK.Body.Len(), len(payload))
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
