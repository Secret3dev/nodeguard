package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitForZeroBudgets(t *testing.T, g *Guard) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		bUsed, _ := g.bodyBudget.stats()
		rUsed, _ := g.replyBudget.stats()
		if bUsed == 0 && rUsed == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	bUsed, _ := g.bodyBudget.stats()
	rUsed, _ := g.replyBudget.stats()
	t.Fatalf("budgets leaked: bodyBudget=%d replyBudget=%d, want 0/0", bUsed, rUsed)
}

func TestV20Large16MiBGatedResponsesAndBodies(t *testing.T) {
	payload12M := bytes.Repeat([]byte("a"), 12<<20)
	payload16M := bytes.Repeat([]byte("b"), maxABCIResponseBytes)
	payloadOver16M := bytes.Repeat([]byte("c"), maxABCIResponseBytes+1)

	rpcUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false,"latest_block_height":"100"}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			// JSON-RPC block_results / tx_search large reply cases.
			if bytes.Contains(body, []byte(`"method":"block_results"`)) {
				if bytes.Contains(body, []byte(`"12"`)) {
					_, _ = w.Write(payload12M)
					return
				}
				if bytes.Contains(body, []byte(`"17"`)) {
					_, _ = w.Write(payloadOver16M)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"received":%d}}`, len(body))))
		case r.URL.Path == "/block_results":
			switch r.URL.Query().Get("height") {
			case "12":
				_, _ = w.Write(payload12M)
			case "16":
				_, _ = w.Write(payload16M)
			case "17":
				_, _ = w.Write(payloadOver16M)
			default:
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		case r.URL.Path == "/tx_search":
			q := r.URL.Query().Get("query")
			switch {
			case strings.Contains(q, "tx.height=12"):
				_, _ = w.Write(payload12M)
			case strings.Contains(q, "tx.height=16"):
				_, _ = w.Write(payload16M)
			case strings.Contains(q, "tx.height=17"):
				_, _ = w.Write(payloadOver16M)
			default:
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer rpcUp.Close()

	lcdUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"syncing":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/cosmos/tx/v1beta1/txs":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{"received":%d}`, len(body))))
		case r.Method == http.MethodPost && r.URL.Path == "/cosmos/tx/v1beta1/simulate":
			switch r.URL.Query().Get("size") {
			case "12m":
				_, _ = w.Write(payload12M)
			case "over":
				_, _ = w.Write(payloadOver16M)
			default:
				_, _ = w.Write([]byte(`{"gas_info":{"gas_used":"1"}}`))
			}
		case strings.HasPrefix(r.URL.Path, "/compute/v1beta1/query/"):
			if strings.HasSuffix(r.URL.Path, "/12m") {
				_, _ = w.Write(payload12M)
			} else if strings.HasSuffix(r.URL.Path, "/over") {
				_, _ = w.Write(payloadOver16M)
			} else {
				_, _ = w.Write([]byte(`{"data":"ok"}`))
			}
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/12":
			_, _ = w.Write(payload12M)
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/16":
			_, _ = w.Write(payload16M)
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/17":
			_, _ = w.Write(payloadOver16M)
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer lcdUp.Close()

	raw, err := json.Marshal(Config{
		RPCBackends: []BackendEntry{{Name: "rpc0", URL: rpcUp.URL, HealthURL: rpcUp.URL + "/health"}},
		LCDBackends: []BackendEntry{{Name: "lcd0", URL: lcdUp.URL, HealthURL: lcdUp.URL + "/health"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, rpcAddr, lcdAddr := startGuard(t, cfg)

	contract := testBech32Addr("secret", 201)

	// 1. Gated RPC block_results, tx_search, LCD txs/block/{h}, and ComputeGate: 12 MiB & 16 MiB OK; >16 MiB -> 502.
	for _, tc := range []struct {
		name    string
		url     string
		want    int
		wantLen int
	}{
		{"block_results 12 MiB", "http://" + rpcAddr + "/block_results?height=12", http.StatusOK, len(payload12M)},
		{"block_results exact 16 MiB", "http://" + rpcAddr + "/block_results?height=16", http.StatusOK, len(payload16M)},
		{"block_results >16 MiB", "http://" + rpcAddr + "/block_results?height=17", http.StatusBadGateway, 0},
		{"tx_search 12 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=12"`, http.StatusOK, len(payload12M)},
		{"tx_search exact 16 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=16"`, http.StatusOK, len(payload16M)},
		{"tx_search >16 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=17"`, http.StatusBadGateway, 0},
		{"lcd txs/block 12 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/12?pagination.limit=100", http.StatusOK, len(payload12M)},
		{"lcd txs/block exact 16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/16?pagination.limit=100", http.StatusOK, len(payload16M)},
		{"lcd txs/block >16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/17?pagination.limit=100", http.StatusBadGateway, 0},
		{"compute gate 12 MiB", "http://" + lcdAddr + "/compute/v1beta1/query/" + contract + "/12m", http.StatusOK, len(payload12M)},
		{"compute gate >16 MiB", "http://" + lcdAddr + "/compute/v1beta1/query/" + contract + "/over", http.StatusBadGateway, 0},
	} {
		code, _, body := httpGetIP(t, tc.url, "198.51.100.42")
		if code != tc.want {
			t.Fatalf("%s: got status %d (%s), want %d", tc.name, code, string(body[:min(len(body), 128)]), tc.want)
		}
		if tc.want == http.StatusOK && len(body) != tc.wantLen {
			t.Fatalf("%s: got len %d, want %d", tc.name, len(body), tc.wantLen)
		}
		if tc.want == http.StatusBadGateway && !strings.Contains(string(body), "response too large") {
			t.Fatalf("%s: got body %q, want 'response too large'", tc.name, string(body))
		}
	}

	// 2. JSON-RPC POST block_results (12 MiB OK, >16 MiB -> 502) and SimulateGate (12 MiB OK, >16 MiB -> 502).
	postBody := func(url string, payload []byte, contentType string, chunked bool) (int, []byte) {
		t.Helper()
		var bodyReader io.Reader = bytes.NewReader(payload)
		if chunked {
			bodyReader = struct{ io.Reader }{bytes.NewReader(payload)}
		}
		req, err := http.NewRequest(http.MethodPost, url, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		if chunked {
			req.ContentLength = -1
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Forwarded-For", "198.51.100.43")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	if code, body := postBody("http://"+rpcAddr+"/", []byte(`{"jsonrpc":"2.0","id":1,"method":"block_results","params":{"height":"12"}}`), "application/json", false); code != http.StatusOK || len(body) != len(payload12M) {
		t.Fatalf("JSON-RPC POST block_results 12 MiB: status=%d len=%d", code, len(body))
	}
	if code, body := postBody("http://"+rpcAddr+"/", []byte(`{"jsonrpc":"2.0","id":1,"method":"block_results","params":{"height":"17"}}`), "application/json", false); code != http.StatusBadGateway || !strings.Contains(string(body), "response too large") {
		t.Fatalf("JSON-RPC POST block_results >16 MiB: status=%d body=%q", code, string(body))
	}
	if code, body := postBody("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate?size=12m", []byte(`{"tx_bytes":"AA=="}`), "application/json", false); code != http.StatusOK || len(body) != len(payload12M) {
		t.Fatalf("SimulateGate 12 MiB: status=%d len=%d", code, len(body))
	}
	if code, body := postBody("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate?size=over", []byte(`{"tx_bytes":"AA=="}`), "application/json", false); code != http.StatusBadGateway || !strings.Contains(string(body), "response too large") {
		t.Fatalf("SimulateGate >16 MiB: status=%d body=%q", code, string(body))
	}

	// 3. Request body limits (Content-Length & chunked): 10 MiB and exact 16 MiB OK (verifying received byte count); >16 MiB -> 413.
	makeJSONRPCBody := func(totalLen int) []byte {
		prefix := `{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_sync","params":{"tx":"`
		suffix := `"}}`
		padLen := totalLen - len(prefix) - len(suffix)
		buf := make([]byte, 0, totalLen)
		buf = append(buf, prefix...)
		buf = append(buf, bytes.Repeat([]byte("A"), padLen)...)
		buf = append(buf, suffix...)
		return buf
	}
	makeLCDTxBody := func(totalLen int) []byte {
		prefix := `{"tx_bytes":"`
		suffix := `","mode":"BROADCAST_MODE_SYNC"}`
		padLen := totalLen - len(prefix) - len(suffix)
		buf := make([]byte, 0, totalLen)
		buf = append(buf, prefix...)
		buf = append(buf, bytes.Repeat([]byte("B"), padLen)...)
		buf = append(buf, suffix...)
		return buf
	}

	for _, tc := range []struct {
		name    string
		url     string
		payload []byte
		chunked bool
		want    int
	}{
		{"rpc post 10 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(10 << 20), false, http.StatusOK},
		{"rpc post exact 16 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(maxBodyBytes), false, http.StatusOK},
		{"rpc post >16 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(maxBodyBytes + 1), false, http.StatusRequestEntityTooLarge},
		{"rpc post chunked >16 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(maxBodyBytes + 1), true, http.StatusRequestEntityTooLarge},
		{"lcd post 10 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(10 << 20), false, http.StatusOK},
		{"lcd post exact 16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(maxBodyBytes), false, http.StatusOK},
		{"lcd post >16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(maxBodyBytes + 1), false, http.StatusRequestEntityTooLarge},
		{"lcd post chunked >16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(maxBodyBytes + 1), true, http.StatusRequestEntityTooLarge},
	} {
		code, respBody := postBody(tc.url, tc.payload, "application/json", tc.chunked)
		if code != tc.want {
			t.Fatalf("%s: got status %d (%s), want %d", tc.name, code, string(respBody), tc.want)
		}
		if tc.want == http.StatusOK {
			wantSub := fmt.Sprintf(`"received":%d`, len(tc.payload))
			if !strings.Contains(string(respBody), wantSub) {
				t.Fatalf("%s: upstream received mismatch: got %s, want %s", tc.name, string(respBody), wantSub)
			}
		}
	}

	// 4. Concurrent burst: 4 x 12 MiB block_results from the same IP all return 200 OK under default config.
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, _, body := httpGetIP(t, "http://"+rpcAddr+"/block_results?height=12", "198.51.100.77")
			if code != http.StatusOK || len(body) != len(payload12M) {
				errs <- fmt.Sprintf("burst[%d]: status=%d len=%d", idx, code, len(body))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	waitForZeroBudgets(t, g)
}

func TestV20PolicyBoundsOn16MiBInputs(t *testing.T) {
	// 1. >10 MiB urlencoded form body on POST /abci_query must NOT bypass subspace check.
	pad := strings.Repeat("x", 11<<20)
	formBody := []byte(`pad=` + pad + `&path=%22/store/bank/subspace%22`)
	if why, _ := CheckRPC(true, http.MethodPost, "/abci_query", "application/x-www-form-urlencoded", formBody); why != reasonSubspace {
		t.Fatalf("11 MiB form POST /abci_query subspace: got %q, want %q", why, reasonSubspace)
	}

	// 2. >10 MiB form body on POST /tx_search with oversized per_page must NOT bypass pagination check.
	searchForm := []byte(`pad=` + pad + `&per_page=100000`)
	if why, _ := CheckRPC(true, http.MethodPost, `/tx_search?query="tx.height=1"`, "application/x-www-form-urlencoded", searchForm); why != reasonPageLimit {
		t.Fatalf("11 MiB form POST /tx_search per_page=100000: got %q, want %q", why, reasonPageLimit)
	}

	// 3. 15 MiB abci_query path of '/' is rejected cleanly without memory amplification.
	slashPath := []byte(`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"` + strings.Repeat("/", 15<<20) + `"}}`)
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	why, _ := CheckRPC(true, http.MethodPost, "/", "application/json", slashPath)
	runtime.ReadMemStats(&m1)
	if why != reasonParse {
		t.Fatalf("15 MiB slash path: got %q, want %q", why, reasonParse)
	}
	if allocMB := (m1.TotalAlloc - m0.TotalAlloc) >> 20; allocMB > 160 {
		t.Fatalf("15 MiB slash path allocated %d MiB, want <= 160 MiB", allocMB)
	}

	// 4. 15 MiB tx_search query with repeated AND predicates is rejected cleanly without memory amplification.
	var sb strings.Builder
	sb.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=1`)
	for sb.Len() < 15<<20 {
		sb.WriteString(" AND a=1")
	}
	sb.WriteString(`"}}`)
	bigSearch := []byte(sb.String())
	runtime.GC()
	runtime.ReadMemStats(&m0)
	why, _ = CheckRPC(true, http.MethodPost, "/", "application/json", bigSearch)
	runtime.ReadMemStats(&m1)
	if why != reasonParse && why != reasonUnbounded {
		t.Fatalf("15 MiB repeated AND tx_search: got %q, want parse/unbounded rejection", why)
	}
	if allocMB := (m1.TotalAlloc - m0.TotalAlloc) >> 20; allocMB > 160 {
		t.Fatalf("15 MiB tx_search allocated %d MiB, want <= 160 MiB", allocMB)
	}

	// 5. Padded oversized field-1 contract address in protobuf is rejected cleanly (never retains 15 MiB key).
	paddedAddr := strings.Repeat(" ", 1<<20) + testBech32Addr("secret", 202)
	if addr, ok := extractContractFromProtobuf(pbString(1, paddedAddr)); ok || addr != "" {
		t.Fatalf("padded oversized contract field-1: got (%q, %v), want ('', false)", addr, ok)
	}
}
