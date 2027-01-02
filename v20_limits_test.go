package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

func TestV20BudgetDefaultsPinned(t *testing.T) {
	if defaultMaxInflightBodyBytes != 512<<20 {
		t.Fatalf("defaultMaxInflightBodyBytes = %d, want 512 MiB", defaultMaxInflightBodyBytes)
	}
	if defaultMaxInflightReplyBytes != 512<<20 {
		t.Fatalf("defaultMaxInflightReplyBytes = %d, want 512 MiB", defaultMaxInflightReplyBytes)
	}
	if maxPerIPInflightBodyBytes != 64<<20 {
		t.Fatalf("maxPerIPInflightBodyBytes = %d, want 64 MiB", maxPerIPInflightBodyBytes)
	}
	if maxPerIPInflightReplyBytes != 64<<20 {
		t.Fatalf("maxPerIPInflightReplyBytes = %d, want 64 MiB", maxPerIPInflightReplyBytes)
	}
	if got := perIPReplyLimit(defaultMaxInflightReplyBytes); got != 64<<20 {
		t.Fatalf("perIPReplyLimit(default) = %d, want 64 MiB", got)
	}
}

func TestV20Large16MiBGatedResponsesAndBodies(t *testing.T) {
	payload12M := bytes.Repeat([]byte("a"), 12<<20)
	payload16M := bytes.Repeat([]byte("b"), maxABCIResponseBytes)
	payloadOver16M := bytes.Repeat([]byte("c"), maxABCIResponseBytes+1)

	writeWithOptionalCL := func(w http.ResponseWriter, r *http.Request, data []byte) {
		if r.URL.Query().Get("cl") == "1" {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		}
		_, _ = w.Write(data)
	}

	var barrierActive atomic.Bool
	var barrierCount atomic.Int32
	barrierDone := make(chan struct{})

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
			if r.URL.Query().Get("barrier") == "1" && barrierActive.Load() {
				if barrierCount.Add(1) == 4 {
					close(barrierDone)
				}
				select {
				case <-barrierDone:
				case <-time.After(3 * time.Second):
				}
			}
			switch r.URL.Query().Get("height") {
			case "12":
				writeWithOptionalCL(w, r, payload12M)
			case "16":
				writeWithOptionalCL(w, r, payload16M)
			case "17":
				writeWithOptionalCL(w, r, payloadOver16M)
			default:
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		case r.URL.Path == "/tx_search":
			q := r.URL.Query().Get("query")
			switch {
			case strings.Contains(q, "tx.height=12"):
				writeWithOptionalCL(w, r, payload12M)
			case strings.Contains(q, "tx.height=16"):
				writeWithOptionalCL(w, r, payload16M)
			case strings.Contains(q, "tx.height=17"):
				writeWithOptionalCL(w, r, payloadOver16M)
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
				writeWithOptionalCL(w, r, payload12M)
			case "over":
				writeWithOptionalCL(w, r, payloadOver16M)
			default:
				_, _ = w.Write([]byte(`{"gas_info":{"gas_used":"1"}}`))
			}
		case strings.HasPrefix(r.URL.Path, "/compute/v1beta1/query/"):
			if strings.HasSuffix(r.URL.Path, "/12m") {
				writeWithOptionalCL(w, r, payload12M)
			} else if strings.HasSuffix(r.URL.Path, "/over") {
				writeWithOptionalCL(w, r, payloadOver16M)
			} else {
				_, _ = w.Write([]byte(`{"data":"ok"}`))
			}
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/12":
			writeWithOptionalCL(w, r, payload12M)
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/16":
			writeWithOptionalCL(w, r, payload16M)
		case r.URL.Path == "/cosmos/tx/v1beta1/txs/block/17":
			writeWithOptionalCL(w, r, payloadOver16M)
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

	// 1. Gated RPC block_results, tx_search, LCD txs/block/{h}, ComputeGate (both chunked and explicit Content-Length).
	for _, tc := range []struct {
		name    string
		url     string
		want    int
		wantLen int
	}{
		{"block_results 12 MiB chunked", "http://" + rpcAddr + "/block_results?height=12", http.StatusOK, len(payload12M)},
		{"block_results exact 16 MiB CL", "http://" + rpcAddr + "/block_results?height=16&cl=1", http.StatusOK, len(payload16M)},
		{"block_results >16 MiB chunked", "http://" + rpcAddr + "/block_results?height=17", http.StatusBadGateway, 0},
		{"block_results >16 MiB CL early reject", "http://" + rpcAddr + "/block_results?height=17&cl=1", http.StatusBadGateway, 0},
		{"tx_search 12 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=12"`, http.StatusOK, len(payload12M)},
		{"tx_search exact 16 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=16"`, http.StatusOK, len(payload16M)},
		{"tx_search >16 MiB", "http://" + rpcAddr + `/tx_search?query="tx.height=17"`, http.StatusBadGateway, 0},
		{"lcd txs/block 12 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/12?pagination.limit=100", http.StatusOK, len(payload12M)},
		{"lcd txs/block exact 16 MiB CL", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/16?pagination.limit=100&cl=1", http.StatusOK, len(payload16M)},
		{"lcd txs/block >16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs/block/17?pagination.limit=100", http.StatusBadGateway, 0},
		{"compute gate 12 MiB CL", "http://" + lcdAddr + "/compute/v1beta1/query/" + contract + "/12m?cl=1", http.StatusOK, len(payload12M)},
		{"compute gate >16 MiB CL", "http://" + lcdAddr + "/compute/v1beta1/query/" + contract + "/over?cl=1", http.StatusBadGateway, 0},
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

	// 2. JSON-RPC POST block_results and SimulateGate (with explicit Content-Length & chunked).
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
	if code, body := postBody("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate?size=12m&cl=1", []byte(`{"tx_bytes":"AA=="}`), "application/json", false); code != http.StatusOK || len(body) != len(payload12M) {
		t.Fatalf("SimulateGate 12 MiB CL: status=%d len=%d", code, len(body))
	}
	if code, body := postBody("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate?size=over&cl=1", []byte(`{"tx_bytes":"AA=="}`), "application/json", false); code != http.StatusBadGateway || !strings.Contains(string(body), "response too large") {
		t.Fatalf("SimulateGate >16 MiB CL: status=%d body=%q", code, string(body))
	}
	if code, body := postBody("http://"+lcdAddr+"/cosmos/tx/v1beta1/simulate?size=over", []byte(`{"tx_bytes":"AA=="}`), "application/json", false); code != http.StatusBadGateway || !strings.Contains(string(body), "response too large") {
		t.Fatalf("SimulateGate >16 MiB chunked: status=%d body=%q", code, string(body))
	}

	// 3. Upfront Content-Length budget denial returns 503 cleanly when per-IP budget cannot fit 16 MiB.
	const tightIP = "198.51.100.99"
	ipLim := perIPReplyLimit(cfg.maxInflightReplyBytes)
	held := ipLim - (8 << 20)
	if !g.replyBudget.tryAcquire(tightIP, held, cfg.maxInflightReplyBytes, ipLim) {
		t.Fatal("failed to pre-fill replyBudget")
	}
	if code, _, _ := httpGetIP(t, "http://"+rpcAddr+"/block_results?height=16&cl=1", tightIP); code != http.StatusServiceUnavailable {
		g.replyBudget.release(tightIP, held)
		t.Fatalf("upfront CL denial on 16 MiB with 8 MiB headroom: got %d, want 503", code)
	}
	g.replyBudget.release(tightIP, held)

	// 4. Request body limits (Content-Length & chunked): 10 MiB and exact 16 MiB OK (verifying received byte count); >16 MiB -> 413.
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

	// 5. Barrier-synchronized concurrent burst: 4 x 16 MiB block_results from the same IP all succeed simultaneously under 64 MiB/IP budget.
	barrierActive.Store(true)
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, _, body := httpGetIP(t, "http://"+rpcAddr+"/block_results?height=16&cl=1&barrier=1", "198.51.100.77")
			if code != http.StatusOK || len(body) != len(payload16M) {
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

	// 3. >maxFormParams urlencoded parameters (both normal and malformed CT) fail closed with reasonParse.
	manyParams := []byte(`path=%22/store/bank/subspace%22` + strings.Repeat("&a=1", maxFormParams+10))
	if why, _ := CheckRPC(true, http.MethodPost, "/abci_query", "application/x-www-form-urlencoded", manyParams); why != reasonParse {
		t.Fatalf(">maxFormParams urlencoded form: got %q, want %q", why, reasonParse)
	}
	if why, _ := CheckRPC(true, http.MethodPost, "/abci_query", "application/x-www-form-urlencoded; malformed", manyParams); why != reasonParse {
		t.Fatalf(">maxFormParams malformed CT urlencoded form: got %q, want %q", why, reasonParse)
	}

	// 4. Short (<4 KiB) tx_search query with >maxSearchPredicates AND predicates is rejected.
	var predQ strings.Builder
	predQ.WriteString("tx.height=1")
	for i := 0; i < maxSearchPredicates+2; i++ {
		predQ.WriteString(" AND a=1")
	}
	shortManyPreds := []byte(`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"` + predQ.String() + `"}}`)
	if why, _ := CheckRPC(true, http.MethodPost, "/", "application/json", shortManyPreds); why != reasonUnbounded {
		t.Fatalf(">maxSearchPredicates tx_search: got %q, want %q", why, reasonUnbounded)
	}

	// 5. Top-level JSON-RPC object with >maxJSONRPCObjectKeys keys fails closed with reasonParse.
	var objKeys strings.Builder
	objKeys.WriteString(`{"jsonrpc":"2.0","id":1`)
	for i := 0; i < maxJSONRPCObjectKeys+2; i++ {
		objKeys.WriteString(fmt.Sprintf(`,"k%d":1`, i))
	}
	objKeys.WriteString(`,"method":"status"}`)
	if why, _ := CheckRPC(true, http.MethodPost, "/", "application/json", []byte(objKeys.String())); why != reasonParse {
		t.Fatalf(">maxJSONRPCObjectKeys JSON-RPC: got %q, want %q", why, reasonParse)
	}

	// 6. Invalid UTF-8 JSON-RPC body fails closed immediately.
	badUTF8 := append([]byte(`{"jsonrpc":"2.0","id":1,"method":"`), append(bytes.Repeat([]byte{0xff}, 1024), []byte(`"}`)...)...)
	if why, _ := CheckRPC(true, http.MethodPost, "/", "application/json", badUTF8); why != reasonParse {
		t.Fatalf("invalid UTF-8 JSON-RPC: got %q, want %q", why, reasonParse)
	}

	// 7. 15 MiB abci_query path of '/' is rejected cleanly without memory amplification.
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

	// 8. 15 MiB tx_search query with repeated AND predicates is rejected cleanly without memory amplification.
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

	// 9. Oversized field-1 (>256 bytes, e.g. 300-byte AddressByLabel or 1 MiB padded address) returns ("", true) — valid labels aren't rejected and large buffers aren't retained.
	label300 := strings.Repeat("l", 300)
	if addr, ok := extractContractFromProtobuf(pbString(1, label300)); !ok || addr != "" {
		t.Fatalf("300-byte AddressByLabel field-1: got (%q, %v), want ('', true)", addr, ok)
	}
	paddedAddr := strings.Repeat(" ", 1<<20) + testBech32Addr("secret", 202)
	if addr, ok := extractContractFromProtobuf(pbString(1, paddedAddr)); !ok || addr != "" {
		t.Fatalf("padded oversized contract field-1: got (%q, %v), want ('', true)", addr, ok)
	}
}
