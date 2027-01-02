package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestV20Large16MiBGatedResponsesAndBodies(t *testing.T) {
	payload12M := bytes.Repeat([]byte("a"), 12<<20)
	payload16M := bytes.Repeat([]byte("b"), maxABCIResponseBytes)
	payloadOver16M := bytes.Repeat([]byte("c"), maxABCIResponseBytes+1)

	rpcUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"result":{"sync_info":{"catching_up":false,"latest_block_height":"100"}}}`))
		case r.Method == http.MethodPost:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"received":` + jsonInt(len(body)) + `}}`))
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
			_, _ = w.Write([]byte(`{"received":` + jsonInt(len(body)) + `}`))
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

	// 1. Gated RPC block_results: 12 MiB and exact 16 MiB succeed; 16 MiB + 1 returns 502.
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
	} {
		code, _, body := httpGetIP(t, tc.url, "198.51.100.42")
		if code != tc.want {
			t.Fatalf("%s: got status %d, want %d", tc.name, code, tc.want)
		}
		if tc.want == http.StatusOK && len(body) != tc.wantLen {
			t.Fatalf("%s: got len %d, want %d", tc.name, len(body), tc.wantLen)
		}
	}

	// 2. Request body limits: >4 MiB up to exact 16 MiB succeed; 16 MiB + 1 returns 413.
	makeJSONRPCBody := func(totalLen int) []byte {
		prefix := `{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_sync","params":{"tx":"`
		suffix := `"}}`
		padLen := totalLen - len(prefix) - len(suffix)
		if padLen < 0 {
			t.Fatalf("invalid totalLen %d", totalLen)
		}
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
		if padLen < 0 {
			t.Fatalf("invalid totalLen %d", totalLen)
		}
		buf := make([]byte, 0, totalLen)
		buf = append(buf, prefix...)
		buf = append(buf, bytes.Repeat([]byte("B"), padLen)...)
		buf = append(buf, suffix...)
		return buf
	}

	postBody := func(url string, payload []byte) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "198.51.100.43")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	for _, tc := range []struct {
		name    string
		url     string
		payload []byte
		want    int
	}{
		{"rpc post 10 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(10 << 20), http.StatusOK},
		{"rpc post exact 16 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(maxBodyBytes), http.StatusOK},
		{"rpc post >16 MiB", "http://" + rpcAddr + "/", makeJSONRPCBody(maxBodyBytes + 1), http.StatusRequestEntityTooLarge},
		{"lcd post 10 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(10 << 20), http.StatusOK},
		{"lcd post exact 16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(maxBodyBytes), http.StatusOK},
		{"lcd post >16 MiB", "http://" + lcdAddr + "/cosmos/tx/v1beta1/txs", makeLCDTxBody(maxBodyBytes + 1), http.StatusRequestEntityTooLarge},
	} {
		code, respBody := postBody(tc.url, tc.payload)
		if code != tc.want {
			t.Fatalf("%s: got status %d (%s), want %d", tc.name, code, string(respBody), tc.want)
		}
	}

	// Verify both body and reply budgets returned to zero after all 16 MiB transfers.
	if used, _ := g.bodyBudget.stats(); used != 0 {
		t.Fatalf("bodyBudget leaked: used=%d, want 0", used)
	}
	if used, _ := g.replyBudget.stats(); used != 0 {
		t.Fatalf("replyBudget leaked: used=%d, want 0", used)
	}
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
