package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// ---- policy: CometBFT URI requests ----------------------------------------

func rpcGET(t *testing.T, uri string) Reason {
	t.Helper()
	why, _ := CheckRPC(false, http.MethodGet, uri, "", nil)
	return why
}

func TestRPCURIAllowed(t *testing.T) {
	for _, uri := range []string{
		"/status",
		"/health",
		"/abci_info",
		"/block?height=5",
		"/block_results?height=5",
		"/commit?height=5",
		"/validators?height=5&per_page=100",
		"/tx?hash=0xABCDEF",
		`/abci_query?path="/store/acc/key"&data=0x01&prove=true`,
		`/abci_query?path="/store/ibc/key"&data=0x636c69656e7473&height=100&prove=true`,
		"/abci_query?path=%22%2Fstore%2Fbank%2Fkey%22&data=0x02",
		`/abci_query?path="/cosmos.params.v1beta1.Query/Subspaces"`,
		`/abci_query?path="/cosmos.bank.v1beta1.Query/Balance"&data=0x0a`,
		`/abci_query?path="/app/simulate"`,
		`/tx_search?query="tx.height=5"`,
		`/tx_search?query="tx.hash='ABCDEF'"`,
		`/tx_search?query="transfer.recipient='secret1xyz'"&per_page=30&page=1&order_by="desc"`,
		`/tx_search?query="message.sender='secret1abc'"`,
		`/tx_search?query="message.sender='secret1abc' AND message.action='/cosmos.bank.v1beta1.MsgSend'"`,
		`/tx_search?query="tx.height=5 AND message.memo='exists'"`,
		`/tx_search?query="tx.height=5 AND wasm.note='a < b'"`,
		`/block_search?query="block.height=10"`,
		"/tx_search?query=0x" + hex.EncodeToString([]byte("tx.height=5")),
		"/broadcast_tx_sync?tx=0x0102",
	} {
		if why := rpcGET(t, uri); why != allow {
			t.Errorf("%s: refused (%s), want allowed", uri, why)
		}
	}
}

func TestRPCURIBlocked(t *testing.T) {
	cases := map[string]Reason{
		`/abci_query?path="/store/acc/subspace"&data=0x01`:                        reasonSubspace,
		`/abci_query?path="/store/bank/subspace"`:                                 reasonSubspace,
		`/abci_query?path="/STORE/Compute/SUBSPACE"`:                              reasonSubspace,
		`/abci_query?path=/store/acc/subspace`:                                    reasonSubspace,
		"/abci_query?path=%22%2Fstore%2Facc%2Fsubspace%22":                        reasonSubspace,
		"/abci_query?path=%252Fstore%252Facc%252Fsubspace":                        reasonSubspace,
		"/abci_query?path=0x" + hex.EncodeToString([]byte("/store/acc/subspace")): reasonSubspace,
		"/abci_query?PATH=%22/store/acc/subspace%22":                              reasonSubspace,
		`/abci_query?path="/store/acc/key"&path="/store/acc/subspace"`:            reasonSubspace,
		`/abci_query?path="/store/acc/subspace"`:                                  reasonSubspace,
		"/ABCI_QUERY?path=/store/acc/subspace":                                    reasonSubspace,
		"/abci_query/?path=/store/acc/subspace":                                   reasonSubspace,
		"/abci%5Fquery?path=/store/acc/subspace":                                  reasonSubspace,
		"/tx_search":                                                              reasonUnbounded,
		"/tx_search?query=":                                                       reasonUnbounded,
		`/tx_search?query=""`:                                                     reasonUnbounded,
		`/tx_search?query="   "`:                                                  reasonUnbounded,
		"/tx_search?query=0x":                                                     reasonUnbounded,
		`/tx_search?query="tx.height>0"`:                                          reasonUnbounded,
		`/tx_search?query="tx.height >= 1"`:                                       reasonUnbounded,
		`/tx_search?query="tx.height<100"`:                                        reasonUnbounded,
		`/tx_search?query="tx.height <= 100"`:                                     reasonUnbounded,
		"/tx_search?query=tx.height%20%3E%200":                                    reasonUnbounded,
		"/tx_search?query=%22tx.height%20%3E%201%22":                              reasonUnbounded,
		"/tx_search?query=tx.height%2520%253E%25200":                              reasonUnbounded,
		`/tx_search?query="tx.height EXISTS"`:                                     reasonUnbounded,
		`/tx_search?query="message.action EXISTS"`:                                reasonUnbounded,
		`/tx_search?query="message.sender exists"`:                                reasonUnbounded,
		`/tx_search?query="message.sender CONTAINS 'secret1'"`:                    reasonUnbounded,
		`/tx_search?query="transfer.amount > 5"`:                                  reasonUnbounded,
		`/tx_search?query="message.sender='x' AND tx.height>5"`:                   reasonUnbounded,
		"/tx_search?query=0x" + hex.EncodeToString([]byte("tx.height>5")):         reasonUnbounded,
		`/tx_search?QUERY="tx.height>5"`:                                          reasonUnbounded,
		`/block_search`:                                                           reasonUnbounded,
		`/block_search?query="block.height>1"`:                                    reasonUnbounded,
		`/block_search?query="block.height >= 1"`:                                 reasonUnbounded,
		`/block_search?query="block.height<1"`:                                    reasonUnbounded,
		`/block_search?query="block.height <= 1"`:                                 reasonUnbounded,
		`/block_search?query="block.height EXISTS"`:                               reasonUnbounded,
		"/dump_consensus_state":                                                   reasonMethod,
		"/consensus_state":                                                        reasonMethod,
		"/net_info":                                                               reasonMethod,
		"/unconfirmed_txs?limit=100":                                              reasonMethod,
		"/num_unconfirmed_txs":                                                    reasonMethod,
		"/genesis":                                                                reasonMethod,
		"/genesis_chunked?chunk=0":                                                reasonMethod,
		"/dial_seeds?seeds=[]":                                                    reasonMethod,
		"/dial_peers?peers=[]":                                                    reasonMethod,
		"/dial_anything":                                                          reasonMethod,
		"/unsafe_flush_mempool":                                                   reasonMethod,
		"/unsafe_anything":                                                        reasonMethod,
		"/Genesis":                                                                reasonMethod,
		"/net%5Finfo":                                                             reasonMethod,
		"/websocket":                                                              reasonWebSocket,
		"/WebSocket":                                                              reasonWebSocket,
	}
	for uri, want := range cases {
		if got := rpcGET(t, uri); got != want {
			t.Errorf("%s: got %q, want %q", uri, got, want)
		}
	}
}

func TestRPCURIFormBody(t *testing.T) {
	ct := "application/x-www-form-urlencoded"
	why, _ := CheckRPC(true, http.MethodPost, "/abci_query", ct, []byte("path=%2Fstore%2Facc%2Fsubspace"))
	if why != reasonSubspace {
		t.Fatalf("form body subspace: %q", why)
	}
	why, _ = CheckRPC(true, http.MethodPost, "/tx_search", ct, []byte("query=tx.height%3E5"))
	if why != reasonUnbounded {
		t.Fatalf("form body tx.height>: %q", why)
	}
	why, _ = CheckRPC(true, http.MethodPost, "/abci_query", ct, []byte("path=%2Fstore%2Facc%2Fkey"))
	if why != allow {
		t.Fatalf("form body key: %q", why)
	}
	why, _ = CheckRPC(false, http.MethodPost, "/abci_query", ct, nil)
	if why != reasonNeedsBody {
		t.Fatalf("POST without body check: %q", why)
	}
}

func TestRPCJSONRPCBypassOnNonRoot(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"dump_consensus_state"}`)
	why, _ := CheckRPC(true, http.MethodPost, "/foo", "application/json", body)
	if why != reasonMethod {
		t.Fatalf("POST /foo dump_consensus_state: got %q, want %q", why, reasonMethod)
	}
	why, _ = CheckRPC(true, http.MethodPost, "/rpc", "application/json", body)
	if why != reasonMethod {
		t.Fatalf("POST /rpc dump_consensus_state: got %q, want %q", why, reasonMethod)
	}
}

func TestRPCURIEncodedSubspace(t *testing.T) {
	uri := `/abci_query?path=%20%22/store/acc/` + "s" + `ubspace%22`
	if why := rpcGET(t, uri); why != reasonSubspace {
		t.Fatalf("encoded subspace GET: got %q, want %q", why, reasonSubspace)
	}
}

func TestRPCURIEncodedTxSearchRange(t *testing.T) {
	uri := `/tx_search?query=%20%22tx.height` + ">" + `0%22`
	if why := rpcGET(t, uri); why != reasonUnbounded {
		t.Fatalf("encoded tx_search range GET: got %q, want %q", why, reasonUnbounded)
	}
}

func TestCheckRoot(t *testing.T) {
	if why, _ := CheckRPC(false, http.MethodGet, "/", "", nil); why != reasonNeedsBody {
		t.Fatalf("root without body: %q", why)
	}
	if why, _ := CheckRPC(true, http.MethodGet, "/", "", nil); why != allow {
		t.Fatalf("root listing: %q", why)
	}
	why, _ := CheckRPC(true, http.MethodGet, "/", "application/json", []byte(`{"method":"genesis","id":1}`))
	if why != reasonMethod {
		t.Fatalf("GET / with body: %q", why)
	}
	for _, bad := range []string{"", "//abci_query?path=/store/acc/subspace", "http://x/abci_query"} {
		if why, _ := CheckRPC(true, http.MethodGet, bad, "", nil); why == allow {
			t.Errorf("uri %q allowed", bad)
		}
	}
}

// ---- policy: JSON-RPC -----------------------------------------------------

func TestJSONRPCAllowed(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"status","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"status"}`,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","data":"01","prove":true}}`,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":["/store/ibc/key","0a","100",true]}`,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/cosmos.params.v1beta1.Query/Subspaces","data":""}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","prove":false,"page":"1","per_page":"30"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["transfer.recipient='secret1xyz'",false,"1","30","desc"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"message.sender='secret1abc' AND message.action='send'"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height=10"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"broadcast_tx_sync","params":{"tx":"AQI="}}`,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"query":"tm.event='NewBlock'"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":["tm.event='Tx' AND message.action='/cosmos.bank.v1beta1.MsgSend'"]}`,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"abci_query","params":["/store/acc/key","01"]}]`,
		`[]`,
		``,
		`   `,
	} {
		if v := CheckJSONRPC([]byte(body)); v.Reason != allow {
			t.Errorf("%s: refused (%s)", body, v.Reason)
		}
	}
}

func TestJSONRPCBlocked(t *testing.T) {
	cases := map[string]Reason{
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":["tm.event='Tx' AND message.sender EXISTS"]}`:                           reasonSubscribe,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"query":"tm.event='Tx' AND transfer.recipient CONTAINS 'secret1'"}}`:   reasonSubscribe,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"query":"tm.event='Tx' AND tx.height > 10"}}`:                          reasonSubscribe,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"query":""}}`:                                                          reasonSubscribe,
		`{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{}}`:                                                                    reasonSubscribe,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/subspace","data":"01"}}`:                           reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":["/store/acc/subspace","01","0",false]}`:                               reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":["/Store/Bank/SubSpace"]}`:                                             reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/subspace"}}`:                                       reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","Path":"/store/acc/subspace"}}`:               reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"Path":"/store/acc/key","path":"/store/acc/subspace"}}`:               reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/key","path":"/store/acc/subspace"}}`:               reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"METHOD":"abci_query","params":{"path":"/store/acc/subspace"}}`:                                       reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"status","method":"abci_query","params":{"path":"/store/acc/subspace"}}`:                     reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"abci_query","params":{"path":"/store/acc/%73ubspace"}}`:                                     reasonSubspace,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{}}`:                                                                    reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search"}`:                                                                                reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":null}`:                                                                  reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":[]}`:                                                                    reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":""}}`:                                                          reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":null}}`:                                                        reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"Query":"tx.height=5"}}`:                                               reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height>0"}}`:                                               reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height >= 1",false,"1","100"]}`:                                    reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height < 10"]}`:                                                    reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height<=10"]}`:                                                     reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":["tx.height EXISTS"]}`:                                                  reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"message.action EXISTS"}}`:                                     reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height%20%3E%200"}}`:                                       reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":"tx.height=5","QUERY":"tx.height>5"}}`:                         reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{"query":"block.height > 1"}}`:                                       reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":["block.height<=5"]}`:                                                reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"block_search","params":{}}`:                                                                 reasonUnbounded,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":{"query":5}}`:                                                           reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"tx_search","params":"tx.height=5"}`:                                                         reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"dump_consensus_state"}`:                                                                     reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"consensus_state"}`:                                                                          reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"net_info"}`:                                                                                 reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"unconfirmed_txs","params":{"limit":"100"}}`:                                                 reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"num_unconfirmed_txs"}`:                                                                      reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"genesis"}`:                                                                                  reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"genesis_chunked","params":{"chunk":"0"}}`:                                                   reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"dial_seeds","params":{"seeds":[]}}`:                                                         reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"dial_peers","params":{"peers":[]}}`:                                                         reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"unsafe_flush_mempool"}`:                                                                     reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":" Genesis "}`:                                                                                reasonMethod,
		`{"jsonrpc":"2.0","method":"genesis"}`:                                                                                         reasonMethod,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"abci_query","params":["/store/acc/subspace"]}]`: reasonSubspace,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"tx_search","params":{"query":"tx.height>1"}}]`:  reasonUnbounded,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},{"jsonrpc":"2.0","id":2,"method":"net_info"}]`:                                    reasonMethod,
		`[{"jsonrpc":"2.0","id":1,"method":"status"},[{"jsonrpc":"2.0","id":2,"method":"genesis"}]]`:                                   reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":"status"} {"jsonrpc":"2.0","id":2,"method":"genesis"}`:                                       reasonMethod,
		`{"jsonrpc":"2.0","id":1,"method":"status"} trailing`:                                                                          reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":`:                                                                                            reasonParse,
		`{"jsonrpc":"2.0","id":1,"method":5}`:                                                                                          reasonParse,
		`"genesis"`:                                                                                                                    reasonParse,
	}
	for body, want := range cases {
		if got := CheckJSONRPC([]byte(body)).Reason; got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
}

func TestJSONRPCErrorKeepsIDs(t *testing.T) {
	v := CheckJSONRPC([]byte(`[{"jsonrpc":"2.0","id":7,"method":"status"},{"jsonrpc":"2.0","id":"x","method":"genesis"}]`))
	var arr []map[string]any
	if err := json.Unmarshal(JSONRPCError(v), &arr); err != nil || len(arr) != 2 {
		t.Fatalf("batch error: %v %s", err, JSONRPCError(v))
	}
	if arr[0]["id"] != float64(7) || arr[1]["id"] != "x" {
		t.Fatalf("ids: %v", arr)
	}
	v = CheckJSONRPC([]byte(`{"jsonrpc":"2.0","id":42,"method":"net_info"}`))
	var one map[string]any
	if err := json.Unmarshal(JSONRPCError(v), &one); err != nil || one["id"] != float64(42) {
		t.Fatalf("single error: %v %s", err, JSONRPCError(v))
	}
	if e := one["error"].(map[string]any); e["code"] != float64(-32600) || e["data"] != string(reasonMethod) {
		t.Fatalf("error object: %v", e)
	}
}

// ---- policy: LCD ----------------------------------------------------------

func lcdGET(uri string) Reason {
	return CheckLCD(false, http.MethodGet, uri, "", nil)
}

func TestLCDAllowed(t *testing.T) {
	for _, uri := range []string{
		"/cosmos/base/tendermint/v1beta1/node_info",
		"/cosmos/base/tendermint/v1beta1/blocks/latest",
		"/cosmos/base/tendermint/v1beta1/abci_query?path=/store/acc/key&data=AQ==",
		"/cosmos/base/tendermint/v1beta1/abci_query?path=/cosmos.params.v1beta1.Query/Subspaces",
		"/cosmos/bank/v1beta1/balances/secret1abc",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=1000",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.count_total=true&pagination.offset=10000",
		"/cosmos/auth/v1beta1/accounts?pagination.limit=50&pagination.count_total=false&pagination.offset=100",
		"/cosmos/bank/v1beta1/spendable_balances/secret1abc?pagination.limit=1000",
		"/cosmos/staking/v1beta1/validators?status=BOND_STATUS_BONDED&pagination.limit=1000",
		"/cosmos/staking/v1beta1/delegations/secret1abc?pagination.limit=1000",
		"/cosmos/staking/v1beta1/delegators/secret1abc/unbonding_delegations?pagination.limit=1000",
		"/cosmos/staking/v1beta1/delegators/secret1abc/redelegations?pagination.limit=1000",
		"/cosmos/staking/v1beta1/validators/secretvaloper1x/delegations?pagination.limit=500",
		"/cosmos/staking/v1beta1/params",
		"/cosmos/distribution/v1beta1/delegators/secret1abc/rewards",
		"/cosmos/gov/v1beta1/proposals?pagination.limit=3000&pagination.reverse=true",
		"/cosmos/gov/v1/proposals?pagination.limit=3000",
		"/cosmos/gov/v1/proposals/12/votes?pagination.limit=500",
		"/compute/v1beta1/query/secret1contract/abcd",
		"/compute/v1beta1/code_hash/by_contract_address/secret1c",
		"/cosmos/auth/v1beta1/accounts/secret1abc",
		"/ibc/core/channel/v1/channels?pagination.limit=1000",
		"/cosmos/tx/v1beta1/txs?events=message.sender%3D%27secret1abc%27",
		"/cosmos/tx/v1beta1/txs?events=message.sender%3D%27secret1abc%27&pagination.limit=100",
		"/cosmos/tx/v1beta1/txs?events=transfer.recipient%3D%27secret1abc%27&events=message.module%3D%27bank%27",
		"/cosmos/tx/v1beta1/txs?query=message.sender%3D%27secret1abc%27&limit=50&page=2",
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5",
		"/cosmos/tx/v1beta1/txs?query=&events=tx.height%3D5",
		"/cosmos/tx/v1beta1/txs/ABCDEF",
		"/cosmos/tx/v1beta1/txs/block/5?pagination.limit=100",
		"/cosmos/bank/v1beta1/denoms_metadata?pagination.limit=500",
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=",
	} {
		if why := lcdGET(uri); why != allow {
			t.Errorf("%s: refused (%s)", uri, why)
		}
	}
	if why := CheckLCD(false, http.MethodPost, "/cosmos/tx/v1beta1/txs", "application/json", nil); why != allow {
		t.Errorf("broadcast refused: %s", why)
	}
	if why := CheckLCD(false, http.MethodPost, "/cosmos/tx/v1beta1/simulate", "application/json", nil); why != allow {
		t.Errorf("simulate refused: %s", why)
	}
}

func TestLCDBlocked(t *testing.T) {
	cases := map[string]Reason{
		"/cosmos/base/tendermint/v1beta1/abci_query?path=/store/acc/subspace":        reasonSubspace,
		"/cosmos/base/tendermint/v1beta1/abci_query?path=%2Fstore%2FBANK%2Fsubspace": reasonSubspace,
		"/cosmos/base/tendermint/v1beta1/abci_query?Path=/store/acc/subspace":        reasonSubspace,
		"/cosmos/base/tendermint/v1beta1/abci_query/?path=/store/acc/subspace":       reasonSubspace,
		"/COSMOS/base/tendermint/v1beta1/abci_query?path=/store/acc/subspace":        reasonSubspace,
		"/cosmos/tx/v1beta1/txs":                                                                 reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?query=":                                                          reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?events=":                                                         reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?pagination.limit=10":                                             reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?query=tx.height%3E0":                                             reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?query=tx.height%20%3E%3D%201":                                    reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?events=tx.height%3C100":                                          reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?events=tx.height%3C%3D100":                                       reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?query=message.encrypted_seed%20EXISTS":                           reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?query=tx.height%20EXISTS":                                        reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?events=message.sender%3D%27x%27&events=tx.height%3E1":            reasonUnbounded,
		"/cosmos/tx/v1beta1/txs?events=message.sender%3D%27x%27&pagination.limit=101":            reasonPageLimit,
		"/cosmos/tx/v1beta1/txs?query=message.sender%3D%27x%27&limit=101":                        reasonPageLimit,
		"/cosmos/tx/v1beta1/txs?query=message.sender%3D%27x%27&limit=99999999999999999999":       reasonPageLimit,
		"/cosmos/tx/v1beta1/txs?query=message.sender%3D%27x%27&pagination.limit=0101":            reasonPageLimit,
		"/cosmos/bank/v1beta1/denoms_metadata?pagination.limit=501":                              reasonPageLimit,
		"/cosmos/staking/v1beta1/validators/secretvaloper1x/delegations?pagination.limit=100000": reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?pagination.limit=10000":                                   reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?PAGINATION.LIMIT=10000":                                   reasonPageLimit,
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.limit=10001":                        reasonPageLimit,
		"/cosmos/bank/v1beta1/balances/secret1abc?pagination.offset=10001":                       reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?pagination.offset=10001":                                  reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?pagination.count_total=true":                              reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?pagination.countTotal=true":                               reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?pagination.countTotal=1":                                  reasonPageLimit,
		"/cosmos/auth/v1beta1/accounts?PAGINATION.COUNT_TOTAL=1":                                 reasonPageLimit,
		"/cosmos/tx/v1beta1/txs?query=tx.height%3D5&pagination.count_total=true":                 reasonPageLimit,
		"/cosmos.base.tendermint.v1beta1.Service/ABCIQuery":                                      reasonNeedsBody,
		"/cosmos.tx.v1beta1.Service/GetTxsEvent":                                                 reasonNeedsBody,
	}
	for uri, want := range cases {
		if got := lcdGET(uri); got != want {
			t.Errorf("%s: got %q, want %q", uri, got, want)
		}
	}
}

// ---- policy: gRPC-Web -----------------------------------------------------

func pbString(num int, s string) []byte {
	b := binary.AppendUvarint(nil, uint64(num<<3|2))
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func pbVarint(num int, v uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(num<<3))
	return binary.AppendUvarint(b, v)
}

func grpcWebFrame(msg []byte) []byte {
	out := []byte{0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(msg)))
	return append(out, msg...)
}

func TestGRPCWeb(t *testing.T) {
	abci := "/cosmos.base.tendermint.v1beta1.Service/ABCIQuery"
	txs := "/cosmos.tx.v1beta1.Service/GetTxsEvent"
	bin := "application/grpc-web+proto"
	page := func(limit uint64) []byte { return pbString(2, string(pbVarint(3, limit))) }
	cases := []struct {
		name, path, ct string
		body           []byte
		want           Reason
	}{
		{"abci key", abci, bin, grpcWebFrame(append(pbString(1, "\x01"), pbString(2, "/store/acc/key")...)), allow},
		{"abci subspace", abci, bin, grpcWebFrame(pbString(2, "/store/acc/subspace")), reasonSubspace},
		{"abci subspace twice", abci, bin, grpcWebFrame(append(pbString(2, "/store/acc/key"), pbString(2, "/store/acc/subspace")...)), reasonSubspace},
		{"abci text", abci, "application/grpc-web-text", []byte(base64.StdEncoding.EncodeToString(grpcWebFrame(pbString(2, "/store/acc/subspace")))), reasonSubspace},
		{"abci text key", abci, "application/grpc-web-text+proto", []byte(base64.StdEncoding.EncodeToString(grpcWebFrame(pbString(2, "/store/acc/key")))), allow},
		{"abci compressed", abci, bin, append([]byte{1, 0, 0, 0, 1}, 0), reasonCompressed},
		{"abci truncated", abci, bin, []byte{0, 0, 0, 0, 9, 1}, reasonParse},
		{"abci bad proto", abci, bin, grpcWebFrame([]byte{0x12, 0x50}), reasonParse},
		{"abci bad content type", abci, "application/json", []byte("{}"), reasonParse},
		{"txs exact", txs, bin, grpcWebFrame(pbString(6, "message.sender='secret1x'")), allow},
		{"txs events", txs, bin, grpcWebFrame(append(pbString(1, "message.sender='secret1x'"), pbVarint(5, 50)...)), allow},
		{"txs empty", txs, bin, grpcWebFrame(nil), reasonUnbounded},
		{"txs empty body", txs, bin, nil, reasonUnbounded},
		{"txs height range", txs, bin, grpcWebFrame(pbString(6, "tx.height>1")), reasonUnbounded},
		{"txs exists", txs, bin, grpcWebFrame(pbString(1, "message.action EXISTS")), reasonUnbounded},
		{"txs limit", txs, bin, grpcWebFrame(append(pbString(6, "tx.height=5"), pbVarint(5, 101)...)), reasonPageLimit},
		{"txs page limit", txs, bin, grpcWebFrame(append(pbString(6, "tx.height=5"), page(500)...)), reasonPageLimit},
		{"txs page ok", txs, bin, grpcWebFrame(append(pbString(6, "tx.height=5"), page(100)...)), allow},
		{"txs page offset too large", txs, bin, grpcWebFrame(append(pbString(6, "tx.height=5"), pbString(2, string(pbVarint(2, 10001)))...)), reasonPageLimit},
		{"txs page count_total", txs, bin, grpcWebFrame(append(pbString(6, "tx.height=5"), pbString(2, string(pbVarint(4, 1)))...)), reasonPageLimit},
		{"txs percent encoded path", "/cosmos.tx.v1beta1.Service/%47etTxsEvent", bin, grpcWebFrame(pbString(6, "tx.height>1")), reasonUnbounded},
		{"abci double encoded path", "/cosmos.base.tendermint.v1beta1.Service/%2541BCIQuery", bin, grpcWebFrame(pbString(2, "/store/acc/subspace")), reasonSubspace},
		{"other method framed", "/cosmos.bank.v1beta1.Query/Balance", bin, grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, "uscrt")...)), allow},
		{"other method malformed frame", "/cosmos.bank.v1beta1.Query/Balance", bin, []byte("anything"), reasonParse},
		{"other method compressed", "/cosmos.bank.v1beta1.Query/Balance", bin, append([]byte{grpcWebFlagCompr, 0, 0, 0, 1}, 0), reasonCompressed},
		{"accounts page ok", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(pbVarint(3, 500)))), allow},
		{"accounts page limit too large", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(pbVarint(3, 501)))), reasonPageLimit},
		{"accounts page offset too large", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(pbVarint(2, 10001)))), reasonPageLimit},
		{"accounts page count_total", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(pbVarint(4, 1)))), reasonPageLimit},
		{"accounts page count_total false with zero limit", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(pbVarint(4, 0)))), reasonPageLimit},
		{"accounts page count_total false with positive limit", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 50), pbVarint(4, 0)...)))), allow},
		{"accounts page unknown field plus high limit", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 999), pbVarint(99, 1)...)))), reasonPageLimit},
		{"all balances bounded limit and count_total", "/cosmos.bank.v1beta1.Query/AllBalances", bin, grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, string(append(pbVarint(3, 1000), pbVarint(4, 1)...)))...)), allow},
		{"all balances limit over bounded max", "/cosmos.bank.v1beta1.Query/AllBalances", bin, grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, string(pbVarint(3, 10001)))...)), reasonPageLimit},
		{"all balances offset too large", "/cosmos.bank.v1beta1.Query/AllBalances", bin, grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, string(pbVarint(2, 10001)))...)), reasonPageLimit},
		{"broadcasttx binary payload ok", "/cosmos.tx.v1beta1.Service/BroadcastTx", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 99999), pbVarint(4, 1)...)))), allow},
		{"broadcasttx compressed blocked", "/cosmos.tx.v1beta1.Service/BroadcastTx", bin, append([]byte{grpcWebFlagCompr, 0, 0, 0, 1}, 0), reasonCompressed},
		{"querysecretcontract binary payload ok", "/secret.compute.v1beta1.Query/QuerySecretContract", bin, grpcWebFrame(append(pbString(1, "secret1abc"), pbString(2, string(pbVarint(4, 1)))...)), allow},
		{"ibc unreceived packets packed sequences ok", "/ibc.core.channel.v1.Query/UnreceivedPackets", bin, grpcWebFrame(append(append(pbString(1, "transfer"), pbString(2, "channel-0")...), pbString(3, string(pbVarint(4, 1)))...)), allow},
		{"ibc unreceived acks packed sequences ok", "/ibc.core.channel.v1.Query/UnreceivedAcks", bin, grpcWebFrame(append(append(pbString(1, "transfer"), pbString(2, "channel-0")...), pbString(3, string(pbVarint(3, 99999)))...)), allow},
		{"ibc packet acknowledgements packed sequences ok", "/ibc.core.channel.v1.Query/PacketAcknowledgements", bin, grpcWebFrame(append(append(pbString(1, "transfer"), pbString(2, "channel-0")...), pbString(4, string(pbVarint(3, 99999)))...)), allow},
		{"ibc packet acknowledgements field 3 limit ok", "/ibc.core.channel.v1.Query/PacketAcknowledgements", bin, grpcWebFrame(append(append(pbString(1, "transfer"), pbString(2, "channel-0")...), pbString(3, string(pbVarint(3, 100)))...)), allow},
		{"ibc packet acknowledgements field 3 limit too large", "/ibc.core.channel.v1.Query/PacketAcknowledgements", bin, grpcWebFrame(append(append(pbString(1, "transfer"), pbString(2, "channel-0")...), pbString(3, string(pbVarint(3, 999999)))...)), reasonPageLimit},
		{"accounts page with appended balanced group", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 999), 0x9b, 0x06, 0x9c, 0x06)))), reasonPageLimit},
		{"accounts page low limit with appended balanced group", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 10), 0x9b, 0x06, 0x9c, 0x06)))), reasonParse},
		{"accounts page with field-0 inside trailing group", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 999), 0x9b, 0x06, 0x00, 0x00, 0x9c, 0x06)))), reasonPageLimit},
		{"accounts page low limit with field-0 inside trailing group", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 10), 0x9b, 0x06, 0x00, 0x00, 0x9c, 0x06)))), reasonParse},
		{"accounts page with field-0 end-group tag", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(pbVarint(3, 999), 0x9b, 0x06, 0x04)))), reasonPageLimit},
		{"accounts page with truncated field (1<<32)+3", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(binary.AppendUvarint(nil, (((uint64(1)<<32)+3)<<3)|0), binary.AppendUvarint(nil, 999)...)))), reasonPageLimit},
		{"accounts page low limit with truncated field (1<<32)+3", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string(append(binary.AppendUvarint(nil, (((uint64(1)<<32)+3)<<3)|0), binary.AppendUvarint(nil, 10)...)))), reasonParse},
		{"accounts page with overlong 10-byte varint", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string([]byte{0x18, 0xe8, 0x87, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02}))), reasonPageLimit},
		{"accounts page low limit with overlong 10-byte varint", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(pbString(1, string([]byte{0x18, 0x8a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02}))), reasonParse},
		{"top-level field number > (1<<29)-1 rejected", "/cosmos.auth.v1beta1.Query/Accounts", bin, grpcWebFrame(append(binary.AppendUvarint(nil, (((uint64(1)<<32)+1)<<3)|2), 0x00)), reasonParse},
		{"unexpected non-grpc-web post", "/cosmos/auth/v1beta1/accounts", "application/json", []byte("{}"), reasonMethod},
	}
	for _, c := range cases {
		why := CheckLCD(true, http.MethodPost, c.path, c.ct, c.body)
		if why != c.want {
			t.Errorf("%s: got %q, want %q", c.name, why, c.want)
		}
	}
}

// ---- config ---------------------------------------------------------------

func TestParseConfig(t *testing.T) {
	good := `{
		"rpc_backends":[{"name":"a","url":"http://127.0.0.1:26657","health_url":"http://127.0.0.1:26657/health"}],
		"lcd_backends":[{"name":"b","url":"http://127.0.0.1:1317","health_url":"http://127.0.0.1:1317/health"}]
	}`
	s, err := ParseConfig([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.rpcBackends) != 1 || len(s.lcdBackends) != 1 {
		t.Fatalf("backends: rpc=%d lcd=%d", len(s.rpcBackends), len(s.lcdBackends))
	}
	if s.wsPerIP != defaultWSPerIP || s.wsMax != defaultWSMax {
		t.Fatalf("ws defaults: %d/%d", s.wsPerIP, s.wsMax)
	}
	if s.perNodeMax != defaultPerNodeMax || s.queueMax != defaultQueueMax {
		t.Fatalf("compute defaults: %d/%d", s.perNodeMax, s.queueMax)
	}
	if len(s.trustedNets) != 2 {
		t.Fatalf("default trusted proxies: %d", len(s.trustedNets))
	}

	for _, bad := range []string{
		`{"rpc_backends":[{"name":"a","url":"ftp://127.0.0.1:1","health_url":"http://127.0.0.1:2/h"}]}`,
		`{"rpc_backends":[{"name":"","url":"http://127.0.0.1:1","health_url":"http://127.0.0.1:2/h"}]}`,
		`{"rpc_backends":[{"name":"a","url":"http://127.0.0.1:1","health_url":""}]}`,
		`{"ws_per_ip":300,"rpc_backends":[]}`,
		`{"ws_per_ip":8,"ws_max":4,"rpc_backends":[]}`,
		`{"compute":{"per_node_max":7},"rpc_backends":[]}`,
		`{"compute":{"per_node_max":-1},"rpc_backends":[]}`,
		`{"unknown_field":1}`,
		good + `{}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestLoopbackListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:9197", "[::1]:9197", "127.0.0.2:1"} {
		if err := CheckLoopbackListen(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:9197", "192.0.2.1:9197", ":9197", "localhost:9197"} {
		if err := CheckLoopbackListen(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestIsComputePath(t *testing.T) {
	for _, p := range []string{
		"/compute/v1beta1/query/x",
		"/compute/v1beta1/code_hash/by_contract_address/x",
		"/secret/compute/v1beta1/query/x",
		"/secret.compute.v1beta1.Query/QuerySecretContract",
		"/COMPUTE/v1beta1/query/x",
		"/Secret/Compute/v1beta1/query/x",
	} {
		if !isComputePath(p) {
			t.Errorf("%s: want true", p)
		}
	}
	for _, p := range []string{
		"/cosmos/bank/v1beta1/balances/x",
		"/computex",
		"/compute/../cosmos/bank",
		"/compute/%2e%2e/cosmos/bank",
	} {
		if isComputePath(p) {
			t.Errorf("%s: want false", p)
		}
	}
}

func TestFrameRFCExamples(t *testing.T) {
	if got := wsAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("accept: %s", got)
	}
}

var _ = url.Values{}
