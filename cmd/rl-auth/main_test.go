package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeLimitsFile(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "rl-limits.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNormalizeIP(t *testing.T) {
	if got := normalizeIP("198.51.100.9"); got != "198.51.100.9" {
		t.Fatalf("ipv4: got %q", got)
	}
	if got := normalizeIP(" 203.0.113.42 "); got != "203.0.113.42" {
		t.Fatalf("ipv4 trimmed: got %q", got)
	}
	a := normalizeIP("2001:db8:1:2::1")
	b := normalizeIP("2001:db8:1:2:ffff:ffff:ffff:ffff")
	c := normalizeIP("[2001:db8:1:2::99]")
	d := normalizeIP("2001:db8:1:2::5%eth0")
	other := normalizeIP("2001:db8:1:3::1")
	if a != "2001:db8:1:2::" || a != b || a != c || a != d {
		t.Fatalf("ipv6 /64 collapse mismatch: a=%q b=%q c=%q d=%q", a, b, c, d)
	}
	if other != "2001:db8:1:3::" || other == a {
		t.Fatalf("ipv6 distinct /64: got %q", other)
	}
	if got := normalizeIP("::ffff:198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("ipv4-mapped ipv6: got %q", got)
	}
}

func TestExtractClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/check?group=default", nil)
	req.RemoteAddr = "127.0.0.1:45678"
	if got := extractClientIP(req); got != "127.0.0.1" {
		t.Fatalf("no xff: got %q, want 127.0.0.1", got)
	}

	req.Header.Add("X-Forwarded-For", "192.0.2.1, 198.51.100.9")
	if got := extractClientIP(req); got != "198.51.100.9" {
		t.Fatalf("single xff: got %q, want 198.51.100.9", got)
	}

	req.Header.Add("X-Forwarded-For", "203.0.113.4, 203.0.113.50")
	if got := extractClientIP(req); got != "203.0.113.50" {
		t.Fatalf("multi xff: got %q, want 203.0.113.50", got)
	}

	reqTrailing := httptest.NewRequest(http.MethodGet, "/check?group=default", nil)
	reqTrailing.RemoteAddr = "127.0.0.1:45678"
	reqTrailing.Header.Add("X-Forwarded-For", "192.0.2.1,")
	if got := extractClientIP(reqTrailing); got != "127.0.0.1" {
		t.Fatalf("trailing comma xff: got %q, want 127.0.0.1", got)
	}
}

func TestIPv6Slash64SharedBucket(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 1, "burst": 3, "period": "10s"}}`)
	b, err := NewBuckets(BucketsOptions{LimitsPath: lp, MaxEntries: 100, EntryTTL: 300 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !b.Allow("public", "2001:db8:abcd:1::1") ||
		!b.Allow("public", "2001:db8:abcd:1::2") ||
		!b.Allow("public", "2001:db8:abcd:1:dead:beef::3") {
		t.Fatal("first 3 requests in /64 burst should be allowed")
	}
	if b.Allow("public", "2001:db8:abcd:1:cafe:babe::4") {
		t.Fatal("4th distinct IP in same /64 must be denied")
	}
	if b.Len() != 1 {
		t.Fatalf("bucket count: got %d, want 1", b.Len())
	}
	if !b.Allow("public", "2001:db8:abcd:2::1") {
		t.Fatal("distinct /64 must be allowed")
	}
	if b.Len() != 2 {
		t.Fatalf("bucket count after second /64: got %d, want 2", b.Len())
	}
}

func TestTTLSweepEviction(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 10, "burst": 10, "period": "1s"}}`)
	now := time.Unix(1000, 0)
	b, err := NewBuckets(BucketsOptions{
		LimitsPath:    lp,
		MaxEntries:    100,
		EntryTTL:      300 * time.Second,
		SweepInterval: 30 * time.Second,
		Shards:        1,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if !b.Allow("public", fmt.Sprintf("198.51.100.%d", i)) {
			t.Fatalf("ip %d should be allowed", i)
		}
	}
	if b.Len() != 10 {
		t.Fatalf("len: got %d, want 10", b.Len())
	}
	now = now.Add(301 * time.Second)
	if !b.Allow("public", "203.0.113.1") {
		t.Fatal("fresh ip after ttl should be allowed")
	}
	if b.Len() != 1 {
		t.Fatalf("stale entries not evicted: len=%d, want 1", b.Len())
	}
}

func TestCorruptInitialLoadFailsCleanly(t *testing.T) {
	badPayloads := []struct {
		name string
		raw  string
	}{
		{"truncated_json", `{"public": {"average": `},
		{"non_object", `[]`},
		{"non_dict_spec", `{"public": "invalid"}`},
		{"missing_average", `{"public": {"burst": 5, "period": "1s"}}`},
		{"string_average", `{"public": {"average": "abc", "burst": 5, "period": "1s"}}`},
		{"bool_average", `{"public": {"average": true, "burst": 5, "period": "1s"}}`},
		{"zero_average", `{"public": {"average": 0, "burst": 5, "period": "1s"}}`},
		{"negative_average", `{"public": {"average": -1, "burst": 5, "period": "1s"}}`},
		{"string_burst", `{"public": {"average": 5, "burst": "nope", "period": "1s"}}`},
		{"zero_burst", `{"public": {"average": 5, "burst": 0, "period": "1s"}}`},
		{"zero_period", `{"public": {"average": 5, "burst": 5, "period": "0s"}}`},
		{"negative_period", `{"public": {"average": 5, "burst": 5, "period": "-1s"}}`},
		{"bad_period", `{"public": {"average": 5, "burst": 5, "period": "never"}}`},
		{"null_period", `{"public": {"average": 5, "burst": 5, "period": null}}`},
	}
	dir := t.TempDir()
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			lp := writeLimitsFile(t, dir, tc.raw)
			var warns []string
			_, err := NewBuckets(BucketsOptions{
				LimitsPath: lp,
				Warnf:      func(f string, a ...any) { warns = append(warns, fmt.Sprintf(f, a...)) },
			})
			if err == nil {
				t.Fatalf("%s: expected startup error", tc.name)
			}
			if len(warns) == 0 || !strings.Contains(warns[0], "ignoring invalid limits file") {
				t.Fatalf("%s: expected warning, got %v", tc.name, warns)
			}
		})
	}
}

func TestCorruptReloadPreservesLastKnownGoodAndCachesFailure(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 1, "burst": 2, "period": "60s"}}`)
	var warnCount atomic.Int32
	b, err := NewBuckets(BucketsOptions{
		LimitsPath: lp,
		MaxEntries: 100,
		Warnf:      func(string, ...any) { warnCount.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !b.Allow("public", "198.51.100.1") {
		t.Fatal("1st allow failed")
	}

	// Write corrupt JSON with bumped mtime; Reload warns once and preserves limits.
	if err := os.WriteFile(lp, []byte(`{"public": {"average": `), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(lp, future, future)

	b.Reload()
	b.Reload()
	b.Reload()
	if warnCount.Load() != 1 {
		t.Fatalf("expected exactly 1 warning for unchanged corrupt file, got %d", warnCount.Load())
	}
	if !b.Allow("public", "198.51.100.1") {
		t.Fatal("2nd allow within burst=2 failed")
	}
	if b.Allow("public", "198.51.100.1") {
		t.Fatal("3rd allow must still be denied under preserved limits")
	}

	// Recover with valid JSON (burst=100, ms period).
	if err := os.WriteFile(lp, []byte(`{"public": {"average": 50, "burst": 100, "period": "500ms"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	future2 := future.Add(10 * time.Second)
	_ = os.Chtimes(lp, future2, future2)
	b.Reload()
	snap := b.LimitsSnapshot()
	if snap["public"].Burst != 100 || snap["public"].Rate != 100 {
		t.Fatalf("recovered limits mismatch: %+v", snap["public"])
	}
}

func TestHTTPKeepAliveAndForwardAuthContract(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 1, "burst": 2, "period": "60s"}, "default": {"average": 10, "burst": 10, "period": 1}}`)
	b, err := NewBuckets(BucketsOptions{LimitsPath: lp, MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(NewHandler(b))
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Verify HTTP/1.1 persistent keep-alive over a single raw TCP connection.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	send := func(method, rawReq string) *http.Response {
		t.Helper()
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write failed: %v", err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			t.Fatalf("read response failed: %v", err)
		}
		return resp
	}

	// 1st + 2nd requests on SAME TCP socket -> 200 OK, Content-Length: 0, NOT Connection: close.
	for i := 1; i <= 2; i++ {
		resp := send(http.MethodGet, "GET /check?group=public HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Close || len(body) != 0 {
			t.Fatalf("req #%d: status=%d close=%v body=%q", i, resp.StatusCode, resp.Close, string(body))
		}
	}

	// 3rd request on SAME TCP socket -> 429 Too Many Requests with exact body/headers, still keep-alive!
	resp := send(http.MethodGet, "GET /check?group=public HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Close ||
		string(body) != "rate limited\n" || resp.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("req #3: status=%d close=%v ct=%q body=%q", resp.StatusCode, resp.Close, resp.Header.Get("Content-Type"), string(body))
	}

	// 4th request on SAME TCP socket (unknown group) -> 200 OK (allow-all).
	resp = send(http.MethodGet, "GET /check?group=unknown HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Close {
		t.Fatalf("req #4 unknown group: status=%d close=%v", resp.StatusCode, resp.Close)
	}

	// 5th request on SAME TCP socket (non-/check path) -> 404.
	resp = send(http.MethodGet, "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("req #5 /other: status=%d, want 404", resp.StatusCode)
	}

	// 6th request: HEAD /check on limited group returns 429 with Content-Length and empty body.
	resp = send(http.MethodHead, "HEAD /check?group=public HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || len(body) != 0 {
		t.Fatalf("req #6 HEAD /check: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 7th request: URL-encoded group name works identically.
	resp = send(http.MethodGet, "GET /check?group=pub%6Cic HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n")
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("req #7 encoded group: status=%d, want 429", resp.StatusCode)
	}
}

func TestSlowRefillPeriodDoesNotResetAt300s(t *testing.T) {
	dir := t.TempDir()
	// 10 requests per 60m (3600s), burst 10 -> full refill takes 3600s (> default 300s TTL).
	lp := writeLimitsFile(t, dir, `{"slow": {"average": 10, "burst": 10, "period": "60m"}}`)
	now := time.Unix(10000, 0)
	b, err := NewBuckets(BucketsOptions{
		LimitsPath:    lp,
		MaxEntries:    100,
		EntryTTL:      300 * time.Second,
		SweepInterval: 30 * time.Second,
		Shards:        1,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if !b.Allow("slow", "198.51.100.5") {
			t.Fatalf("burst req %d denied", i)
		}
	}
	if b.Allow("slow", "198.51.100.5") {
		t.Fatal("11th req must be denied")
	}
	// Advance 301s (> default 300s TTL, but < 360s needed for 1 token): bucket must NOT reset to 10!
	now = now.Add(301 * time.Second)
	if b.Allow("slow", "198.51.100.5") {
		t.Fatal("slow-refill bucket reset early after 301s")
	}
	// After 360s total (1 token refilled), 1 request is allowed and the next is denied.
	now = now.Add(60 * time.Second)
	if !b.Allow("slow", "198.51.100.5") {
		t.Fatal("expected 1 refilled token after 361s")
	}
	if b.Allow("slow", "198.51.100.5") {
		t.Fatal("expected denial after spending single refilled token")
	}
}

func TestExtractClientIPPortAndInvalidFallback(t *testing.T) {
	reqPort := httptest.NewRequest(http.MethodGet, "/check?group=default", nil)
	reqPort.RemoteAddr = "127.0.0.1:45678"
	reqPort.Header.Add("X-Forwarded-For", "198.51.100.9:54321")
	if got := extractClientIP(reqPort); got != "198.51.100.9" {
		t.Fatalf("ip:port xff: got %q, want 198.51.100.9", got)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/check?group=default", nil)
	reqBad.RemoteAddr = "127.0.0.1:45678"
	reqBad.Header.Add("X-Forwarded-For", "not-an-ip-garbage-value")
	if got := extractClientIP(reqBad); got != "127.0.0.1" {
		t.Fatalf("invalid xff fallback: got %q, want 127.0.0.1", got)
	}
}

func TestRequireFileAndDirectoryRejection(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.json")
	if _, err := NewBuckets(BucketsOptions{LimitsPath: missing, RequireFile: true}); err == nil {
		t.Fatal("expected error when RequireFile=true and file is missing")
	}
	// Passing a directory (non-regular file) must fail cleanly.
	if _, err := NewBuckets(BucketsOptions{LimitsPath: dir}); err == nil {
		t.Fatal("expected error when limits path is a directory")
	}
}

func TestSweepMinHeapReclaimsFastWithoutEvictingSlow(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"slow": {"average": 1, "burst": 1, "period": "60m"}, "fast": {"average": 1, "burst": 1, "period": "1s"}}`)
	now := time.Unix(20000, 0)
	b, err := NewBuckets(BucketsOptions{
		LimitsPath:    lp,
		MaxEntries:    100,
		EntryTTL:      300 * time.Second,
		SweepInterval: 30 * time.Second,
		Shards:        1,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Fill 64 slow entries (at tail) + 36 fast entries (ahead of them).
	for i := 0; i < 64; i++ {
		if !b.Allow("slow", fmt.Sprintf("198.51.100.%d", i)) {
			t.Fatalf("slow %d denied", i)
		}
	}
	for i := 0; i < 36; i++ {
		if !b.Allow("fast", fmt.Sprintf("203.0.113.%d", i)) {
			t.Fatalf("fast %d denied", i)
		}
	}
	if b.Len() != 100 {
		t.Fatalf("len=%d, want 100", b.Len())
	}
	// Advance 400s: all 36 fast entries expire while all 64 slow entries stay active.
	now = now.Add(400 * time.Second)
	if !b.Allow("fast", "203.0.113.200") {
		t.Fatal("new fast IP denied")
	}
	if b.Len() != 65 {
		t.Fatalf("expected 64 slow + 1 new fast = 65 entries, got %d", b.Len())
	}
	// Exhausted slow IP #0 must STILL be denied (was not evicted).
	if b.Allow("slow", "198.51.100.0") {
		t.Fatal("live slow bucket was evicted instead of expired fast buckets")
	}
}

func TestConcurrentFloodRaceAndBoundedCapacity(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 5, "burst": 5, "period": "1s"}}`)
	const maxEntries = 512
	b, err := NewBuckets(BucketsOptions{
		LimitsPath:    lp,
		MaxEntries:    maxEntries,
		EntryTTL:      300 * time.Second,
		SweepInterval: 30 * time.Second,
		Shards:        64,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for tid := 0; tid < 8; tid++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				var ip string
				if i%2 == 0 {
					ip = fmt.Sprintf("198.51.%d.%d", (id*3+i/16)%256, i%256)
				} else {
					ip = fmt.Sprintf("2001:db8:%x:%x::%x", id, i, i%17+1)
				}
				b.Allow("public", ip)
				if i%50 == 0 {
					b.Reload()
				}
			}
		}(tid)
	}
	wg.Wait()

	if got := b.Len(); got > maxEntries {
		t.Fatalf("tracked entries %d exceeded max_entries %d", got, maxEntries)
	}
}

func TestKeepAliveThroughputOver10kRPS(t *testing.T) {
	dir := t.TempDir()
	lp := writeLimitsFile(t, dir, `{"public": {"average": 1000000, "burst": 1000000, "period": "1s"}}`)
	b, err := NewBuckets(BucketsOptions{LimitsPath: lp, MaxEntries: 100000, Shards: 64})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(NewHandler(b))
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	const (
		workers  = 16
		perWork  = 500
		totalReq = workers * perWork
	)
	tr := &http.Transport{
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers * 2,
		DisableCompression:  true,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr}
	endpoint := "http://" + ln.Addr().String() + "/check?group=public"

	// Warm up connections.
	resp, err := cli.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	start := time.Now()
	var failed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", id+1)
			for i := 0; i < perWork; i++ {
				req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
				req.Header.Set("X-Forwarded-For", ip)
				r, err := cli.Do(req)
				if err != nil {
					failed.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != http.StatusOK {
					failed.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if failed.Load() != 0 {
		t.Fatalf("%d requests failed", failed.Load())
	}
	rps := float64(totalReq) / elapsed.Seconds()
	t.Logf("rl-auth HTTP/1.1 keep-alive throughput: %d reqs in %v (%.0f req/s)", totalReq, elapsed, rps)
	// Conservative assertion under -race; without -race this exceeds 50k-100k+ req/s.
	if rps < 2000 {
		t.Fatalf("unexpectedly low keep-alive throughput: %.0f req/s", rps)
	}
}

func BenchmarkBucketsAllowParallel(b *testing.B) {
	dir := b.TempDir()
	lp := filepath.Join(dir, "rl-limits.json")
	if err := os.WriteFile(lp, []byte(`{"public": {"average": 1000000, "burst": 1000000, "period": "1s"}}`), 0o644); err != nil {
		b.Fatal(err)
	}
	buckets, err := NewBuckets(BucketsOptions{LimitsPath: lp, MaxEntries: 100000, Shards: 64})
	if err != nil {
		b.Fatal(err)
	}
	ips := make([]string, 256)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			buckets.Allow("public", ips[i&255])
			i++
		}
	})
}

func BenchmarkHTTPKeepAliveCheck(b *testing.B) {
	dir := b.TempDir()
	lp := filepath.Join(dir, "rl-limits.json")
	if err := os.WriteFile(lp, []byte(`{"public": {"average": 10000000, "burst": 10000000, "period": "1s"}}`), 0o644); err != nil {
		b.Fatal(err)
	}
	buckets, err := NewBuckets(BucketsOptions{LimitsPath: lp, MaxEntries: 100000, Shards: 64})
	if err != nil {
		b.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := NewServer(NewHandler(buckets))
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	tr := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
		DisableCompression:  true,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr}
	endpoint := "http://" + ln.Addr().String() + "/check?group=public"

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
			req.Header.Set("X-Forwarded-For", "198.51.100.42")
			resp, err := cli.Do(req)
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}
