package main

// Optional config-driven User-Agent rate-limit engine. Zero hardcoded patterns:
// when ua_rate_limits is empty, allow() returns immediately via an atomic
// pointer load. Rule matching runs lock-free over an immutable snapshot against
// a capped User-Agent prefix; only the matched rule's own mutex is acquired to
// update its token bucket.

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxUALen = 512

type uaBucket struct {
	rule parsedUARule // immutable after creation of uaRuleEntry

	mu         sync.Mutex
	rps        float64
	burst      int
	tokens     float64
	lastRefill time.Time
	rejected   atomic.Uint64
}

type uaRuleEntry struct {
	rule   parsedUARule // immutable matcher fields for lock-free matching
	bucket *uaBucket
}

type uaRuleSet struct {
	entries []uaRuleEntry
}

type uaLimiter struct {
	ruleSet atomic.Pointer[uaRuleSet]

	applyMu sync.Mutex
	byName  map[string]*uaBucket

	now         func() time.Time
	rejected429 atomic.Uint64
}

func newUALimiter(rules []parsedUARule) *uaLimiter {
	l := &uaLimiter{
		byName: map[string]*uaBucket{},
		now:    time.Now,
	}
	l.apply(rules)
	return l
}

// apply builds a new immutable rule set and swaps it in atomically, preserving
// token buckets for rules that keep the same name across hot reloads.
func (l *uaLimiter) apply(rules []parsedUARule) {
	l.applyMu.Lock()
	defer l.applyMu.Unlock()
	now := l.now()
	entries := make([]uaRuleEntry, 0, len(rules))
	nextByName := make(map[string]*uaBucket, len(rules))
	for _, r := range rules {
		b := l.byName[r.name]
		if b == nil {
			b = &uaBucket{
				rule:       r,
				rps:        r.rps,
				burst:      r.burst,
				tokens:     float64(r.burst),
				lastRefill: now,
			}
		} else {
			b.mu.Lock()
			if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
				b.tokens += elapsed * b.rps
			}
			b.lastRefill = now
			b.rps = r.rps
			b.burst = r.burst
			if b.tokens > float64(r.burst) {
				b.tokens = float64(r.burst)
			}
			b.mu.Unlock()
		}
		entries = append(entries, uaRuleEntry{rule: r, bucket: b})
		nextByName[r.name] = b
	}
	l.byName = nextByName
	l.ruleSet.Store(&uaRuleSet{entries: entries})
}

func matchUARule(r parsedUARule, uaLower string) bool {
	for _, e := range r.exact {
		if uaLower == e {
			return true
		}
	}
	for _, p := range r.prefixes {
		if strings.HasPrefix(uaLower, p) {
			return true
		}
	}
	for _, c := range r.contains {
		if strings.Contains(uaLower, c) {
			return true
		}
	}
	return false
}

// allow evaluates configured UA rate-limit rules in order. Matching runs
// lock-free on the immutable rule set against at most maxUALen bytes of the
// User-Agent header; only a matched rule acquires its per-rule bucket mutex.
func (l *uaLimiter) allow(host, userAgent string) (string, bool) {
	rs := l.ruleSet.Load()
	if rs == nil || len(rs.entries) == 0 {
		return "", true
	}
	hk := hostKey(host)
	var uaLower string
	uaNormalized := false
	for i := range rs.entries {
		entry := &rs.entries[i]
		if len(entry.rule.hosts) > 0 && !entry.rule.hosts[hk] {
			continue
		}
		if !uaNormalized {
			ua := userAgent
			if len(ua) > maxUALen {
				ua = ua[:maxUALen]
			}
			uaLower = strings.ToLower(strings.TrimSpace(ua))
			uaNormalized = true
		}
		if !matchUARule(entry.rule, uaLower) {
			continue
		}
		b := entry.bucket
		b.mu.Lock()
		now := l.now()
		if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
			b.tokens += elapsed * b.rps
			if b.tokens > float64(b.burst) {
				b.tokens = float64(b.burst)
			}
		}
		b.lastRefill = now
		if b.tokens < 1.0 {
			b.mu.Unlock()
			b.rejected.Add(1)
			l.rejected429.Add(1)
			return entry.rule.name, false
		}
		b.tokens -= 1.0
		b.mu.Unlock()
		return entry.rule.name, true
	}
	return "", true
}

// UARateLimitSnapshot is the User-Agent rate-limiter status on /_health.
type UARateLimitSnapshot struct {
	Rules       int               `json:"rules"`
	Rejected429 uint64            `json:"rejected_429"`
	PerRule     map[string]uint64 `json:"per_rule,omitempty"`
}

func (l *uaLimiter) snapshot() UARateLimitSnapshot {
	rs := l.ruleSet.Load()
	if rs == nil || len(rs.entries) == 0 {
		return UARateLimitSnapshot{
			Rules:       0,
			Rejected429: l.rejected429.Load(),
		}
	}
	s := UARateLimitSnapshot{
		Rules:       len(rs.entries),
		Rejected429: l.rejected429.Load(),
		PerRule:     make(map[string]uint64, len(rs.entries)),
	}
	for i := range rs.entries {
		e := &rs.entries[i]
		s.PerRule[e.rule.name] = e.bucket.rejected.Load()
	}
	return s
}
