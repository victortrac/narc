package daemon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestHostnameLookupCachePerIPExpirationNotRefreshedOnMerge(t *testing.T) {
	cache := newHostnameLookupCache(1 * time.Minute)
	t0 := time.Unix(1710000000, 0).UTC()

	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("2.2.2.2")

	cache.StoreLookup(0, "example.com", []netip.Addr{ip1}, t0)
	// Merge ip2 40s later: ip1 must keep its t0 timestamp and expire at t0+60s.
	cache.StoreLookup(0, "example.com", []netip.Addr{ip2}, t0.Add(40*time.Second))

	got := cache.LookupHost("example.com", t0.Add(50*time.Second))
	if len(got) != 2 {
		t.Fatalf("at +50s got %v, want 2 IPs", got)
	}

	// At +65s, ip1 has expired (> 60s old) while ip2 is only 25s old and remains.
	got = cache.LookupHost("example.com", t0.Add(65*time.Second))
	if len(got) != 1 || got[0] != ip2 {
		t.Fatalf("at +65s got %v, want [%s] (expired ip1 must not be refreshed on merge)", got, ip2)
	}
}

func TestHostnameLookupCacheStoreProcessLookupIsolatedFromGlobalByHost(t *testing.T) {
	cache := newHostnameLookupCache(5 * time.Minute)
	t0 := time.Unix(1710000000, 0).UTC()

	cache.StoreLookup(0, "api.github.com", []netip.Addr{netip.MustParseAddr("140.82.113.5")}, t0)
	// Untrusted process lookup claims attacker IP for api.github.com.
	cache.StoreProcessLookup(4242, "api.github.com", []netip.Addr{netip.MustParseAddr("198.51.100.99")}, t0)

	// Global byHost must NOT contain attacker IP.
	global := cache.LookupHost("api.github.com", t0)
	if len(global) != 1 || global[0].String() != "140.82.113.5" {
		t.Fatalf("global LookupHost = %v, want [140.82.113.5]", global)
	}

	// Per-PID observability for pid 4242 sees its own lookup only.
	if host, ok := cache.MatchProcessIP(4242, "198.51.100.99", t0); !ok || host != "api.github.com" {
		t.Fatalf("MatchProcessIP(4242, attackerIP) = (%q, %v), want (api.github.com, true)", host, ok)
	}
	// Another PID must not see pid 4242's lookup, nor must StoreLookup copy merged global list into byPID.
	if host, ok := cache.MatchProcessIP(9999, "198.51.100.99", t0); ok {
		t.Fatalf("unexpected cross-process match for pid 9999: %q", host)
	}

	// Verify StoreLookup(pid, ...) does NOT copy previous global IPs into byPID[pid].
	cache.StoreLookup(7777, "api.github.com", []netip.Addr{netip.MustParseAddr("140.82.113.6")}, t0)
	if host, ok := cache.MatchProcessIP(7777, "140.82.113.5", t0); ok {
		t.Fatalf("pid 7777 should not inherit prior global IP 140.82.113.5, got %q", host)
	}
	if host, ok := cache.MatchProcessIP(7777, "140.82.113.6", t0); !ok || host != "api.github.com" {
		t.Fatalf("MatchProcessIP(7777, 140.82.113.6) = (%q, %v), want (api.github.com, true)", host, ok)
	}
}

func TestHostnameLookupCacheEnforcesCapsAndRemovePID(t *testing.T) {
	cache := newHostnameLookupCache(5 * time.Minute)
	cache.maxHosts = 3
	cache.maxAddrsPerHost = 2
	cache.maxPIDs = 3
	cache.maxEntriesPerPID = 2

	t0 := time.Unix(1710000000, 0).UTC()

	for i := 0; i < 5; i++ {
		cache.StoreLookup(0, fmt.Sprintf("host-%d.example", i), []netip.Addr{netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i+1))}, t0.Add(time.Duration(i)*time.Second))
	}
	if len(cache.byHost) > 3 {
		t.Fatalf("byHost len = %d, want <= 3", len(cache.byHost))
	}

	// Cap per-host IPs.
	cache.StoreLookup(0, "host-4.example", []netip.Addr{
		netip.MustParseAddr("198.51.100.1"),
		netip.MustParseAddr("198.51.100.2"),
		netip.MustParseAddr("198.51.100.3"),
	}, t0.Add(10*time.Second))
	if got := len(cache.LookupHost("host-4.example", t0.Add(10*time.Second))); got > 2 {
		t.Fatalf("per-host addrs = %d, want <= 2", got)
	}

	// Cap byPID and per-PID entries.
	for pid := uint32(1); pid <= 5; pid++ {
		for j := 0; j < 4; j++ {
			cache.StoreProcessLookup(pid, fmt.Sprintf("h%d.example", j), []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", j+1))}, t0.Add(time.Duration(pid*10+uint32(j))*time.Second))
		}
	}
	if len(cache.byPID) > 3 {
		t.Fatalf("byPID len = %d, want <= 3", len(cache.byPID))
	}
	for pid, entries := range cache.byPID {
		if len(entries) > 2 {
			t.Fatalf("pid %d entries = %d, want <= 2", pid, len(entries))
		}
	}

	// RemovePID clears entries for exited PID.
	cache.RemovePID(5)
	if _, ok := cache.byPID[5]; ok {
		t.Fatal("expected RemovePID(5) to delete pid 5 entries")
	}
}

func TestHostnameLookupCacheDisplayLookupIsolatedFromPolicyLookupHost(t *testing.T) {
	cache := newHostnameLookupCache(1 * time.Minute)
	t0 := time.Unix(1710000000, 0).UTC()

	policyIP := netip.MustParseAddr("140.82.112.6")
	displayOnlyIP := netip.MustParseAddr("140.82.112.99")

	cache.StoreLookup(0, "api.github.com", []netip.Addr{policyIP}, t0)
	cache.StoreDisplayLookup("api.github.com", []netip.Addr{displayOnlyIP}, t0)

	// LookupHost must only return trusted policy IPs.
	gotPolicy := cache.LookupHost("api.github.com", t0)
	if len(gotPolicy) != 1 || gotPolicy[0] != policyIP {
		t.Fatalf("LookupHost = %v, want [%s]", gotPolicy, policyIP)
	}

	// LookupDisplayHost returns display-only IPs and enforces TTL expiration.
	gotDisplay := cache.LookupDisplayHost("api.github.com", t0)
	if len(gotDisplay) != 1 || gotDisplay[0] != displayOnlyIP {
		t.Fatalf("LookupDisplayHost = %v, want [%s]", gotDisplay, displayOnlyIP)
	}
	if expired := cache.LookupDisplayHost("api.github.com", t0.Add(2*time.Minute)); len(expired) != 0 {
		t.Fatalf("expected display lookup to expire, got %v", expired)
	}
}
