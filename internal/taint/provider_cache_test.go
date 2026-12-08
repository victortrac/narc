package taint

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeResolver struct {
	records map[string][]netip.Addr
}

func (f fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	return f.records[host], nil
}

func TestProviderCacheRefreshAndMatchProvider(t *testing.T) {
	cache := NewProviderCache(fakeResolver{
		records: map[string][]netip.Addr{
			"sts.amazonaws.com":            {netip.MustParseAddr("3.5.140.1")},
			"secretmanager.googleapis.com": {netip.MustParseAddr("34.149.1.10")},
		},
	}, map[string][]string{
		"aws": {"sts.amazonaws.com"},
		"gcp": {"secretmanager.googleapis.com"},
	})

	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	if got, ok := cache.MatchProvider("3.5.140.1"); !ok || got != "aws" {
		t.Fatalf("MatchProvider(aws) = (%q, %v), want (%q, true)", got, ok, "aws")
	}
	if got, ok := cache.MatchProvider("34.149.1.10"); !ok || got != "gcp" {
		t.Fatalf("MatchProvider(gcp) = (%q, %v), want (%q, true)", got, ok, "gcp")
	}
	if _, ok := cache.MatchProvider("8.8.8.8"); ok {
		t.Fatal("MatchProvider(8.8.8.8) should not match")
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "8.8.8.8", want: true},
		{ip: "10.0.0.1", want: false},
		{ip: "127.0.0.1", want: false},
		{ip: "169.254.169.254", want: false},
		{ip: "fd00::1", want: false},
	}

	for _, tt := range tests {
		if got := IsPublicIP(tt.ip); got != tt.want {
			t.Fatalf("IsPublicIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

type resolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestFallbackResolverUsesNextResolverOnFailure(t *testing.T) {
	resolver := NewFallbackResolver(
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return nil, errors.New("primary failed")
		}),
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("3.5.140.1")}, nil
		}),
	)

	addrs, err := resolver.LookupNetIP(context.Background(), "ip", "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("LookupNetIP() error: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "3.5.140.1" {
		t.Fatalf("LookupNetIP() = %v, want [3.5.140.1]", addrs)
	}
}

func TestAggregatingResolverMergesSuccessfulResults(t *testing.T) {
	resolver := aggregatingResolver{
		resolvers: []NetIPResolver{
			resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("140.82.112.4")}, nil
			}),
			resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("140.82.113.4"), netip.MustParseAddr("140.82.112.4")}, nil
			}),
		},
	}

	addrs, err := resolver.LookupNetIP(context.Background(), "ip", "github.com")
	if err != nil {
		t.Fatalf("LookupNetIP() error: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("LookupNetIP() returned %d addrs, want 2", len(addrs))
	}
	got := map[string]bool{}
	for _, addr := range addrs {
		got[addr.String()] = true
	}
	for _, want := range []string{"140.82.112.4", "140.82.113.4"} {
		if !got[want] {
			t.Fatalf("LookupNetIP() missing %s from %v", want, addrs)
		}
	}
}

func TestIsPublicIPRejectsReservedAndSpecialRanges(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"0.0.0.1", false},
		{"0.0.0.0", false},
		{"198.18.0.1", false},
		{"198.19.255.254", false},
		{"192.0.2.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"2001:db8::1", false},
		{"169.254.169.254", false},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"::1", false},
		{"fd00::1", false},
	}

	for _, tt := range tests {
		if got := IsPublicIP(tt.ip); got != tt.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestProviderCacheFiltersNonPublicAndHandlesPartialFailure(t *testing.T) {
	failGCP := false
	awsIP := "3.5.140.1"
	resolver := resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			return nil, errors.New("expected per-domain deadline on ctx")
		}
		switch host {
		case "sts.amazonaws.com":
			return []netip.Addr{
				netip.MustParseAddr(awsIP),
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("100.64.0.1"),
			}, nil
		case "secretmanager.googleapis.com":
			if failGCP {
				return nil, errors.New("dns timeout")
			}
			return []netip.Addr{netip.MustParseAddr("34.149.1.10")}, nil
		default:
			return nil, errors.New("unknown host")
		}
	})

	cache := NewProviderCache(resolver, map[string][]string{
		"aws": {"sts.amazonaws.com"},
		"gcp": {"secretmanager.googleapis.com"},
	})

	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("first Refresh() error: %v", err)
	}
	if _, ok := cache.MatchProvider("127.0.0.1"); ok {
		t.Fatal("expected loopback IP to be filtered out")
	}
	if _, ok := cache.MatchProvider("169.254.169.254"); ok {
		t.Fatal("expected IMDS IP to be filtered out")
	}
	if _, ok := cache.MatchProvider("100.64.0.1"); ok {
		t.Fatal("expected CGNAT IP to be filtered out")
	}
	if p, ok := cache.MatchProvider("3.5.140.1"); !ok || p != "aws" {
		t.Fatalf("MatchProvider(3.5.140.1) = (%q, %v), want (aws, true)", p, ok)
	}

	// Partial failure: gcp fails, aws rotates to new IP.
	failGCP = true
	awsIP = "3.5.140.2"
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("expected partial failure Refresh() to succeed, got: %v", err)
	}
	if p, ok := cache.MatchProvider("3.5.140.2"); !ok || p != "aws" {
		t.Fatalf("expected healthy provider aws to update, got (%q, %v)", p, ok)
	}
	if p, ok := cache.MatchProvider("34.149.1.10"); !ok || p != "gcp" {
		t.Fatalf("expected failed provider gcp to preserve previous IP, got (%q, %v)", p, ok)
	}

	// Nil resolver returns error without panicking.
	nilCache := NewProviderCache(nil, map[string][]string{"aws": {"sts.amazonaws.com"}})
	if err := nilCache.Refresh(context.Background()); err == nil {
		t.Fatal("expected error for nil resolver")
	}

	// All domains failing returns error.
	allFail := NewProviderCache(resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("dns down")
	}), map[string][]string{"aws": {"sts.amazonaws.com"}})
	if err := allFail.Refresh(context.Background()); err == nil {
		t.Fatal("expected error when all domain lookups fail")
	}
}

func TestProviderCacheMatchProviderIsDeterministic(t *testing.T) {
	shared := netip.MustParseAddr("3.5.140.1")
	cache := NewProviderCache(fakeResolver{
		records: map[string][]netip.Addr{
			"a.example": {shared},
			"b.example": {shared},
			"c.example": {shared},
		},
	}, map[string][]string{
		"zeta":  {"c.example"},
		"alpha": {"a.example"},
		"beta":  {"b.example"},
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}
	for i := 0; i < 50; i++ {
		if got, ok := cache.MatchProvider(shared.String()); !ok || got != "alpha" {
			t.Fatalf("iteration %d: MatchProvider = (%q, %v), want (alpha, true)", i, got, ok)
		}
	}
}

func TestFallbackResolverContinuesOnEmptyResult(t *testing.T) {
	resolver := NewFallbackResolver(
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return nil, nil
		}),
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("3.5.140.1")}, nil
		}),
	)

	addrs, err := resolver.LookupNetIP(context.Background(), "ip", "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("LookupNetIP() error: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "3.5.140.1" {
		t.Fatalf("LookupNetIP() = %v, want [3.5.140.1]", addrs)
	}
}

func TestNormalizeDNSServerAddr(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"1.1.1.1", "1.1.1.1:53"},
		{"1.1.1.1:5353", "1.1.1.1:5353"},
		{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53"},
		{"[2606:4700:4700::1111]:5353", "[2606:4700:4700::1111]:5353"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := normalizeDNSServerAddr(tt.in); got != tt.want {
			t.Errorf("normalizeDNSServerAddr(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
