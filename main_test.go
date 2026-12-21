package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const testVless = "vless://11111111-1111-1111-1111-111111111111@a.example:443?type=tcp&security=none#a"
const testVlessOther = "vless://22222222-2222-2222-2222-222222222222@b.example:443?type=tcp&security=none#b"

func TestDefaultSources(t *testing.T) {
	src := defaultSources()
	if len(src) < 30 {
		t.Fatalf("sources = %d, want embedded registry", len(src))
	}
	byName := map[string]source{}
	joined := ""
	for _, s := range src {
		byName[s.Name] = s
		joined += s.URL + "\n"
	}
	if _, ok := byName["goida2"]; ok {
		t.Fatal("goida2 must not be enabled")
	}
	if g := byName["goida21"]; g.VPS || g.Mobile {
		t.Fatalf("goida21 flags = %+v, want disabled (low VPS yield)", g)
	}
	if g := byName["goida26"]; g.VPS || !g.Mobile {
		t.Fatalf("goida26 flags = %+v, want mobile-only (low VPS yield)", g)
	}
	for _, want := range []string{"githubmirror/1.txt", "MyAppVPN-subs@output/vless.txt", "splatedk-web/vless-splate-configs-country", "TelegaVPN/free-vpn-keys"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing source %q in registry", want)
		}
	}
	vps, err := sourcesForMode("vps")
	if err != nil || len(vps) == 0 {
		t.Fatalf("vps sources: %d err=%v", len(vps), err)
	}
	mob, err := sourcesForMode("mobile")
	if err != nil || len(mob) == 0 {
		t.Fatalf("mobile sources: %d err=%v", len(mob), err)
	}
	if len(mob) >= len(vps) {
		t.Fatalf("mobile sources = %d, expected fewer than vps %d", len(mob), len(vps))
	}
	for _, s := range mob {
		if !s.Mobile {
			t.Fatalf("mobile source without flag: %+v", s)
		}
	}
}

func TestDedupeCandidatesKeepsVariants(t *testing.T) {
	base := "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp&security=none"
	other := "vless://22222222-2222-2222-2222-222222222222@example.com:443?type=tcp&security=none"
	cfgs := parseSubscription(strings.Join([]string{base + "#a", base + "#b", other + "#c"}, "\n"))
	if len(cfgs) != 3 {
		t.Fatalf("parsed = %d, want 3", len(cfgs))
	}
	uniq := dedupeCandidates(cfgs)
	if len(uniq) != 2 {
		t.Fatalf("deduped = %d, want 2 (different UUID on same host:port)", len(uniq))
	}
}

func TestParseSubscriptionAndDedupe(t *testing.T) {
	raw := strings.Join([]string{
		"# comment",
		"",
		testVless,
		"hysteria2://pw@example.com:443#n",
		"  " + testVless + "  ", // duplicate endpoint after normalization
		testVlessOther,
		"vless://broken",
	}, "\n")
	cfgs := parseSubscription(raw)
	if len(cfgs) != 3 {
		t.Fatalf("parsed = %d, want 3: %+v", len(cfgs), cfgs)
	}
	uniq := dedupeCandidates(cfgs)
	if len(uniq) != 2 {
		t.Fatalf("deduped = %d, want 2", len(uniq))
	}
	if uniq[0].Host != "a.example" || uniq[1].Host != "b.example" {
		t.Fatalf("unexpected order/hosts: %+v", uniq)
	}
}

func TestFilterTCPAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	alivePort := ln.Addr().(*net.TCPAddr).Port

	// Obtain a port that is certainly closed.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	cfgs := []*Config{
		{Protocol: "vless", Host: "127.0.0.1", Port: alivePort, Raw: "alive"},
		{Protocol: "vless", Host: "127.0.0.1", Port: deadPort, Raw: "dead"},
	}
	got := filterTCPAlive(context.Background(), cfgs, 300*time.Millisecond, 4)
	if len(got) != 1 || got[0].Raw != "alive" {
		t.Fatalf("filterTCPAlive = %+v", got)
	}
}

func TestFormatWorkingList(t *testing.T) {
	results := []ProbeResult{
		{Config: &Config{Raw: "vless://b"}, TelegramOK: true, YouTubeOK: false},
		{Config: &Config{Raw: "vless://a"}, TelegramOK: true, YouTubeOK: true},
		{Config: &Config{Raw: "vless://a"}, TelegramOK: true, YouTubeOK: true},
		{Config: &Config{Raw: "vless://c"}, TelegramOK: true, YouTubeOK: true},
	}
	content, count := formatWorkingList(results)
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
	if content != "vless://a\nvless://c\n" {
		t.Fatalf("content = %q", content)
	}
}

func TestFetchSubscription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing user-agent")
		}
		_, _ = w.Write([]byte("line1\nline2\n"))
	}))
	defer srv.Close()
	got, err := fetchSubscription(context.Background(), srv.Client(), srv.URL)
	if err != nil || got != "line1\nline2\n" {
		t.Fatalf("got=%q err=%v", got, err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	if _, err := fetchSubscription(context.Background(), bad.Client(), bad.URL); err == nil {
		t.Fatal("expected error for HTTP 502")
	}
}

func TestCheckMobilePreflight(t *testing.T) {
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer foreign.Close()
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer blocked.Close()
	ru := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer ru.Close()

	egress := func(asn string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ip":"178.178.81.40","org":"AS` + asn + ` PJSC MegaFon"}`))
		}))
	}
	base := appConfig{
		MobileASNs:       map[string]bool{"31133": true},
		ForeignBeacons:   []string{foreign.URL + "/f1", foreign.URL + "/f2"},
		RUBeacons:        []string{ru.URL + "/ru"},
		PreflightTimeout: 2 * time.Second,
		PreflightClient:  &http.Client{Timeout: 2 * time.Second},
	}
	eg := egress("31133")
	defer eg.Close()
	app := base
	app.EgressInfoURL = eg.URL
	if res := checkMobilePreflight(context.Background(), app); !res.Allowed || res.Reason != "NORMAL" {
		t.Fatalf("normal preflight = %+v", res)
	}

	app.ForeignBeacons = []string{blocked.URL + "/f"}
	if res := checkMobilePreflight(context.Background(), app); res.Allowed || res.Reason != "WHITELIST" {
		t.Fatalf("whitelist preflight = %+v", res)
	}

	app.RUBeacons = []string{blocked.URL + "/ru"}
	if res := checkMobilePreflight(context.Background(), app); res.Allowed || res.Reason != "TOTAL_OR_OUTAGE" {
		t.Fatalf("total preflight = %+v", res)
	}

	egOther := egress("99999")
	defer egOther.Close()
	app = base
	app.EgressInfoURL = egOther.URL
	if res := checkMobilePreflight(context.Background(), app); res.Allowed || !strings.Contains(res.Reason, "NON_MOBILE_ASN") {
		t.Fatalf("non-mobile preflight = %+v", res)
	}
}

func TestLoadFreshMobileResults(t *testing.T) {
	now := time.Now().UTC()
	fresh := `{"generated_at":"` + now.Add(-5*time.Minute).Format(time.RFC3339Nano) + `","configs":["vless://a"]}`
	p := t.TempDir() + "/mobile.json"
	if err := os.WriteFile(p, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	mr, err := loadFreshMobileResults(p, 2*time.Hour, now)
	if err != nil || len(mr.Configs) != 1 {
		t.Fatalf("fresh load = %+v err=%v", mr, err)
	}
	stale := `{"generated_at":"` + now.Add(-3*time.Hour).Format(time.RFC3339Nano) + `","configs":["vless://a"]}`
	if err := os.WriteFile(p, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFreshMobileResults(p, 2*time.Hour, now); err == nil {
		t.Fatal("expected stale error")
	}
}
