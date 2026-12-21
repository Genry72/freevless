package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckerTelegramAndYouTube(t *testing.T) {
	var cdnCalled atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/telegram":
			w.WriteHeader(http.StatusFound)
		case "/yt":
			w.WriteHeader(http.StatusOK)
		case "/cdn":
			cdnCalled.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	chk := checker{
		telegramURL:     "http://example.invalid/telegram",
		youtubeFrontURL: "http://example.invalid/yt",
		youtubeCDNURL:   "http://example.invalid/cdn",
		timeout:         2 * time.Second,
	}
	tg, yt := chk.checkProxy(context.Background(), srv.Listener.Addr().String())
	if !tg || !yt {
		t.Fatalf("expected tg=true yt=true, got tg=%v yt=%v", tg, yt)
	}
	if cdnCalled.Load() != 1 {
		t.Fatalf("cdn calls = %d, want 1", cdnCalled.Load())
	}
}

func TestCheckerFailures(t *testing.T) {
	var cdnCalls atomic.Int32
	var mode atomic.Int32 // 1 = telegram 403, 2 = yt 500, 3 = cdn 403
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/telegram":
			if mode.Load() == 1 {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusFound)
			}
		case "/yt":
			if mode.Load() == 2 {
				w.WriteHeader(http.StatusInternalServerError)
			} else {
				w.WriteHeader(http.StatusOK)
			}
		case "/cdn":
			cdnCalls.Add(1)
			if mode.Load() == 3 {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
		}
	}))
	defer proxy.Close()
	chk := checker{
		telegramURL:     "http://example.invalid/telegram",
		youtubeFrontURL: "http://example.invalid/yt",
		youtubeCDNURL:   "http://example.invalid/cdn",
		timeout:         2 * time.Second,
	}
	addr := proxy.Listener.Addr().String()

	mode.Store(1)
	if tg, yt := chk.checkProxy(context.Background(), addr); tg || yt {
		t.Fatalf("telegram fail: got tg=%v yt=%v", tg, yt)
	}
	if cdnCalls.Load() != 0 {
		t.Fatalf("cdn should not be checked when telegram fails, calls=%d", cdnCalls.Load())
	}

	mode.Store(2)
	if tg, yt := chk.checkProxy(context.Background(), addr); !tg || yt {
		t.Fatalf("yt front fail: got tg=%v yt=%v", tg, yt)
	}
	if cdnCalls.Load() != 0 {
		t.Fatalf("cdn should not be checked when yt front fails, calls=%d", cdnCalls.Load())
	}

	mode.Store(3)
	if tg, yt := chk.checkProxy(context.Background(), addr); !tg || yt {
		t.Fatalf("cdn fail: got tg=%v yt=%v", tg, yt)
	}
	if cdnCalls.Load() != 1 {
		t.Fatalf("cdn calls = %d, want 1", cdnCalls.Load())
	}
}

func TestBuildBatchConfigRouting(t *testing.T) {
	cfgs := []*Config{
		{Protocol: "vless", Host: "a.example", Port: 443, ID: "11111111-1111-1111-1111-111111111111", Network: "raw", Security: "none"},
		{Protocol: "vless", Host: "b.example", Port: 8443, ID: "22222222-2222-2222-2222-222222222222", Network: "ws", Security: "tls", HostHeader: "cdn.example", Path: "/ws"},
	}
	ports := []int{20001, 20002}
	cfg := buildBatchConfig(cfgs, ports)

	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("inbounds = %d", len(inbounds))
	}
	first := inbounds[0].(map[string]any)
	if first["protocol"] != "http" || first["tag"] != "in0" || first["port"] != 20001 {
		t.Fatalf("inbound0 = %#v", first)
	}
	outbounds := cfg["outbounds"].([]any)
	if len(outbounds) != 2 || outbounds[0].(map[string]any)["tag"] != "out0" || outbounds[1].(map[string]any)["tag"] != "out1" {
		t.Fatalf("outbounds = %#v", outbounds)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %#v", rules)
	}
	r := rules[0].(map[string]any)
	if r["inboundTag"].([]any)[0] != "in0" {
		t.Fatalf("rule inboundTag = %#v", r["inboundTag"])
	}
	if r["outboundTag"] != "out0" {
		t.Fatalf("rule outboundTag must be a string, got %#v", r["outboundTag"])
	}
	// The config must be JSON-marshalable for xray.
	if _, err := json.Marshal(cfg); err != nil {
		t.Fatalf("marshal batch config: %v", err)
	}
}
