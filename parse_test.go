package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVLESSReality(t *testing.T) {
	line := "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp&security=reality&pbk=PUBKEY&fp=chrome&sni=www.cloudflare.com&sid=abcd&flow=xtls-rprx-vision&spx=%2Fv#My%20Node"
	c, ok := parseLine(line)
	if !ok {
		t.Fatal("parseLine returned false")
	}
	if c.Protocol != "vless" || c.Host != "example.com" || c.Port != 443 {
		t.Fatalf("unexpected endpoint: %+v", c)
	}
	if c.Network != "raw" || c.Security != "reality" || c.SNI != "www.cloudflare.com" || c.PublicKey != "PUBKEY" || c.ShortID != "abcd" || c.Flow != "xtls-rprx-vision" || c.SpiderX != "/v" {
		t.Fatalf("unexpected vless fields: %+v", c)
	}
	if !strings.Contains(c.Raw, "#My%20Node") {
		t.Fatalf("raw line should be preserved, got %q", c.Raw)
	}

	out := buildOutbound(c)
	if out["protocol"] != "vless" {
		t.Fatalf("protocol = %v", out["protocol"])
	}
	stream := out["streamSettings"].(map[string]any)
	if stream["network"] != "raw" || stream["security"] != "reality" {
		t.Fatalf("stream = %#v", stream)
	}
	reality := stream["realitySettings"].(map[string]any)
	if reality["serverName"] != "www.cloudflare.com" || reality["publicKey"] != "PUBKEY" || reality["shortId"] != "abcd" || reality["spiderX"] != "/v" {
		t.Fatalf("reality = %#v", reality)
	}
	settings := out["settings"].(map[string]any)
	vnext := settings["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "example.com" || vnext["port"] != 443 {
		t.Fatalf("vnext = %#v", vnext)
	}
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["id"] != "11111111-1111-1111-1111-111111111111" || user["flow"] != "xtls-rprx-vision" || user["encryption"] != "none" {
		t.Fatalf("user = %#v", user)
	}
}

func TestParseVLESSTLSWebSocketHTMLUnescape(t *testing.T) {
	line := "  vless://22222222-2222-2222-2222-222222222222@ws.example.com:8443?type=ws&amp;security=tls&amp;sni=sni.example.com&amp;host=cdn.example.com&amp;path=%2Fapi%2Fv1&amp;alpn=http%2F1.1%2Ch2&amp;allowInsecure=1#WS  "
	c, ok := parseLine(line)
	if !ok {
		t.Fatal("parseLine returned false")
	}
	if c.Raw != "vless://22222222-2222-2222-2222-222222222222@ws.example.com:8443?type=ws&security=tls&sni=sni.example.com&host=cdn.example.com&path=%2Fapi%2Fv1&alpn=http%2F1.1%2Ch2&allowInsecure=1#WS" {
		t.Fatalf("raw not normalized: %q", c.Raw)
	}
	if c.Network != "ws" || c.Security != "tls" || c.Path != "/api/v1" || c.HostHeader != "cdn.example.com" || !c.Insecure {
		t.Fatalf("fields = %+v", c)
	}
	out := buildOutbound(c)
	stream := out["streamSettings"].(map[string]any)
	tls := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "sni.example.com" {
		t.Fatalf("tls = %#v", tls)
	}
	if _, has := tls["allowInsecure"]; has {
		t.Fatalf("allowInsecure is removed in xray 26 and must not be emitted: %#v", tls)
	}
	alpn := tls["alpn"].([]any)
	if len(alpn) != 2 || alpn[0] != "http/1.1" || alpn[1] != "h2" {
		t.Fatalf("alpn = %#v", alpn)
	}
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/api/v1" || ws["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("ws = %#v", ws)
	}
}

func TestParseVLESSXHTTPAndGRPC(t *testing.T) {
	xhttp := "vless://33333333-3333-3333-3333-333333333333@x.example.com:2083?type=xhttp&security=tls&sni=x.example.com&host=x.example.com&path=%2Fapi%2Fv1%2Fupload&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#x"
	c, ok := parseLine(xhttp)
	if !ok {
		t.Fatal("xhttp parseLine false")
	}
	out := buildOutbound(c)
	stream := out["streamSettings"].(map[string]any)
	if stream["network"] != "xhttp" {
		t.Fatalf("network = %v", stream["network"])
	}
	xs := stream["xhttpSettings"].(map[string]any)
	if xs["path"] != "/api/v1/upload" || xs["host"] != "x.example.com" || xs["mode"] != "auto" {
		t.Fatalf("xhttp = %#v", xs)
	}
	extra := xs["extra"].(map[string]any)
	if extra["xPaddingBytes"] != "100-1000" {
		t.Fatalf("extra = %#v", extra)
	}

	grpc := "vless://44444444-4444-4444-4444-444444444444@g.example.com:443?type=grpc&security=reality&sni=passport.yandex.ru&pbk=GRPCKEY&mode=multi&serviceName=svc&authority=auth.example#g"
	c, ok = parseLine(grpc)
	if !ok {
		t.Fatal("grpc parseLine false")
	}
	out = buildOutbound(c)
	stream = out["streamSettings"].(map[string]any)
	gs := stream["grpcSettings"].(map[string]any)
	if gs["serviceName"] != "svc" || gs["multiMode"] != true || gs["authority"] != "auth.example" {
		t.Fatalf("grpc = %#v", gs)
	}
}

func TestParseVLESSRejectsInvalid(t *testing.T) {
	bad := []string{
		"",
		"# comment",
		"hysteria2://pw@example.com:443?sni=x#n",
		"vless://@example.com:443?type=tcp&security=none",
		"vless://22222222-2222-2222-2222-222222222222@example.com:443?type=tcp&security=reality&sni=x",
		"vless://22222222-2222-2222-2222-222222222222@example.com:443?type=weird&security=none",
		"vless://22222222-2222-2222-2222-222222222222@example.com:443?type=ws&security=reality&pbk=k&sni=x",
		"vless://22222222-2222-2222-2222-222222222222@example.com:443?type=tcp&security=none&flow=unknown-flow",
		"vless://22222222-2222-2222-2222-222222222222@:443?type=tcp#n",
		"vless://22222222-2222-2222-2222-222222222222@example.com:0?type=tcp#n",
	}
	for _, line := range bad {
		if c, ok := parseLine(line); ok {
			t.Fatalf("expected reject %q, got %+v", line, c)
		}
	}
}

func TestParseVMess(t *testing.T) {
	payload := map[string]any{
		"v": "2", "ps": "node", "add": "1.2.3.4", "port": "8443", "id": "55555555-5555-5555-5555-555555555555",
		"aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws",
		"tls": "tls", "sni": "sni.example.com", "alpn": "http/1.1", "fp": "firefox",
	}
	b, _ := json.Marshal(payload)
	line := "vmess://" + base64.StdEncoding.EncodeToString(b) + "#name"
	c, ok := parseLine(line)
	if !ok {
		t.Fatal("parseLine vmess false")
	}
	if c.Protocol != "vmess" || c.Host != "1.2.3.4" || c.Port != 8443 || c.Network != "ws" || c.Security != "tls" {
		t.Fatalf("vmess fields = %+v", c)
	}
	out := buildOutbound(c)
	if out["protocol"] != "vmess" {
		t.Fatalf("protocol = %v", out["protocol"])
	}
	stream := out["streamSettings"].(map[string]any)
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/ws" || ws["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatalf("vmess ws = %#v", ws)
	}
	tls := stream["tlsSettings"].(map[string]any)
	if tls["serverName"] != "sni.example.com" || tls["fingerprint"] != "firefox" {
		t.Fatalf("vmess tls = %#v", tls)
	}
	vnext := out["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["id"] != "55555555-5555-5555-5555-555555555555" || user["alterId"] != 0 || user["security"] != "auto" {
		t.Fatalf("vmess user = %#v", user)
	}
}

func TestParseTrojanDefaultTLS(t *testing.T) {
	line := "trojan://p%24ss@t.example.com:443?type=tcp&sni=sni.example.com&fp=firefox#n"
	c, ok := parseLine(line)
	if !ok {
		t.Fatal("parseLine trojan false")
	}
	if c.Protocol != "trojan" || c.Password != "p$ss" || c.Security != "tls" || c.SNI != "sni.example.com" {
		t.Fatalf("trojan fields = %+v", c)
	}
	out := buildOutbound(c)
	if out["protocol"] != "trojan" {
		t.Fatalf("protocol = %v", out["protocol"])
	}
	server := out["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if server["address"] != "t.example.com" || server["port"] != 443 || server["password"] != "p$ss" {
		t.Fatalf("trojan server = %#v", server)
	}
	stream := out["streamSettings"].(map[string]any)
	if stream["network"] != "raw" || stream["security"] != "tls" {
		t.Fatalf("trojan stream = %#v", stream)
	}
	if _, ok := parseLine("trojan://pw@t.example.com:443?type=ws&security=reality&pbk=k&sni=x"); ok {
		t.Fatal("expected trojan reality+ws rejected")
	}
}

func TestParseShadowsocks(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret"))
	line := "ss://" + cred + "@ss.example.com:8388#Name"
	c, ok := parseLine(line)
	if !ok {
		t.Fatal("parseLine ss false")
	}
	if c.Protocol != "ss" || c.Host != "ss.example.com" || c.Port != 8388 || c.SSMethod != "aes-256-gcm" || c.SSPassword != "secret" {
		t.Fatalf("ss fields = %+v", c)
	}
	out := buildOutbound(c)
	if out["protocol"] != "shadowsocks" {
		t.Fatalf("protocol = %v", out["protocol"])
	}
	server := out["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if server["address"] != "ss.example.com" || server["port"] != 8388 || server["method"] != "aes-256-gcm" || server["password"] != "secret" {
		t.Fatalf("ss server = %#v", server)
	}

	// legacy whole-base64 form
	legacy := base64.StdEncoding.EncodeToString([]byte("chacha20-poly1305:pw@legacy.example.com:443"))
	c, ok = parseLine("ss://" + legacy + "#legacy")
	if !ok || c.Host != "legacy.example.com" || c.Port != 443 || c.SSMethod != "chacha20-poly1305" || c.SSPassword != "pw" {
		t.Fatalf("legacy ss = %+v ok=%v", c, ok)
	}
	// plugin unsupported, unknown method rejected
	if _, ok := parseLine("ss://" + cred + "@ss.example.com:8388?plugin=v2ray-plugin#x"); ok {
		t.Fatal("expected plugin ss rejected")
	}
	badcred := base64.StdEncoding.EncodeToString([]byte("unknown-method:secret"))
	if _, ok := parseLine("ss://" + badcred + "@ss.example.com:8388#x"); ok {
		t.Fatal("expected unknown method rejected")
	}
	for _, method := range []string{"aes-256-cfb", "aes-128-cfb", "rc4-md5", "chacha20-ietf"} {
		oldCred := base64.StdEncoding.EncodeToString([]byte(method + ":secret"))
		if _, ok := parseLine("ss://" + oldCred + "@ss.example.com:8388#x"); ok {
			t.Fatalf("expected unsupported legacy method %s rejected", method)
		}
	}
	// Shadowsocks 2022 needs a base64 key of the right byte length.
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	cred2022 := base64.StdEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + key))
	c, ok = parseLine("ss://" + cred2022 + "@ss.example.com:8388#x")
	if !ok || c.SSMethod != "2022-blake3-aes-128-gcm" {
		t.Fatalf("valid ss2022 rejected: %+v ok=%v", c, ok)
	}
	badKey := base64.StdEncoding.EncodeToString(make([]byte, 8))
	bad2022 := base64.StdEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:" + badKey))
	if _, ok := parseLine("ss://" + bad2022 + "@ss.example.com:8388#x"); ok {
		t.Fatal("expected ss2022 with wrong key length rejected")
	}
}

func TestParseSubscriptionBase64(t *testing.T) {
	raw := "vless://11111111-1111-1111-1111-111111111111@a.example:443?type=tcp&security=none#a\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	cfgs := parseSubscription(encoded)
	if len(cfgs) != 1 || cfgs[0].Host != "a.example" {
		t.Fatalf("decoded configs = %+v", cfgs)
	}
}
