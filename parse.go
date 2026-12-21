package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config is one parsed proxy configuration from a subscription list.
type Config struct {
	Raw      string
	Protocol string // vless, vmess, trojan, ss
	Host     string
	Port     int
	Name     string

	// VLESS / Trojan / VMess shared stream fields.
	ID          string // VLESS UUID
	Flow        string
	Security    string // none, tls, reality
	Network     string // raw, ws, grpc, xhttp, httpupgrade
	SNI         string
	Fingerprint string
	PublicKey   string
	ShortID     string
	SpiderX     string
	HostHeader  string
	Path        string
	ALPN        []string
	ServiceName string
	Mode        string
	Extra       string
	Authority   string
	Insecure    bool

	// VMess-only fields.
	VMessAlterID  int
	VMessSecurity string

	// Trojan password.
	Password string

	// Shadowsocks fields.
	SSMethod   string
	SSPassword string
}

var ssMethods = map[string]bool{
	"aes-128-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-poly1305":             true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
	"xchacha20-poly1305":            true,
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
}

func validFlow(flow string) bool {
	switch flow {
	case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return true
	}
	return false
}

func realityNetworkOK(network string) bool {
	return network == "raw" || network == "grpc" || network == "xhttp"
}

func decodeSubscriptionBody(raw string) string {
	raw = strings.TrimPrefix(raw, "\ufeff")
	var nonComment []string
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		nonComment = append(nonComment, t)
	}
	for _, line := range nonComment {
		if strings.Contains(line, "://") {
			return raw
		}
	}
	body := strings.Join(nonComment, "")
	if body == "" {
		return raw
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(body); err == nil && strings.Contains(string(b), "://") {
			return string(b)
		}
	}
	return raw
}

// configIdentity returns the functional identity of a configuration. Display
// name and raw URL suffix are deliberately excluded.
func configIdentity(c *Config) string {
	fields := []string{
		c.Protocol, strings.ToLower(c.Host), strconv.Itoa(c.Port),
		c.ID, c.Flow, c.Security, c.Network, c.SNI, c.PublicKey, c.ShortID,
		c.SpiderX, c.HostHeader, c.Path, strings.Join(c.ALPN, ","),
		c.ServiceName, c.Mode, c.Extra, c.Authority, c.Password,
		c.SSMethod, c.SSPassword, strconv.Itoa(c.VMessAlterID), c.VMessSecurity,
	}
	return strings.Join(fields, "\x1f")
}

func normalizeLine(line string) string {
	return strings.TrimSpace(html.UnescapeString(strings.TrimSpace(line)))
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func parsePort(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

func mapNetwork(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "", "tcp", "raw":
		return "raw"
	case "ws":
		return "ws"
	case "grpc":
		return "grpc"
	case "xhttp":
		return "xhttp"
	case "httpupgrade":
		return "httpupgrade"
	}
	return ""
}

func splitALPN(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		a = strings.TrimSpace(a)
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

func parseLine(input string) (*Config, bool) {
	line := normalizeLine(input)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, false
	}
	i := strings.Index(line, "://")
	if i <= 0 {
		return nil, false
	}
	scheme := strings.ToLower(line[:i])
	body := line[i+3:]
	switch scheme {
	case "vless":
		return parseVLESS(line, body)
	case "vmess":
		return parseVMess(line, body)
	case "trojan":
		return parseTrojan(line, body)
	case "ss":
		return parseSS(line, body)
	}
	return nil, false
}

func parseVLESS(line, body string) (*Config, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port, ok := parsePort(u.Port())
	if !ok {
		return nil, false
	}
	q := u.Query()
	uid := u.User.Username()
	if uid == "" {
		return nil, false
	}
	network := mapNetwork(q.Get("type"))
	if network == "" {
		return nil, false
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "" {
		sec = "none"
	}
	if sec != "none" && sec != "tls" && sec != "reality" {
		return nil, false
	}
	if sec == "reality" && (q.Get("pbk") == "" || q.Get("sni") == "") {
		return nil, false
	}
	if sec == "reality" && !realityNetworkOK(network) {
		return nil, false
	}
	flow := q.Get("flow")
	if !validFlow(flow) {
		return nil, false
	}

	c := &Config{
		Raw:         line,
		Protocol:    "vless",
		Host:        u.Hostname(),
		Port:        port,
		ID:          uid,
		Name:        u.Fragment,
		Flow:        flow,
		Security:    sec,
		Network:     network,
		SNI:         q.Get("sni"),
		Fingerprint: q.Get("fp"),
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		SpiderX:     q.Get("spx"),
		HostHeader:  q.Get("host"),
		Path:        q.Get("path"),
		ALPN:        splitALPN(q.Get("alpn")),
		ServiceName: q.Get("serviceName"),
		Mode:        q.Get("mode"),
		Extra:       q.Get("extra"),
		Authority:   q.Get("authority"),
		Insecure:    parseBool(q.Get("allowInsecure")) || parseBool(q.Get("allowinsecure")) || parseBool(q.Get("insecure")),
	}
	if c.Raw == "" {
		return nil, false
	}
	// The original body is only used to keep parseLine's contract explicit.
	_ = body
	return c, true
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func asInt(v any) int {
	n, _ := strconv.Atoi(strings.TrimSpace(asString(v)))
	return n
}

func decodeJSONAny(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m
}

func decodeBase64Loose(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	// Base64 userinfo from subscription URLs may arrive URL-escaped.
	if u, err := url.PathUnescape(s); err == nil && u != s {
		if b, ok := decodeBase64Loose(u); ok {
			return b, true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

func parseVMess(line, body string) (*Config, bool) {
	payload := body
	if i := strings.IndexByte(payload, '#'); i >= 0 {
		payload = payload[:i]
	}
	if i := strings.IndexByte(payload, '?'); i >= 0 {
		payload = payload[:i]
	}
	decoded, ok := decodeBase64Loose(payload)
	if !ok {
		return nil, false
	}
	var d map[string]any
	if err := json.Unmarshal(decoded, &d); err != nil {
		return nil, false
	}
	host := strings.TrimSpace(asString(d["add"]))
	port := asInt(d["port"])
	if host == "" || port <= 0 || port > 65535 {
		return nil, false
	}
	id := asString(d["id"])
	if id == "" {
		return nil, false
	}
	netRaw := strings.ToLower(asString(d["net"]))
	if netRaw == "" || netRaw == "none" {
		netRaw = "tcp"
	}
	network := mapNetwork(netRaw)
	if network == "" {
		return nil, false
	}
	if network == "raw" {
		typ := strings.ToLower(strings.TrimSpace(asString(d["type"])))
		if typ != "" && typ != "none" {
			return nil, false
		}
	}
	sec := "none"
	tlsRaw := strings.ToLower(strings.TrimSpace(asString(d["tls"])))
	switch tlsRaw {
	case "", "none", "0", "false":
		sec = "none"
	case "tls", "1", "true":
		sec = "tls"
	default:
		return nil, false
	}
	hostHdr := asString(d["host"])
	path := asString(d["path"])
	if network == "grpc" {
		path = asString(d["path"])
	}
	insecure := parseBool(asString(d["insecure"])) || parseBool(asString(d["skip-cert-verify"]))
	return &Config{
		Raw:           line,
		Protocol:      "vmess",
		Host:          host,
		Port:          port,
		Name:          asString(d["ps"]),
		ID:            id,
		VMessAlterID:  asInt(d["aid"]),
		VMessSecurity: asString(d["scy"]),
		Security:      sec,
		Network:       network,
		SNI:           asString(d["sni"]),
		Fingerprint:   asString(d["fp"]),
		HostHeader:    hostHdr,
		Path:          path,
		ALPN:          splitALPN(asString(d["alpn"])),
		ServiceName:   path,
		Mode:          asString(d["mode"]),
		Insecure:      insecure,
	}, true
}

func parseTrojan(line, body string) (*Config, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	port, ok := parsePort(u.Port())
	if !ok {
		return nil, false
	}
	network := mapNetwork(u.Query().Get("type"))
	if network == "" {
		return nil, false
	}
	q := u.Query()
	sec := strings.ToLower(q.Get("security"))
	if sec == "" {
		sec = "tls"
	}
	if sec != "none" && sec != "tls" && sec != "reality" {
		return nil, false
	}
	if sec == "reality" && (q.Get("pbk") == "" || q.Get("sni") == "") {
		return nil, false
	}
	if sec == "reality" && !realityNetworkOK(network) {
		return nil, false
	}
	password := u.User.Username()
	if password == "" {
		return nil, false
	}
	if unescaped, err := url.PathUnescape(password); err == nil {
		password = unescaped
	}
	return &Config{
		Raw:         line,
		Protocol:    "trojan",
		Host:        u.Hostname(),
		Port:        port,
		Name:        u.Fragment,
		Password:    password,
		Security:    sec,
		Network:     network,
		SNI:         q.Get("sni"),
		Fingerprint: q.Get("fp"),
		PublicKey:   q.Get("pbk"),
		ShortID:     q.Get("sid"),
		SpiderX:     q.Get("spx"),
		HostHeader:  q.Get("host"),
		Path:        q.Get("path"),
		ALPN:        splitALPN(q.Get("alpn")),
		ServiceName: q.Get("serviceName"),
		Mode:        q.Get("mode"),
		Extra:       q.Get("extra"),
		Authority:   q.Get("authority"),
		Insecure:    parseBool(q.Get("allowInsecure")) || parseBool(q.Get("allowinsecure")) || parseBool(q.Get("insecure")),
	}, true
}

func parseSS(line, body string) (*Config, bool) {
	// Split the fragment and query manually: Shadowsocks URLs occur in both
	// SIP002 form (base64 userinfo) and legacy whole-base64 form.
	main := body
	frag := ""
	if i := strings.IndexByte(main, '#'); i >= 0 {
		frag = main[i+1:]
		main = main[:i]
	}
	query := ""
	if i := strings.IndexByte(main, '?'); i >= 0 {
		query = main[i+1:]
		main = main[:i]
	}
	q, _ := url.ParseQuery(query)
	if q.Get("plugin") != "" {
		return nil, false
	}

	var userinfo, hostport string
	if at := strings.LastIndexByte(main, '@'); at >= 0 {
		userinfo = main[:at]
		hostport = main[at+1:]
	} else {
		dec, ok := decodeBase64Loose(main)
		if !ok {
			return nil, false
		}
		decoded := string(dec)
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return nil, false
		}
		userinfo = decoded[:at]
		hostport = decoded[at+1:]
	}

	method, password, ok := decodeSSUserinfo(userinfo)
	if !ok || !ssMethods[method] || password == "" {
		return nil, false
	}
	if !validSSPassword(method, password) {
		return nil, false
	}
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil || host == "" {
		return nil, false
	}
	port, ok := parsePort(portStr)
	if !ok {
		return nil, false
	}
	return &Config{
		Raw:        line,
		Protocol:   "ss",
		Host:       strings.Trim(host, "[]"),
		Port:       port,
		Name:       frag,
		SSMethod:   method,
		SSPassword: password,
	}, true
}

func validSSPassword(method, password string) bool {
	if !strings.HasPrefix(method, "2022-") {
		return true
	}
	key, ok := decodeBase64Loose(password)
	if !ok {
		return false
	}
	want := 32
	if method == "2022-blake3-aes-128-gcm" {
		want = 16
	}
	return len(key) == want
}

func decodeSSUserinfo(userinfo string) (string, string, bool) {
	raw := userinfo
	if u, err := url.PathUnescape(raw); err == nil {
		raw = u
	}
	if b, ok := decodeBase64Loose(raw); ok {
		if i := strings.IndexByte(string(b), ':'); i > 0 {
			return string(b[:i]), string(b[i+1:]), true
		}
	}
	if i := strings.IndexByte(raw, ':'); i > 0 {
		return raw[:i], raw[i+1:], true
	}
	return "", "", false
}

func buildStream(c *Config) map[string]any {
	st := map[string]any{
		"network":  c.Network,
		"security": c.Security,
	}
	switch c.Security {
	case "reality":
		fp := c.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		spx := c.SpiderX
		if spx == "" {
			spx = "/"
		}
		st["realitySettings"] = map[string]any{
			"serverName":  c.SNI,
			"fingerprint": fp,
			"publicKey":   c.PublicKey,
			"shortId":     c.ShortID,
			"spiderX":     spx,
		}
	case "tls":
		serverName := c.SNI
		if serverName == "" {
			serverName = c.Host
		}
		ts := map[string]any{"serverName": serverName}
		if c.Fingerprint != "" {
			ts["fingerprint"] = c.Fingerprint
		}
		if len(c.ALPN) > 0 {
			alpn := make([]any, len(c.ALPN))
			for i, a := range c.ALPN {
				alpn[i] = a
			}
			ts["alpn"] = alpn
		}
		// xray 26 removed allowInsecure (it moved to pinnedPeerCertSha256).
		// Configs asking for it still get tried with normal certificate
		// verification instead of breaking the whole probe batch.
		st["tlsSettings"] = ts
	}
	switch c.Network {
	case "ws":
		ws := map[string]any{"path": c.Path}
		if ws["path"] == "" {
			ws["path"] = "/"
		}
		if c.HostHeader != "" {
			ws["headers"] = map[string]any{"Host": c.HostHeader}
		}
		st["wsSettings"] = ws
	case "grpc":
		gs := map[string]any{"serviceName": c.ServiceName}
		if strings.EqualFold(c.Mode, "multi") {
			gs["multiMode"] = true
		}
		if c.Authority != "" {
			gs["authority"] = c.Authority
		}
		st["grpcSettings"] = gs
	case "xhttp":
		xs := map[string]any{"path": c.Path, "host": c.HostHeader, "mode": c.Mode}
		if xs["path"] == "" {
			xs["path"] = "/"
		}
		if xs["host"] == "" {
			if c.SNI != "" {
				xs["host"] = c.SNI
			} else {
				xs["host"] = c.Host
			}
		}
		if xs["mode"] == "" {
			xs["mode"] = "auto"
		}
		if c.Extra != "" {
			var extra map[string]any
			if json.Unmarshal([]byte(c.Extra), &extra) == nil && extra != nil {
				xs["extra"] = extra
			}
		}
		st["xhttpSettings"] = xs
	case "httpupgrade":
		hu := map[string]any{"path": c.Path}
		if hu["path"] == "" {
			hu["path"] = "/"
		}
		if c.HostHeader != "" {
			hu["host"] = c.HostHeader
		}
		st["httpupgradeSettings"] = hu
	}
	return st
}

func buildOutbound(c *Config) map[string]any {
	switch c.Protocol {
	case "vless":
		user := map[string]any{"id": c.ID, "encryption": "none"}
		if c.Flow != "" {
			user["flow"] = c.Flow
		}
		return map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": c.Host,
					"port":    c.Port,
					"users":   []any{user},
				}},
			},
			"streamSettings": buildStream(c),
		}
	case "vmess":
		sec := c.VMessSecurity
		if sec == "" {
			sec = "auto"
		}
		user := map[string]any{"id": c.ID, "alterId": c.VMessAlterID, "security": sec}
		return map[string]any{
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": c.Host,
					"port":    c.Port,
					"users":   []any{user},
				}},
			},
			"streamSettings": buildStream(c),
		}
	case "trojan":
		return map[string]any{
			"protocol": "trojan",
			"settings": map[string]any{
				"servers": []any{map[string]any{
					"address":  c.Host,
					"port":     c.Port,
					"password": c.Password,
				}},
			},
			"streamSettings": buildStream(c),
		}
	case "ss":
		return map[string]any{
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"servers": []any{map[string]any{
					"address":  c.Host,
					"port":     c.Port,
					"method":   c.SSMethod,
					"password": c.SSPassword,
				}},
			},
		}
	}
	return nil
}
