package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTelegramURL   = "https://api.telegram.org/"
	defaultYouTubeFront  = "https://www.youtube.com/"
	defaultYouTubeCDN    = "https://redirector.googlevideo.com/generate_204"
	defaultProbeTimeout  = 4 * time.Second
	defaultBatchSize     = 100
	defaultProbeWorkers  = 80
	defaultXrayStartWait = 4 * time.Second
	probeUserAgent       = "Mozilla/5.0 (compatible; freevless/1.0)"
)

type checker struct {
	telegramURL     string
	youtubeFrontURL string
	youtubeCDNURL   string
	timeout         time.Duration
}

func defaultChecker() checker {
	return checker{
		telegramURL:     defaultTelegramURL,
		youtubeFrontURL: defaultYouTubeFront,
		youtubeCDNURL:   defaultYouTubeCDN,
		timeout:         defaultProbeTimeout,
	}
}

func acceptStatus(code int) bool {
	return code >= 200 && code < 400
}

func (c checker) client(proxyAddr string) (*http.Client, *http.Transport) {
	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   c.timeout,
		ResponseHeaderTimeout: c.timeout,
		ForceAttemptHTTP2:     false,
	}
	cl := &http.Client{
		Transport: tr,
		Timeout:   c.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cl, tr
}

func getStatusCode(ctx context.Context, client *http.Client, target string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", probeUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// We only need the status line; closing the body aborts the rest of
	// the transfer because keep-alives are disabled.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	return resp.StatusCode, nil
}

// checkProxy probes Telegram, the YouTube frontend and the YouTube video CDN
// through the given local HTTP proxy. YouTube is only checked when Telegram
// succeeds.
func (c checker) checkProxy(ctx context.Context, proxyAddr string) (telegramOK, youtubeOK bool) {
	cl, tr := c.client(proxyAddr)
	defer tr.CloseIdleConnections()

	code, err := getStatusCode(ctx, cl, c.telegramURL)
	if err != nil || !acceptStatus(code) {
		return false, false
	}
	code, err = getStatusCode(ctx, cl, c.youtubeFrontURL)
	if err != nil || !acceptStatus(code) {
		return true, false
	}
	code, err = getStatusCode(ctx, cl, c.youtubeCDNURL)
	if err != nil || !acceptStatus(code) {
		return true, false
	}
	return true, true
}

func buildBatchConfig(cfgs []*Config, ports []int) map[string]any {
	inbounds := make([]any, 0, len(cfgs))
	outbounds := make([]any, 0, len(cfgs))
	rules := make([]any, 0, len(cfgs))
	for i, c := range cfgs {
		inTag := fmt.Sprintf("in%d", i)
		outTag := fmt.Sprintf("out%d", i)
		inbounds = append(inbounds, map[string]any{
			"listen":   "127.0.0.1",
			"port":     ports[i],
			"protocol": "http",
			"settings": map[string]any{"allowTransparent": false},
			"tag":      inTag,
		})
		out := buildOutbound(c)
		if out == nil {
			out = map[string]any{"protocol": "blackhole", "settings": map[string]any{}}
		}
		out["tag"] = outTag
		outbounds = append(outbounds, out)
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{inTag},
			"outboundTag": outTag,
		})
	}
	return map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"rules": rules},
	}
}

type ProbeResult struct {
	Config     *Config
	TelegramOK bool
	YouTubeOK  bool
	Err        string
}

func (r ProbeResult) Working() bool {
	return r.TelegramOK && r.YouTubeOK
}

type probeOptions struct {
	xrayPath  string
	checker   checker
	batchSize int
	workers   int
}

func defaultProbeOptions(xrayPath string) probeOptions {
	return probeOptions{
		xrayPath:  xrayPath,
		checker:   defaultChecker(),
		batchSize: defaultBatchSize,
		workers:   defaultProbeWorkers,
	}
}

func probeAll(ctx context.Context, cfgs []*Config, opt probeOptions) []ProbeResult {
	if opt.batchSize <= 0 {
		opt.batchSize = defaultBatchSize
	}
	if opt.workers <= 0 {
		opt.workers = defaultProbeWorkers
	}
	results := make([]ProbeResult, 0, len(cfgs))
	started := time.Now()
	for start := 0; start < len(cfgs); start += opt.batchSize {
		end := start + opt.batchSize
		if end > len(cfgs) {
			end = len(cfgs)
		}
		results = append(results, probeChunkSafe(ctx, cfgs[start:end], opt)...)
		tg, yt, work, errCount := 0, 0, 0, 0
		for _, r := range results {
			if r.Err != "" {
				errCount++
			}
			if r.TelegramOK {
				tg++
			}
			if r.TelegramOK && r.YouTubeOK {
				work++
			}
			if r.YouTubeOK {
				yt++
			}
		}
		log.Printf("probe progress %d/%d: telegram=%d youtube=%d working=%d errors=%d elapsed=%s",
			len(results), len(cfgs), tg, yt, work, errCount, time.Since(started).Round(time.Second))
	}
	return results
}

func probeChunkSafe(ctx context.Context, cfgs []*Config, opt probeOptions) []ProbeResult {
	if len(cfgs) == 0 {
		return nil
	}
	res, startFailed := probeChunk(ctx, cfgs, opt)
	if !startFailed {
		return res
	}
	if len(cfgs) == 1 {
		return []ProbeResult{{Config: cfgs[0], Err: "xray_start_fail"}}
	}
	mid := len(cfgs) / 2
	left := probeChunkSafe(ctx, cfgs[:mid], opt)
	right := probeChunkSafe(ctx, cfgs[mid:], opt)
	return append(left, right...)
}

func probeChunk(ctx context.Context, cfgs []*Config, opt probeOptions) ([]ProbeResult, bool) {
	ports, err := freeLoopbackPorts(len(cfgs))
	if err != nil {
		return nil, true
	}
	cfgPath, cleanup, err := writeTempXrayConfig(buildBatchConfig(cfgs, ports))
	if err != nil {
		return nil, true
	}
	defer cleanup()

	cmd := exec.CommandContext(ctx, opt.xrayPath, "run", "-c", cfgPath)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, true
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	exited := false
	stop := func() {
		if exited {
			return
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-waitCh:
			exited = true
		case <-time.After(2 * time.Second):
		}
	}
	defer stop()

	ready := false
	deadline := time.Now().Add(defaultXrayStartWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, true
		case <-waitCh:
			exited = true
			ready = false
			goto readyDone
		default:
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0]), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
readyDone:
	if !ready {
		stop()
		logStartFailure(len(cfgs), errBuf.String()+" "+outBuf.String())
		return nil, true
	}

	results := make([]ProbeResult, len(cfgs))
	sem := make(chan struct{}, opt.workers)
	var wg sync.WaitGroup
	for i := range cfgs {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			tg, yt := opt.checker.checkProxy(ctx, fmt.Sprintf("127.0.0.1:%d", ports[i]))
			results[i] = ProbeResult{Config: cfgs[i], TelegramOK: tg, YouTubeOK: yt}
		}()
	}
	wg.Wait()
	return results, false
}

func freeLoopbackPorts(n int) ([]int, error) {
	// Keep all listeners open while choosing: closing each one immediately can
	// hand the same ephemeral port back for the next config, and duplicate
	// inbounds make xray reject the whole batch.
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	defer func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}()
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	lns = nil
	return ports, nil
}

var startFailureLogs atomic.Int32

func logStartFailure(n int, errText string) {
	if startFailureLogs.Add(1) > 30 {
		return
	}
	msg := strings.TrimSpace(errText)
	if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
		msg = msg[i+1:]
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	log.Printf("xray start failed (%d configs): %s", n, msg)
}

func writeTempXrayConfig(cfg map[string]any) (string, func(), error) {
	dir := os.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", func() {}, err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", func() {}, err
	}
	f, err := os.CreateTemp(dir, "xray-*.json")
	if err != nil {
		return "", func() {}, err
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", func() {}, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", func() {}, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", func() {}, err
	}
	return path, func() { _ = os.Remove(path) }, nil
}
