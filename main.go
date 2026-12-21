package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const defaultMobileASNs = "31133,48092,8359,3216,31213" // MegaFon, Tele2, MTS, Beeline, Yota

func parseSubscription(raw string) []*Config {
	raw = decodeSubscriptionBody(raw)
	var out []*Config
	for _, line := range strings.Split(raw, "\n") {
		if c, ok := parseLine(line); ok {
			out = append(out, c)
		}
	}
	return out
}

func dedupeCandidates(cfgs []*Config) []*Config {
	seen := make(map[string]bool, len(cfgs))
	out := make([]*Config, 0, len(cfgs))
	for _, c := range cfgs {
		k := configIdentity(c)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	return out
}

func filterTCPAlive(ctx context.Context, cfgs []*Config, timeout time.Duration, workers int) []*Config {
	if workers <= 0 {
		workers = 128
	}
	type endpoint struct {
		host string
		port int
		addr string
	}
	byAddr := make(map[string]*endpoint)
	for _, c := range cfgs {
		addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
		if _, ok := byAddr[addr]; !ok {
			byAddr[addr] = &endpoint{host: c.Host, port: c.Port, addr: addr}
		}
	}
	endpoints := make([]*endpoint, 0, len(byAddr))
	for _, e := range byAddr {
		endpoints = append(endpoints, e)
	}
	alive := make(map[string]bool, len(endpoints))
	var aliveMu sync.Mutex
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, e := range endpoints {
		e := e
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, "tcp", e.addr)
			if err == nil {
				_ = conn.Close()
				aliveMu.Lock()
				alive[e.addr] = true
				aliveMu.Unlock()
			}
		}()
	}
	wg.Wait()
	out := make([]*Config, 0, len(cfgs))
	for _, c := range cfgs {
		addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
		if alive[addr] {
			out = append(out, c)
		}
	}
	return out
}

func formatLines(lines []string) (string, int) {
	uniq := make(map[string]struct{})
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.Contains(line, "://") {
			continue
		}
		uniq[line] = struct{}{}
	}
	out := make([]string, 0, len(uniq))
	for line := range uniq {
		out = append(out, line)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "", 0
	}
	return strings.Join(out, "\n") + "\n", len(out)
}

func formatWorkingList(results []ProbeResult) (string, int) {
	lines := make([]string, 0, len(results))
	for _, r := range results {
		if !r.Working() {
			continue
		}
		lines = append(lines, r.Config.Raw)
	}
	return formatLines(lines)
}

type appConfig struct {
	Mode         string
	Sources      []source
	XrayPath     string
	Interval     time.Duration
	ProbeTimeout time.Duration
	BatchSize    int
	ProbeWorkers int
	TCPTimeout   time.Duration
	TCPWorkers   int
	DryRun       bool
	OutPath      string

	FetchClient *http.Client
	Publisher   *Publisher

	GitHubToken   string
	GitHubAPIBase string
	GitHubRepo    string
	GitHubBranch  string
	GitHubPath    string
	VPSPath       string
	MobilePath    string
	LegacyPath    string

	MobileResultsPath   string
	MobileResultsMaxAge time.Duration

	// Mobile mode
	MobileASNs       map[string]bool
	EgressInfoURL    string
	ForeignBeacons   []string
	RUBeacons        []string
	PreflightTimeout time.Duration
	PreflightClient  *http.Client
	MobileResultsOut string
	MobileUploadKey  string
	MobileUploadDest string
	SSHKnownHosts    string
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseMobileASNs(s string) map[string]bool {
	out := make(map[string]bool)
	for _, p := range splitList(s) {
		p = strings.ToUpper(strings.TrimSpace(p))
		p = strings.TrimPrefix(p, "AS")
		if p == "" {
			continue
		}
		out[p] = true
	}
	return out
}

func fetchSubscription(ctx context.Context, client *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "freevless/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func resolveSources(app appConfig) ([]source, error) {
	if len(app.Sources) > 0 {
		return app.Sources, nil
	}
	mode := app.Mode
	if mode == "" {
		mode = "vps"
	}
	return sourcesForMode(mode)
}

func scanCandidates(ctx context.Context, app appConfig) ([]ProbeResult, error) {
	start := time.Now()
	sources, err := resolveSources(app)
	if err != nil {
		return nil, err
	}
	if app.FetchClient == nil {
		app.FetchClient = &http.Client{Timeout: 30 * time.Second}
	}
	if len(app.Sources) == 0 {
		app.Sources = sources
	}

	raws := make([]string, len(sources))
	errs := make([]error, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		i, s := i, s
		wg.Add(1)
		go func() {
			defer wg.Done()
			raws[i], errs[i] = fetchSubscription(ctx, app.FetchClient, s.URL)
		}()
	}
	wg.Wait()

	var all []*Config
	parsedBySource := make([]int, len(sources))
	okSources := 0
	failedSources := 0
	for i, s := range sources {
		if errs[i] != nil {
			failedSources++
			log.Printf("source %s failed: %v", s.Name, errs[i])
			continue
		}
		okSources++
		cfgs := parseSubscription(raws[i])
		parsedBySource[i] = len(cfgs)
		all = append(all, cfgs...)
		raws[i] = ""
	}
	if okSources == 0 {
		return nil, fmt.Errorf("all %d sources failed", len(sources))
	}
	if len(all) == 0 {
		return nil, errors.New("no configs parsed from sources")
	}
	candidates := dedupeCandidates(all)
	log.Printf("fetched %d/%d sources: parsed=%d unique_candidates=%d (%s) failed=%d",
		okSources, len(sources), len(all), len(candidates), summarizeCounts(parsedBySource), failedSources)

	alive := filterTCPAlive(ctx, candidates, app.TCPTimeout, app.TCPWorkers)
	log.Printf("tcp_alive=%d/%d", len(alive), len(candidates))
	if len(alive) == 0 {
		return nil, errors.New("no TCP-alive configs")
	}

	opt := probeOptions{
		xrayPath:  app.XrayPath,
		checker:   defaultChecker(),
		batchSize: app.BatchSize,
		workers:   app.ProbeWorkers,
	}
	if app.ProbeTimeout > 0 {
		opt.checker.timeout = app.ProbeTimeout
	}
	results := probeAll(ctx, alive, opt)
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
	log.Printf("probed=%d telegram_ok=%d youtube_ok=%d working=%d xray_errors=%d elapsed=%s",
		len(results), tg, yt, work, errCount, time.Since(start).Round(time.Second))
	return results, nil
}

func summarizeCounts(vals []int) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

type mobileResult struct {
	GeneratedAt time.Time `json:"generated_at"`
	EgressIP    string    `json:"egress_ip,omitempty"`
	ASN         string    `json:"asn,omitempty"`
	Operator    string    `json:"operator,omitempty"`
	Configs     []string  `json:"configs"`
	Count       int       `json:"count,omitempty"`
}

type preflightResult struct {
	Allowed bool
	Reason  string
	Egress  egressInfo
}

type egressInfo struct {
	IP       string
	ASN      string
	Operator string
}

var asnRe = regexp.MustCompile(`(?i)\bAS(\d+)\b`)

func directHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: timeout,
		},
	}
}

func fetchEgressInfo(ctx context.Context, client *http.Client, infoURL string) (egressInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, infoURL, nil)
	if err != nil {
		return egressInfo{}, err
	}
	req.Header.Set("User-Agent", "freevless-mobile/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return egressInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return egressInfo{}, fmt.Errorf("egress info HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return egressInfo{}, err
	}
	var d struct {
		IP      string `json:"ip"`
		Org     string `json:"org"`
		ASN     string `json:"asn"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return egressInfo{}, fmt.Errorf("decode egress info: %w", err)
	}
	out := egressInfo{IP: d.IP, Operator: d.Org, ASN: strings.TrimSpace(d.ASN)}
	if m := asnRe.FindStringSubmatch(d.Org); len(m) == 2 {
		out.ASN = m[1]
	}
	out.ASN = strings.TrimPrefix(strings.ToUpper(out.ASN), "AS")
	if out.ASN == "" {
		return egressInfo{}, fmt.Errorf("ASN not found in egress info (%q)", d.Org)
	}
	return out, nil
}

func urlReachable(ctx context.Context, client *http.Client, u string, timeout time.Duration) bool {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "freevless-preflight/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func anyReachable(ctx context.Context, client *http.Client, urls []string, timeout time.Duration) bool {
	if len(urls) == 0 {
		return false
	}
	ch := make(chan bool, len(urls))
	for _, u := range urls {
		u := u
		go func() { ch <- urlReachable(ctx, client, u, timeout) }()
	}
	for range urls {
		if <-ch {
			return true
		}
	}
	return false
}

func checkMobilePreflight(ctx context.Context, app appConfig) preflightResult {
	timeout := app.PreflightTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := app.PreflightClient
	if client == nil {
		client = directHTTPClient(timeout)
	}
	infoURL := app.EgressInfoURL
	if infoURL == "" {
		infoURL = "https://ipinfo.io/json"
	}
	eg, err := fetchEgressInfo(ctx, client, infoURL)
	if err != nil {
		return preflightResult{Reason: "EGRESS_CHECK_FAILED: " + err.Error()}
	}
	res := preflightResult{Egress: eg}
	if app.MobileASNs == nil || !app.MobileASNs[eg.ASN] {
		res.Reason = fmt.Sprintf("NON_MOBILE_ASN: AS%s (%s)", eg.ASN, eg.Operator)
		return res
	}
	if anyReachable(ctx, client, app.ForeignBeacons, timeout) {
		res.Allowed = true
		res.Reason = "NORMAL"
		return res
	}
	if anyReachable(ctx, client, app.RUBeacons, timeout) {
		res.Reason = "WHITELIST"
		return res
	}
	res.Reason = "TOTAL_OR_OUTAGE"
	return res
}

func uploadMobileResult(ctx context.Context, app appConfig, payload []byte) error {
	if strings.TrimSpace(app.MobileUploadDest) == "" {
		return errors.New("MOBILE_UPLOAD_DEST is not set")
	}
	if strings.TrimSpace(app.MobileUploadKey) == "" {
		return errors.New("MOBILE_UPLOAD_KEY is not set")
	}
	args := []string{"-i", app.MobileUploadKey, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"}
	if app.SSHKnownHosts != "" {
		args = append(args, "-o", "UserKnownHostsFile="+app.SSHKnownHosts)
	}
	args = append(args, app.MobileUploadDest)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ssh upload to %s: %w: %s", app.MobileUploadDest, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func loadFreshMobileResults(path string, maxAge time.Duration, now time.Time) (*mobileResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mr mobileResult
	if err := json.Unmarshal(data, &mr); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if mr.GeneratedAt.IsZero() {
		return nil, fmt.Errorf("%s has no generated_at", path)
	}
	if maxAge <= 0 {
		maxAge = 2 * time.Hour
	}
	age := now.Sub(mr.GeneratedAt)
	if age < -5*time.Minute {
		return nil, fmt.Errorf("%s generated_at is in the future (%s)", path, mr.GeneratedAt.Format(time.RFC3339))
	}
	if age > maxAge {
		return nil, fmt.Errorf("%s is stale (%s old, max %s)", path, age.Round(time.Second), maxAge)
	}
	return &mr, nil
}

func publisherFor(app appConfig) *Publisher {
	if app.Publisher != nil {
		return app.Publisher
	}
	return &Publisher{
		APIBase: app.GitHubAPIBase,
		Token:   app.GitHubToken,
		Repo:    app.GitHubRepo,
		Branch:  app.GitHubBranch,
		Path:    app.GitHubPath,
		Client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func runVPSCycle(ctx context.Context, app appConfig) error {
	results, err := scanCandidates(ctx, app)
	if err != nil {
		return err
	}
	content, count := formatWorkingList(results)
	log.Printf("vps working=%d", count)
	if count == 0 {
		return errors.New("no configs passed Telegram and YouTube")
	}
	if app.OutPath != "" {
		if err := os.WriteFile(app.OutPath, []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", app.OutPath, err)
		}
	}
	if app.DryRun {
		log.Printf("dry-run: skipping GitHub publish (vps=%d)", count)
		return nil
	}
	if app.GitHubToken == "" {
		return errors.New("GITHUB_TOKEN is not set")
	}
	pub := publisherFor(app)
	if app.VPSPath == "" {
		app.VPSPath = "vps.txt"
	}
	changed, err := pub.PublishFile(ctx, app.VPSPath, content)
	if err != nil {
		return fmt.Errorf("publish %s: %w", app.VPSPath, err)
	}
	log.Printf("published %s on %s/%s: %d working configs (changed=%v)",
		app.VPSPath, pub.Repo, pub.Branch, count, changed)

	var errs []error
	if app.MobilePath != "" && app.MobileResultsPath != "" {
		mr, mErr := loadFreshMobileResults(app.MobileResultsPath, app.MobileResultsMaxAge, time.Now())
		if mErr != nil {
			log.Printf("mobile results unavailable, keeping %s: %v", app.MobilePath, mErr)
		} else {
			mcontent, mcount := formatLines(mr.Configs)
			if mcount == 0 {
				log.Printf("mobile results have no configs, keeping %s", app.MobilePath)
			} else {
				mchanged, mErr := pub.PublishFile(ctx, app.MobilePath, mcontent)
				if mErr != nil {
					errs = append(errs, fmt.Errorf("publish %s: %w", app.MobilePath, mErr))
				} else {
					log.Printf("published %s on %s/%s: %d working configs (changed=%v, generated_at=%s)",
						app.MobilePath, pub.Repo, pub.Branch, mcount, mchanged, mr.GeneratedAt.Format(time.RFC3339))
				}
			}
		}
	}
	if app.LegacyPath != "" {
		deleted, dErr := pub.DeleteFile(ctx, app.LegacyPath)
		if dErr != nil {
			errs = append(errs, fmt.Errorf("delete %s: %w", app.LegacyPath, dErr))
		} else if deleted {
			log.Printf("deleted legacy %s from %s/%s", app.LegacyPath, pub.Repo, pub.Branch)
		}
	}
	return errors.Join(errs...)
}

func runMobileCycle(ctx context.Context, app appConfig) error {
	pre := checkMobilePreflight(ctx, app)
	if !pre.Allowed {
		log.Printf("mobile scan skipped: %s", pre.Reason)
		return nil
	}
	log.Printf("mobile preflight ok: egress=%s AS%s %q", pre.Egress.IP, pre.Egress.ASN, pre.Egress.Operator)
	results, err := scanCandidates(ctx, app)
	if err != nil {
		return err
	}
	content, count := formatWorkingList(results)
	log.Printf("mobile working=%d", count)
	if count == 0 {
		return errors.New("no mobile configs passed Telegram and YouTube")
	}
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	mr := mobileResult{
		GeneratedAt: time.Now().UTC(),
		EgressIP:    pre.Egress.IP,
		ASN:         pre.Egress.ASN,
		Operator:    pre.Egress.Operator,
		Configs:     lines,
		Count:       count,
	}
	payload, err := json.MarshalIndent(mr, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	outPath := app.MobileResultsOut
	if app.OutPath != "" {
		outPath = app.OutPath
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, payload, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", outPath, err)
		}
		log.Printf("wrote mobile result %s (%d configs)", outPath, count)
	}
	if app.DryRun {
		log.Printf("dry-run: skipping mobile upload (%d configs)", count)
		return nil
	}
	if err := uploadMobileResult(ctx, app, payload); err != nil {
		return err
	}
	log.Printf("uploaded mobile result to %s (%d configs)", app.MobileUploadDest, count)
	return nil
}

func runCycle(ctx context.Context, app appConfig) error {
	mode := app.Mode
	if mode == "" {
		mode = "vps"
	}
	switch mode {
	case "vps":
		return runVPSCycle(ctx, app)
	case "mobile":
		return runMobileCycle(ctx, app)
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	xrayPath := flag.String("xray", envOr("XRAY_BIN", "/usr/local/bin/xray"), "path to xray binary")
	mode := flag.String("mode", envOr("MODE", "vps"), "vps or mobile")
	once := flag.Bool("once", envBool("ONCE"), "run one check cycle and exit")
	dryRun := flag.Bool("dry-run", envBool("DRY_RUN"), "do not upload/publish")
	outPath := flag.String("out", os.Getenv("OUTPUT_FILE"), "optional local output file")
	flag.Parse()

	modeVal := strings.ToLower(strings.TrimSpace(*mode))
	asnSet := parseMobileASNs(envOr("MOBILE_ASNS", defaultMobileASNs))
	if len(asnSet) == 0 {
		log.Fatal("MOBILE_ASNS is empty")
	}
	app := appConfig{
		Mode:                modeVal,
		XrayPath:            *xrayPath,
		Interval:            envDuration("CHECK_INTERVAL", 30*time.Minute),
		ProbeTimeout:        envDuration("PROBE_TIMEOUT", defaultProbeTimeout),
		BatchSize:           envInt("BATCH_SIZE", defaultBatchSize),
		ProbeWorkers:        envInt("PROBE_WORKERS", defaultProbeWorkers),
		TCPTimeout:          envDuration("TCP_TIMEOUT", 1500*time.Millisecond),
		TCPWorkers:          envInt("TCP_WORKERS", 128),
		DryRun:              *dryRun,
		OutPath:             *outPath,
		GitHubToken:         os.Getenv("GITHUB_TOKEN"),
		GitHubAPIBase:       envOr("GITHUB_API_BASE", "https://api.github.com"),
		GitHubRepo:          envOr("GITHUB_REPO", "Genry72/freevless"),
		GitHubBranch:        envOr("GITHUB_BRANCH", "master"),
		GitHubPath:          envOr("GITHUB_PATH", "vps.txt"),
		VPSPath:             envOr("VPS_OUT_PATH", "vps.txt"),
		MobilePath:          envOr("MOBILE_OUT_PATH", "mobile.txt"),
		LegacyPath:          envOr("LEGACY_LIST_PATH", "list.txt"),
		MobileResultsPath:   envOr("MOBILE_RESULTS_FILE", "/state/mobile_results.json"),
		MobileResultsMaxAge: envDuration("MOBILE_RESULTS_MAX_AGE", 2*time.Hour),
		MobileASNs:          asnSet,
		EgressInfoURL:       envOr("EGRESS_INFO_URL", "https://ipinfo.io/json"),
		ForeignBeacons:      splitList(envOr("FOREIGN_BEACONS", "https://www.gstatic.com/generate_204,https://www.cloudflare.com/cdn-cgi/trace")),
		RUBeacons:           splitList(envOr("RU_BEACONS", "https://ya.ru/,https://vk.com/")),
		PreflightTimeout:    envDuration("PREFLIGHT_TIMEOUT", 5*time.Second),
		MobileResultsOut:    envOr("MOBILE_RESULTS_OUT", "/state/mobile_results.json"),
		MobileUploadKey:     os.Getenv("MOBILE_UPLOAD_KEY"),
		MobileUploadDest:    os.Getenv("MOBILE_UPLOAD_DEST"),
		SSHKnownHosts:       envOr("SSH_KNOWN_HOSTS", "/state/known_hosts"),
	}
	if modeVal == "mobile" && *outPath != "" {
		app.MobileResultsOut = *outPath
		app.OutPath = ""
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	for {
		err := runCycle(ctx, app)
		if err != nil {
			log.Printf("cycle failed: %v", err)
		} else {
			log.Printf("cycle finished")
		}
		if *once {
			if err != nil {
				os.Exit(1)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(app.Interval):
		}
	}
}
