package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Publisher updates files in a GitHub repository through the Contents API.
// It intentionally does not need a git binary or a clone.
type Publisher struct {
	APIBase string
	Token   string
	Repo    string
	Branch  string
	Path    string
	Client  *http.Client
}

func (p *Publisher) apiBase() string {
	if p.APIBase != "" {
		return strings.TrimRight(p.APIBase, "/")
	}
	return "https://api.github.com"
}

func (p *Publisher) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{}
}

func (p *Publisher) contentsURL(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return fmt.Sprintf("%s/repos/%s/contents/%s", p.apiBase(), p.Repo, strings.Join(segs, "/"))
}

func (p *Publisher) request(ctx context.Context, method, u string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "freevless")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return p.client().Do(req)
}

type remoteFile struct {
	SHA      string `json:"sha"`
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
	Size     int    `json:"size"`
}

func (p *Publisher) getBlobContent(ctx context.Context, sha string) (string, error) {
	u := fmt.Sprintf("%s/repos/%s/git/blobs/%s", p.apiBase(), p.Repo, sha)
	resp, err := p.request(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("github GET blob %s: HTTP %d: %s", sha, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var blob struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&blob); err != nil {
		return "", fmt.Errorf("decode github blob: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
	if err != nil {
		return "", fmt.Errorf("decode github blob content: %w", err)
	}
	return string(raw), nil
}

func (p *Publisher) getRemote(ctx context.Context, path string) (sha string, content string, exists bool, err error) {
	u := p.contentsURL(path) + "?ref=" + url.QueryEscape(p.Branch)
	resp, err := p.request(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return "", "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", "", false, fmt.Errorf("github GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rf remoteFile
	if err := json.NewDecoder(resp.Body).Decode(&rf); err != nil {
		return "", "", false, fmt.Errorf("decode github file: %w", err)
	}
	if strings.TrimSpace(rf.Content) == "" && rf.SHA != "" && rf.Size > 0 {
		raw, err := p.getBlobContent(ctx, rf.SHA)
		if err != nil {
			return "", "", false, err
		}
		return rf.SHA, raw, true, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(rf.Content, "\n", ""))
	if err != nil {
		return "", "", false, fmt.Errorf("decode github content: %w", err)
	}
	return rf.SHA, string(raw), true, nil
}

func countConfigLines(content string) int {
	n := 0
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// Publish updates p.Path; kept for existing callers/tests.
func (p *Publisher) Publish(ctx context.Context, content string) (changed bool, err error) {
	return p.PublishFile(ctx, p.Path, content)
}

// PublishFile creates or updates path with content. It returns changed=false
// when the remote file already has exactly the same content.
func (p *Publisher) PublishFile(ctx context.Context, path, content string) (changed bool, err error) {
	for attempt := 0; attempt < 2; attempt++ {
		sha, remoteContent, exists, err := p.getRemote(ctx, path)
		if err != nil {
			return false, err
		}
		if exists && remoteContent == content {
			return false, nil
		}
		payload := map[string]any{
			"message": fmt.Sprintf("update %s: %d working configs", path, countConfigLines(content)),
			"content": base64.StdEncoding.EncodeToString([]byte(content)),
			"branch":  p.Branch,
		}
		if exists {
			payload["sha"] = sha
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return false, err
		}
		resp, err := p.request(ctx, http.MethodPut, p.contentsURL(path), body)
		if err != nil {
			return false, err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK, http.StatusCreated:
			return true, nil
		case http.StatusConflict:
			if attempt == 1 {
				return false, fmt.Errorf("github PUT %s: HTTP 409: %s", path, strings.TrimSpace(string(msg)))
			}
			continue
		default:
			return false, fmt.Errorf("github PUT %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
	}
	return false, fmt.Errorf("github PUT %s: conflict retries exhausted", path)
}

// DeleteFile removes path from the branch. It returns false when the file
// does not exist anymore.
func (p *Publisher) DeleteFile(ctx context.Context, path string) (deleted bool, err error) {
	for attempt := 0; attempt < 2; attempt++ {
		sha, _, exists, err := p.getRemote(ctx, path)
		if err != nil {
			return false, err
		}
		if !exists {
			return false, nil
		}
		body, err := json.Marshal(map[string]any{
			"message": fmt.Sprintf("delete %s", path),
			"sha":     sha,
			"branch":  p.Branch,
		})
		if err != nil {
			return false, err
		}
		resp, err := p.request(ctx, http.MethodDelete, p.contentsURL(path), body)
		if err != nil {
			return false, err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK, http.StatusNoContent:
			return true, nil
		case http.StatusNotFound:
			return false, nil
		case http.StatusConflict:
			if attempt == 1 {
				return false, fmt.Errorf("github DELETE %s: HTTP 409: %s", path, strings.TrimSpace(string(msg)))
			}
			continue
		default:
			return false, fmt.Errorf("github DELETE %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
	}
	return false, fmt.Errorf("github DELETE %s: conflict retries exhausted", path)
}
