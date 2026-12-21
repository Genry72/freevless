package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestPublishCreatesWhenMissing(t *testing.T) {
	var mu sync.Mutex
	var puts []map[string]any
	var authHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			puts = append(puts, body)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"commit":{"sha":"abc123"}}`))
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()

	p := &Publisher{APIBase: srv.URL, Token: "secret-token", Repo: "Genry72/freevless", Branch: "master", Path: "list.txt", Client: srv.Client()}
	content := "vless://a\nvless://b\n"
	changed, err := p.Publish(context.Background(), content)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}
	if authHeader != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", authHeader)
	}
	if len(puts) != 1 {
		t.Fatalf("puts = %d, want 1", len(puts))
	}
	if _, hasSHA := puts[0]["sha"]; hasSHA {
		t.Fatalf("create request must not include sha: %#v", puts[0])
	}
	if puts[0]["branch"] != "master" {
		t.Fatalf("branch = %v", puts[0]["branch"])
	}
	dec, err := base64.StdEncoding.DecodeString(puts[0]["content"].(string))
	if err != nil || string(dec) != content {
		t.Fatalf("content = %q err=%v", string(dec), err)
	}
	if !strings.Contains(puts[0]["message"].(string), "2 working") {
		t.Fatalf("message = %q", puts[0]["message"])
	}
}

func TestPublishSkipsWhenUnchanged(t *testing.T) {
	var puts int
	content := "vless://a\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if !strings.Contains(r.URL.RawQuery, "ref=master") {
				t.Errorf("missing ref query: %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":     "oldsha",
				"content": base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case http.MethodPut:
			puts++
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	p := &Publisher{APIBase: srv.URL, Token: "t", Repo: "Genry72/freevless", Branch: "master", Path: "list.txt", Client: srv.Client()}
	changed, err := p.Publish(context.Background(), content)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if changed || puts != 0 {
		t.Fatalf("changed=%v puts=%d, want false/0", changed, puts)
	}
}

func TestPublishUpdatesExistingAndRetriesConflict(t *testing.T) {
	var mu sync.Mutex
	gets := 0
	puts := []map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			gets++
			n := gets
			mu.Unlock()
			sha := "sha-old"
			if n > 1 {
				sha = "sha-new"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":     sha,
				"content": base64.StdEncoding.EncodeToString([]byte("old\n")),
			})
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			puts = append(puts, body)
			n := len(puts)
			mu.Unlock()
			if n == 1 {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"sha mismatch"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	p := &Publisher{APIBase: srv.URL, Token: "t", Repo: "Genry72/freevless", Branch: "master", Path: "list.txt", Client: srv.Client()}
	changed, err := p.Publish(context.Background(), "new\n")
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if !changed || len(puts) != 2 {
		t.Fatalf("changed=%v puts=%d", changed, len(puts))
	}
	if puts[0]["sha"] != "sha-old" {
		t.Fatalf("first sha = %v", puts[0]["sha"])
	}
	if puts[1]["sha"] != "sha-new" {
		t.Fatalf("second sha = %v", puts[1]["sha"])
	}
}

func TestPublishGETError(t *testing.T) {
	putCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		putCalls++
	}))
	defer srv.Close()
	p := &Publisher{APIBase: srv.URL, Token: "t", Repo: "Genry72/freevless", Branch: "master", Path: "list.txt", Client: srv.Client()}
	if _, err := p.Publish(context.Background(), "x\n"); err == nil {
		t.Fatal("expected error")
	}
	if putCalls != 0 {
		t.Fatalf("putCalls = %d", putCalls)
	}
}

func TestPublishFileAndDeleteFile(t *testing.T) {
	var mu sync.Mutex
	files := map[string]string{"list.txt": "old\n"}
	deleted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		i := strings.Index(r.URL.Path, "/contents/")
		path := r.URL.Path[i+len("/contents/"):]
		switch r.Method {
		case http.MethodGet:
			content, ok := files[path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "sha-" + path, "content": base64.StdEncoding.EncodeToString([]byte(content))})
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := base64.StdEncoding.DecodeString(body["content"].(string))
			files[path] = string(raw)
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			deleted++
			delete(files, path)
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer srv.Close()
	p := &Publisher{APIBase: srv.URL, Token: "t", Repo: "Genry72/freevless", Branch: "master", Client: srv.Client()}
	changed, err := p.PublishFile(context.Background(), "vps.txt", "vless://v\n")
	if err != nil || !changed || files["vps.txt"] != "vless://v\n" {
		t.Fatalf("PublishFile changed=%v err=%v files=%v", changed, err, files)
	}
	if changed, err = p.PublishFile(context.Background(), "vps.txt", "vless://v\n"); err != nil || changed {
		t.Fatalf("idempotent PublishFile changed=%v err=%v", changed, err)
	}
	if ok, err := p.DeleteFile(context.Background(), "list.txt"); err != nil || !ok || deleted != 1 {
		t.Fatalf("DeleteFile ok=%v err=%v deleted=%d", ok, err, deleted)
	}
	if ok, err := p.DeleteFile(context.Background(), "list.txt"); err != nil || ok {
		t.Fatalf("second DeleteFile ok=%v err=%v", ok, err)
	}
}

func TestPublishFileLargeRemoteUsesBlobAPI(t *testing.T) {
	content := strings.Repeat("vless://line\n", 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/contents/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": "blobsha", "content": "", "encoding": "none", "size": len(content),
			})
		case strings.Contains(r.URL.Path, "/git/blobs/blobsha"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": base64.StdEncoding.EncodeToString([]byte(content)), "encoding": "base64",
			})
		case r.Method == http.MethodPut:
			t.Fatal("unexpected PUT when remote content matches")
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	p := &Publisher{APIBase: srv.URL, Token: "t", Repo: "Genry72/freevless", Branch: "master", Client: srv.Client()}
	changed, err := p.PublishFile(context.Background(), "vps.txt", content)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}
