package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegistryPublishSearchAndDownload(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	ts := httptest.NewServer(NewServer(store))
	defer ts.Close()

	token := registerTestUser(t, ts.URL)
	tarball := []byte("fake tgz bytes")
	manifest := map[string]any{
		"name":        "test-clip",
		"version":     "0.1.0",
		"type":        "clip",
		"description": "test package",
		"commands": []map[string]any{{
			"name": "run",
		}},
	}

	publishPackage(t, ts.URL, token, manifest, tarball)

	whoamiReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/auth/whoami", nil)
	whoamiReq.Header.Set("Authorization", "Bearer "+token)
	whoami := doJSONRequest[map[string]string](t, whoamiReq, http.StatusOK)
	if whoami["username"] != "demo" {
		t.Fatalf("unexpected whoami response: %#v", whoami)
	}

	pkgReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/packages/test-clip", nil)
	pkgDoc := doJSONRequest[RegistryPackageDocument](t, pkgReq, http.StatusOK)
	if pkgDoc.DistTags["latest"] != "0.1.0" {
		t.Fatalf("unexpected latest dist-tag: %#v", pkgDoc.DistTags)
	}
	if _, ok := pkgDoc.Versions["0.1.0"]; !ok {
		t.Fatalf("missing published version: %#v", pkgDoc.Versions)
	}

	searchReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/search?q=test", nil)
	searchResp := doJSONRequest[SearchResponse](t, searchReq, http.StatusOK)
	if searchResp.Total != 1 || len(searchResp.Packages) != 1 {
		t.Fatalf("unexpected search response: %#v", searchResp)
	}

	tagReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/packages/test-clip/dist-tags/beta", bytes.NewBufferString(`"0.1.0"`))
	tagReq.Header.Set("Authorization", "Bearer "+token)
	tagReq.Header.Set("Content-Type", "application/json")
	_ = doJSONRequest[map[string]string](t, tagReq, http.StatusOK)

	listTagsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/packages/test-clip/dist-tags", nil)
	tags := doJSONRequest[map[string]string](t, listTagsReq, http.StatusOK)
	if tags["beta"] != "0.1.0" {
		t.Fatalf("unexpected dist-tags: %#v", tags)
	}

	downloadReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/packages/test-clip/-/test-clip-0.1.0.tgz", nil)
	downloadResp, err := http.DefaultClient.Do(downloadReq)
	if err != nil {
		t.Fatalf("download request: %v", err)
	}
	defer downloadResp.Body.Close()
	if downloadResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(downloadResp.Body)
		t.Fatalf("unexpected download status %d: %s", downloadResp.StatusCode, body)
	}
	gotTarball, err := io.ReadAll(downloadResp.Body)
	if err != nil {
		t.Fatalf("read download body: %v", err)
	}
	if !bytes.Equal(gotTarball, tarball) {
		t.Fatalf("unexpected tarball bytes: %q", gotTarball)
	}

	npmReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/test-clip", nil)
	npmDoc := doJSONRequest[map[string]any](t, npmReq, http.StatusOK)
	distTags, ok := npmDoc["dist-tags"].(map[string]any)
	if !ok || distTags["latest"] != "0.1.0" {
		t.Fatalf("unexpected npm document: %#v", npmDoc)
	}
}

func registerTestUser(t *testing.T, baseURL string) string {
	t.Helper()
	body := bytes.NewBufferString(`{"username":"demo","email":"demo@example.com","password":"secret"}`)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/auth/register", body)
	req.Header.Set("Content-Type", "application/json")
	resp := doJSONRequest[map[string]string](t, req, http.StatusCreated)
	if resp["token"] == "" {
		t.Fatalf("missing token in register response: %#v", resp)
	}
	return resp["token"]
}

func publishPackage(t *testing.T, baseURL, token string, manifest map[string]any, tarball []byte) {
	t.Helper()
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	if err := writer.WriteField("manifest", string(manifestJSON)); err != nil {
		t.Fatalf("write manifest field: %v", err)
	}
	file, err := writer.CreateFormFile("tarball", "test-clip-0.1.0.tgz")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := file.Write(tarball); err != nil {
		t.Fatalf("write tarball: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	req, _ := http.NewRequest(http.MethodPut, baseURL+"/packages/test-clip", body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	_ = doJSONRequest[map[string]string](t, req, http.StatusCreated)
}

func doJSONRequest[T any](t *testing.T, req *http.Request, wantStatus int) T {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request %s %s: %v", req.Method, req.URL.String(), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("unexpected status %d for %s %s: %s", resp.StatusCode, req.Method, req.URL.String(), body)
	}
	var value T
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("decode response JSON: %v; body=%s", err, body)
	}
	return value
}
