package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	store    *Store
	upstream *httputil.ReverseProxy
}

func NewServer(store *Store) *Server {
	upstreamURL, _ := url.Parse("https://registry.npmjs.org")
	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	originalDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		originalDirector(r)
		r.Host = upstreamURL.Host
		r.Header.Set("X-Forwarded-Host", r.Host)
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("set-cookie")
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeAPIError(w, http.StatusBadGateway, fmt.Sprintf("npm upstream proxy failed: %v", err))
	}
	return &Server{
		store:    store,
		upstream: proxy,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/auth/register" && r.Method == http.MethodPost:
		s.handleRegister(w, r)
	case r.URL.Path == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r)
	case r.URL.Path == "/auth/whoami" && r.Method == http.MethodGet:
		s.handleWhoAmI(w, r)
	case r.URL.Path == "/-/whoami" && r.Method == http.MethodGet:
		s.handleWhoAmI(w, r)
	case r.URL.Path == "/search" && r.Method == http.MethodGet:
		s.handleSearch(w, r)
	case strings.HasPrefix(r.URL.Path, "/packages/"):
		s.handlePackages(w, r)
	default:
		s.handleRootCompat(w, r)
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	_, token, err := s.store.RegisterUser(req.Username, req.Email, req.Password)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"token": token})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, token, err := s.store.LoginUser(req.Username, req.Password)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "username": user.Username})
}

func (s *Server) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	user, err := s.requireUser(r)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"username": user.Username})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	results, err := s.store.SearchPackages(r.URL.Query().Get("q"), r.URL.Query().Get("domain"), r.URL.Query().Get("type"))
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	total := len(results)

	// Apply pagination.
	limit := 20
	offset := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
			if limit > 100 {
				limit = 100
			}
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	if offset > len(results) {
		offset = len(results)
	}
	results = results[offset:]
	if limit < len(results) {
		results = results[:limit]
	}

	writeJSON(w, http.StatusOK, SearchResponse{Packages: results, Total: total})
}

func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/packages/")
	parts := splitPath(trimmed)
	if len(parts) == 0 || parts[0] == "" {
		writeAPIError(w, http.StatusNotFound, "not found")
		return
	}
	name, err := url.PathUnescape(parts[0])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid package name")
		return
	}

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGetPackage(w, r, name, false)
	case len(parts) == 1 && r.Method == http.MethodPut:
		s.handlePublish(w, r, name)
	case len(parts) == 2 && parts[1] == "dist-tags" && r.Method == http.MethodGet:
		s.handleGetDistTags(w, r, name)
	case len(parts) == 3 && parts[1] == "dist-tags" && r.Method == http.MethodPut:
		s.handleSetDistTag(w, r, name, parts[2])
	case len(parts) == 3 && parts[1] == "-" && r.Method == http.MethodGet:
		s.handleDownload(w, r, name, parts[2])
	case len(parts) == 2 && r.Method == http.MethodGet:
		s.handleGetVersion(w, r, name, parts[1])
	case len(parts) == 2 && r.Method == http.MethodDelete:
		s.handleDeleteVersion(w, r, name, parts[1])
	default:
		writeAPIError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleRootCompat(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		writeJSON(w, http.StatusOK, map[string]string{"service": "pinix-registry"})
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	parts := splitPath(trimmed)
	if len(parts) == 0 || parts[0] == "" {
		writeAPIError(w, http.StatusNotFound, "not found")
		return
	}
	name, err := url.PathUnescape(parts[0])
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid package name")
		return
	}

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGetPackage(w, r, name, true)
	case len(parts) == 1 && r.Method == http.MethodPut:
		s.handlePublish(w, r, name)
	case len(parts) == 3 && parts[1] == "-" && r.Method == http.MethodGet:
		s.handleDownloadCompat(w, r, name, parts[2])
	default:
		s.proxyToNPM(w, r)
	}
}

func (s *Server) handleGetPackage(w http.ResponseWriter, r *http.Request, name string, npmCompat bool) {
	pkg, versions, tags, err := s.store.GetPackage(name)
	if err != nil {
		if npmCompat && errors.Is(err, ErrNotFound) {
			s.proxyToNPM(w, r)
			return
		}
		s.writeStoreError(w, err)
		return
	}

	if npmCompat {
		writeJSON(w, http.StatusOK, s.buildNPMDocument(r, pkg, versions, tags))
		return
	}
	writeJSON(w, http.StatusOK, s.buildRegistryDocument(r, pkg, versions, tags))
}

func (s *Server) handleGetVersion(w http.ResponseWriter, r *http.Request, name, version string) {
	pkg, item, err := s.store.GetVersion(name, version)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.buildVersionResponse(r, pkg, item))
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, name, fileName string) {
	version, ok := parseTarballVersion(name, fileName)
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid tarball name")
		return
	}
	pkg, item, err := s.store.GetVersion(name, version)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if pkg.Type == "edge-clip" || item.TarballPath == "" {
		writeAPIError(w, http.StatusNotFound, "tarball not found")
		return
	}
	http.ServeFile(w, r, item.TarballPath)
}

func (s *Server) handleDownloadCompat(w http.ResponseWriter, r *http.Request, name, fileName string) {
	if _, _, _, err := s.store.GetPackage(name); err != nil {
		if errors.Is(err, ErrNotFound) {
			s.proxyToNPM(w, r)
			return
		}
		s.writeStoreError(w, err)
		return
	}
	s.handleDownload(w, r, name, fileName)
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request, name string) {
	user, err := s.requireUser(r)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	payload, err := s.parsePublishRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := payload.Manifest.Validate(name); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.Manifest.Type == "clip" && len(payload.Tarball) == 0 {
		writeAPIError(w, http.StatusBadRequest, "clip package requires tarball")
		return
	}
	if payload.Manifest.Type == "edge-clip" {
		payload.Tarball = nil
	}
	_, version, err := s.store.UpsertPackage(user, payload)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"name": name, "version": version.Version, "tag": coalesceString(payload.Tag, "latest")})
}

func (s *Server) handleDeleteVersion(w http.ResponseWriter, r *http.Request, name, version string) {
	user, err := s.requireUser(r)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if err := s.store.DeleteVersion(user, name, version); err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": fmt.Sprintf("%s@%s", name, version)})
}

func (s *Server) handleGetDistTags(w http.ResponseWriter, r *http.Request, name string) {
	tags, err := s.store.GetDistTags(name)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tags)
}

func (s *Server) handleSetDistTag(w http.ResponseWriter, r *http.Request, name, tag string) {
	user, err := s.requireUser(r)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	version, err := parseDistTagBody(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetDistTag(user, name, tag, version); err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tag": tag, "version": version})
}

func (s *Server) buildRegistryDocument(r *http.Request, pkg PackageRecord, versions []VersionRecord, tags map[string]string) RegistryPackageDocument {
	doc := RegistryPackageDocument{
		Name:        pkg.Name,
		Type:        pkg.Type,
		Description: pkg.Description,
		Domain:      pkg.Domain,
		Author:      decodeAuthor(pkg.AuthorJSON),
		License:     pkg.License,
		Repository:  pkg.Repository,
		Readme:      pkg.Readme,
		DistTags:    tags,
		Versions:    map[string]RegistryVersionDocument{},
		Access:      pkg.Access,
		Created:     pkg.Created,
		Modified:    pkg.Modified,
	}
	for _, version := range versions {
		doc.Versions[version.Version] = RegistryVersionDocument{
			Pinix:      json.RawMessage(version.ManifestJSON),
			Dist:       s.distInfo(r, pkg.Name, version),
			Deprecated: version.DeprecatedMessage,
		}
	}
	return doc
}

func (s *Server) buildVersionResponse(r *http.Request, pkg PackageRecord, version VersionRecord) VersionResponse {
	return VersionResponse{
		Name:        pkg.Name,
		Version:     version.Version,
		Pinix:       json.RawMessage(version.ManifestJSON),
		Dist:        s.distInfo(r, pkg.Name, version),
		Deprecated:  version.DeprecatedMessage,
		Created:     version.Created,
		Modified:    pkg.Modified,
		PackageType: pkg.Type,
	}
}

func (s *Server) buildNPMDocument(r *http.Request, pkg PackageRecord, versions []VersionRecord, tags map[string]string) map[string]any {
	versionMap := map[string]any{}
	timeMap := map[string]string{
		"created":  pkg.Created.Format(time.RFC3339),
		"modified": pkg.Modified.Format(time.RFC3339),
	}
	for _, version := range versions {
		decoded := map[string]any{}
		if err := json.Unmarshal([]byte(version.ManifestJSON), &decoded); err != nil {
			log.Printf("decode manifest for npm document: %v", err)
			continue
		}
		decoded["dist"] = s.distInfo(r, pkg.Name, version)
		decoded["_id"] = pkg.Name + "@" + version.Version
		if version.DeprecatedMessage != "" {
			decoded["deprecated"] = version.DeprecatedMessage
		}
		versionMap[version.Version] = decoded
		timeMap[version.Version] = version.Created.Format(time.RFC3339)
	}

	doc := map[string]any{
		"name":        pkg.Name,
		"description": pkg.Description,
		"dist-tags":   tags,
		"versions":    versionMap,
		"time":        timeMap,
		"readme":      pkg.Readme,
	}
	if pkg.License != "" {
		doc["license"] = pkg.License
	}
	if pkg.Repository != "" {
		doc["repository"] = pkg.Repository
	}
	return doc
}

func (s *Server) distInfo(r *http.Request, name string, version VersionRecord) *DistInfo {
	if version.TarballPath == "" {
		return nil
	}
	base := requestBaseURL(r)
	encodedName := url.PathEscape(name)
	return &DistInfo{
		Tarball: fmt.Sprintf("%s/packages/%s/-/%s-%s.tgz", base, encodedName, encodedName, version.Version),
		Shasum:  version.Shasum,
		Size:    version.Size,
	}
}

func (s *Server) parsePublishRequest(r *http.Request) (PublishPayload, error) {
	contentType := r.Header.Get("Content-Type")
	if strings.HasPrefix(contentType, "multipart/form-data") {
		return parseMultipartPublish(r)
	}
	return parseJSONPublish(r)
}

func parseMultipartPublish(r *http.Request) (PublishPayload, error) {
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		return PublishPayload{}, fmt.Errorf("parse multipart form: %w", err)
	}
	manifestText := firstNonEmpty(
		r.FormValue("manifest"),
		r.FormValue("pinix"),
		r.FormValue("pinix.json"),
	)
	if manifestText == "" {
		return PublishPayload{}, fmt.Errorf("manifest field is required")
	}
	payload := PublishPayload{Tag: strings.TrimSpace(r.FormValue("tag")), Readme: r.FormValue("readme")}
	payload.ManifestRaw = json.RawMessage(strings.TrimSpace(manifestText))
	if err := json.Unmarshal(payload.ManifestRaw, &payload.Manifest); err != nil {
		return PublishPayload{}, fmt.Errorf("invalid manifest JSON: %w", err)
	}

	file, _, err := r.FormFile("tarball")
	if err != nil {
		if !errors.Is(err, http.ErrMissingFile) {
			return PublishPayload{}, fmt.Errorf("read tarball: %w", err)
		}
		return payload, nil
	}
	defer file.Close()
	payload.Tarball, err = io.ReadAll(file)
	if err != nil {
		return PublishPayload{}, fmt.Errorf("read tarball: %w", err)
	}
	return payload, nil
}

func parseJSONPublish(r *http.Request) (PublishPayload, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return PublishPayload{}, err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return PublishPayload{}, fmt.Errorf("request body is required")
	}

	if bytes.Contains(body, []byte(`"_attachments"`)) {
		return parseNPMPublish(body)
	}

	var raw struct {
		Manifest json.RawMessage `json:"manifest"`
		Pinix    json.RawMessage `json:"pinix"`
		Tarball  string          `json:"tarball"`
		Tag      string          `json:"tag"`
		Readme   string          `json:"readme"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return PublishPayload{}, fmt.Errorf("invalid JSON body: %w", err)
	}
	manifestRaw := raw.Manifest
	if len(manifestRaw) == 0 {
		manifestRaw = raw.Pinix
	}
	if len(manifestRaw) == 0 {
		return PublishPayload{}, fmt.Errorf("manifest is required")
	}
	payload := PublishPayload{ManifestRaw: manifestRaw, Tag: strings.TrimSpace(raw.Tag), Readme: raw.Readme}
	if err := json.Unmarshal(manifestRaw, &payload.Manifest); err != nil {
		return PublishPayload{}, fmt.Errorf("invalid manifest JSON: %w", err)
	}
	if strings.TrimSpace(raw.Tarball) != "" {
		payload.Tarball, err = base64.StdEncoding.DecodeString(raw.Tarball)
		if err != nil {
			payload.Tarball, err = base64.RawStdEncoding.DecodeString(raw.Tarball)
			if err != nil {
				return PublishPayload{}, fmt.Errorf("invalid tarball base64")
			}
		}
	}
	return payload, nil
}

func parseNPMPublish(body []byte) (PublishPayload, error) {
	var req struct {
		Name        string                     `json:"name"`
		Versions    map[string]json.RawMessage `json:"versions"`
		DistTags    map[string]string          `json:"dist-tags"`
		Attachments map[string]struct {
			Data string `json:"data"`
		} `json:"_attachments"`
		Readme string `json:"readme"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return PublishPayload{}, fmt.Errorf("invalid npm publish payload: %w", err)
	}
	if len(req.Versions) == 0 {
		return PublishPayload{}, fmt.Errorf("versions is required")
	}

	var version string
	var manifestRaw json.RawMessage
	for k, v := range req.Versions {
		version = k
		manifestRaw = v
		break
	}
	var manifest PinixManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return PublishPayload{}, fmt.Errorf("invalid manifest in versions: %w", err)
	}
	if manifest.Name == "" {
		manifest.Name = req.Name
	}
	if manifest.Version == "" {
		manifest.Version = version
	}
	payload := PublishPayload{Manifest: manifest, ManifestRaw: manifestRaw, Readme: req.Readme}
	if tag, ok := req.DistTags["latest"]; ok && tag == version {
		payload.Tag = "latest"
	}
	for _, attachment := range req.Attachments {
		decoded, err := base64.StdEncoding.DecodeString(attachment.Data)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(attachment.Data)
			if err != nil {
				return PublishPayload{}, fmt.Errorf("invalid attachment data")
			}
		}
		payload.Tarball = decoded
		break
	}
	return payload, nil
}

func parseDistTagBody(body io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", fmt.Errorf("version is required")
	}
	if strings.HasPrefix(trimmed, "{") {
		var req struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(data, &req); err != nil {
			return "", fmt.Errorf("invalid JSON body")
		}
		trimmed = strings.TrimSpace(req.Version)
	}
	trimmed = strings.Trim(trimmed, `"`)
	if trimmed == "" {
		return "", fmt.Errorf("version is required")
	}
	return trimmed, nil
}

func (s *Server) requireUser(r *http.Request) (UserRecord, error) {
	return s.store.UserByToken(parseBearerToken(r))
}

func (s *Server) proxyToNPM(w http.ResponseWriter, r *http.Request) {
	s.upstream.ServeHTTP(w, r)
}

func (s *Server) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, ErrForbidden):
		writeAPIError(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrConflict), errors.Is(err, ErrPackageExists):
		writeAPIError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not found")
	default:
		writeAPIError(w, http.StatusInternalServerError, "internal server error")
	}
}

func splitPath(value string) []string {
	trimmed := strings.Trim(value, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func parseTarballVersion(name, fileName string) (string, bool) {
	cleanName := path.Base(name)
	prefix := cleanName + "-"
	if !strings.HasPrefix(fileName, prefix) || !strings.HasSuffix(fileName, ".tgz") {
		return "", false
	}
	version := strings.TrimSuffix(strings.TrimPrefix(fileName, prefix), ".tgz")
	return version, version != ""
}

func decodeAuthor(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	var decoded string
	if err := json.Unmarshal([]byte(value), &decoded); err != nil {
		return strings.TrimSpace(value)
	}
	return decoded
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
