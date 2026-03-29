package main

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var semverPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

type CommandInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Input       string `json:"input,omitempty"`
	Output      string `json:"output,omitempty"`
}

type DependencySpec struct {
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
}

type PinixManifest struct {
	Name         string                        `json:"name"`
	Version      string                        `json:"version"`
	Type         string                        `json:"type"`
	Description  string                        `json:"description"`
	Domain       string                        `json:"domain,omitempty"`
	Runtime      string                        `json:"runtime,omitempty"`
	Main         string                        `json:"main,omitempty"`
	Web          string                        `json:"web,omitempty"`
	Commands     []CommandInfo                 `json:"commands"`
	Dependencies map[string]DependencySpec     `json:"dependencies,omitempty"`
	Patterns     []string                      `json:"patterns,omitempty"`
	License      string                        `json:"license,omitempty"`
	Repository   string                        `json:"repository,omitempty"`
	Author       string                        `json:"author,omitempty"`
}

type PublishPayload struct {
	Manifest    PinixManifest
	ManifestRaw json.RawMessage
	Tarball     []byte
	Tag         string
	Readme      string
}

type DistInfo struct {
	Tarball string `json:"tarball,omitempty"`
	Shasum  string `json:"shasum,omitempty"`
	Size    int64  `json:"size,omitempty"`
}

type RegistryVersionDocument struct {
	Pinix      json.RawMessage `json:"pinix"`
	Dist       *DistInfo       `json:"dist,omitempty"`
	Deprecated string          `json:"deprecated,omitempty"`
}

type RegistryPackageDocument struct {
	Name        string                             `json:"name"`
	Type        string                             `json:"type"`
	Description string                             `json:"description"`
	Domain      string                             `json:"domain,omitempty"`
	Author      string                             `json:"author,omitempty"`
	License     string                             `json:"license,omitempty"`
	Repository  string                             `json:"repository,omitempty"`
	Readme      string                             `json:"readme"`
	DistTags    map[string]string                  `json:"dist-tags"`
	Versions    map[string]RegistryVersionDocument `json:"versions"`
	Access      string                             `json:"access"`
	Created     time.Time                          `json:"created"`
	Modified    time.Time                          `json:"modified"`
}

type VersionResponse struct {
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Pinix       json.RawMessage `json:"pinix"`
	Dist        *DistInfo       `json:"dist,omitempty"`
	Deprecated  string          `json:"deprecated,omitempty"`
	Created     time.Time       `json:"created"`
	Modified    time.Time       `json:"modified"`
	PackageType string          `json:"type"`
}

type SearchResponse struct {
	Packages []SearchResult `json:"packages"`
	Total    int            `json:"total"`
}

type SearchResult struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Domain      string `json:"domain,omitempty"`
}

type PackageRecord struct {
	ID          int64
	Name        string
	OwnerUserID int64
	Type        string
	Description string
	Domain      string
	AuthorJSON  string
	License     string
	Repository  string
	Readme      string
	Access      string
	Created     time.Time
	Modified    time.Time
}

type VersionRecord struct {
	ID                int64
	PackageID         int64
	Version           string
	ManifestJSON      string
	ManifestPath      string
	TarballPath       string
	Shasum            string
	Size              int64
	DeprecatedMessage string
	Created           time.Time
}

type UserRecord struct {
	ID       int64
	Username string
	Email    string
}

type APIError struct {
	Error string `json:"error"`
}

func (m PinixManifest) Validate(expectedName string) error {
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("manifest.name is required")
	}
	if m.Name != expectedName {
		return fmt.Errorf("manifest.name must match path")
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("manifest.version is required")
	}
	if !semverPattern.MatchString(m.Version) {
		return fmt.Errorf("manifest.version must be semver")
	}
	if m.Type != "clip" && m.Type != "edge-clip" {
		return fmt.Errorf("manifest.type must be clip or edge-clip")
	}
	if strings.TrimSpace(m.Description) == "" {
		return fmt.Errorf("manifest.description is required")
	}
	if len(m.Commands) == 0 {
		return fmt.Errorf("manifest.commands is required")
	}
	return nil
}

func storageName(name string) string {
	return url.PathEscape(name)
}

func newToken() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token := hex.EncodeToString(buf)
	hash := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(hash[:]), nil
}

func shasumHex(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, APIError{Error: message})
}

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	} else if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func parseBearerToken(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	if value == "" {
		return ""
	}
	parts := strings.SplitN(value, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func decodeMaybeJSON[T any](data string, target *T) error {
	return json.Unmarshal([]byte(data), target)
}
