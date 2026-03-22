package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("conflict")
	ErrForbidden     = errors.New("forbidden")
	ErrUnauthorized  = errors.New("unauthorized")
	ErrPackageExists = errors.New("package already exists")
)

type Store struct {
	db          *sql.DB
	dataDir     string
	packagesDir string
	tarballsDir string
}

func NewStore(dataDir string) (*Store, error) {
	packagesDir := filepath.Join(dataDir, "packages")
	tarballsDir := filepath.Join(dataDir, "tarballs")
	if err := os.MkdirAll(packagesDir, 0o755); err != nil {
		return nil, fmt.Errorf("create packages dir: %w", err)
	}
	if err := os.MkdirAll(tarballsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create tarballs dir: %w", err)
	}

	dsn := filepath.Join(dataDir, "registry.db")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	store := &Store{db: db, dataDir: dataDir, packagesDir: packagesDir, tarballsDir: tarballsDir}
	if err := store.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initSchema() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	statements := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS packages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL UNIQUE,
			owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
			type TEXT NOT NULL,
			description TEXT NOT NULL,
			domain TEXT NOT NULL DEFAULT '',
			author_json TEXT NOT NULL DEFAULT '',
			license TEXT NOT NULL DEFAULT '',
			repository TEXT NOT NULL DEFAULT '',
			readme TEXT NOT NULL DEFAULT '',
			access TEXT NOT NULL DEFAULT 'public',
			created_at TEXT NOT NULL,
			modified_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS package_versions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			package_id INTEGER NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
			version TEXT NOT NULL,
			manifest_json TEXT NOT NULL,
			manifest_path TEXT NOT NULL,
			tarball_path TEXT NOT NULL DEFAULT '',
			shasum TEXT NOT NULL DEFAULT '',
			size INTEGER NOT NULL DEFAULT 0,
			deprecated_message TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			UNIQUE(package_id, version)
		);`,
		`CREATE TABLE IF NOT EXISTS dist_tags (
			package_id INTEGER NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
			tag TEXT NOT NULL,
			version TEXT NOT NULL,
			PRIMARY KEY(package_id, tag)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_package_versions_package_id ON package_versions(package_id);`,
		`CREATE INDEX IF NOT EXISTS idx_dist_tags_package_id ON dist_tags(package_id);`,
	}

	for _, stmt := range statements {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("init schema: %w", err)
		}
	}
	return nil
}

func (s *Store) RegisterUser(username, email, password string) (UserRecord, string, error) {
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	if username == "" || email == "" || password == "" {
		return UserRecord{}, "", fmt.Errorf("username, email, and password are required")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return UserRecord{}, "", err
	}
	token, tokenHash, err := newToken()
	if err != nil {
		return UserRecord{}, "", err
	}

	now := time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return UserRecord{}, "", err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`INSERT INTO users(username, email, password_hash, created_at) VALUES(?, ?, ?, ?)`, username, email, string(hash), now.Format(time.RFC3339Nano))
	if err != nil {
		if isUniqueConstraint(err) {
			return UserRecord{}, "", ErrConflict
		}
		return UserRecord{}, "", err
	}
	userID, err := res.LastInsertId()
	if err != nil {
		return UserRecord{}, "", err
	}
	if _, err := tx.Exec(`INSERT INTO tokens(user_id, token_hash, created_at) VALUES(?, ?, ?)`, userID, tokenHash, now.Format(time.RFC3339Nano)); err != nil {
		return UserRecord{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return UserRecord{}, "", err
	}

	return UserRecord{ID: userID, Username: username, Email: email}, token, nil
}

func (s *Store) LoginUser(username, password string) (UserRecord, string, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return UserRecord{}, "", fmt.Errorf("username and password are required")
	}

	var user UserRecord
	var passwordHash string
	row := s.db.QueryRow(`SELECT id, username, email, password_hash FROM users WHERE username = ?`, username)
	if err := row.Scan(&user.ID, &user.Username, &user.Email, &passwordHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserRecord{}, "", ErrUnauthorized
		}
		return UserRecord{}, "", err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
		return UserRecord{}, "", ErrUnauthorized
	}
	token, err := s.IssueToken(user.ID)
	if err != nil {
		return UserRecord{}, "", err
	}
	return user, token, nil
}

func (s *Store) IssueToken(userID int64) (string, error) {
	token, tokenHash, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(`INSERT INTO tokens(user_id, token_hash, created_at) VALUES(?, ?, ?)`, userID, tokenHash, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return "", err
	}
	return token, nil

}

func (s *Store) UserByToken(token string) (UserRecord, error) {
	if strings.TrimSpace(token) == "" {
		return UserRecord{}, ErrUnauthorized
	}
	hash := sha256Hex(token)
	row := s.db.QueryRow(`
		SELECT u.id, u.username, u.email
		FROM tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = ?
	`, hash)
	var user UserRecord
	if err := row.Scan(&user.ID, &user.Username, &user.Email); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserRecord{}, ErrUnauthorized
		}
		return UserRecord{}, err
	}
	return user, nil
}

func (s *Store) UpsertPackage(owner UserRecord, payload PublishPayload) (PackageRecord, VersionRecord, error) {
	now := time.Now().UTC()
	manifest := payload.Manifest
	manifestPath := filepath.Join(s.packagesDir, storageName(manifest.Name), storageName(manifest.Version), "pinix.json")
	tarballPath := ""
	shasum := ""
	var size int64

	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		return PackageRecord{}, VersionRecord{}, err
	}
	if err := os.WriteFile(manifestPath, payload.ManifestRaw, 0o644); err != nil {
		return PackageRecord{}, VersionRecord{}, err
	}

	// Check ownership, type, and version conflict BEFORE writing files
	tx, err := s.db.Begin()
	if err != nil {
		s.cleanupPaths([]string{manifestPath})
		return PackageRecord{}, VersionRecord{}, err
	}
	defer tx.Rollback()

	pkg, err := s.packageForUpdate(tx, manifest.Name)
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.cleanupPaths([]string{manifestPath})
		return PackageRecord{}, VersionRecord{}, err
	}
	if err == nil && pkg.OwnerUserID != owner.ID {
		s.cleanupPaths([]string{manifestPath})
		return PackageRecord{}, VersionRecord{}, ErrForbidden
	}
	if err == nil && pkg.Type != manifest.Type {
		s.cleanupPaths([]string{manifestPath})
		return PackageRecord{}, VersionRecord{}, fmt.Errorf("package type mismatch")
	}
	if err == nil {
		var versionID int64
		if err := tx.QueryRow(`SELECT id FROM package_versions WHERE package_id = ? AND version = ?`, pkg.ID, manifest.Version).Scan(&versionID); err == nil {
			s.cleanupPaths([]string{manifestPath})
			return PackageRecord{}, VersionRecord{}, ErrConflict
		} else if !errors.Is(err, sql.ErrNoRows) {
			s.cleanupPaths([]string{manifestPath})
			return PackageRecord{}, VersionRecord{}, err
		}
	}

	// Safe to write tarball now — no conflict
	cleanupFiles := []string{manifestPath}
	if len(payload.Tarball) > 0 {
		tarballPath = filepath.Join(s.tarballsDir, storageName(manifest.Name), fmt.Sprintf("%s-%s.tgz", storageName(manifest.Name), storageName(manifest.Version)))
		if err := os.MkdirAll(filepath.Dir(tarballPath), 0o755); err != nil {
			return PackageRecord{}, VersionRecord{}, err
		}
		if err := os.WriteFile(tarballPath, payload.Tarball, 0o644); err != nil {
			return PackageRecord{}, VersionRecord{}, err
		}
		cleanupFiles = append(cleanupFiles, tarballPath)
		shasum = shasumHex(payload.Tarball)
		size = int64(len(payload.Tarball))
	}

	authorJSON := ""
	if payload.Manifest.Author != nil {
		encoded, err := jsonMarshal(payload.Manifest.Author)
		if err != nil {
			s.cleanupPaths(cleanupFiles)
			return PackageRecord{}, VersionRecord{}, err
		}
		authorJSON = string(encoded)
	}

	if errors.Is(err, ErrNotFound) {
		res, err := tx.Exec(`
			INSERT INTO packages(name, owner_user_id, type, description, domain, author_json, license, repository, readme, access, created_at, modified_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'public', ?, ?)
		`, manifest.Name, owner.ID, manifest.Type, manifest.Description, manifest.Domain, authorJSON, manifest.License, manifest.Repository, payload.Readme, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		if err != nil {
			s.cleanupPaths(cleanupFiles)
			if isUniqueConstraint(err) {
				return PackageRecord{}, VersionRecord{}, ErrPackageExists
			}
			return PackageRecord{}, VersionRecord{}, err
		}
		pkgID, err := res.LastInsertId()
		if err != nil {
			s.cleanupPaths(cleanupFiles)
			return PackageRecord{}, VersionRecord{}, err
		}
		pkg = PackageRecord{
			ID:          pkgID,
			Name:        manifest.Name,
			OwnerUserID: owner.ID,
			Type:        manifest.Type,
			Description: manifest.Description,
			Domain:      manifest.Domain,
			AuthorJSON:  authorJSON,
			License:     manifest.License,
			Repository:  manifest.Repository,
			Readme:      payload.Readme,
			Access:      "public",
			Created:     now,
			Modified:    now,
		}
	} else {
		if _, err := tx.Exec(`
			UPDATE packages
			SET description = ?, domain = ?, author_json = ?, license = ?, repository = ?, readme = ?, modified_at = ?
			WHERE id = ?
		`, manifest.Description, manifest.Domain, authorJSON, manifest.License, manifest.Repository, coalesceString(payload.Readme, pkg.Readme), now.Format(time.RFC3339Nano), pkg.ID); err != nil {
			s.cleanupPaths(cleanupFiles)
			return PackageRecord{}, VersionRecord{}, err
		}
		pkg.Description = manifest.Description
		pkg.Domain = manifest.Domain
		pkg.AuthorJSON = authorJSON
		pkg.License = manifest.License
		pkg.Repository = manifest.Repository
		if payload.Readme != "" {
			pkg.Readme = payload.Readme
		}
		pkg.Modified = now
	}

	res, err := tx.Exec(`
		INSERT INTO package_versions(package_id, version, manifest_json, manifest_path, tarball_path, shasum, size, deprecated_message, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, '', ?)
	`, pkg.ID, manifest.Version, string(payload.ManifestRaw), manifestPath, tarballPath, shasum, size, now.Format(time.RFC3339Nano))
	if err != nil {
		s.cleanupPaths(cleanupFiles)
		if isUniqueConstraint(err) {
			return PackageRecord{}, VersionRecord{}, ErrConflict
		}
		return PackageRecord{}, VersionRecord{}, err
	}
	versionID, err := res.LastInsertId()
	if err != nil {
		s.cleanupPaths(cleanupFiles)
		return PackageRecord{}, VersionRecord{}, err
	}

	tag := strings.TrimSpace(payload.Tag)
	if tag == "" {
		tag = "latest"
	}
	if _, err := tx.Exec(`INSERT INTO dist_tags(package_id, tag, version) VALUES(?, ?, ?) ON CONFLICT(package_id, tag) DO UPDATE SET version = excluded.version`, pkg.ID, tag, manifest.Version); err != nil {
		s.cleanupPaths(cleanupFiles)
		return PackageRecord{}, VersionRecord{}, err
	}
	if tag != "latest" {
		var latestVersion string
		latestErr := tx.QueryRow(`SELECT version FROM dist_tags WHERE package_id = ? AND tag = 'latest'`, pkg.ID).Scan(&latestVersion)
		if errors.Is(latestErr, sql.ErrNoRows) {
			if _, err := tx.Exec(`INSERT INTO dist_tags(package_id, tag, version) VALUES(?, 'latest', ?)`, pkg.ID, manifest.Version); err != nil {
				s.cleanupPaths(cleanupFiles)
				return PackageRecord{}, VersionRecord{}, err
			}
		} else if latestErr != nil {
			s.cleanupPaths(cleanupFiles)
			return PackageRecord{}, VersionRecord{}, latestErr
		}
	}

	if err := tx.Commit(); err != nil {
		s.cleanupPaths(cleanupFiles)
		return PackageRecord{}, VersionRecord{}, err
	}

	return pkg, VersionRecord{
		ID:           versionID,
		PackageID:    pkg.ID,
		Version:      manifest.Version,
		ManifestJSON: string(payload.ManifestRaw),
		ManifestPath: manifestPath,
		TarballPath:  tarballPath,
		Shasum:       shasum,
		Size:         size,
		Created:      now,
	}, nil
}

func (s *Store) packageForUpdate(tx *sql.Tx, name string) (PackageRecord, error) {
	var pkg PackageRecord
	var createdAt, modifiedAt string
	row := tx.QueryRow(`SELECT id, name, owner_user_id, type, description, domain, author_json, license, repository, readme, access, created_at, modified_at FROM packages WHERE name = ?`, name)
	if err := row.Scan(&pkg.ID, &pkg.Name, &pkg.OwnerUserID, &pkg.Type, &pkg.Description, &pkg.Domain, &pkg.AuthorJSON, &pkg.License, &pkg.Repository, &pkg.Readme, &pkg.Access, &createdAt, &modifiedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PackageRecord{}, ErrNotFound
		}
		return PackageRecord{}, err
	}
	if err := parseTimes(&pkg.Created, createdAt, &pkg.Modified, modifiedAt); err != nil {
		return PackageRecord{}, err
	}
	return pkg, nil
}

func (s *Store) GetPackage(name string) (PackageRecord, []VersionRecord, map[string]string, error) {
	var pkg PackageRecord
	var createdAt, modifiedAt string
	row := s.db.QueryRow(`SELECT id, name, owner_user_id, type, description, domain, author_json, license, repository, readme, access, created_at, modified_at FROM packages WHERE name = ?`, name)
	if err := row.Scan(&pkg.ID, &pkg.Name, &pkg.OwnerUserID, &pkg.Type, &pkg.Description, &pkg.Domain, &pkg.AuthorJSON, &pkg.License, &pkg.Repository, &pkg.Readme, &pkg.Access, &createdAt, &modifiedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PackageRecord{}, nil, nil, ErrNotFound
		}
		return PackageRecord{}, nil, nil, err
	}
	if err := parseTimes(&pkg.Created, createdAt, &pkg.Modified, modifiedAt); err != nil {
		return PackageRecord{}, nil, nil, err
	}

	versions, err := s.getPackageVersions(pkg.ID)
	if err != nil {
		return PackageRecord{}, nil, nil, err
	}
	tags, err := s.GetDistTags(name)
	if err != nil {
		return PackageRecord{}, nil, nil, err
	}
	return pkg, versions, tags, nil
}

func (s *Store) GetVersion(name, version string) (PackageRecord, VersionRecord, error) {
	pkg, versions, _, err := s.GetPackage(name)
	if err != nil {
		return PackageRecord{}, VersionRecord{}, err
	}
	for _, item := range versions {
		if item.Version == version {
			return pkg, item, nil
		}
	}
	return PackageRecord{}, VersionRecord{}, ErrNotFound
}

func (s *Store) getPackageVersions(packageID int64) ([]VersionRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, package_id, version, manifest_json, manifest_path, tarball_path, shasum, size, deprecated_message, created_at
		FROM package_versions
		WHERE package_id = ?
		ORDER BY created_at ASC
	`, packageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	versions := make([]VersionRecord, 0)
	for rows.Next() {
		var v VersionRecord
		var createdAt string
		if err := rows.Scan(&v.ID, &v.PackageID, &v.Version, &v.ManifestJSON, &v.ManifestPath, &v.TarballPath, &v.Shasum, &v.Size, &v.DeprecatedMessage, &createdAt); err != nil {
			return nil, err
		}
		parsed, err := time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			return nil, err
		}
		v.Created = parsed
		versions = append(versions, v)
	}
	return versions, rows.Err()
}

func (s *Store) SearchPackages(q, domain, packageType string) ([]SearchResult, error) {
	clauses := []string{"1 = 1"}
	args := []any{}
	if trimmed := strings.TrimSpace(q); trimmed != "" {
		clauses = append(clauses, "(name LIKE ? OR description LIKE ?)")
		term := "%" + trimmed + "%"
		args = append(args, term, term)
	}
	if trimmed := strings.TrimSpace(domain); trimmed != "" {
		clauses = append(clauses, "domain = ?")
		args = append(args, trimmed)
	}
	if trimmed := strings.TrimSpace(packageType); trimmed != "" {
		clauses = append(clauses, "type = ?")
		args = append(args, trimmed)
	}

	query := `SELECT id, name, description, type, domain FROM packages WHERE ` + strings.Join(clauses, " AND ") + ` ORDER BY modified_at DESC, name ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	results := make([]SearchResult, 0)
	for rows.Next() {
		var id int64
		var item SearchResult
		if err := rows.Scan(&id, &item.Name, &item.Description, &item.Type, &item.Domain); err != nil {
			return nil, err
		}
		item.Version, err = s.resolveLatestVersion(id)
		if err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}

func (s *Store) resolveLatestVersion(packageID int64) (string, error) {
	var version string
	err := s.db.QueryRow(`SELECT version FROM dist_tags WHERE package_id = ? AND tag = 'latest'`, packageID).Scan(&version)
	if err == nil {
		return version, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	err = s.db.QueryRow(`SELECT version FROM package_versions WHERE package_id = ? ORDER BY created_at DESC LIMIT 1`, packageID).Scan(&version)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return version, nil
}

func (s *Store) GetDistTags(name string) (map[string]string, error) {
	var packageID int64
	if err := s.db.QueryRow(`SELECT id FROM packages WHERE name = ?`, name).Scan(&packageID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	rows, err := s.db.Query(`SELECT tag, version FROM dist_tags WHERE package_id = ? ORDER BY tag ASC`, packageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tags := map[string]string{}
	for rows.Next() {
		var tag, version string
		if err := rows.Scan(&tag, &version); err != nil {
			return nil, err
		}
		tags[tag] = version
	}
	return tags, rows.Err()
}

func (s *Store) SetDistTag(owner UserRecord, name, tag, version string) error {
	pkg, err := s.getPackageRecord(name)
	if err != nil {
		return err
	}
	if pkg.OwnerUserID != owner.ID {
		return ErrForbidden
	}
	if _, _, err := s.GetVersion(name, version); err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO dist_tags(package_id, tag, version) VALUES(?, ?, ?) ON CONFLICT(package_id, tag) DO UPDATE SET version = excluded.version`, pkg.ID, tag, version)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE packages SET modified_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339Nano), pkg.ID)
	return err
}

func (s *Store) DeleteVersion(owner UserRecord, name, version string) error {
	pkg, err := s.getPackageRecord(name)
	if err != nil {
		return err
	}
	if pkg.OwnerUserID != owner.ID {
		return ErrForbidden
	}
	versionRecord, err := s.getVersionRecord(pkg.ID, version)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM package_versions WHERE id = ?`, versionRecord.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM dist_tags WHERE package_id = ? AND version = ?`, pkg.ID, version); err != nil {
		return err
	}

	remainingCount, err := countRows(tx, `SELECT COUNT(*) FROM package_versions WHERE package_id = ?`, pkg.ID)
	if err != nil {
		return err
	}
	if remainingCount == 0 {
		if _, err := tx.Exec(`DELETE FROM packages WHERE id = ?`, pkg.ID); err != nil {
			return err
		}
	} else {
		var hasLatest int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM dist_tags WHERE package_id = ? AND tag = 'latest'`, pkg.ID).Scan(&hasLatest); err != nil {
			return err
		}
		if hasLatest == 0 {
			var latestVersion string
			if err := tx.QueryRow(`SELECT version FROM package_versions WHERE package_id = ? ORDER BY created_at DESC LIMIT 1`, pkg.ID).Scan(&latestVersion); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO dist_tags(package_id, tag, version) VALUES(?, 'latest', ?)`, pkg.ID, latestVersion); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE packages SET modified_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339Nano), pkg.ID); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	cleanup := []string{versionRecord.ManifestPath}
	if versionRecord.TarballPath != "" {
		cleanup = append(cleanup, versionRecord.TarballPath)
	}
	s.cleanupPaths(cleanup)
	_ = os.Remove(filepath.Dir(versionRecord.ManifestPath))
	return nil
}

func (s *Store) getVersionRecord(packageID int64, version string) (VersionRecord, error) {
	var record VersionRecord
	var createdAt string
	row := s.db.QueryRow(`SELECT id, package_id, version, manifest_json, manifest_path, tarball_path, shasum, size, deprecated_message, created_at FROM package_versions WHERE package_id = ? AND version = ?`, packageID, version)
	if err := row.Scan(&record.ID, &record.PackageID, &record.Version, &record.ManifestJSON, &record.ManifestPath, &record.TarballPath, &record.Shasum, &record.Size, &record.DeprecatedMessage, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VersionRecord{}, ErrNotFound
		}
		return VersionRecord{}, err
	}
	parsed, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return VersionRecord{}, err
	}
	record.Created = parsed
	return record, nil
}

func (s *Store) getPackageRecord(name string) (PackageRecord, error) {
	pkg, _, _, err := s.GetPackage(name)
	return pkg, err
}

func (s *Store) cleanupPaths(paths []string) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		_ = os.Remove(p)
	}
}

func countRows(tx *sql.Tx, query string, args ...any) (int, error) {
	var count int
	err := tx.QueryRow(query, args...).Scan(&count)
	return count, err
}

func isUniqueConstraint(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "unique")
}

func coalesceString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func parseTimes(createdTarget *time.Time, createdAt string, modifiedTarget *time.Time, modifiedAt string) error {
	created, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return err
	}
	modified, err := time.Parse(time.RFC3339Nano, modifiedAt)
	if err != nil {
		return err
	}
	*createdTarget = created
	*modifiedTarget = modified
	return nil
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:])
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
