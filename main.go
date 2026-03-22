package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	var (
		port    = flag.String("port", "8080", "port to listen on")
		dataDir = flag.String("data-dir", "data", "directory for sqlite and package assets")
	)
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	store, err := NewStore(filepath.Clean(*dataDir))
	if err != nil {
		log.Fatalf("init store: %v", err)
	}
	defer store.Close()

	server := NewServer(store)

	httpServer := &http.Server{
		Addr:              ":" + *port,
		Handler:           server,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("pinix registry listening on http://localhost:%s", *port)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
}
