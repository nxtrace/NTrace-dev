package ipgeo

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestIPInfoLocalConcurrentPathInitialization(t *testing.T) {
	path := filepath.Join(t.TempDir(), ipinfoDataBaseFilename)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXTTRACE_IPINFOLOCALPATH", path)
	oldPath := ipinfoDataBasePath
	defer func() { ipinfoDataBasePath = oldPath }()
	ipinfoDataBasePath = ""

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			if err := getIPInfoLocalPath(); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if ipinfoDataBasePath != path {
		t.Fatalf("database path = %q, want %q", ipinfoDataBasePath, path)
	}
}

func TestChunzhenIsolatesHTTPConnectionsByResolver(t *testing.T) {
	// Echo the client address to detect reuse of a connection opened under another policy.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = fmt.Fprintf(w, `{"192.0.2.1":{"area":%q}}`, req.RemoteAddr)
	}))
	defer server.Close()
	t.Setenv("NEXTTRACE_CHUNZHENURL", server.URL)

	lookup := func(resolver string) string {
		t.Helper()
		source := GetSourceWithGeoDNS("chunzhen", resolver)
		geo, err := source("192.0.2.1", time.Second, "cn", false)
		if err != nil {
			t.Fatal(err)
		}
		return geo.City
	}
	if lookup("") == lookup("google") {
		t.Fatal("system DNS and DoT requests reused the same connection")
	}
}
