package ipgeo

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A keyless answer for 1.1.1.1 from api.internetdata.io, trimmed.
const internetDataKeyless = `{"ip":"1.1.1.1","is_anycast":true,"location":{"country":"AU","country_name":"Australia"},"asn":{"asn":13335,"name":"Cloudflare, Inc.","domain":"cloudflare.com","prefix":"1.1.1.0/24","country":"US"},"hostname":"one.one.one.one"}`

// The same shape as a paid key answers it, with the city and company fields.
const internetDataKeyed = `{"ip":"8.8.8.8","location":{"country":"US","country_name":"United States","region":"California","city":"Mountain View","latitude":37.4056,"longitude":-122.0775},"asn":{"asn":15169,"name":"Google LLC","domain":"google.com","prefix":"8.8.8.0/24"},"company":{"name":"Google LLC","domain":"google.com"}}`

func withInternetDataServer(t *testing.T, key string, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	oldBase, oldKey := internetDataBaseURL, token.internetdata
	internetDataBaseURL, token.internetdata = srv.URL+"/", key
	t.Cleanup(func() { internetDataBaseURL, token.internetdata = oldBase, oldKey })
}

func TestInternetDataKeyless(t *testing.T) {
	withInternetDataServer(t, "", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/1.1.1.1" {
			t.Errorf("path = %q, want /1.1.1.1", r.URL.Path)
		}
		if got := r.Header.Get("X-Api-Key"); got != "" {
			t.Errorf("X-Api-Key = %q, want none without a token", got)
		}
		_, _ = w.Write([]byte(internetDataKeyless))
	})

	got, err := InternetData("1.1.1.1", 2*time.Second, "en", false)
	if err != nil {
		t.Fatalf("InternetData() error = %v", err)
	}
	if got.Asnumber != "13335" || got.Country != "Australia" || got.Owner != "Cloudflare, Inc." || got.Prefix != "1.1.1.0/24" || got.Domain != "cloudflare.com" {
		t.Fatalf("InternetData() = %+v", got)
	}
	if got.City != "" || got.Lat != 0 {
		t.Fatalf("keyless answer should leave city and coordinates empty, got %+v", got)
	}
}

func TestInternetDataWithToken(t *testing.T) {
	withInternetDataServer(t, "secret", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Api-Key"); got != "secret" {
			t.Errorf("X-Api-Key = %q, want the token", got)
		}
		_, _ = w.Write([]byte(internetDataKeyed))
	})

	got, err := InternetData("8.8.8.8", 2*time.Second, "en", false)
	if err != nil {
		t.Fatalf("InternetData() error = %v", err)
	}
	if got.Prov != "California" || got.City != "Mountain View" || got.Lat != 37.4056 || got.Lng != -122.0775 || got.Owner != "Google LLC" || got.Isp != "Google LLC" {
		t.Fatalf("InternetData() = %+v", got)
	}
}

func TestInternetDataErrorStatus(t *testing.T) {
	withInternetDataServer(t, "bad", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid API key"}`))
	})

	if _, err := InternetData("8.8.8.8", 2*time.Second, "en", false); err == nil {
		t.Fatal("InternetData() error = nil, want the 401")
	}
}

func TestInternetDataNonJSONSuccess(t *testing.T) {
	withInternetDataServer(t, "", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<html><body>upstream error</body></html>`))
	})

	if _, err := InternetData("1.1.1.1", 2*time.Second, "en", false); err == nil {
		t.Fatal("InternetData() error = nil, want an error for a 200 that is not JSON")
	}
}
