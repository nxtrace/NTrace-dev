package runner

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	speedconfig "github.com/nxtrace/NTrace-core/internal/speedtest/config"
	"github.com/nxtrace/NTrace-core/ipgeo"
	"github.com/nxtrace/NTrace-core/util"
)

var geoLookupMu sync.Mutex

func TestLookupGeoDataUsesRequestMetadataSource(t *testing.T) {
	t.Setenv(util.EnvNextTraceAPIV4TokenKey, "")
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)

	const target = "1.1.1.1"
	cfg := &speedconfig.Config{
		Language: "en",
		MetadataSource: &ipgeo.SourceDescriptor{
			Source: func(ip string, _ time.Duration, lang string, maptrace bool) (*ipgeo.IPGeoData, error) {
				if lang != "en" || maptrace {
					t.Errorf("lookup language = %q, maptrace = %v", lang, maptrace)
				}
				return &ipgeo.IPGeoData{IP: ip, Owner: "request provider"}, nil
			},
		},
	}
	got, err := lookupGeoData(t.Context(), target, cfg)
	if err != nil || got == nil || got.IP != target || got.Owner != "request provider" {
		t.Fatalf("lookupGeoData() = (%+v, %v), want metadata from the request provider", got, err)
	}
}

func TestFetchIPDescriptionUsesGeoData(t *testing.T) {
	geoLookupMu.Lock()
	defer geoLookupMu.Unlock()

	prev := lookupGeoDataFn
	lookupGeoDataFn = func(ctx context.Context, target string, cfg *speedconfig.Config) (*ipgeo.IPGeoData, error) {
		return &ipgeo.IPGeoData{
			Asnumber:  "13335",
			CountryEn: "Canada",
			ProvEn:    "Ontario",
			CityEn:    "Toronto",
			Owner:     "Cloudflare, Inc.",
		}, nil
	}
	defer func() { lookupGeoDataFn = prev }()

	got := fetchIPDescription(context.Background(), "172.66.0.218", &speedconfig.Config{Language: "en"})
	for _, want := range []string{"AS13335", "Canada", "Ontario", "Toronto", "Cloudflare, Inc."} {
		if !strings.Contains(got, want) {
			t.Fatalf("fetchIPDescription() = %q, want substring %q", got, want)
		}
	}
}

func TestFetchPeerInfoUsesLocalizedGeoData(t *testing.T) {
	geoLookupMu.Lock()
	defer geoLookupMu.Unlock()

	prev := lookupGeoDataFn
	lookupGeoDataFn = func(ctx context.Context, target string, cfg *speedconfig.Config) (*ipgeo.IPGeoData, error) {
		return &ipgeo.IPGeoData{
			IP:       "198.51.100.10",
			Asnumber: "13335",
			Country:  "加拿大",
			Prov:     "安大略省",
			City:     "多伦多",
			Owner:    "Cloudflare, Inc.",
		}, nil
	}
	defer func() { lookupGeoDataFn = prev }()

	got := fetchPeerInfo(context.Background(), "198.51.100.10", &speedconfig.Config{Language: "cn"})
	if got.Status != "ok" {
		t.Fatalf("Status = %q, want ok", got.Status)
	}
	if got.ASN != "AS13335" {
		t.Fatalf("ASN = %q, want AS13335", got.ASN)
	}
	if got.ISP != "Cloudflare, Inc." {
		t.Fatalf("ISP = %q, want Cloudflare, Inc.", got.ISP)
	}
	// Location order is intentionally language-specific.
	if got.Location != "多伦多, 安大略省, 加拿大" {
		t.Fatalf("Location = %q, want localized location", got.Location)
	}
}

func TestFormatGeoLocationDeduplicatesRepeatedParts(t *testing.T) {
	got := formatGeoLocation(&ipgeo.IPGeoData{
		CountryEn: "Singapore",
		CityEn:    "Singapore",
	}, "en")
	if got != "Singapore" {
		t.Fatalf("formatGeoLocation() = %q, want Singapore", got)
	}
}

func TestFetchPeerInfoWithoutTargetReturnsUnavailable(t *testing.T) {
	got := fetchPeerInfo(context.Background(), "", &speedconfig.Config{Language: "en"})
	if got.Status != "unavailable" {
		t.Fatalf("Status = %q, want unavailable", got.Status)
	}
}
