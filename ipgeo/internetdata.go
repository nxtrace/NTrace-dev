package ipgeo

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/tidwall/gjson"

	"github.com/nxtrace/NTrace-core/util"
)

// internetDataBaseURL is a variable so tests can point it at a local server.
var internetDataBaseURL = "https://api.internetdata.io/"

// InternetData looks an address up on api.internetdata.io. It works without a
// key (country, AS and its prefix); NEXTTRACE_INTERNETDATA_TOKEN adds region,
// city, coordinates and the company on a paid key.
func InternetData(ip string, timeout time.Duration, _ string, _ bool) (*IPGeoData, error) {
	client := util.NewSharedGeoHTTPClient(timeout)
	req, cancel, err := newGeoRequest(http.MethodGet, internetDataBaseURL+ip, timeout)
	if err != nil {
		return nil, fmt.Errorf("internetdata: failed to create request: %w", err)
	}
	defer cancel()
	if token.internetdata != "" {
		req.Header.Set("X-Api-Key", token.internetdata)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("internetdata: failed to read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("internetdata: HTTP %d: %s", resp.StatusCode, gjson.GetBytes(body, "error").String())
	}
	if !gjson.ValidBytes(body) {
		return nil, fmt.Errorf("internetdata: invalid JSON response")
	}

	res := gjson.ParseBytes(body)
	asn := res.Get("asn")
	owner := res.Get("company.name").String()
	if owner == "" {
		owner = asn.Get("name").String()
	}
	country := res.Get("location.country_name").String()
	return &IPGeoData{
		IP:        ip,
		Asnumber:  asn.Get("asn").String(),
		Country:   country,
		CountryEn: country,
		Prov:      res.Get("location.region").String(),
		ProvEn:    res.Get("location.region").String(),
		City:      res.Get("location.city").String(),
		CityEn:    res.Get("location.city").String(),
		Owner:     owner,
		Isp:       asn.Get("name").String(),
		Domain:    asn.Get("domain").String(),
		Lat:       res.Get("location.latitude").Float(),
		Lng:       res.Get("location.longitude").Float(),
		Prefix:    asn.Get("prefix").String(),
	}, nil
}
