package ipgeo

import (
	"io"
	"net/http"
	"time"

	"github.com/tidwall/gjson"

	"github.com/nxtrace/NTrace-core/util"
)

func IPInSight(ip string, timeout time.Duration, _ string, _ bool) (*IPGeoData, error) {
	return ipInSight(ip, timeout, util.CurrentGeoDNSPolicy())
}

func ipInSight(ip string, timeout time.Duration, policy util.GeoDNSPolicy) (*IPGeoData, error) {
	client := util.NewSharedGeoHTTPClientWithPolicy(timeout, policy)
	req, cancel, err := newGeoRequest(http.MethodGet, token.BaseOrDefault("https://api.ipinsight.io/ip/")+ip+"?token="+token.ipinsight, timeout)
	if err != nil {
		return nil, err
	}
	defer cancel()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	res := gjson.ParseBytes(body)

	return &IPGeoData{
		Country: res.Get("country_name").String(),
		City:    res.Get("city_name").String(),
		Prov:    res.Get("region_name").String(),
	}, nil
}
