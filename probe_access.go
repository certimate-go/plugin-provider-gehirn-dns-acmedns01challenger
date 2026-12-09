package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.gis.gehirn.jp/dns/v1/zones", nil)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.SetBasicAuth(string(access.TokenId), string(access.TokenSecret))
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body []json.RawMessage
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body != nil) {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
