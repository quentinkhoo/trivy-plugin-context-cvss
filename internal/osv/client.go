package osv

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	apiBaseURL     = "https://api.osv.dev/v1/vulns/"
	requestTimeout = 15 * time.Second
)

type osvResponse struct {
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

// Record is what we use from an OSV advisory.
type Record struct {
	V3Vector string // CVSS v3 base vector, if the advisory has one
	CVEAlias string // the CVE this advisory is an alias of, if any
}

// Client fetches advisories from OSV. OSV has records for non-CVE IDs (GHSA, GO, RUSTSEC, ...) that NVD doesn't.
type Client struct {
	HTTPClient *http.Client
}

// NewClient returns a client with default timeout.
func NewClient() *Client {
	return &Client{HTTPClient: &http.Client{Timeout: requestTimeout}}
}

// Fetch returns the CVSS v3 vector and CVE alias for the given advisory ID.
// An ID OSV doesn't know returns an empty Record, not an error.
func (c *Client) Fetch(id string) (Record, error) {
	resp, err := c.HTTPClient.Get(apiBaseURL + url.PathEscape(id))
	if err != nil {
		return Record{}, fmt.Errorf("osv request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Record{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Record{}, fmt.Errorf("osv api: status %s", resp.Status)
	}
	var body osvResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return Record{}, fmt.Errorf("osv decode: %w", err)
	}
	var rec Record
	// We only score CVSS v3, so a v4-only advisory gives no vector.
	for _, s := range body.Severity {
		if s.Type == "CVSS_V3" && s.Score != "" {
			rec.V3Vector = s.Score
			break
		}
	}
	for _, alias := range body.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			rec.CVEAlias = alias
			break
		}
	}
	return rec, nil
}
