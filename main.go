package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"trivy-plugin-context-cvss/internal/epss"
	"trivy-plugin-context-cvss/internal/flags"
	"trivy-plugin-context-cvss/internal/nvd"
	"trivy-plugin-context-cvss/internal/osv"
	"trivy-plugin-context-cvss/internal/report"
)

// OSV has no published rate limit, but there's no need to hammer it.
const osvConcurrency = 5

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ro := flags.Parse()
	inputData, err := io.ReadAll(os.Stdin)
	if err != nil {
		return fmt.Errorf("failed to read from stdin: %w", err)
	}
	var reportData map[string]any
	if err := json.Unmarshal(inputData, &reportData); err != nil {
		return fmt.Errorf("failed to parse JSON: %w", err)
	}
	processReport(reportData, ro)
	output, err := json.MarshalIndent(reportData, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal output: %w", err)
	}
	fmt.Println(string(output))
	return nil
}

func processReport(reportData map[string]any, ro flags.RunOptions) {
	results, _ := reportData["Results"].([]any)
	if results == nil {
		return
	}
	// OSV goes first: its CVE aliases decide what we ask NVD and EPSS about
	var lookups report.Lookups
	if ro.FetchMissingCVSS || ro.UseEPSS {
		lookups.OSVVectors, lookups.CVEAliases = fetchOSVRecords(report.CollectNonCVEIDs(results))
	}
	if ro.FetchMissingCVSS {
		lookups.NVDVectors = fetchNVDVectors(report.CollectCVEsWithoutCVSS(results, lookups), ro.NvdAPIKey)
	}
	if ro.UseEPSS {
		lookups.EPSS = fetchEPSSData(report.CollectAllCVEIDs(results, lookups))
	}
	for _, r := range results {
		resultMap, _ := r.(map[string]any)
		if resultMap == nil {
			continue
		}
		vulns, _ := resultMap["Vulnerabilities"].([]any)
		for _, v := range vulns {
			vuln, _ := v.(map[string]any)
			if vuln != nil {
				report.ProcessVuln(vuln, lookups, ro)
			}
		}
	}
}

func fetchOSVRecords(ids []string) (vectors, cveAliases map[string]string) {
	vectors, cveAliases = make(map[string]string), make(map[string]string)
	client := osv.NewClient()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, osvConcurrency)
	for _, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			rec, err := client.Fetch(id)
			if err != nil {
				fmt.Fprintf(os.Stderr, "OSV fetch %s: %v\n", id, err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if rec.V3Vector != "" {
				vectors[id] = rec.V3Vector
			}
			if rec.CVEAlias != "" {
				cveAliases[id] = rec.CVEAlias
			}
		})
	}
	wg.Wait()
	return vectors, cveAliases
}

func fetchNVDVectors(cveIDs []string, apiKey string) map[string]string {
	out := make(map[string]string)
	client := nvd.NewClient(apiKey)
	// NVD rate limits: 5 req/30s without API key (1 per 6s), 50 req/30s with key (1 per ~0.6s).
	throttle := 6 * time.Second
	if apiKey != "" {
		throttle = time.Second
	}
	for i, cveID := range cveIDs {
		if i > 0 {
			time.Sleep(throttle)
		}
		vec, err := client.FetchCVSSV3Vector(cveID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "NVD fetch %s: %v\n", cveID, err)
			continue
		}
		if vec != "" {
			out[cveID] = vec
		}
	}
	return out
}

func fetchEPSSData(cveIDs []string) map[string]epss.Data {
	data, err := epss.NewClient().FetchScores(cveIDs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "EPSS fetch: %v (using -e or X for E)\n", err)
		return map[string]epss.Data{}
	}
	return data
}
