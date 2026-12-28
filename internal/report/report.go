package report

import (
	"fmt"
	"os"
	"strings"

	"trivy-plugin-context-cvss/internal/cvss"
	"trivy-plugin-context-cvss/internal/epss"
	"trivy-plugin-context-cvss/internal/flags"
)

// contextualMetrics holds the contextual CVSS metrics (temporal, environmental) and EPSS data, stored under Custom.ContextualMetrics.
type contextualMetrics struct {
	Vector              string   `json:"Vector,omitempty"`
	TemporalScore       float64  `json:"TemporalScore"`
	TemporalRating      string   `json:"TemporalRating,omitempty"`
	EnvironmentalScore  float64  `json:"EnvironmentalScore"`
	EnvironmentalRating string   `json:"EnvironmentalRating,omitempty"`
	EpssScore           *float64 `json:"EpssScore,omitempty"`
	EpssPercentile      *float64 `json:"EpssPercentile,omitempty"`
	EpssDate            *string  `json:"EpssDate,omitempty"`
}

var defaultCVSSSources = []string{
	"redhat", "ghsa", "bitnami", "ubuntu", "alpine", "amazon", "oracle", "nvd",
}

func chooseCVSSSource(vuln map[string]any) string {
	cvssMap, _ := vuln["CVSS"].(map[string]any)
	if len(cvssMap) == 0 {
		return ""
	}
	severitySource, _ := vuln["SeveritySource"].(string)
	if severitySource != "" {
		if data, ok := cvssMap[severitySource].(map[string]any); ok {
			if v, _ := data["V3Vector"].(string); v != "" {
				return severitySource
			}
		}
	}
	for _, source := range defaultCVSSSources {
		if data, ok := cvssMap[source].(map[string]any); ok {
			if v, _ := data["V3Vector"].(string); v != "" {
				return source
			}
		}
	}
	for source, val := range cvssMap {
		if data, ok := val.(map[string]any); ok {
			if v, _ := data["V3Vector"].(string); v != "" {
				return source
			}
		}
	}
	return ""
}

func getCVSSVectorFromVuln(vuln map[string]any) string {
	source := chooseCVSSSource(vuln)
	if source == "" {
		return ""
	}
	cvssMap, _ := vuln["CVSS"].(map[string]any)
	data, _ := cvssMap[source].(map[string]any)
	v, _ := data["V3Vector"].(string)
	return v
}

func setContextualMetrics(vuln map[string]any, metrics contextualMetrics) {
	if vuln["Custom"] == nil {
		vuln["Custom"] = make(map[string]any)
	}
	if custom, ok := vuln["Custom"].(map[string]any); ok {
		custom["ContextualMetrics"] = metrics
	}
}

// Lookups holds the data fetched from outside the report.
type Lookups struct {
	NVDVectors map[string]string    // CVE ID -> CVSS v3 vector from NVD
	OSVVectors map[string]string    // non-CVE ID (GHSA, GO, ...) -> CVSS v3 vector from OSV
	CVEAliases map[string]string    // non-CVE ID -> the CVE it is an alias of, from OSV
	EPSS       map[string]epss.Data // CVE ID -> EPSS data
}

// cveFor returns the CVE to look up for a vulnerability ID: the ID itself, or its CVE alias.
func (l Lookups) cveFor(vulnID string) string {
	if strings.HasPrefix(vulnID, "CVE-") {
		return vulnID
	}
	return l.CVEAliases[vulnID]
}

// CollectNonCVEIDs returns the deduplicated non-CVE IDs (GHSA, GO, ...) in results.
func CollectNonCVEIDs(results []any) []string {
	return collectIDs(results, func(_ map[string]any, vulnID string) string {
		if strings.HasPrefix(vulnID, "CVE-") {
			return ""
		}
		return vulnID
	})
}

// CollectCVEsWithoutCVSS returns the CVEs to ask NVD about: for vulnerabilities with no
// CVSS in the report or from OSV, their own CVE ID or CVE alias. NVD only knows CVE IDs.
func CollectCVEsWithoutCVSS(results []any, l Lookups) []string {
	return collectIDs(results, func(vuln map[string]any, vulnID string) string {
		if chooseCVSSSource(vuln) != "" || l.OSVVectors[vulnID] != "" {
			return ""
		}
		return l.cveFor(vulnID)
	})
}

// CollectAllCVEIDs returns the CVE (own ID or CVE alias) of every vulnerability, for EPSS.
func CollectAllCVEIDs(results []any, l Lookups) []string {
	return collectIDs(results, func(_ map[string]any, vulnID string) string {
		return l.cveFor(vulnID)
	})
}

// collectIDs iterates all vulnerabilities across results and returns the deduplicated,
// non-empty IDs that idFor returns.
func collectIDs(results []any, idFor func(vuln map[string]any, vulnID string) string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, r := range results {
		resultMap, _ := r.(map[string]any)
		if resultMap == nil {
			continue
		}
		vulns, _ := resultMap["Vulnerabilities"].([]any)
		for _, v := range vulns {
			vuln, _ := v.(map[string]any)
			if vuln == nil {
				continue
			}
			vulnID, _ := vuln["VulnerabilityID"].(string)
			id := idFor(vuln, vulnID)
			if _, alreadySeen := seen[id]; id != "" && !alreadySeen {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

// ProcessVuln resolves the CVSS vector, applies contextual metrics, and writes result to vuln.Custom.ContextualMetrics.
func ProcessVuln(vuln map[string]any, l Lookups, ro flags.RunOptions) {
	vulnID, _ := vuln["VulnerabilityID"].(string)
	severity, _ := vuln["Severity"].(string)

	vectorStr := resolveVector(vuln, vulnID, l, ro.FetchMissingCVSS)
	if vectorStr == "" {
		if ro.ForceCtxRating {
			setContextualMetrics(vuln, contextualMetrics{
				TemporalRating:      severity,
				EnvironmentalRating: severity,
			})
		}
		return
	}

	epssEntry, hasEPSS := l.EPSS[l.cveFor(vulnID)]
	opts := ro.Opts
	opts.E = resolveExploitMaturity(ro.Opts.E, ro.UseEPSS, epssEntry, hasEPSS)

	newVectorStr, err := cvss.ApplyMetrics(vectorStr, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error applying environmental metrics for %s: %v\n", vulnID, err)
		return
	}
	_, tempScore, envScore, err := cvss.CalculateScores(newVectorStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error calculating scores for %s: %v\n", vulnID, err)
		return
	}

	metrics := contextualMetrics{
		Vector:              newVectorStr,
		TemporalScore:       tempScore,
		TemporalRating:      cvss.CalculateSeverityRating(tempScore),
		EnvironmentalScore:  envScore,
		EnvironmentalRating: cvss.CalculateSeverityRating(envScore),
	}
	if ro.UseEPSS && hasEPSS {
		metrics.EpssScore = &epssEntry.Score
		metrics.EpssPercentile = &epssEntry.Percentile
		if epssEntry.Date != "" {
			metrics.EpssDate = &epssEntry.Date
		}
	}
	setContextualMetrics(vuln, metrics)
}

// resolveVector returns the CVSS vector for the vulnerability. If the report has none and
// fetchMissingCVSS is enabled, it falls back to OSV (non-CVE IDs), then NVD (CVE ID or CVE alias).
func resolveVector(vuln map[string]any, vulnID string, l Lookups, fetchMissingCVSS bool) string {
	if v := getCVSSVectorFromVuln(vuln); v != "" {
		return v
	}
	if !fetchMissingCVSS {
		return ""
	}
	if v := l.OSVVectors[vulnID]; v != "" {
		return v
	}
	return l.NVDVectors[l.cveFor(vulnID)]
}

// resolveExploitMaturity returns the exploit maturity value to use. If EPSS is
// enabled and data is available, it derives the value from the EPSS score.
// Otherwise it falls back to the configured value, defaulting to "X" (not defined).
func resolveExploitMaturity(configured string, useEPSS bool, epssEntry epss.Data, hasEPSS bool) string {
	if useEPSS && hasEPSS {
		return epss.EPSSToExploitMaturity(epssEntry.Score)
	}
	if configured == "" {
		return "X"
	}
	return configured
}
