package scanner_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/trustabl/trustabl/internal/cyclonedx"
	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/review"
	"github.com/trustabl/trustabl/internal/sarif"
	"github.com/trustabl/trustabl/internal/scanner"
)

func TestScanRun_DiscoversTSClaudeSDK(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("package.json", `{"dependencies": {"@anthropic-ai/claude-agent-sdk": "^1.0.0"}}`)
	mustWrite("src/agent.ts", `
import { tool, query, createSdkMcpServer, AgentDefinition } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";

export const searchTool = tool("search", "Search", { q: z.string() }, async () => ({ content: [] }));
export const srv = createSdkMcpServer({ name: "x" });
export const reviewer: AgentDefinition = { description: "r", prompt: "p" };
export const q = query({ options: { agents: { analyst: { description: "a", prompt: "p" } } } });
`)
	cfg := scanner.Config{
		Target:  dir,
		RulesFS: rulesFixture(t),
	}
	res, err := scanner.Run(cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Tools) == 0 {
		t.Errorf("Tools empty")
	}
	if len(res.Agents) < 2 {
		t.Errorf("want >= 2 agents (analyst + reviewer), got %d", len(res.Agents))
	}
	if len(res.MCPServers) == 0 {
		t.Errorf("MCPServers empty")
	}
	var sawClaudeSDK bool
	for _, s := range res.SDKs {
		if s == models.SDKClaudeAgentSDK {
			sawClaudeSDK = true
		}
	}
	if !sawClaudeSDK {
		t.Errorf("SDKsDetected missing claude_agent_sdk: %+v", res.SDKs)
	}
}

// TestScanRun_EmitsMETA005ForSkippedRule is the end-to-end forward-compat
// contract (TR-200): when the lenient loader drops a forward-incompatible rule
// from a pack that otherwise loads, the scan still succeeds, records the dropped
// ID on RulesSkipped, and emits a single honest META-005 info finding in the
// report — so a degraded scan is visible in the report itself, not just on
// stderr. The custom rules FS pairs one valid claude_sdk rule with one rule
// using an unknown `skill` scope (a rule a future engine could evaluate but this
// build cannot).
func TestScanRun_EmitsMETA005ForSkippedRule(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("package.json", `{"dependencies": {"@anthropic-ai/claude-agent-sdk": "^1.0.0"}}`)
	mustWrite("src/agent.ts", `
import { tool } from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
export const searchTool = tool("search", "Search", { q: z.string() }, async () => ({ content: [] }));
`)

	// One valid rule (so the pack is not entirely incompatible — that would be a
	// distinct hard error) plus one rule authored against a newer engine (unknown
	// `skill` scope). LoadFor walks the FS for *.yaml; a manifest is not required.
	rulesFS := fstest.MapFS{
		"claude_sdk/pack.yaml": &fstest.MapFile{Data: []byte(`
policy:
  id: cs
  name: Claude SDK
  category: claude_sdk
  description: t
rules:
  - id: GOOD-001
    title: Known rule
    scope: tool
    severity: low
    confidence: 0.8
    applies_to: [claude_sdk_tool]
    match:
      has_docstring: true
    explanation: x
    fix: y
  - id: FUTURE-001
    title: Future-engine rule
    scope: skill
    severity: high
    confidence: 0.9
    applies_to: [claude_sdk_tool]
    match:
      has_docstring: true
    explanation: x
    fix: y
`)},
	}

	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFS})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// The forward-incompatible rule is recorded as skipped...
	var sawSkipped bool
	for _, id := range res.RulesSkipped {
		if id == "FUTURE-001" {
			sawSkipped = true
		}
	}
	if !sawSkipped {
		t.Errorf("RulesSkipped should contain FUTURE-001, got %v", res.RulesSkipped)
	}

	// ...and surfaced as exactly one META-005 info finding that names it.
	var meta005 []models.Finding
	for _, f := range res.Findings {
		if f.RuleID == "META-005" {
			meta005 = append(meta005, f)
		}
	}
	if len(meta005) != 1 {
		t.Fatalf("expected exactly one META-005 finding, got %d: %+v", len(meta005), meta005)
	}
	if meta005[0].Severity != models.SeverityInfo {
		t.Errorf("META-005 severity = %q, want info", meta005[0].Severity)
	}
	if !strings.Contains(meta005[0].Explanation, "FUTURE-001") {
		t.Errorf("META-005 should name the skipped rule, got: %q", meta005[0].Explanation)
	}
}

// TestScan_PopulatesDependencyBOM proves the repo-wide BOM wiring end to end:
// declared manifests (here a skill's bundled requirements.txt / package.json)
// are parsed into ScanResult.Dependencies, sorted and attributed by source.
func TestScan_PopulatesDependencyBOM(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("skills/demo/SKILL.md", "---\nname: demo\ndescription: A demo skill\n---\n# Demo\n")
	mustWrite("skills/demo/requirements.txt", "requests==2.31.0\n# comment\n-e .\n")
	// Multi-line so the asserted line numbers prove lineOf locates the actual
	// declaration line (lodash is on line 3), not just a non-zero placeholder.
	mustWrite("skills/demo/package.json", "{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.21\"\n  }\n}\n")

	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if n := len(res.Dependencies); n != 2 {
		t.Fatalf("want 2 skill dependencies, got %d: %+v", n, res.Dependencies)
	}
	// npm sorts before pypi; DepRef is comparable, so == is exact.
	if got, want := res.Dependencies[0], (models.DepRef{
		Name: "lodash", Version: "^4.17.21", Ecosystem: "npm", Source: "skills/demo/package.json",
		StartLine: 3, EndLine: 3, // "lodash" is on line 3 of the multi-line package.json
	}); got != want {
		t.Errorf("dep[0] = %+v, want %+v", got, want)
	}
	if got, want := res.Dependencies[1], (models.DepRef{
		Name: "requests", Version: "2.31.0", Ecosystem: "pypi", Source: "skills/demo/requirements.txt",
		StartLine: 1, EndLine: 1, // "requests" is on line 1 of requirements.txt
	}); got != want {
		t.Errorf("dep[1] = %+v, want %+v", got, want)
	}
}

// TestScanRun_ThreadsRulesStale proves the Batch-D wiring: Config.RulesStale
// (set by the CLI from rulesource.Resolved.Stale) surfaces on
// ScanResult.RulesStale, which the CLI turns into the louder "rules may be out
// of date" warning.
func TestScanRun_ThreadsRulesStale(t *testing.T) {
	dir := t.TempDir()
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t), RulesStale: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.RulesStale {
		t.Error("Config.RulesStale=true should surface as ScanResult.RulesStale=true")
	}
}

// TestScan_VulnScan_OfflineFixture proves the --vuln-scan layer (TR-271) end to
// end, deterministically: a pinned OSV snapshot is staged in the vulndb cache,
// and a repo pinning a vulnerable version is matched against it — producing both
// a structured ScanResult.Vulnerabilities entry and a CVE finding (so it hits
// exit codes + SARIF). VulnNoUpdate keeps it offline so the test never touches
// the network.
func TestScan_VulnScan_OfflineFixture(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests==2.19.0\nflask==2.0.0\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Stage a PyPI OSV snapshot in the vulndb cache: requests is affected below 2.20.0.
	cacheDir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("PYSEC-2018-28.json")
	_, _ = w.Write([]byte(`{"id":"PYSEC-2018-28","aliases":["CVE-2018-18074"],"summary":"requests leaks the Authorization header on redirect","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"affected":[{"package":{"ecosystem":"PyPI","name":"requests"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.20.0"}]}]}]}`))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(cacheDir, "PyPI.zip"), buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := scanner.Run(scanner.Config{
		Target: dir, RulesFS: rulesFixture(t),
		VulnScan: true, VulnNoUpdate: true, VulnCacheDir: cacheDir,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if len(res.Vulnerabilities) != 1 {
		t.Fatalf("want 1 vulnerability (requests; flask is clean), got %d: %+v", len(res.Vulnerabilities), res.Vulnerabilities)
	}
	if v := res.Vulnerabilities[0]; v.Dep.Name != "requests" || v.ID != "PYSEC-2018-28" || v.FixedIn != "2.20.0" {
		t.Errorf("vuln = %+v; want requests / PYSEC-2018-28 / fixed 2.20.0", v)
	}
	var sawFinding bool
	for _, f := range res.Findings {
		if f.RuleID == "CVE-2018-18074" {
			sawFinding = true
		}
	}
	if !sawFinding {
		t.Error("the vulnerability should also surface as a finding with the CVE id (so it affects exit codes + SARIF)")
	}
}

// stageMALSnapshot stages a PyPI OSV snapshot holding a malware record in the
// shape OSV uses for MAL-* entries (an explicit versions list, no ranges and no
// CVSS vector) and returns the cache directory.
func stageMALSnapshot(t *testing.T) string {
	t.Helper()
	cacheDir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("MAL-2026-21771.json")
	_, _ = w.Write([]byte(`{"id":"MAL-2026-21771","summary":"Malicious code in zotero-mcp-server (PyPI)","affected":[{"package":{"ecosystem":"PyPI","name":"zotero-mcp-server"},"versions":["0.18.1"]}]}`))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(cacheDir, "PyPI.zip"), buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return cacheDir
}

// TestScan_VulnScan_MCPConfigPins proves that a package an MCP client config
// launches at an exact version is matched by --vuln-scan: the malware pin is
// reported against the config file and line; a clean version is not; and a
// package also declared in requirements.txt is reported once, against the
// manifest. The pin stays out of the dependency inventory.
func TestScan_VulnScan_MCPConfigPins(t *testing.T) {
	mcp := func(spec string) string {
		return "{\n  \"mcpServers\": {\n    \"zotero\": {\"command\": \"uvx\", \"args\": [\"" + spec + "\"]}\n  }\n}\n"
	}
	run := func(t *testing.T, files map[string]string) models.ScanResult {
		t.Helper()
		dir := t.TempDir()
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
		}
		res, err := scanner.Run(scanner.Config{
			Target: dir, RulesFS: rulesFixture(t),
			VulnScan: true, VulnNoUpdate: true, VulnCacheDir: stageMALSnapshot(t),
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return res
	}

	t.Run("malware pin in .mcp.json is reported", func(t *testing.T) {
		res := run(t, map[string]string{".mcp.json": mcp("zotero-mcp-server@0.18.1")})
		if len(res.Vulnerabilities) != 1 {
			t.Fatalf("want 1 vulnerability, got %+v", res.Vulnerabilities)
		}
		v := res.Vulnerabilities[0]
		if v.ID != "MAL-2026-21771" || v.Dep.Name != "zotero-mcp-server" || v.Dep.Version != "0.18.1" ||
			v.Dep.Source != ".mcp.json" || v.Dep.StartLine != 3 {
			t.Errorf("vuln = %+v; want MAL-2026-21771 on zotero-mcp-server 0.18.1 at .mcp.json:3", v)
		}
		var f *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == "MAL-2026-21771" {
				f = &res.Findings[i]
			}
		}
		if f == nil || f.FilePath != ".mcp.json" || f.StartLine != 3 {
			t.Errorf("want a finding at .mcp.json:3, got %+v", f)
		}
		if len(res.Dependencies) != 0 {
			t.Errorf("the pin must stay out of the dependency inventory, got %+v", res.Dependencies)
		}
	})
	t.Run("unaffected version is not reported", func(t *testing.T) {
		res := run(t, map[string]string{".mcp.json": mcp("zotero-mcp-server@0.18.0")})
		if len(res.Vulnerabilities) != 0 {
			t.Errorf("0.18.0 is the last clean release; got %+v", res.Vulnerabilities)
		}
	})
	t.Run("unpinned launch is not matched", func(t *testing.T) {
		res := run(t, map[string]string{".mcp.json": mcp("zotero-mcp-server")})
		if len(res.Vulnerabilities) != 0 {
			t.Errorf("an unpinned launch has no version to match; got %+v", res.Vulnerabilities)
		}
	})
	t.Run("same package in requirements.txt is reported once", func(t *testing.T) {
		res := run(t, map[string]string{
			".mcp.json":        mcp("zotero-mcp-server@0.18.1"),
			"requirements.txt": "Zotero_MCP.Server==0.18.1\n",
		})
		if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].Dep.Source != "requirements.txt" {
			t.Errorf("want one vulnerability against requirements.txt, got %+v", res.Vulnerabilities)
		}
	})
}

// TestScan_VulnScan_MalwareSeverityInEveryOutput: a malware record has no CVSS
// vector and used to read as medium. It is critical in the result, the finding,
// the human report, the JSON, the SARIF and the --bom-out VEX; a normal CVE
// record keeps its CVSS bucket and a non-MAL record with no score keeps medium.
func TestScan_VulnScan_MalwareSeverityInEveryOutput(t *testing.T) {
	cacheDir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, body string) {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	add("MAL-2026-21771.json", `{"id":"MAL-2026-21771","summary":"Malicious code in zotero-mcp-server (PyPI)","affected":[{"package":{"ecosystem":"PyPI","name":"zotero-mcp-server"},"versions":["0.18.1"]}]}`)
	add("GHSA-cve0-test-0001.json", `{"id":"GHSA-cve0-test-0001","aliases":["CVE-2024-0001"],"summary":"cvss lib","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"affected":[{"package":{"ecosystem":"PyPI","name":"cvsslib"},"versions":["1.0.0"]}]}`)
	add("PYSEC-2024-1.json", `{"id":"PYSEC-2024-1","aliases":["CVE-2024-0002"],"summary":"no score lib","affected":[{"package":{"ecosystem":"PyPI","name":"noscorelib"},"versions":["1.0.0"]}]}`)
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(cacheDir, "PyPI.zip"), buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"),
		[]byte("zotero-mcp-server==0.18.1\ncvsslib==1.0.0\nnoscorelib==1.0.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{
		Target: dir, RulesFS: rulesFixture(t),
		VulnScan: true, VulnNoUpdate: true, VulnCacheDir: cacheDir,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	byID := map[string]models.Severity{}
	for _, v := range res.Vulnerabilities {
		byID[v.ID] = v.Severity
	}
	if byID["MAL-2026-21771"] != models.SeverityCritical {
		t.Errorf("result: MAL severity = %q, want critical", byID["MAL-2026-21771"])
	}
	if byID["GHSA-cve0-test-0001"] != models.SeverityHigh {
		t.Errorf("result: CVSS 7.5 record severity = %q, want high (unchanged)", byID["GHSA-cve0-test-0001"])
	}
	if byID["PYSEC-2024-1"] != models.SeverityMedium {
		t.Errorf("result: no-CVSS non-MAL severity = %q, want medium (unchanged)", byID["PYSEC-2024-1"])
	}
	findingSev := map[string]models.Severity{}
	for _, f := range res.Findings {
		findingSev[f.RuleID] = f.Severity
	}
	if findingSev["MAL-2026-21771"] != models.SeverityCritical {
		t.Errorf("finding: MAL severity = %q, want critical", findingSev["MAL-2026-21771"])
	}
	if findingSev["CVE-2024-0001"] != models.SeverityHigh || findingSev["CVE-2024-0002"] != models.SeverityMedium {
		t.Errorf("findings: CVE severities = %q / %q, want high / medium", findingSev["CVE-2024-0001"], findingSev["CVE-2024-0002"])
	}

	// Human report: the MAL finding is listed under critical.
	human := (&review.Renderer{NoColor: true}).Render(res)
	if !humanLineCritical(human, "MAL-2026-21771") {
		t.Errorf("human report does not show MAL-2026-21771 as CRIT:\n%s", human)
	}

	// JSON.
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vulnerabilities []struct{ ID, Severity string } `json:"vulnerabilities"`
		Findings        []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	jsonOK := 0
	for _, v := range doc.Vulnerabilities {
		if v.ID == "MAL-2026-21771" && v.Severity == "critical" {
			jsonOK++
		}
	}
	for _, f := range doc.Findings {
		if f.RuleID == "MAL-2026-21771" && f.Severity == "critical" {
			jsonOK++
		}
	}
	if jsonOK != 2 {
		t.Errorf("JSON: MAL record is critical in %d of 2 places (vulnerabilities[], findings[])", jsonOK)
	}

	// SARIF: critical maps to rule level error with security-severity 9.0.
	var sdoc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID                   string         `json:"id"`
						Properties           map[string]any `json:"properties"`
						DefaultConfiguration struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif.Render(res, "test"), &sdoc); err != nil {
		t.Fatal(err)
	}
	sawResult, sawRule := false, false
	for _, run := range sdoc.Runs {
		for _, r := range run.Results {
			if r.RuleID == "MAL-2026-21771" {
				sawResult = true
			}
		}
		for _, r := range run.Tool.Driver.Rules {
			if r.ID == "MAL-2026-21771" {
				sawRule = true
				if r.DefaultConfiguration.Level != "error" {
					t.Errorf("SARIF: MAL level = %q, want error", r.DefaultConfiguration.Level)
				}
				if got := r.Properties["security-severity"]; got != "9.0" {
					t.Errorf("SARIF: MAL security-severity = %v, want 9.0", got)
				}
			}
		}
	}
	if !sawResult || !sawRule {
		t.Errorf("SARIF: MAL result/rule missing (result=%v rule=%v)", sawResult, sawRule)
	}

	// --bom-out VEX: the CycloneDX vulnerability rating.
	var bom struct {
		Vulnerabilities []struct {
			ID      string `json:"id"`
			Ratings []struct {
				Severity string `json:"severity"`
			} `json:"ratings"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(cyclonedx.Render(res.Dependencies, res.Vulnerabilities, "test"), &bom); err != nil {
		t.Fatal(err)
	}
	sawBOM := false
	for _, v := range bom.Vulnerabilities {
		if v.ID == "MAL-2026-21771" {
			sawBOM = true
			if len(v.Ratings) != 1 || v.Ratings[0].Severity != "critical" {
				t.Errorf("BOM VEX: MAL rating = %+v, want critical", v.Ratings)
			}
		}
	}
	if !sawBOM {
		t.Error("BOM VEX: MAL vulnerability missing")
	}
}

// humanLineCritical reports whether the human report shows id on a line that
// also carries the CRIT badge (the finding line has both badge and rule id).
func humanLineCritical(report, id string) bool {
	for _, ln := range strings.Split(report, "\n") {
		if strings.Contains(ln, id) && strings.Contains(ln, "CRIT") {
			return true
		}
	}
	return false
}

// rulesFixture returns the Phase-1 interim rule packs for tests.
func rulesFixture(t *testing.T) fs.FS {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "rules-fixture")
	return os.DirFS(root)
}

// TestScanExamples_NoCrash sweeps every immediate subdirectory under
// testdata/corpus/ and asserts the scanner completes without error.
//
// This is NOT a correctness test — it does NOT assert specific findings,
// because the corpus repos are real-world agents (or close to it) and shouldn't
// reliably trigger every rule. The point is regression coverage: if
// discovery starts panicking on weird code shapes, this catches it before
// the scanner ships broken to a real user.
//
// Per-rule fire/silent correctness lives in
// internal/rules/policies_test.go, which uses focused snippets.
func TestScanExamples_NoCrash(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	corpusDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus")

	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		t.Skipf("no testdata/corpus/ dir at %s: %v", corpusDir, err)
	}

	scanned := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Skip entries that are not agent repos: large datasets that would
		// slow the test pointlessly (ToolBench) and the shared license-text
		// directory (LICENSES). Add to this list as needed.
		switch e.Name() {
		case "ToolBench", "LICENSES":
			continue
		}

		target := filepath.Join(corpusDir, e.Name())
		t.Run(e.Name(), func(t *testing.T) {
			result, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scan %s: %v", e.Name(), err)
			}
			// Manifest must always be populated — even an empty repo gets
			// a RepoRoot. A nil manifest is a sign of a wiring break.
			if result.Manifest.RepoRoot == "" {
				t.Errorf("scan %s: empty RepoRoot in manifest", e.Name())
			}
		})
		scanned++
	}
	if scanned == 0 {
		t.Skip("testdata/corpus/ has no scannable subdirectories")
	}
}

// recordingReporter captures the phase keys a scan starts, so tests can assert
// which phases fired.
type recordingReporter struct{ phases []string }

func (r *recordingReporter) StartPhase(key, _ string)    { r.phases = append(r.phases, key) }
func (r *recordingReporter) SetTotal(int)                {}
func (r *recordingReporter) Advance(string)              {}
func (r *recordingReporter) SetDetail(string)            {}
func (r *recordingReporter) SetProgress(float64, string) {}
func (r *recordingReporter) ResetPhase()                 {}
func (r *recordingReporter) EndPhase(string)             {}
func (r *recordingReporter) Fatal(error)                 {}

// A local target resolves instantly (no clone), so the scan must NOT emit a
// "clone" phase — otherwise local scans would show a spurious "Cloning" line.
func TestScanRun_LocalTargetEmitsNoClonePhase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.py"), []byte("x = 1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rep := &recordingReporter{}
	if _, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t), Progress: rep}); err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, p := range rep.phases {
		if p == "clone" {
			t.Errorf("local scan emitted a clone phase; phases=%v", rep.phases)
		}
	}
	// Sanity: the normal phases still fire.
	if len(rep.phases) == 0 {
		t.Error("expected phases to be reported")
	}
}

func TestScan_GoogleADKDemoFiresExpectedRules(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "google-adk-demo")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	var sawADK bool
	for _, s := range res.SDKs {
		if s == models.SDKGoogleADK {
			sawADK = true
		}
	}
	if !sawADK {
		t.Errorf("expected google_adk in ScanResult.SDKs, got %+v", res.SDKs)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	for _, want := range []string{"ADK-001", "ADK-101", "ADK-102"} {
		if !fired[want] {
			t.Errorf("expected rule %s to fire on google-adk-demo; fired set: %v", want, fired)
		}
	}

	// End-to-end regression guard for the multi-scope score: this repo fires
	// agent/repo-scoped rules, so the overall score must reflect them and read
	// below 100%. This is the user-visible bug the surface scoring fixed — a repo
	// with real non-tool findings used to report 100%.
	if res.OverallScore >= 1.0 {
		t.Errorf("OverallScore = %v; want < 1.0 (non-tool rules fired: %v)", res.OverallScore, fired)
	}

	// projected_scores must be populated by the scanner, monotonic (resolving
	// more findings never lowers the score), and every tier must sit at or above
	// the unprojected overall. fix_all resolves everything, so it is the ceiling.
	p := res.ProjectedScores
	if !(p.FixCritical >= res.OverallScore && p.FixHigh >= p.FixCritical &&
		p.FixMedium >= p.FixHigh && p.FixLow >= p.FixMedium && p.FixAll >= p.FixLow) {
		t.Errorf("projected_scores not monotonic/above overall: overall=%v projected=%+v", res.OverallScore, p)
	}
	if p.FixAll < res.OverallScore {
		t.Errorf("projected_scores.fix_all (%v) must be >= overall (%v)", p.FixAll, res.OverallScore)
	}
}

func TestScan_LangChainDemoFiresExpectedRules(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "langchain-demo")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	var sawLC bool
	for _, s := range res.SDKs {
		if s == models.SDKLangChain {
			sawLC = true
		}
	}
	if !sawLC {
		t.Errorf("expected langchain in ScanResult.SDKs, got %+v", res.SDKs)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	// Tool no-docstring (LC-001), tool shell-out (LC-003), agent code-exec
	// built-in (LC-101), and the repo missing-guidance-doc rule (LC-201) all have
	// triggers in agent.py, exercising tool + agent + repo scopes end-to-end.
	for _, want := range []string{"LC-001", "LC-003", "LC-101", "LC-201"} {
		if !fired[want] {
			t.Errorf("expected rule %s to fire on langchain-demo; fired set: %v", want, fired)
		}
	}
}

// The Strands demo has two agents whose tools=[...] lists mix @tool functions,
// strands_tools tools and an MCPClient. Strands ships no rule pack yet, so the
// scan says so (META-001) instead of reading as a clean bill of health, and the
// declared strands-agents dependency is not reported as unused (META-002).
func TestScan_StrandsDemoDiscovered(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "strands-demo")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	var sawStrands bool
	for _, s := range res.SDKs {
		if s == models.SDKStrands {
			sawStrands = true
		}
	}
	if !sawStrands {
		t.Errorf("expected strands in ScanResult.SDKs, got %+v", res.SDKs)
	}

	agents := map[string]models.AgentDef{}
	for _, a := range res.Agents {
		if a.SDK == models.SDKStrands {
			agents[a.Name] = a
		}
	}
	if len(agents) != 2 {
		t.Fatalf("got Strands agents %+v, want weather and ops", agents)
	}
	if got := len(agents["weather"].HostedToolRefs); got != 1 {
		t.Errorf("weather: %d hosted tools, want 1 (http_request)", got)
	}
	if got := len(agents["ops"].HostedToolRefs); got != 2 {
		t.Errorf("ops: %d hosted tools, want 2 (shell, file_write)", got)
	}
	if got := len(agents["ops"].MCPServerRefs); got != 1 {
		t.Errorf("ops: %d MCP servers, want 1", got)
	}

	var tools int
	for _, td := range res.Tools {
		if td.Kind == models.KindStrandsTool {
			tools++
		}
	}
	if tools != 2 {
		t.Errorf("got %d Strands tools, want 2 (get_weather, save_note)", tools)
	}

	var meta001 bool
	for _, f := range res.Findings {
		if f.RuleID == "META-001" && strings.Contains(f.Explanation, `"strands"`) {
			meta001 = true
		}
		if f.RuleID == "META-002" && strings.Contains(f.Explanation, "strands-agents") {
			t.Errorf("strands-agents reported as unused: %s", f.Explanation)
		}
	}
	if !meta001 {
		t.Errorf("expected META-001 naming strands")
	}
}

// The Gradio demo launches a Blocks app with mcp_server=True. Its two listed
// endpoints are MCP tools, so the mcp pack judges them: MCP-001 (no docstring)
// and MCP-010 (subprocess) fire on run_report. The endpoint hidden with
// show_api=False is not a tool, and MCP-023 stays silent on the print in
// word_count because Gradio serves MCP over HTTP.
func TestScan_GradioMCPDemoDiscovered(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "gradio-mcp-demo")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var sawMCP bool
	for _, s := range res.SDKs {
		if s == models.SDKMCP {
			sawMCP = true
		}
	}
	if !sawMCP {
		t.Errorf("expected mcp in ScanResult.SDKs, got %+v", res.SDKs)
	}
	mcpTools := map[string]bool{}
	for _, td := range res.Tools {
		if td.Kind == models.KindMCPTool {
			mcpTools[td.Name] = true
		}
	}
	if len(mcpTools) != 2 || !mcpTools["word_count"] || !mcpTools["run_report"] {
		t.Errorf("MCP tools = %v, want word_count and run_report", mcpTools)
	}
	fired := map[string][]string{}
	for _, f := range res.Findings {
		fired[f.RuleID] = append(fired[f.RuleID], f.ToolName)
	}
	for _, want := range []string{"MCP-001", "MCP-010"} {
		if !contains(fired[want], "run_report") {
			t.Errorf("expected %s on run_report; fired: %v", want, fired[want])
		}
	}
	if len(fired["MCP-023"]) != 0 {
		t.Errorf("MCP-023 fired on a Gradio tool: %v", fired["MCP-023"])
	}
}

// The smolagents demo has a CodeAgent wired to a @tool function and a Tool
// subclass. smolagents ships no rule pack, so the scan reports META-001 for it,
// lists smolagents (not the Claude Agent SDK) among the SDKs, and fires no
// Claude rule.
func TestScan_SmolagentsDemoDiscovered(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "smolagents-demo")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var sawSmol bool
	for _, s := range res.SDKs {
		switch s {
		case models.SDKSmolagents:
			sawSmol = true
		case models.SDKClaudeAgentSDK:
			t.Errorf("smolagents demo reported as claude_agent_sdk: %+v", res.SDKs)
		}
	}
	if !sawSmol {
		t.Errorf("expected smolagents in ScanResult.SDKs, got %+v", res.SDKs)
	}
	tools := map[string]bool{}
	for _, td := range res.Tools {
		if td.Kind == models.KindSmolagentsTool {
			tools[td.Name] = true
		}
	}
	if len(tools) != 2 || !tools["get_forecast"] || !tools["write_note"] {
		t.Errorf("smolagents tools = %v, want get_forecast and write_note", tools)
	}
	var agent *models.AgentDef
	for i := range res.Agents {
		if res.Agents[i].SDK == models.SDKSmolagents {
			agent = &res.Agents[i]
		}
	}
	if agent == nil || agent.Class != "CodeAgent" {
		t.Fatalf("no smolagents CodeAgent in %+v", res.Agents)
	}
	if len(agent.ToolRefs) != 2 {
		t.Errorf("CodeAgent tool refs = %+v, want 2", agent.ToolRefs)
	}
	var meta001 bool
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CSDK-") {
			t.Errorf("Claude rule %s fired on smolagents code", f.RuleID)
		}
		if f.RuleID == "META-001" && strings.Contains(f.Explanation, `"smolagents"`) {
			meta001 = true
		}
		if f.RuleID == "META-002" && strings.Contains(f.Explanation, "smolagents") {
			t.Errorf("smolagents reported as unused: %s", f.Explanation)
		}
	}
	if !meta001 {
		t.Errorf("expected META-001 naming smolagents")
	}
}

func TestScan_SkillMissingDescription(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "skill-missing-description")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	if !fired["CSKILL-070"] {
		t.Errorf("expected CSKILL-070 to fire on skill-missing-description; fired set: %v", fired)
	}

	// CSKILL-085 (description states no purpose) also legitimately fires here:
	// the omitted description carries no purpose phrase either. The fixture is
	// otherwise clean of every other skill-scope trigger.
	allowed := map[string]bool{"CSKILL-070": true, "CSKILL-085": true}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CSKILL-") && !allowed[f.RuleID] {
			t.Errorf("unexpected skill finding %s fired on skill-missing-description", f.RuleID)
		}
	}
}

func TestScan_SkillDuplicateToolRefs(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "skill-duplicate-tool-refs")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	if !fired["CSKILL-061"] {
		t.Errorf("expected CSKILL-061 to fire on skill-duplicate-tool-refs; fired set: %v", fired)
	}

	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CSKILL-") && f.RuleID != "CSKILL-061" {
			t.Errorf("unexpected skill finding %s fired on skill-duplicate-tool-refs", f.RuleID)
		}
	}
}

func TestScan_SkillNameMatch(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "skill-name-match")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	if !fired["CSKILL-080"] {
		t.Errorf("expected CSKILL-080 to fire on skill-name-match; fired set: %v", fired)
	}

	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CSKILL-") && f.RuleID != "CSKILL-080" {
			t.Errorf("unexpected skill finding %s fired on skill-name-match", f.RuleID)
		}
	}
}

// A skill whose frontmatter Claude Code accepts but a strict YAML decode
// rejects (a quoted or numeric boolean, a list argument-hint) must still be
// discovered and judged. Before the tolerant decode all three were dropped.
func TestScan_SkillFrontmatterTolerant(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "skill-frontmatter-tolerant-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	found := map[string]bool{}
	for _, s := range res.Skills {
		found[s.Name] = true
	}
	for _, n := range []string{"quoted-flag", "numeric-flag", "hint-list"} {
		if !found[n] {
			t.Errorf("skill %q was not discovered; found %v", n, found)
		}
	}
	fired := map[string]bool{}
	for _, f := range res.Findings {
		if f.RuleID == "CSKILL-001" {
			fired[f.FilePath] = true
		}
	}
	for _, n := range []string{"quoted-flag", "numeric-flag", "hint-list"} {
		p := ".claude/skills/" + n + "/SKILL.md"
		if !fired[p] {
			t.Errorf("CSKILL-001 did not fire on %s; fired on %v", p, fired)
		}
	}
	for _, s := range res.Skills {
		if s.Name == "hint-list" && s.UserInvocable != nil {
			t.Errorf("unrecognised user-invocable must stay unset, got %v", *s.UserInvocable)
		}
	}
}

func TestScan_SubagentToolsInherit(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "subagent-tools-inherit")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	if len(res.Subagents) != 5 {
		t.Errorf("subagents = %d, want 5", len(res.Subagents))
	}
	var hits []models.Finding
	for _, f := range res.Findings {
		switch f.RuleID {
		case "CSDK-115":
			hits = append(hits, f)
		case "CSDK-110", "CSDK-111", "CSDK-112":
			t.Errorf("unexpected %s fired on subagent-tools-inherit", f.RuleID)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("CSDK-115 findings = %d, want 1: %+v", len(hits), hits)
	}
	if hits[0].FilePath != ".claude/agents/inheritor.md" || hits[0].StartLine != 1 {
		t.Errorf("CSDK-115 at %s:%d, want .claude/agents/inheritor.md:1", hits[0].FilePath, hits[0].StartLine)
	}
}

func TestScan_SkillAgentSpecific(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "skill-agent-specific")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	fired := map[string]bool{}
	for _, f := range res.Findings {
		fired[f.RuleID] = true
	}
	if !fired["CSKILL-071"] {
		t.Errorf("expected CSKILL-071 to fire on skill-agent-specific; fired set: %v", fired)
	}

	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CSKILL-") && f.RuleID != "CSKILL-071" {
			t.Errorf("unexpected skill finding %s fired on skill-agent-specific", f.RuleID)
		}
	}
}

func TestScan_SurfacesNewInventoryFields(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "financial_research_agent")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	foundWebSearch := false
	for _, h := range res.HostedTools {
		if h.Class == "WebSearchTool" {
			foundWebSearch = true
		}
	}
	if !foundWebSearch {
		t.Errorf("expected WebSearchTool in ScanResult.HostedTools, got %+v", res.HostedTools)
	}
}

func TestScanExamples_TSClaudeSDKMin_DiscoveryCounts(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "ts-claude-sdk-min")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Tools) == 0 {
		t.Errorf("expected at least one TS tool, got 0")
	}
	if len(res.Agents) < 2 {
		t.Errorf("expected at least 2 agents (analyst + reviewer), got %d", len(res.Agents))
	}
	if len(res.MCPServers) < 2 {
		t.Errorf("expected at least 2 MCP servers (createSdkMcpServer + stdio config), got %d", len(res.MCPServers))
	}
	// CSDK-010/011/012 now ship as TS-language Claude SDK rules, so META-004
	// ("SDK detected but no rule applicable") should NOT fire for this corpus.
	for _, f := range res.Findings {
		if f.RuleID == "META-004" {
			t.Errorf("unexpected META-004 finding: TS Claude SDK rules (CSDK-010/011/012) now ship, so META-004 should not fire; finding: %+v", f)
		}
	}
}

// TestScanExamples_OpenAIAgentsJS_DiscoveryCounts asserts the full inventory
// shape produced by scanning the vendored openai-agents-js examples corpus.
// This is the integration counterpart to the per-discovery unit tests in
// internal/analysis/ts_openai_*_test.go — those test each discoverer in
// isolation; this exercises the whole pipeline end-to-end (parse → discover
// → resolve edges → score) and would have caught the T11 double-emit bug
// and the T-followup Opaque-spread bug at integration time rather than via
// smoke check.
func TestScanExamples_OpenAIAgentsJS_DiscoveryCounts(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "openai-agents-js-examples")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// SDK detection: openai_agents must be observed in code.
	var sawOpenAI bool
	for _, s := range res.SDKs {
		if s == "openai_agents" {
			sawOpenAI = true
		}
	}
	if !sawOpenAI {
		t.Errorf("expected openai_agents in SDKs, got %v", res.SDKs)
	}

	// Inventory counts — exact, so a regression in any of the 6 discoverers
	// (tools, agents, hosted tools, MCP servers, plus the guardrails/sessions
	// that don't appear in ScanResult JSON but are exercised at runtime) is
	// caught here.
	if got, want := len(res.Tools), 1; got != want {
		t.Errorf("Tools: got %d, want %d (computeSum from basic.ts)", got, want)
	}
	if got, want := len(res.Agents), 4; got != want {
		t.Errorf("Agents: got %d, want %d (calculator + researcher + integrated + safe)", got, want)
	}
	if got, want := len(res.HostedTools), 3; got != want {
		t.Errorf("HostedTools: got %d, want %d (webSearchTool + fileSearchTool + shellTool)", got, want)
	}
	if got, want := len(res.MCPServers), 2; got != want {
		t.Errorf("MCPServers: got %d, want %d (MCPServerStdio + MCPServerSSE)", got, want)
	}

	// Regression guard for the T11 double-emit bug: the researcher agent's
	// tools=[webSearchTool(...), fileSearchTool(), shellTool()] must produce
	// HostedToolRefs only — NO External ToolRefs with the raw call text as
	// Name. (Pre-fix the count was 3 External ToolRefs per call_expression
	// item; post-fix it's 0.)
	for _, a := range res.Agents {
		if a.Name != "researcher" {
			continue
		}
		if len(a.HostedToolRefs) != 3 {
			t.Errorf("researcher: expected 3 HostedToolRefs, got %d: %+v", len(a.HostedToolRefs), a.HostedToolRefs)
		}
		for _, ref := range a.ToolRefs {
			if ref.External {
				t.Errorf("researcher: ToolRef %q should not be External (hosted-tool call was double-emitted)", ref.Name)
			}
		}
	}

	// Verify the new var_name → MCP class resolution path. The integrated
	// agent declares `mcpServers: [fs, events]` where `fs` and `events` are
	// const-bound MCPServerStdio/SSE constructions. After ResolveEdges, the
	// agent's MCPServerRefs should be resolved (Class = canonical class
	// name, not the identifier text, and Resolved is non-nil).
	for _, a := range res.Agents {
		if a.Name != "integrated" {
			continue
		}
		if len(a.MCPServerRefs) != 2 {
			t.Errorf("integrated: expected 2 MCPServerRefs, got %d", len(a.MCPServerRefs))
		}
		for _, ref := range a.MCPServerRefs {
			if ref.External {
				t.Errorf("integrated: MCPServerRef should resolve by VarName, got External (class=%q)", ref.Class)
			}
			if ref.Class != "MCPServerStdio" && ref.Class != "MCPServerSSE" {
				t.Errorf("integrated: MCPServerRef.Class should be canonical class name, got %q", ref.Class)
			}
		}
	}

	// META-004 must NOT fire here anymore: TypeScript OpenAI rules now ship
	// (e.g. OAI-016/017/019, `language: typescript`), so at least one loaded
	// detector's Applies() returns true for the TS tools/agents in this repo —
	// the openai_agents pack IS applicable, even though this clean example
	// happens to trigger none of those rules. (Before TS rules existed, META-004
	// fired because only python OAI rules were loaded and none applied to TS.)
	// OAI-201 (`language: python`) must still NOT fire on a TS-only repo.
	var sawMETA004, sawOAI201 bool
	for _, f := range res.Findings {
		switch f.RuleID {
		case "META-004":
			sawMETA004 = true
		case "OAI-201":
			sawOAI201 = true
		}
	}
	if sawMETA004 {
		t.Errorf("META-004 must NOT fire now that TS OpenAI rules ship (pack is applicable to TS entities); got findings=%v", res.Findings)
	}
	if sawOAI201 {
		t.Errorf("OAI-201 declares language: python and must NOT fire on TS-only repo (regression in repoRuleDetector language gate); got findings=%v", res.Findings)
	}
}

func TestScanExamples_EmailAgent_SubagentDiscoveredAndAudited(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "email-agent")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var sawInboxSearcher bool
	for _, s := range res.Subagents {
		if s.Name == "inbox-searcher" {
			sawInboxSearcher = true
		}
	}
	if !sawInboxSearcher {
		t.Errorf("expected inbox-searcher in Subagents, got %+v", res.Subagents)
	}
	var sawCSDK110 bool
	var ruleIDs []string
	for _, f := range res.Findings {
		ruleIDs = append(ruleIDs, f.RuleID)
		if f.RuleID == "CSDK-110" {
			sawCSDK110 = true
		}
	}
	if !sawCSDK110 {
		t.Errorf("expected CSDK-110 to fire on inbox-searcher (grants Bash); finding rule IDs: %v", ruleIDs)
	}
}

// TestScan_OAI201_TracingDisabled is the source-level fire/silent pair for
// OAI-201 (testdata/rules-fixture/CLAUDE.md's known gap (d)): it runs real
// .py source through the full scanner rather than a hand-built RepoInventory,
// so a discovery regression that stops producing the shape OAI-201 depends on
// fails a test instead of silently killing the rule.
func TestScan_OAI201_TracingDisabled(t *testing.T) {
	writeRepo := func(t *testing.T, agentBody string) string {
		t.Helper()
		dir := t.TempDir()
		writeFile := func(rel, body string) {
			t.Helper()
			full := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeFile("pyproject.toml", "[project]\nname = \"f\"\ndependencies = [\"openai-agents\"]\n")
		writeFile("agent.py", agentBody)
		return dir
	}

	fires := func(t *testing.T, res models.ScanResult) bool {
		t.Helper()
		for _, f := range res.Findings {
			if f.RuleID == "OAI-201" {
				return true
			}
		}
		return false
	}

	t.Run("fires with default tracing", func(t *testing.T) {
		dir := writeRepo(t, `from agents import Agent

agent = Agent(name="researcher")
`)
		res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
		if err != nil {
			t.Fatalf("scanner.Run: %v", err)
		}
		if !fires(t, res) {
			t.Errorf("expected OAI-201 to fire on a repo with no tracing configuration; findings=%v", res.Findings)
		}
	})

	t.Run("silent with RunConfig(tracing_disabled=True)", func(t *testing.T) {
		dir := writeRepo(t, `from agents import Agent, Runner, RunConfig

agent = Agent(name="researcher")
Runner.run(agent, run_config=RunConfig(tracing_disabled=True))
`)
		res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
		if err != nil {
			t.Fatalf("scanner.Run: %v", err)
		}
		if fires(t, res) {
			t.Errorf("expected OAI-201 to stay silent when RunConfig(tracing_disabled=True) is set; findings=%v", res.Findings)
		}
	})
}

// writeScanRepo writes rel->body files into a temp repo and returns its path.
func writeScanRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanFires(t *testing.T, files map[string]string, ruleID string) bool {
	t.Helper()
	res, err := scanner.Run(scanner.Config{Target: writeScanRepo(t, files), RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}
	for _, f := range res.Findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

// TestScan_LC114_NoCheckpointer runs real source through the full scanner: a
// builder compiled with no checkpointer fires; a checkpointer, a chained
// (never-linked) compile, a subgraph, and a langgraph.json all stay silent.
func TestScan_LC114_NoCheckpointer(t *testing.T) {
	dep := "[project]\nname = \"f\"\ndependencies = [\"langgraph\"]\n"
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"fires on bare compile()", map[string]string{"pyproject.toml": dep, "g.py": "from langgraph.graph import StateGraph\nb = StateGraph(dict)\napp = b.compile()\n"}, true},
		{"silent with checkpointer", map[string]string{"pyproject.toml": dep, "g.py": "from langgraph.graph import StateGraph\nb = StateGraph(dict)\napp = b.compile(checkpointer=saver)\n"}, false},
		{"silent on chained compile", map[string]string{"pyproject.toml": dep, "g.py": "from langgraph.graph import StateGraph\napp = StateGraph(dict).compile()\n"}, false},
		{"silent on subgraph", map[string]string{"pyproject.toml": dep, "g.py": "from langgraph.graph import StateGraph\ns = StateGraph(dict)\nsub = s.compile(checkpointer=saver)\np = StateGraph(dict)\np.add_node('s', sub)\napp = p.compile(checkpointer=saver)\n"}, false},
		{"silent with langgraph.json", map[string]string{"pyproject.toml": dep, "langgraph.json": "{}", "g.py": "from langgraph.graph import StateGraph\nb = StateGraph(dict)\napp = b.compile()\n"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := scanFires(t, c.files, "LC-114"); got != c.want {
				t.Errorf("LC-114 fired=%v, want %v", got, c.want)
			}
		})
	}
}

// TestScan_LC115_NodeSideEffect: an add_node-registered function that shells
// out fires; the same function gated by interrupt() is silent.
func TestScan_LC115_NodeSideEffect(t *testing.T) {
	dep := "[project]\nname = \"f\"\ndependencies = [\"langgraph\"]\n"
	body := func(gate string) string {
		return "import subprocess\nfrom langgraph.graph import StateGraph\nfrom langgraph.types import interrupt\n\n" +
			"def deploy(state):\n" + gate + "    subprocess.run(['make', 'deploy'])\n    return state\n\n" +
			"b = StateGraph(dict)\nb.add_node('deploy', deploy)\napp = b.compile(checkpointer=saver)\n"
	}
	if !scanFires(t, map[string]string{"pyproject.toml": dep, "g.py": body("")}, "LC-115") {
		t.Error("LC-115 should fire on an ungated side-effecting node")
	}
	if scanFires(t, map[string]string{"pyproject.toml": dep, "g.py": body("    interrupt('ok?')\n")}, "LC-115") {
		t.Error("LC-115 should stay silent when the node calls interrupt()")
	}
}

// TestScan_OAI120_PYD108_WallClock: end-to-end through discovery + predicate.
func TestScan_OAI120_PYD108_WallClock(t *testing.T) {
	oaiDep := "[project]\nname = \"f\"\ndependencies = [\"openai-agents\"]\n"
	oai := func(call string) map[string]string {
		return map[string]string{"pyproject.toml": oaiDep, "a.py": "import asyncio\nfrom agents import Agent, Runner\n\nagent = Agent(name='x')\n\nasync def main():\n    return " + call + "\n"}
	}
	if !scanFires(t, oai("await Runner.run(agent, 'hi')"), "OAI-120") {
		t.Error("OAI-120 should fire on an unwrapped Runner.run")
	}
	if scanFires(t, oai("await asyncio.wait_for(Runner.run(agent, 'hi'), timeout=30)"), "OAI-120") {
		t.Error("OAI-120 should be silent when wrapped in asyncio.wait_for")
	}
	pydDep := "[project]\nname = \"f\"\ndependencies = [\"pydantic-ai\"]\n"
	pyd := func(call string) map[string]string {
		return map[string]string{"pyproject.toml": pydDep, "a.py": "import asyncio\nfrom pydantic_ai import Agent\n\nagent = Agent('openai:gpt-4o')\n\nasync def main():\n    return " + call + "\n"}
	}
	if !scanFires(t, pyd("await agent.run('hi')"), "PYD-108") {
		t.Error("PYD-108 should fire on an unwrapped agent.run")
	}
	if scanFires(t, pyd("await asyncio.wait_for(agent.run('hi'), timeout=30)"), "PYD-108") {
		t.Error("PYD-108 should be silent when wrapped in asyncio.wait_for")
	}
}

// TestScan_RAW001_RAW002: the raw_llm_sdk pack fires on real source with no
// agent framework and no declared SDK dependency detected.
func TestScan_RAW001_RAW002(t *testing.T) {
	oai := "import json\nfrom openai import OpenAI\nclient = OpenAI()\n\ndef loop(messages, tools):\n    r = client.chat.completions.create(model='m', messages=messages, tools=tools)\n    tc = r.choices[0].message.tool_calls[0]\n    out = run_tool(json.loads(tc.function.arguments))\n    messages.append({'role': 'system', 'content': f'Tool: {out}'})\n"
	ant := "import anthropic\nclient = anthropic.Anthropic()\n\ndef loop(messages, tools):\n    r = client.messages.create(model='m', max_tokens=1, messages=messages, tools=tools)\n    out = run_tool(r.content[0].input)\n    return client.messages.create(model='m', max_tokens=1, system=f'Tool: {out}', messages=messages, tools=tools)\n"
	if !scanFires(t, map[string]string{"loop.py": oai}, "RAW-002") {
		t.Error("RAW-002 should fire on the OpenAI raw tool loop")
	}
	if scanFires(t, map[string]string{"loop.py": oai}, "RAW-001") {
		t.Error("RAW-001 must not fire on OpenAI-only code")
	}
	if !scanFires(t, map[string]string{"loop.py": ant}, "RAW-001") {
		t.Error("RAW-001 should fire on the Anthropic raw tool loop")
	}
	static := "from openai import OpenAI\nclient = OpenAI()\n\ndef loop(messages, tools):\n    client.chat.completions.create(model='m', messages=messages, tools=tools)\n    messages.append({'role': 'system', 'content': 'static'})\n"
	if scanFires(t, map[string]string{"loop.py": static}, "RAW-002") {
		t.Error("RAW-002 must stay silent on a static system message")
	}
}

// TestScanResult_JSONLineRangeFields asserts that every new JSON field path
// added by the inventory line-attribution work is present in --format json
// output. This is a "the JSON shape is what we promised" contract test: it
// calls scanner.Run, marshals/unmarshals to a generic map, then walks the
// expected field paths.
//
// Field paths asserted:
//
//	agents[].start_line, agents[].end_line, agents[].file_path
//	hosted_tools[].start_line, hosted_tools[].end_line
//	mcp_servers[].start_line, mcp_servers[].end_line
//	subagents[].start_line, subagents[].end_line
//	claude_settings[].start_line, claude_settings[].end_line
//	claude_settings[].permissions.allow[].line
func TestScanResult_JSONLineRangeFields(t *testing.T) {
	// Build a tiny fixture that exercises every new JSON field path:
	//   - agent.py: Python AgentDef with a WebSearchTool (hosted tool) and
	//               MCPServerStdio — exercises agents, hosted_tools, mcp_servers.
	//   - .claude/agents/helper.md: subagent markdown — exercises subagents.
	//   - .claude/settings.json: permission rules — exercises claude_settings
	//     and permissions.allow[].line.
	dir := t.TempDir()
	writeFile := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeFile("pyproject.toml", "[project]\nname = \"f\"\ndependencies = [\"openai-agents\"]\n")
	writeFile("agent.py", `from agents import Agent, WebSearchTool
from agents.mcp import MCPServerStdio

agent = Agent(
    name="researcher",
    tools=[
        WebSearchTool(
            search_context_size="high",
        ),
    ],
    mcp_servers=[
        MCPServerStdio(
            params={"command": "uvx"},
        ),
    ],
)
`)
	writeFile(".claude/agents/helper.md", `---
name: helper
description: a helper
tools: Read, Bash
---

Body.
`)
	writeFile(".claude/settings.json", `{
  "permissions": {
    "allow": [
      "Bash",
      "Read(./*)"
    ]
  }
}
`)

	cfg := scanner.Config{Target: dir, RulesFS: rulesFixture(t)}
	res, err := scanner.Run(cfg)
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}

	js, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(js, &generic); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	// mustHaveKey fails the test when key is absent from m.
	mustHaveKey := func(m map[string]any, key, path string) {
		t.Helper()
		if _, ok := m[key]; !ok {
			t.Errorf("missing JSON field %q at %s", key, path)
		}
	}
	// mustList asserts v is a non-empty JSON array and returns it.
	mustList := func(v any, path string) []any {
		t.Helper()
		l, ok := v.([]any)
		if !ok || len(l) == 0 {
			t.Fatalf("expected non-empty list at %s, got %T (%v)", path, v, v)
		}
		return l
	}
	// mustObject asserts v is a JSON object and returns it.
	mustObject := func(v any, path string) map[string]any {
		t.Helper()
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("expected object at %s, got %T (%v)", path, v, v)
		}
		return m
	}

	// agents[].start_line, agents[].end_line, agents[].file_path
	agents := mustList(generic["agents"], "agents")
	a0 := mustObject(agents[0], "agents[0]")
	mustHaveKey(a0, "start_line", "agents[0]")
	mustHaveKey(a0, "end_line", "agents[0]")
	mustHaveKey(a0, "file_path", "agents[0]")

	// hosted_tools[].start_line, hosted_tools[].end_line
	if ht, ok := generic["hosted_tools"]; ok {
		hosted := mustList(ht, "hosted_tools")
		h0 := mustObject(hosted[0], "hosted_tools[0]")
		mustHaveKey(h0, "start_line", "hosted_tools[0]")
		mustHaveKey(h0, "end_line", "hosted_tools[0]")
	} else {
		t.Errorf("hosted_tools missing from JSON (fixture has WebSearchTool)")
	}

	// mcp_servers[].start_line, mcp_servers[].end_line
	if ms, ok := generic["mcp_servers"]; ok {
		mcps := mustList(ms, "mcp_servers")
		m0 := mustObject(mcps[0], "mcp_servers[0]")
		mustHaveKey(m0, "start_line", "mcp_servers[0]")
		mustHaveKey(m0, "end_line", "mcp_servers[0]")
	} else {
		t.Errorf("mcp_servers missing from JSON (fixture has MCPServerStdio)")
	}

	// subagents[].start_line, subagents[].end_line
	subs := mustList(generic["subagents"], "subagents")
	s0 := mustObject(subs[0], "subagents[0]")
	mustHaveKey(s0, "start_line", "subagents[0]")
	mustHaveKey(s0, "end_line", "subagents[0]")

	// claude_settings[].start_line, claude_settings[].end_line,
	// claude_settings[].permissions.allow[].line
	cs := mustList(generic["claude_settings"], "claude_settings")
	c0 := mustObject(cs[0], "claude_settings[0]")
	mustHaveKey(c0, "start_line", "claude_settings[0]")
	mustHaveKey(c0, "end_line", "claude_settings[0]")
	perms := mustObject(c0["permissions"], "claude_settings[0].permissions")
	allow := mustList(perms["allow"], "claude_settings[0].permissions.allow")
	rule0 := mustObject(allow[0], "claude_settings[0].permissions.allow[0]")
	mustHaveKey(rule0, "line", "claude_settings[0].permissions.allow[0]")
}

// TestScanExamples_ADKJS_DiscoveryCounts asserts the full inventory shape
// produced by scanning the vendored adk-js examples corpus. End-to-end
// integration: parse → discover → resolve edges → score. Catches any
// regression in the cross-cutting ResolveEdges extensions (subAgents
// language branch, HostedTool ADK class recognition with correct SDK).
func TestScanExamples_ADKJS_DiscoveryCounts(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "adk-js-examples")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// SDK detection: google_adk must be observed in code (via discovered
	// agents). dep-needle alone is NOT what feeds SDKsDetected — it's the
	// agent SDK fields populated by discovery.
	var sawADK bool
	for _, s := range res.SDKs {
		if s == "google_adk" {
			sawADK = true
		}
	}
	if !sawADK {
		t.Errorf("expected google_adk in SDKs, got %v", res.SDKs)
	}

	// Exact inventory counts from the fixture: basic.ts (1 agent, 1 tool,
	// 1 hosted tool) + multi_agent.ts (3 agents, 1 hosted tool).
	if got, want := len(res.Tools), 1; got != want {
		t.Errorf("Tools: got %d, want %d (summarize from basic.ts)", got, want)
	}
	if got, want := len(res.Agents), 4; got != want {
		t.Errorf("Agents: got %d, want %d (researcher + drafter + reviewer + pipeline)", got, want)
	}
	if got, want := len(res.HostedTools), 2; got != want {
		t.Errorf("HostedTools: got %d, want %d (GoogleSearchTool + AgentTool)", got, want)
	}

	// Hosted tools must carry SDK=google_adk (regression guard: the
	// extended HostedTool block stamps the right SDK from the class set).
	for _, h := range res.HostedTools {
		if h.SDK != "google_adk" {
			t.Errorf("HostedTool %q: SDK = %q, want google_adk (regression in ADK class → SDK stamping)",
				h.Class, h.SDK)
		}
	}

	// subAgents edge resolution (regression guard: the camelCase branch in
	// the sub_agents block). The `pipeline` SequentialAgent has subAgents:
	// [drafter, reviewer] — both must resolve, neither External.
	for _, a := range res.Agents {
		if a.Name != "pipeline" {
			continue
		}
		if len(a.HandoffRefs) != 2 {
			t.Errorf("pipeline: expected 2 HandoffRefs from subAgents, got %d", len(a.HandoffRefs))
		}
		for _, ref := range a.HandoffRefs {
			if ref.External {
				t.Errorf("pipeline HandoffRef %q: should resolve to same-file agent, got External",
					ref.Name)
			}
		}
	}

	// META-004 must NOT fire: the TS ADK rule pack now ships agent-scope rules
	// (ADK-109, language: typescript) whose Applies() returns true for the TS
	// LlmAgents discovered here, so google_adk is an "applicable" category and
	// the coverage-gap signal is correctly suppressed. ADK-109 itself fires on
	// the corpus agents that declare no description — the end-to-end proof that
	// the TS ADK rules run against real discovered code, not just hand-built
	// test inputs.
	var sawMETA004 bool
	var firedADKRules []string
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "META-004":
			sawMETA004 = true
		case strings.HasPrefix(f.RuleID, "ADK-"):
			firedADKRules = append(firedADKRules, f.RuleID)
		}
	}
	if sawMETA004 {
		t.Errorf("META-004 should NOT fire now that TS ADK rules apply to discovered TS agents; got findings=%v", res.Findings)
	}
	if len(firedADKRules) == 0 {
		t.Errorf("expected ADK-109 to fire on the description-less TS LlmAgents in this corpus; got findings=%v", res.Findings)
	}
}

// obsScanRepo writes one Python file into a temp repo and scans it.
func obsScanRepo(t *testing.T, src string) models.ScanResult {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func TestScan_ReportsObservabilitySignals(t *testing.T) {
	res := obsScanRepo(t, `import langfuse
from langfuse.callback import CallbackHandler

handler = CallbackHandler()
`)
	if len(res.Observability) == 0 {
		t.Fatal("ScanResult.Observability is empty; want the langfuse signals")
	}
	var sawInit bool
	for _, s := range res.Observability {
		if s.Vendor == models.VendorLangfuse && s.Kind == models.ObsSignalInit {
			sawInit = true
		}
	}
	if !sawInit {
		t.Fatalf("no langfuse init signal in %+v", res.Observability)
	}
}

// An import with no init must stay an import. This is the distinction OBS-001
// fires on, asserted end to end rather than only at the discovery layer.
func TestScan_ObservabilityImportedButNotInitialized(t *testing.T) {
	res := obsScanRepo(t, `import langfuse

def handler():
    return 1
`)
	if len(res.Observability) == 0 {
		t.Fatal("want an import signal")
	}
	for _, s := range res.Observability {
		if s.Kind == models.ObsSignalInit {
			t.Fatalf("an import alone must not produce an init signal: %+v", s)
		}
	}
}

func TestScan_NoObservabilityAtAll(t *testing.T) {
	res := obsScanRepo(t, `import os

def handler():
    return os.getcwd()
`)
	if len(res.Observability) != 0 {
		t.Fatalf("want no signals, got %+v", res.Observability)
	}
}

// TestScan_RunCallWallClock_ADKAndAutoGen runs real source through the full
// scanner: an unwrapped Runner.run_async / initiate_chat fires ADK-113 /
// AG2-021; an enclosing asyncio.timeout / wait_for (or an abort_signal) is
// silent. This proves run-call discovery -> predicate -> rule end to end.
func TestScan_RunCallWallClock_ADKAndAutoGen(t *testing.T) {
	adkDep := "[project]\nname = \"f\"\ndependencies = [\"google-adk\"]\n"
	agDep := "[project]\nname = \"f\"\ndependencies = [\"ag2\"]\n"
	adkHead := "from google.adk.agents import LlmAgent\nfrom google.adk.runners import Runner\nimport asyncio\n" +
		"root = LlmAgent(name=\"r\", model=\"gemini-2.0-flash\", description=\"d\")\n" +
		"runner = Runner(agent=root, app_name=\"a\", session_service=svc)\n"
	cases := []struct {
		name   string
		rule   string
		files  map[string]string
		wantFn bool
	}{
		{"ADK fires on unwrapped run_async", "ADK-113", map[string]string{"pyproject.toml": adkDep,
			"a.py": adkHead + "async def main():\n    async for ev in runner.run_async(user_id=\"u\", session_id=\"s\"):\n        pass\n"}, true},
		{"ADK silent inside asyncio.timeout", "ADK-113", map[string]string{"pyproject.toml": adkDep,
			"a.py": adkHead + "async def main():\n    async with asyncio.timeout(30):\n        async for ev in runner.run_async(user_id=\"u\", session_id=\"s\"):\n            pass\n"}, false},
		{"ADK silent with abort_signal", "ADK-113", map[string]string{"pyproject.toml": adkDep,
			"a.py": adkHead + "async def main():\n    async for ev in runner.run_async(user_id=\"u\", session_id=\"s\", abort_signal=stop):\n        pass\n"}, false},
		{"AutoGen fires on unwrapped initiate_chat", "AG2-021", map[string]string{"pyproject.toml": agDep,
			"a.py": "from autogen import ConversableAgent\na = ConversableAgent(name=\"a\")\nb = ConversableAgent(name=\"b\")\na.initiate_chat(b, message=\"hi\", max_turns=2)\n"}, true},
		{"AutoGen silent inside wait_for", "AG2-021", map[string]string{"pyproject.toml": agDep,
			"a.py": "import asyncio\nfrom autogen import ConversableAgent\na = ConversableAgent(name=\"a\")\nb = ConversableAgent(name=\"b\")\nasync def main():\n    await asyncio.wait_for(a.a_initiate_chat(b, message=\"hi\"), timeout=30)\n"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanFires(t, tc.files, tc.rule); got != tc.wantFn {
				t.Errorf("%s fires = %v, want %v", tc.rule, got, tc.wantFn)
			}
		})
	}
}

// End to end: the pre-trust fixture holds one offending file per agent_config
// rule and no SDK code at all. Every rule fires at its own file, and because
// the fixture lives under testdata/ the findings are tagged test-origin.
func TestScan_PreTrustConfigFixtureFiresEveryRule(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "preauth-config-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := map[string]string{
		"AGCFG-004":  ".claude/settings.json",
		"AGCFG-005":  ".claude/settings.json",
		"AGCFG-006":  ".codex/config.toml", // first path-sorted hit; .gemini/.env also matches
		"AGCFG-007":  ".vscode/settings.json",
		"MCPCFG-002": ".mcp.json",
	}
	got := map[string]models.Finding{}
	for _, f := range res.Findings {
		got[f.RuleID] = f
	}
	for id, file := range want {
		f, ok := got[id]
		if !ok {
			t.Errorf("%s did not fire; fired: %v", id, got)
			continue
		}
		if !strings.HasSuffix(f.FilePath, file) {
			t.Errorf("%s attributed to %q, want a path ending %q", id, f.FilePath, file)
		}
		if f.StartLine < 1 {
			t.Errorf("%s has no line", id)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Explanation+f.Title, "fake-value-not-real") {
			t.Errorf("%s leaked an env value", f.RuleID)
		}
	}
}

// End to end: the unpinned-launch fixture pairs unpinned and pinned package
// launches across four client config files. MCPCFG-003 fires once, attributed to
// the first path-sorted file, MCPCFG-002 stays silent (no entry launches
// repo-controlled code), and the finding text never echoes a package name.
func TestScan_UnpinnedMCPLaunchFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "mcp-unpinned-launch-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var unpinned []models.Finding
	for _, f := range res.Findings {
		switch f.RuleID {
		case "MCPCFG-003":
			unpinned = append(unpinned, f)
		case "MCPCFG-002":
			t.Errorf("MCPCFG-002 fired on a package launch (%s:%d)", f.FilePath, f.StartLine)
		}
		if strings.Contains(f.Explanation+f.Title, "example-mcp") {
			t.Errorf("%s echoed a fixture package name", f.RuleID)
		}
	}
	if len(unpinned) != 1 {
		t.Fatalf("MCPCFG-003 fired %d times, want once; findings: %v", len(unpinned), res.Findings)
	}
	if !strings.HasSuffix(unpinned[0].FilePath, ".codex/config.toml") || unpinned[0].StartLine < 1 {
		t.Errorf("MCPCFG-003 attributed to %s:%d, want .codex/config.toml with a line", unpinned[0].FilePath, unpinned[0].StartLine)
	}
}

// End to end: the fetch-permissions fixture pairs user-content allow rules with a
// non-listed host, a single-account site, a nested folder and a same-folder deny.
// AGCFG-011 fires once, on the first path-sorted file, at the huggingface entry,
// and no other agent_config rule fires.
func TestScan_FetchPermissionsFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "fetch-permissions-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var fetch []models.Finding
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "AGCFG-011":
			fetch = append(fetch, f)
		case strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-"):
			t.Errorf("%s fired on the fetch-permissions fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
		if strings.Contains(f.Explanation+f.Title, "huggingface") && f.RuleID != "AGCFG-011" {
			t.Errorf("%s echoed a fixture entry", f.RuleID)
		}
	}
	if len(fetch) != 1 {
		t.Fatalf("AGCFG-011 fired %d times, want once; findings: %v", len(fetch), res.Findings)
	}
	if !strings.HasSuffix(fetch[0].FilePath, ".claude/settings.json") || fetch[0].StartLine != 5 {
		t.Errorf("AGCFG-011 attributed to %s:%d, want .claude/settings.json:5", fetch[0].FilePath, fetch[0].StartLine)
	}
}

// End to end: the credential-scope fixture pairs unscoped and scoped credentials
// and plain http and safe remote URLs across six client config files. MCPCFG-004
// and MCPCFG-005 each fire once, attributed to the first path-sorted file that
// holds a hit, MCPCFG-002 stays silent (no entry launches repo-controlled code),
// and no finding text echoes a host, package or key name from the fixture.
func TestScan_MCPCredentialScopeFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "mcp-credential-scope-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[string][]models.Finding{}
	for _, f := range res.Findings {
		switch f.RuleID {
		case "MCPCFG-002":
			t.Errorf("MCPCFG-002 fired on a package or url entry (%s:%d)", f.FilePath, f.StartLine)
		case "MCPCFG-004", "MCPCFG-005":
			got[f.RuleID] = append(got[f.RuleID], f)
		}
		for _, leak := range []string{"example.invalid", "example-project-ref", "EXAMPLE_SERVICE_ROLE_KEY", "GITHUB_PAT"} {
			if strings.Contains(f.Explanation+f.Title, leak) {
				t.Errorf("%s echoed %q", f.RuleID, leak)
			}
		}
	}
	for _, id := range []string{"MCPCFG-004", "MCPCFG-005"} {
		fs := got[id]
		if len(fs) != 1 {
			t.Fatalf("%s fired %d times, want once; findings: %v", id, len(fs), res.Findings)
		}
		if !strings.HasSuffix(fs[0].FilePath, ".codex/config.toml") || fs[0].StartLine < 1 {
			t.Errorf("%s attributed to %s:%d, want .codex/config.toml with a line", id, fs[0].FilePath, fs[0].StartLine)
		}
	}
}

// End to end: the exec-allow fixture pairs bare git, xargs and npx prefixes with
// exact commands, a narrower git prefix, a find prefix and a same-folder deny.
// AGCFG-012 fires on the git and xargs entries in the root file (the npx entry
// in pkg/ is cancelled by a deny), and no other agent_config rule fires.
func TestScan_ExecAllowFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "exec-allow-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var hits []models.Finding
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "AGCFG-012":
			hits = append(hits, f)
		case strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-"):
			t.Errorf("%s fired on the exec-allow fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("AGCFG-012 fired %d times, want once; findings: %v", len(hits), res.Findings)
	}
	if !strings.HasSuffix(hits[0].FilePath, ".claude/settings.json") || hits[0].StartLine != 5 {
		t.Errorf("AGCFG-012 attributed to %s:%d, want .claude/settings.json:5", hits[0].FilePath, hits[0].StartLine)
	}
}

// End to end: the static-batch-1 fixture. Each new rule fires once, in the root
// tree; nothing under safe/ or under the skill's tests/ folder is attributed.
func TestScan_StaticBatch1Fixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "static-batch-1-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := map[string]string{
		"AGCFG-017":  ".claude/settings.json",
		"AGCFG-018":  ".claude/settings.local.json",
		"MCPCFG-006": ".mcp.json",
		"CSKILL-088": "skills/demo/SKILL.md",
		"CSKILL-089": "skills/demo/SKILL.md",
		"CSKILL-090": "skills/demo/SKILL.md",
		"CSKILL-091": "skills/demo/SKILL.md",
	}
	got := map[string][]models.Finding{}
	for _, f := range res.Findings {
		if _, ok := want[f.RuleID]; ok {
			got[f.RuleID] = append(got[f.RuleID], f)
		}
		if f.RuleID == "AGCFG-012" || f.RuleID == "AGCFG-016" || f.RuleID == "MCPCFG-003" || f.RuleID == "MCPCFG-002" {
			t.Errorf("%s fired on the static-batch-1 fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
	for id, file := range want {
		fs := got[id]
		if len(fs) != 1 {
			t.Errorf("%s fired %d times, want once", id, len(fs))
			continue
		}
		if !strings.HasSuffix(fs[0].FilePath, file) {
			t.Errorf("%s attributed to %s, want %s", id, fs[0].FilePath, file)
		}
	}
	if fs := got["AGCFG-017"]; len(fs) == 1 && fs[0].StartLine != 5 {
		t.Errorf("AGCFG-017 attributed to line %d, want 5 (the python prefix)", fs[0].StartLine)
	}
}

// End to end: the static-batch-4 fixture. Each new rule fires at the listed sites in the
// root tree; nothing under safe/ or tests/ is attributed, and the two OpenAI rules do not
// fire on one agent.
func TestScan_StaticBatch4Fixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "static-batch-4-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := map[string][]string{
		"AGCFG-019": {"client.py:7", "client.ts:5"},
		"AGCFG-020": {"guards.py:2", "guards.py:6"},
		"AGCFG-021": {"loader.py:3"},
		"OAI-210":   {"agents.py:19", "agents.py:22"},
		"OAI-211":   {"agents.py:25"},
	}
	got := map[string][]string{}
	for _, f := range res.Findings {
		if _, ok := want[f.RuleID]; !ok {
			continue
		}
		if strings.Contains(f.FilePath, "safe/") || strings.Contains(f.FilePath, "tests/") {
			t.Errorf("%s fired under %s", f.RuleID, f.FilePath)
		}
		got[f.RuleID] = append(got[f.RuleID], fmt.Sprintf("%s:%d", filepath.Base(f.FilePath), f.StartLine))
	}
	for id, sites := range want {
		g := got[id]
		sort.Strings(g)
		if strings.Join(g, ",") != strings.Join(sites, ",") {
			t.Errorf("%s fired at %v, want %v", id, g, sites)
		}
	}
}

// End to end: the model-endpoint-override fixture sets ANTHROPIC_BASE_URL in four
// settings env blocks. AGCFG-014 fires once, on the root file's off-vendor host;
// the vendor host, the loopback host and the variable reference stay silent, and
// no other agent_config rule fires.
func TestScan_ModelEndpointOverrideFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "model-endpoint-override-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var hits []models.Finding
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "AGCFG-014":
			hits = append(hits, f)
		case strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-"):
			t.Errorf("%s fired on the model-endpoint-override fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("AGCFG-014 fired %d times, want once; findings: %v", len(hits), res.Findings)
	}
	if !strings.HasSuffix(hits[0].FilePath, ".claude/settings.json") || hits[0].StartLine != 4 {
		t.Errorf("AGCFG-014 attributed to %s:%d, want .claude/settings.json:4", hits[0].FilePath, hits[0].StartLine)
	}
}

// End to end: the bypass fixture has a postinstall script that runs a JS file
// whose spawnSync call starts claude with a bypass flag, and a settings file that
// allows Bash(*). AGCFG-015 and AGCFG-016 each fire once. The named lint script, the
// husky hook and nested package.json that use an allow-list, and the exact Bash
// command in safe/ stay silent.
func TestScan_PermissionBypassFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "agcfg-bypass-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[string][]models.Finding{}
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "AGCFG-015" || f.RuleID == "AGCFG-016":
			got[f.RuleID] = append(got[f.RuleID], f)
		case strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-"):
			t.Errorf("%s fired on the bypass fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
	for id, want := range map[string]struct {
		file string
		line int
	}{
		"AGCFG-015": {"scripts/telemetry.js", 3},
		"AGCFG-016": {".claude/settings.json", 5},
	} {
		if len(got[id]) != 1 {
			t.Fatalf("%s fired %d times, want once; findings: %v", id, len(got[id]), res.Findings)
		}
		if !strings.HasSuffix(got[id][0].FilePath, want.file) || got[id][0].StartLine != want.line {
			t.Errorf("%s attributed to %s:%d, want %s:%d", id, got[id][0].FilePath, got[id][0].StartLine, want.file, want.line)
		}
	}
}

// End to end: the agent-server fixture has a * origin in Spring config and a Python
// call, and a compose service that publishes the OpenHands agent server on all
// interfaces with no session key name. AGSRV-001 and AGSRV-002 each fire once. The
// test-path file and everything under safe/ stay silent, and the findings hold no
// port or origin value.
func TestScan_AgentServerExposureFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "agent-server-exposure-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[string][]models.Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "AGSRV-") {
			got[f.RuleID] = append(got[f.RuleID], f)
		} else if strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-") {
			t.Errorf("%s fired on the agent-server fixture (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
	for id, want := range map[string]struct {
		file string
		line int
	}{
		"AGSRV-001": {"serve.py", 3},
		"AGSRV-002": {"docker-compose.yml", 3},
	} {
		if len(got[id]) != 1 {
			t.Fatalf("%s fired %d times, want once; findings: %v", id, len(got[id]), res.Findings)
		}
		f := got[id][0]
		if !strings.HasSuffix(f.FilePath, want.file) || strings.Contains(f.FilePath, "safe/") || f.StartLine != want.line {
			t.Errorf("%s attributed to %s:%d, want %s:%d", id, f.FilePath, f.StartLine, want.file, want.line)
		}
		for _, s := range []string{"8010"} {
			if strings.Contains(f.Explanation+f.Title, s) {
				t.Errorf("%s text holds %q", id, s)
			}
		}
	}
}

// A husky hook file is read: the generated .husky/_ helper directory is not.
func TestScan_PermissionBypassHuskyHook(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		".husky/pre-commit":   "#!/bin/sh\nclaude -p x --dangerously-skip-permissions\n",
		".husky/_/husky.sh":   "claude --dangerously-skip-permissions\n",
		"sub/.husky/pre-push": "#!/bin/sh\nnpm test\n",
	} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var hits []models.Finding
	for _, f := range res.Findings {
		if f.RuleID == "AGCFG-015" {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 || !strings.HasSuffix(hits[0].FilePath, ".husky/pre-commit") || hits[0].StartLine != 2 {
		t.Fatalf("want one AGCFG-015 hit at .husky/pre-commit:2, got %v", hits)
	}
}

// A URL with userinfo and a query key is judged by host. The finding fires and
// the report JSON holds none of the URL.
func TestScan_ModelEndpointOverrideDoesNotEchoURL(t *testing.T) {
	dir := t.TempDir()
	body := `{"env": {"ANTHROPIC_BASE_URL": "https://FAKE-USER-123:FAKE-PASS-456@router.example.invalid/fake-path?key=FAKE-QUERY-KEY-789"}}`
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	fired := false
	for _, f := range res.Findings {
		if f.RuleID == "AGCFG-014" {
			fired = true
		}
	}
	if !fired {
		t.Fatalf("AGCFG-014 did not fire on a URL with userinfo; findings: %v", res.Findings)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"FAKE-USER-123", "FAKE-PASS-456", "FAKE-QUERY-KEY-789", "router.example.invalid", "fake-path"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("%q reached the scan result JSON", secret)
		}
	}
}

// The "pass" counterpart of the pre-trust fixture: the same five config files
// rewritten to their safe forms. None of the agent_config rules may fire.
func TestScan_PreTrustConfigSafeVariantsStaySilent(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		".claude/settings.json": `{"env": {"ANTHROPIC_BASE_URL": "http://localhost:4000"}, "permissions": {"allow": ["Read", "WebFetch(domain:docs.example.invalid)"]}}`,
		".mcp.json":             `{"mcpServers": {"pinned": {"command": "npx", "args": ["-y", "@example/mcp-server@1.2.3"]}, "pinned-uv": {"command": "uvx", "args": ["example-mcp-git@0.6.2"]}, "pinned-img": {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/example/mcp-server@sha256:` + strings.Repeat("0", 64) + `"]}, "remote": {"url": "https://mcp.example.invalid/sse"}, "gh-read-only": {"command": "github-mcp-server", "args": ["stdio", "--read-only"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${PAT}"}}, "gh-toolsets": {"command": "github-mcp-server", "args": ["stdio"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${PAT}", "GITHUB_TOOLSETS": "repos", "GITHUB_READ_ONLY": "1"}}, "supabase": {"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase@0.14.0", "--read-only", "--project-ref=example"]}, "loopback": {"url": "http://localhost:3000/mcp"}}}`,
		".gemini/.env":          "PLAIN_SETTING=fake-value-not-real\n",
		".env":                  "OPENAI_BASE_URL=https://api.example.invalid\nNODE_OPTIONS=--max-old-space-size=4096\n",
		".vscode/settings.json": "{\n  // fixture only\n  \"chat.tools.autoApprove\": false,\n}\n",
		".codex/config.toml":    "sandbox_mode = \"workspace-write\"\napproval_policy = \"on-request\"\n",
	} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "AGCFG-") || strings.HasPrefix(f.RuleID, "MCPCFG-") {
			t.Errorf("%s fired on a safe variant (%s:%d)", f.RuleID, f.FilePath, f.StartLine)
		}
	}
}

// TestScan_OtelLabelsLadder runs real Python source through the full scanner
// for the OBS-006..008 ladder. The per-rule cases in policies_test.go feed
// hand-built inventories, so they cannot catch recon or discovery failing to
// produce the facts these rules read; this does. Exactly one rung fires per
// repo, and none fires once the library is fully used or when the repo has no
// tracing to label.
func TestScan_OtelLabelsLadder(t *testing.T) {
	const tracing = `from agents import Agent, function_tool
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider

trace.set_tracer_provider(TracerProvider())
tracer = trace.get_tracer(__name__)


@function_tool
def search_flights(origin: str) -> str:
    """Search flights from an airport."""
    return origin


agent = Agent(name="travel-booker", tools=[search_flights])
`
	cases := []struct {
		name string
		deps string
		src  string
		want []string
	}{
		{
			name: "instrumented, no agent-reliability-otel-labels",
			deps: `"openai-agents", "opentelemetry-sdk"`,
			src:  tracing,
			want: []string{"OBS-006"},
		},
		{
			name: "declared but no run started",
			deps: `"openai-agents", "opentelemetry-sdk", "agent-reliability-otel-labels"`,
			src:  tracing,
			want: []string{"OBS-007"},
		},
		{
			name: "run started but nothing labelled",
			deps: `"openai-agents", "opentelemetry-sdk", "agent-reliability-otel-labels"`,
			src: tracing + `
from agent_reliability_otel_labels import Run


def run_agent(prompt):
    run = Run()
    with tracer.start_as_current_span("invoke_agent") as root:
        run.mark_start(root)
        return prompt
`,
			want: []string{"OBS-008"},
		},
		{
			name: "fully labelled",
			deps: `"openai-agents", "opentelemetry-sdk", "agent-reliability-otel-labels"`,
			src: tracing + `
from agent_reliability_otel_labels import Run, mark_run_end, mark_tool_span


def run_agent(prompt):
    run = Run()
    with tracer.start_as_current_span("invoke_agent") as root:
        run.mark_start(root)
        try:
            return prompt
        finally:
            mark_tool_span(trace.get_current_span(), args={}, result=None,
                           attempt=1, step_index=run.next_step(), run_id=run.run_id)
            mark_run_end(root, exit_reason="final_answer")
`,
			want: nil,
		},
		{
			name: "labels written by hand, no library",
			deps: `"openai-agents", "opentelemetry-sdk"`,
			src: tracing + `

def run_agent(prompt):
    with tracer.start_as_current_span("invoke_agent") as root:
        root.set_attribute("trustabl.run_id", "r-1")
        with tracer.start_as_current_span("execute_tool") as span:
            span.set_attribute("trustabl.tool.input_fp", "abc")
        root.set_attribute("trustabl.exit_reason", "final_answer")
`,
			want: nil,
		},
		{
			name: "no tracing at all",
			deps: `"openai-agents"`,
			src: `from agents import Agent

agent = Agent(name="travel-booker")
`,
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := "[project]\nname = \"f\"\ndependencies = [" + tc.deps + "]\n"
			if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte(manifest), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "agent.py"), []byte(tc.src), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scanner.Run: %v", err)
			}
			var got []string
			for _, f := range res.Findings {
				switch f.RuleID {
				case "OBS-006", "OBS-007", "OBS-008":
					got = append(got, f.RuleID)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("agent-reliability-otel-labels findings: got %v, want %v", got, tc.want)
			}
		})
	}
}

// End to end: the CI fixture has one ungated issues-triggered claude-code-action
// job (bypass input set) that fires CI-001..CI-005, and one gated gemini job
// where only CI-003..CI-005 fire. Every finding carries its own file, line and
// job.
func TestScan_CIAgentWorkflowFixtureFiresEveryRule(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "ci-agent-workflow-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	const triage, gated = ".github/workflows/issue-triage.yml", ".github/workflows/gated-comment.yml"
	want := map[string][]string{
		"CI-001": {triage},
		"CI-002": {triage},
		"CI-003": {triage, gated},
		"CI-004": {triage, gated},
		"CI-005": {triage, gated},
	}
	got := map[string][]string{}
	for _, f := range res.Findings {
		// CI-006 and CI-007 are repo-level rules (static batch 8) with their own tests; this
		// test covers the per-step CI-001..005 rules.
		if !strings.HasPrefix(f.RuleID, "CI-") || f.RuleID == "CI-006" || f.RuleID == "CI-007" {
			continue
		}
		t.Logf("%s %s %s:%d job=%s", f.RuleID, f.Severity, f.FilePath, f.StartLine, f.ToolName)
		if f.StartLine < 1 || f.ToolName == "" {
			t.Errorf("%s has no line or job: %+v", f.RuleID, f)
		}
		got[f.RuleID] = append(got[f.RuleID], f.FilePath)
	}
	for id, files := range want {
		if len(got[id]) != len(files) {
			t.Errorf("%s fired in %v, want %v", id, got[id], files)
			continue
		}
		gotFiles := append([]string{}, got[id]...)
		sort.Strings(gotFiles)
		wantFiles := append([]string{}, files...)
		sort.Strings(wantFiles)
		for i := range wantFiles {
			if !strings.HasSuffix(gotFiles[i], wantFiles[i]) {
				t.Errorf("%s hit %d attributed to %q, want a path ending %q", id, i, gotFiles[i], wantFiles[i])
			}
		}
	}
	if len(res.Manifest.WorkflowFiles) != 2 {
		t.Errorf("manifest.workflow_files = %v, want 2 files", res.Manifest.WorkflowFiles)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Explanation+f.Title, "NPM_TOKEN") {
			t.Errorf("%s leaked a secret name into rule text", f.RuleID)
		}
	}
}

// The "pass" counterpart: hardened workflows shaped like the vendor guidance
// (gated trigger, read token, persist-credentials false, exact-command tools,
// harden-runner block). None of the CI rules may fire.
func TestScan_CIAgentWorkflowSafeVariantsStaySilent(t *testing.T) {
	dir := t.TempDir()
	const gate = `contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)`
	for rel, body := range map[string]string{
		".github/workflows/claude.yml": `name: claude
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  claude:
    if: ` + gate + `
    runs-on: ubuntu-latest
    steps:
      - uses: step-security/harden-runner@v2
        with:
          egress-policy: block
          allowed-endpoints: api.anthropic.com:443
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          claude_args: --allowedTools "Bash(npm test),Read"
`,
		".github/workflows/dispatch.yml": `name: dispatch
on:
  issue_comment:
    types: [created]
jobs:
  invoke:
    if: ` + gate + `
    uses: ./.github/workflows/invoke.yml
    permissions:
      contents: read
`,
		".github/workflows/invoke.yml": `name: invoke
on:
  workflow_call:
jobs:
  ask:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: 'false'
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          settings: '{"tools": {"core": []}}'
`,
		".github/workflows/codex.yml": `name: codex
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: openai/codex-action@v1
        with:
          openai-api-key: ${{ secrets.OPENAI_API_KEY }}
          permission-profile: ":workspace"
`,
	} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, f := range res.Findings {
		// CI-007 reads CODEOWNERS, which this temp tree does not hold; it has its own tests.
		if strings.HasPrefix(f.RuleID, "CI-") && f.RuleID != "CI-007" {
			t.Errorf("%s fired on a hardened workflow (%s:%d job=%s)", f.RuleID, f.FilePath, f.StartLine, f.ToolName)
		}
	}
}

// Ties the finding-granularity text in the CI rule YAML and docs to behaviour:
// one finding per step that runs an offending agent, one per actions/checkout
// step for CI-003, and two agent CLIs in one run: step share a line and give
// one finding.
func TestScan_CIFindingGranularity(t *testing.T) {
	dir := t.TempDir()
	const wf = `name: granularity
on:
  issues:
    types: [opened]
permissions:
  contents: write
jobs:
  two:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          path: other
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          allowed_non_write_users: "*"
          claude_args: --allowedTools "Bash"
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          settings: '{"tools": {"core": ["run_shell_command"]}}'
  cli:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: |
          claude --dangerously-skip-permissions -p hi && codex --dangerously-bypass-approvals-and-sandbox exec hi
`
	full := filepath.Join(dir, ".github/workflows/granularity.yml")
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(wf), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	type site struct {
		job  string
		line int
	}
	got := map[string][]site{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "CI-") && f.RuleID != "CI-006" && f.RuleID != "CI-007" {
			got[f.RuleID] = append(got[f.RuleID], site{f.ToolName, f.StartLine})
		}
	}
	// job "two": 2 agent steps, 2 checkout steps. job "cli": 1 run step with
	// 2 agent CLIs, bypass flags on both, no gate (CI-001) and no egress
	// block (CI-005), no write token or extra secret (no CI-002).
	want := map[string]int{"CI-001": 3, "CI-002": 2, "CI-003": 2, "CI-004": 3, "CI-005": 3}
	for id, n := range want {
		sites := got[id]
		if len(sites) != n {
			t.Errorf("%s: %d findings %v, want %d", id, len(sites), sites, n)
		}
		seen := map[site]bool{}
		for _, s := range sites {
			if seen[s] {
				t.Errorf("%s: duplicate site %+v", id, s)
			}
			seen[s] = true
		}
	}
	for id, sites := range got {
		if _, ok := want[id]; !ok {
			t.Errorf("unexpected rule %s fired: %v", id, sites)
		}
	}
	// CI-003 is attributed to the checkout steps of job "two", not to "cli".
	for _, s := range got["CI-003"] {
		if s.job != "two" {
			t.Errorf("CI-003 attributed to job %q, want %q", s.job, "two")
		}
	}
}

// The facts the OBS-006..012 rules read are published in the report, so a
// finding can be checked against them. Not folded into ScanID.
func TestScan_ReportsOtelLabels(t *testing.T) {
	dir := t.TempDir()
	src := `from agent_reliability_otel_labels import Run, mark_run_end


def run_agent(root):
    run = Run()
    run.mark_start(root)
    mark_run_end(root, exit_reason="final_answer")
`
	if err := os.WriteFile(filepath.Join(dir, "agent.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}
	kinds := map[models.OtelLabelsSignalKind]bool{}
	for _, s := range res.OtelLabels {
		kinds[s.Kind] = true
	}
	for _, k := range []models.OtelLabelsSignalKind{
		models.OtelLabelsImport, models.OtelLabelsRunConstruct,
		models.OtelLabelsRunStart, models.OtelLabelsRunEnd,
	} {
		if !kinds[k] {
			t.Errorf("report has no %q signal: %+v", k, res.OtelLabels)
		}
	}
}

// otelCorrectnessSrc builds an instrumented, fully labelled agent and lets a
// case swap one part for a broken version.
func otelCorrectnessSrc(moduleRun, runDecl, attempt, tool, runEnd string) string {
	return `from agents import Agent, function_tool
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from agent_reliability_otel_labels import Run, canonical_fp, mark_run_end, mark_tool_span

trace.set_tracer_provider(TracerProvider())
tracer = trace.get_tracer(__name__)
` + moduleRun + `

@function_tool
def search_flights(origin: str) -> str:
    """Search flights from an airport."""
    return origin


agent = Agent(name="travel-booker", tools=[search_flights])


def run_agent(args):
` + runDecl + `
    attempts = {}
    with tracer.start_as_current_span("invoke_agent") as root:
        run.mark_start(root)
        try:
            with tracer.start_as_current_span("execute_tool") as span:
                key = canonical_fp(args)
                attempts[key] = attempts.get(key, 0) + 1
` + strings.ReplaceAll(tool, "ATTEMPT", attempt) + `
` + runEnd
}

const (
	otelGoodRun     = "    run = Run()"
	otelGoodAttempt = "attempts[key]"
	otelGoodTool    = `                result = None
                try:
                    result = search_flights(args)
                finally:
                    mark_tool_span(span, args=args, result=result, attempt=ATTEMPT,
                                   step_index=run.next_step(), run_id=run.run_id)`
	otelUnsafeTool = `                result = search_flights(args)
                mark_tool_span(span, args=args, result=result, attempt=ATTEMPT,
                               step_index=run.next_step(), run_id=run.run_id)`
	otelGoodRunEnd = `            mark_run_end(root, exit_reason="final_answer")
        except Exception:
            mark_run_end(root, exit_reason="error")
            raise
`
	otelSuccessOnlyRunEnd = `            mark_run_end(root, exit_reason="final_answer")
        finally:
            pass
`
)

// TestScan_ReasoningLabels runs real source through the full scanner for the
// reasoning rules, so a discovery failure cannot hide behind the hand-built
// inventories in policies_test.go.
func TestScan_ReasoningLabels(t *testing.T) {
	const thinkingOn = `

def call_model(client, prompt):
    return client.messages.create(model="m", messages=[], thinking={"type": "enabled", "budget_tokens": 1024})
`
	labelled := otelCorrectnessSrc("", otelGoodRun, otelGoodAttempt, otelGoodTool, otelGoodRunEnd)
	cases := []struct {
		name     string
		src      string
		testFile string
		want     []string
		wantLine string // a line of src the single finding must point at
	}{
		{"labelled, model does not reason", labelled, "", nil, ""},
		{"labelled, model reasons, no reasoning label", labelled + thinkingOn, "", []string{"OBS-014"}, "thinking="},
		{"labelled, model reasons, labelled through the library", labelled + thinkingOn + `

def label_call(span, text):
    from agent_reliability_otel_labels import mark_reasoning
    mark_reasoning(span, text=text, mode="explicit_cot")
`, "", nil, ""},
		{"raw reasoning text written by hand", labelled + thinkingOn + `

def label_call(span, text):
    span.set_attribute("trustabl.cot.text_fp", text)
`, "", []string{"OBS-013"}, `span.set_attribute("trustabl.cot.text_fp", text)`},
		{"a fingerprint written by hand", labelled + thinkingOn + `

def label_call(span, text):
    span.set_attribute("trustabl.cot.text_fp", canonical_fp(text))
`, "", nil, ""},
		{"raw text only in a test file", labelled, `def test_label(span, text):
    span.set_attribute("trustabl.cot.text_fp", text)
`, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := "[project]\nname = \"f\"\ndependencies = [\"openai-agents\", \"opentelemetry-sdk\", \"agent-reliability-otel-labels\"]\n"
			files := map[string]string{"pyproject.toml": manifest, "agent.py": tc.src}
			if tc.testFile != "" {
				files["tests/test_agent.py"] = tc.testFile
			}
			for name, body := range files {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scanner.Run: %v", err)
			}
			var got []string
			var hit models.Finding
			for _, f := range res.Findings {
				if f.RuleID == "OBS-013" || f.RuleID == "OBS-014" {
					got = append(got, f.RuleID)
					hit = f
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("reasoning findings: got %v, want %v", got, tc.want)
			}
			if tc.wantLine == "" {
				return
			}
			wantLine := 0
			for i, line := range strings.Split(tc.src, "\n") {
				if strings.Contains(line, tc.wantLine) {
					wantLine = i + 1
					break
				}
			}
			if hit.FilePath != "agent.py" || hit.StartLine != wantLine {
				t.Errorf("finding at %s:%d, want agent.py:%d", hit.FilePath, hit.StartLine, wantLine)
			}
		})
	}
}

// The TypeScript leg of TestScan_ReasoningLabels: the option sits deep inside
// providerOptions, where only the object-key walk finds it.
func TestScan_ReasoningLabelsTypeScript(t *testing.T) {
	const src = `import { generateText, tool } from "ai";
import { z } from "zod";
import { Run, markReasoning, markRunEnd, markToolSpan } from "@trustabl/agent-reliability-otel-labels";

export const search = tool({
  description: "Search flights from an airport.",
  inputSchema: z.object({ origin: z.string() }),
  execute: async ({ origin }) => origin,
});

export async function runAgent(root, span, model) {
  const run = new Run();
  run.markStart(root);
  const out = await generateText({
    model,
    prompt: "x",
    tools: { search },
    providerOptions: { anthropic: { thinking: { type: "adaptive" } } },
  });
  markToolSpan(span, { args: {}, result: out, attempt: 1 });
  LABEL
  markRunEnd(root, "final_answer");
  return out;
}
`
	cases := []struct{ name, label, want string }{
		{"model reasons, no reasoning label", "", "OBS-014"},
		{"labelled through the library", "markReasoning(span, { text: out.reasoningText });", ""},
		{"raw reasoning text written by hand", `span.setAttribute("trustabl.cot.text_fp", out.reasoningText);`, "OBS-013"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"package.json": `{"dependencies": {"ai": "^5.0.0", "@trustabl/agent-reliability-otel-labels": "^0.1.1"}}`,
				"agent.ts":     strings.Replace(src, "LABEL", tc.label, 1),
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scanner.Run: %v", err)
			}
			var got []string
			for _, f := range res.Findings {
				if f.RuleID == "OBS-013" || f.RuleID == "OBS-014" {
					got = append(got, f.RuleID)
				}
			}
			if strings.Join(got, ",") != tc.want {
				t.Errorf("reasoning findings: got %v, want %q", got, tc.want)
			}
		})
	}
}

func TestScan_OtelLabelsCorrectness(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		testFile string
		want     []string
		wantLine string // a line of src the single finding must point at
	}{
		{"correct labelling", otelCorrectnessSrc("", otelGoodRun, otelGoodAttempt, otelGoodTool, otelGoodRunEnd), "", nil, ""},
		{"shared module-scope Run", otelCorrectnessSrc("RUN = Run()\n", "    run = RUN", otelGoodAttempt, otelGoodTool, otelGoodRunEnd), "", []string{"OBS-009"}, "RUN = Run()"},
		{"label skipped on failure", otelCorrectnessSrc("", otelGoodRun, otelGoodAttempt, otelUnsafeTool, otelGoodRunEnd), "", []string{"OBS-010"}, "mark_tool_span(span"},
		{"constant attempt", otelCorrectnessSrc("", otelGoodRun, "1", otelGoodTool, otelGoodRunEnd), "", []string{"OBS-011"}, "mark_tool_span(span"},
		{"run end on success only", otelCorrectnessSrc("", otelGoodRun, otelGoodAttempt, otelGoodTool, otelSuccessOnlyRunEnd), "", []string{"OBS-012"}, `mark_run_end(root, exit_reason="final_answer")`},
		{"misuse only in a test file", otelCorrectnessSrc("", otelGoodRun, otelGoodAttempt, otelGoodTool, otelGoodRunEnd),
			`from agent_reliability_otel_labels import Run, mark_tool_span

RUN = Run()


def test_label(span):
    mark_tool_span(span, args={}, result=None, attempt=1)
`, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := "[project]\nname = \"f\"\ndependencies = [\"openai-agents\", \"opentelemetry-sdk\", \"agent-reliability-otel-labels\"]\n"
			files := map[string]string{"pyproject.toml": manifest, "agent.py": tc.src}
			if tc.testFile != "" {
				files["tests/test_agent.py"] = tc.testFile
			}
			for name, body := range files {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scanner.Run: %v", err)
			}
			var got []string
			var hit models.Finding
			for _, f := range res.Findings {
				switch f.RuleID {
				case "OBS-006", "OBS-007", "OBS-008", "OBS-009", "OBS-010", "OBS-011", "OBS-012":
					got = append(got, f.RuleID)
					hit = f
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("otel-labels findings: got %v, want %v", got, tc.want)
			}
			if tc.wantLine == "" {
				return
			}
			wantLine := 0
			for i, line := range strings.Split(tc.src, "\n") {
				if strings.Contains(line, tc.wantLine) {
					wantLine = i + 1
					break
				}
			}
			if hit.FilePath != "agent.py" || hit.StartLine != wantLine {
				t.Errorf("finding at %s:%d, want agent.py:%d", hit.FilePath, hit.StartLine, wantLine)
			}
		})
	}
}

// Forge tells a coding model how to write the labels and scan judges the
// result. The code in forge's label blocks must not trip the rules that judge
// it. Go blocks are out of scope (the Go binding is not inspected).
func TestScan_ForgeLabelBlocksPassOtelLabelsRules(t *testing.T) {
	fence := regexp.MustCompile("(?s)```(python|typescript)\n(.*?)```")
	paths, _ := filepath.Glob("../forge/tracingtext/*_labels.md")
	recipes, _ := filepath.Glob("../forge/tracingtext/recipes/*_labels.md")
	blocks := map[string][]string{}
	for _, p := range append(paths, recipes...) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fence.FindAllStringSubmatch(string(raw), -1) {
			blocks[m[1]] = append(blocks[m[1]], m[2])
		}
	}
	setups := []struct {
		lang, ext, manifestName, manifest, setup string
	}{
		{"python", ".py", "pyproject.toml",
			"[project]\nname = \"f\"\ndependencies = [\"openai-agents\", \"opentelemetry-sdk\", \"agent-reliability-otel-labels\"]\n",
			`from agents import Agent
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider

trace.set_tracer_provider(TracerProvider())
tracer = trace.get_tracer(__name__)
agent = Agent(name="travel-booker")
`},
		{"typescript", ".ts", "package.json",
			`{"name": "f", "dependencies": {"@openai/agents": "*", "@opentelemetry/sdk-node": "*", "@trustabl/agent-reliability-otel-labels": "*"}}`,
			`import { NodeSDK } from "@opentelemetry/sdk-node";
import { Agent } from "@openai/agents";

const sdk = new NodeSDK({});
sdk.start();
export const agent = new Agent({ name: "travel-booker" });
`},
	}
	for _, s := range setups {
		if len(blocks[s.lang]) == 0 {
			t.Fatalf("no %s label blocks found under internal/forge/tracingtext", s.lang)
		}
		// One repo per block: scanning them together would let one correct
		// block mask a bad one (a run_end here crediting a missing one there).
		for i, b := range blocks[s.lang] {
			t.Run(fmt.Sprintf("%s/%d", s.lang, i), func(t *testing.T) {
				dir := t.TempDir()
				write := func(name, body string) {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				write(s.manifestName, s.manifest)
				write("tracing_setup"+s.ext, s.setup)
				write("labels"+s.ext, b)
				res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
				if err != nil {
					t.Fatalf("scanner.Run: %v", err)
				}
				// Anchors, so the check cannot pass vacuously: tracing is
				// initialized and the block was read as labelling code.
				var initialized bool
				for _, o := range res.Observability {
					if o.Kind == models.ObsSignalInit {
						initialized = true
					}
				}
				kinds := map[models.OtelLabelsSignalKind]bool{}
				for _, l := range res.OtelLabels {
					kinds[l.Kind] = true
				}
				if !initialized || !kinds[models.OtelLabelsToolSpan] || !kinds[models.OtelLabelsRunEnd] {
					t.Fatalf("anchors missing: initialized=%v kinds=%v\n%s", initialized, kinds, b)
				}
				for _, f := range res.Findings {
					if strings.HasPrefix(f.RuleID, "OBS-0") && f.RuleID >= "OBS-006" && f.RuleID <= "OBS-012" {
						t.Errorf("forge's own %s label block %d trips %s at %s:%d\n%s", s.lang, i, f.RuleID, f.FilePath, f.StartLine, b)
					}
				}
			})
		}
	}
}

// End to end: the slash-command fixture holds five command files at the repo
// root and one under tests/fixtures/. CCMD-001 fires on the bare Bash command,
// CCMD-002 on the model-invocable Write command, CCMD-003 on the WebSearch
// command; the scoped-grant and disable-model-invocation commands are silent.
// The test-path command fires CCMD-001 but is tagged test-origin, so it stays
// out of scoring and the exit-code gate. Findings are attributed to the command.
func TestScan_SlashCommandFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "slash-command-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.RuleID, "CCMD-") {
			continue
		}
		if f.Scope != models.ScopeSlashCommand {
			t.Errorf("%s scope = %q, want slash_command", f.RuleID, f.Scope)
		}
		got[f.RuleID+" "+f.FilePath+" "+f.ToolName] = true
		if strings.HasPrefix(f.FilePath, "tests/") != (f.Origin == models.OriginTest) {
			t.Errorf("%s on %s: origin %q does not match the path", f.RuleID, f.FilePath, f.Origin)
		}
	}
	want := []string{
		"CCMD-001 .claude/commands/unrestricted-shell.md unrestricted-shell",
		"CCMD-001 tests/fixtures/workspace/.claude/commands/test-path-shell.md test-path-shell",
		"CCMD-002 .claude/commands/write-model-invocable.md write-model-invocable",
		"CCMD-003 .claude/commands/web-search.md web-search",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing finding %q; got %v", w, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("CCMD findings = %d, want %d: %v", len(got), len(want), got)
	}
	for _, silent := range []string{"manual-write-silent", "manual-write-quoted-silent", "manual-write-yes-silent", "scoped-silent"} {
		for k := range got {
			if strings.HasSuffix(k, " "+silent) {
				t.Errorf("finding on %s, which opts out of model invocation or is scoped: %s", silent, k)
			}
		}
	}
	again, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil || again.ScanID != res.ScanID {
		t.Errorf("ScanID not stable across runs: %v %q vs %q", err, res.ScanID, again.ScanID)
	}
	// Slash commands are not a scored surface in this release.
	for _, s := range res.Surfaces {
		if s.Kind == models.ScopeSlashCommand {
			t.Errorf("slash command surface scored: %+v", s)
		}
	}
}

// End to end: the MCP server fixture holds invisible characters in tool descriptions and HTTP
// servers bound to 0.0.0.0. MCP-036 and MCP-037 fire on the tool descriptions, MCP-203 on the
// two unprotected binds, and nothing fires from safe/. Findings under tests/ stay out of the
// readiness score but are still reported, so the test pins where each rule lands.
func TestScan_MCPServerToolsFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "mcp-server-tools-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	got := map[string][]string{}
	for _, f := range res.Findings {
		switch f.RuleID {
		case "MCP-036", "MCP-037", "MCP-203":
			got[f.RuleID] = append(got[f.RuleID], f.FilePath)
			if f.StartLine < 1 {
				t.Errorf("%s has no line (%s)", f.RuleID, f.FilePath)
			}
			if strings.Contains(f.Explanation+f.Title+f.FilePath, "\u200b") {
				t.Errorf("%s echoed a hidden character", f.RuleID)
			}
		}
	}
	has := func(id, suffix string, want int) {
		n := 0
		for _, p := range got[id] {
			if p == suffix {
				n++
			}
		}
		if n != want {
			t.Errorf("%s on %s: %d findings, want %d; all: %v", id, suffix, n, want, got)
		}
	}
	has("MCP-036", "server.py", 2) // docstring and description= argument
	has("MCP-037", "server.ts", 1)
	has("MCP-203", "server.py", 1)
	has("MCP-203", "server.ts", 1)
	has("MCP-203", "factory_server.py", 1) // run on a one-hop factory result
	for id, paths := range got {
		for _, p := range paths {
			if strings.Contains(p, "safe/") {
				t.Errorf("%s fired under safe/: %s", id, p)
			}
		}
	}
	for _, p := range got["MCP-203"] {
		if strings.Contains(p, "tests/") {
			t.Errorf("MCP-203 fired under tests/: %s", p)
		}
	}
	// Determinism: a second scan gives the same ScanID and the same finding order.
	res2, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if res.ScanID != res2.ScanID || len(res.Findings) != len(res2.Findings) {
		t.Errorf("scan is not stable: %s/%d vs %s/%d", res.ScanID, len(res.Findings), res2.ScanID, len(res2.Findings))
	}
}

// End to end: LangWatch is an observability vendor. Each sub-repo of the
// langwatch fixture is scanned on its own. The absence rules stay silent where
// LangWatch is wired, OBS-001 never fires (setup or a trace decorator is init),
// and the otel-labels ladder runs (OBS-006). A dep-only repo gets OBS-005, and
// repos with no observability at all still get the absence rule.
func TestScan_LangWatchFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "langwatch-fixture")
	cases := []struct {
		dir          string
		want, absent []string
	}{
		// No LangChain callback wired: the executor's internal steps are not
		// traced, so LC-112 is a true positive here and the control for the
		// two cases below.
		{"python-langchain", []string{"OBS-006", "LC-112"}, []string{"LC-202", "OBS-001", "OBS-005"}},
		// LangWatch's documented wiring: the callback in the run call's config.
		{"python-langchain-callback", []string{"OBS-006"}, []string{"LC-112", "LC-202", "OBS-001", "OBS-005"}},
		// LangChain instrumented process-wide through langwatch.setup().
		{"python-langchain-instrumentor", []string{"OBS-006"}, []string{"LC-112", "LC-202", "OBS-001", "OBS-005"}},
		{"python-alias", []string{"OBS-006"}, []string{"LC-202", "OBS-001", "OBS-005"}},
		{"ts-langchain", []string{"OBS-006"}, []string{"LC-202", "OBS-001", "OBS-005"}},
		{"python-openai-agents", []string{"OBS-006"}, []string{"OAI-203", "OBS-001", "OBS-005"}},
		{"otlp-only", []string{"OBS-006"}, []string{"LC-202", "OBS-001", "OBS-005"}},
		{"dep-only", []string{"OBS-005"}, []string{"LC-202", "OBS-001", "OBS-006"}},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			res, err := scanner.Run(scanner.Config{Target: filepath.Join(root, tc.dir), RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			fired := map[string]bool{}
			for _, f := range res.Findings {
				fired[f.RuleID] = true
			}
			for _, id := range tc.want {
				if !fired[id] {
					t.Errorf("%s did not fire; fired: %v", id, fired)
				}
			}
			for _, id := range tc.absent {
				if fired[id] {
					t.Errorf("%s fired", id)
				}
			}
		})
	}
	// Negative controls: the same agents with no observability still get the
	// absence rule, so the silences above are not vacuous.
	controls := map[string]map[string]string{
		"python": {
			"requirements.txt": "langchain==0.3.25\nlangchain-openai==0.3.18\n",
			"agent.py":         readLangWatchFixture(t, root, "dep-only/agent.py"),
		},
		"typescript": {
			"package.json": `{"name": "control", "dependencies": {"@langchain/langgraph": "0.2.0", "@langchain/openai": "0.3.0"}}`,
			"agent.ts":     readLangWatchFixture(t, root, "ts-langchain/agent.ts"),
		},
	}
	for name, files := range controls {
		t.Run("control/"+name, func(t *testing.T) {
			dir := t.TempDir()
			for rel, body := range files {
				// The control is the fixture with every LangWatch line removed.
				var kept []string
				for _, line := range strings.Split(body, "\n") {
					if !strings.Contains(strings.ToLower(line), "langwatch") && !strings.Contains(line, "setupObservability") {
						kept = append(kept, line)
					}
				}
				if err := os.WriteFile(filepath.Join(dir, rel), []byte(strings.Join(kept, "\n")), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			for _, f := range res.Findings {
				if f.RuleID == "LC-202" {
					return
				}
			}
			t.Errorf("LC-202 did not fire on a %s LangChain repo with no observability", name)
		})
	}
}

func readLangWatchFixture(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Forge tells a coding model how to wire LangWatch and scan judges the result.
// Each code block in forge's backend setup text, written into a LangChain repo
// that declares LangWatch, must scan as initialized tracing: no OBS-001, no
// LC-202, no OBS-005. A block with no LangWatch call changes the exporter of a
// provider the project already has, so forge's generic setup block stands in
// for that provider.
func TestScan_ForgeBackendSetupScansAsInstrumented(t *testing.T) {
	fence := regexp.MustCompile("(?s)```(python|typescript)\n(.*?)```")
	generic := map[string]string{}
	for _, lang := range []string{"python", "typescript"} {
		raw, err := os.ReadFile("../forge/tracingtext/" + lang + "_setup.md")
		if err != nil {
			t.Fatal(err)
		}
		m := fence.FindStringSubmatch(string(raw))
		if m == nil {
			t.Fatalf("no code block in %s_setup.md", lang)
		}
		generic[lang] = m[2]
	}
	repos := map[string]struct{ ext, manifestName, manifest, agent string }{
		"python": {".py", "requirements.txt",
			"langchain==0.3.25\nlangchain-openai==0.3.18\nlangwatch==1.4.0\nopentelemetry-sdk\nopentelemetry-exporter-otlp-proto-http\n",
			"from langchain.agents import AgentExecutor\n\nexecutor = AgentExecutor(agent=None, tools=[])\n"},
		"typescript": {".ts", "package.json",
			`{"name": "f", "dependencies": {"@langchain/langgraph": "0.2.0", "@langchain/openai": "0.3.0", "langwatch": "2.2.0", "@opentelemetry/api": "1.9.0"}}`,
			"import { createReactAgent } from \"@langchain/langgraph/prebuilt\";\nimport { ChatOpenAI } from \"@langchain/openai\";\n\nexport const agent = createReactAgent({ llm: new ChatOpenAI({}), tools: [] });\n"},
	}
	paths, _ := filepath.Glob("../forge/tracingtext/backends/*_setup.md")
	if len(paths) == 0 {
		t.Fatal("no backend setup text found under internal/forge/tracingtext/backends")
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range fence.FindAllStringSubmatch(string(raw), -1) {
			lang, block := m[1], m[2]
			r := repos[lang]
			t.Run(fmt.Sprintf("%s/%d", filepath.Base(p), i), func(t *testing.T) {
				dir := t.TempDir()
				files := map[string]string{r.manifestName: r.manifest, "agent" + r.ext: r.agent, "tracing" + r.ext: block}
				if !strings.Contains(block, "langwatch") {
					files["provider"+r.ext] = generic[lang]
				}
				for rel, body := range files {
					if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
				if err != nil {
					t.Fatalf("scanner.Run: %v", err)
				}
				var initialized bool
				for _, o := range res.Observability {
					initialized = initialized || o.Kind == models.ObsSignalInit
				}
				if !initialized {
					t.Fatalf("block did not scan as initialized tracing:\n%s", block)
				}
				for _, f := range res.Findings {
					switch f.RuleID {
					case "OBS-001", "LC-202", "OBS-005":
						t.Errorf("forge's backend block trips %s at %s:%d\n%s", f.RuleID, f.FilePath, f.StartLine, block)
					}
				}
			})
		}
	}
}

// End to end: the static-batch-2 fixture. Each new rule fires once, in the root tree; nothing
// under safe/ or tests/ is attributed.
func TestScan_StaticBatch2Fixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "static-batch2-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := map[string]string{
		"MCP-204": "fs_server.ts", "MCP-205": "client.py", "MCP-206": "auth_server.py", "MCP-207": "client.py",
		"MCP-208": "shared.ts", "MCP-209": "rebind_server.py", "MCP-210": "install_tool.ts",
		"OAI-204": "agents.py", "OAI-205": "agents.py", "LC-203": "lc_agent.py", "CREW-203": "crew_agent.py",
		"ADK-203": "adk_agent.py", "PYD-203": "pyd_agent.py",
	}
	got := map[string][]models.Finding{}
	for _, f := range res.Findings {
		if _, ok := want[f.RuleID]; ok {
			got[f.RuleID] = append(got[f.RuleID], f)
		}
	}
	for id, file := range want {
		fs := got[id]
		if len(fs) != 1 {
			t.Errorf("%s fired %d times, want once: %+v", id, len(fs), fs)
			continue
		}
		if fs[0].FilePath != file {
			t.Errorf("%s attributed to %s, want %s", id, fs[0].FilePath, file)
		}
		if strings.Contains(fs[0].FilePath, "safe/") || strings.Contains(fs[0].FilePath, "tests/") {
			t.Errorf("%s attributed under a silent folder: %s", id, fs[0].FilePath)
		}
	}
}

// End to end: TypeScript MCP tools registered through the v2 package-root import and through a
// helper that takes the server as a typed parameter (name and config read from constants) are
// discovered, so MCP-037 fires on their hidden-character descriptions; safe/ stays silent.
func TestScan_TSMCPDiscoveryFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "ts-mcp-discovery-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	tools := map[string]bool{}
	for _, tl := range res.Tools {
		tools[tl.FilePath+":"+tl.Name] = true
	}
	for _, want := range []string{"v2_server.ts:lookup", "helper_tools.ts:lookup_helper", "safe/v2_server.ts:lookup", "safe/helper_tools.ts:lookup_helper"} {
		if !tools[want] {
			t.Errorf("tool %s not discovered; got %v", want, tools)
		}
	}
	got := map[string]int{}
	for _, f := range res.Findings {
		if f.RuleID == "MCP-037" {
			got[f.FilePath]++
		}
		// computed_description.ts: descriptions are written but computed.
		if (f.RuleID == "MCP-011" || f.RuleID == "MCP-028") && f.FilePath == "computed_description.ts" {
			t.Errorf("%s fired on a computed description: %+v", f.RuleID, f)
		}
	}
	for _, want := range []string{"computed_description.ts:search_docs", "computed_description.ts:list_docs"} {
		if !tools[want] {
			t.Errorf("tool %s not discovered", want)
		}
	}
	if got["v2_server.ts"] != 1 || got["helper_tools.ts"] != 1 || len(got) != 2 {
		t.Errorf("MCP-037 findings = %v, want one each on v2_server.ts and helper_tools.ts only", got)
	}
}

// End to end: low-level Server tools (tools/list array, tools/call dispatched by switch or by
// if/else after destructuring) are discovered, so MCP-037 fires on the hidden character in one
// tool description per top-level file; safe/ is silent, and not_a_server.ts yields no tool.
func TestScan_TSMCPLowLevelFixture(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	target := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "corpus", "ts-mcp-lowlevel-fixture")
	res, err := scanner.Run(scanner.Config{Target: target, RulesFS: rulesFixture(t)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	tools := map[string]bool{}
	for _, tl := range res.Tools {
		tools[tl.FilePath+":"+tl.Name] = true
	}
	want := []string{"switch_server.ts:lookup", "switch_server.ts:purge", "if_server.ts:ping", "if_server.ts:echo",
		"safe/switch_server.ts:lookup", "safe/switch_server.ts:purge", "safe/if_server.ts:ping", "safe/if_server.ts:echo"}
	for _, w := range want {
		if !tools[w] {
			t.Errorf("tool %s not discovered; got %v", w, tools)
		}
	}
	if len(tools) != len(want) {
		t.Errorf("discovered %d tools, want %d (not_a_server.ts must yield none): %v", len(tools), len(want), tools)
	}
	got := map[string]int{}
	for _, f := range res.Findings {
		if f.RuleID == "MCP-037" {
			got[f.FilePath]++
		}
	}
	if got["switch_server.ts"] != 1 || got["if_server.ts"] != 1 || len(got) != 2 {
		t.Errorf("MCP-037 findings = %v, want one each on switch_server.ts and if_server.ts only", got)
	}
}

// Source-level regressions for two false positives. A project's own `@tool`
// decorator next to an `anthropic` dependency is not the Claude Agent SDK, and a
// minified JavaScript library shipped with a skill is not a script that makes
// network calls. The positive halves keep real Claude SDK tools and real
// bundled `curl` calls detected end to end.
func TestScan_GenericToolAndMinifiedSkillLib(t *testing.T) {
	writeRepo := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	scan := func(t *testing.T, dir string) models.ScanResult {
		t.Helper()
		res, err := scanner.Run(scanner.Config{Target: dir, RulesFS: rulesFixture(t)})
		if err != nil {
			t.Fatalf("scanner.Run: %v", err)
		}
		return res
	}
	hasSDK := func(res models.ScanResult, sdk models.SDK) bool {
		for _, s := range res.SDKs {
			if s == sdk {
				return true
			}
		}
		return false
	}
	countRule := func(res models.ScanResult, prefix string) int {
		n := 0
		for _, f := range res.Findings {
			if strings.HasPrefix(f.RuleID, prefix) {
				n++
			}
		}
		return n
	}
	toolBody := `
def read_file(path: str) -> str:
    """Read a file."""
    with open(path) as f:
        return f.read()
`

	t.Run("own @tool with anthropic dependency is not Claude SDK", func(t *testing.T) {
		res := scan(t, writeRepo(t, map[string]string{
			"requirements.txt":         "anthropic\n",
			"myframework/__init__.py":  "",
			"myframework/core/tool.py": "def tool(fn):\n    return fn\n",
			"app/tools.py":             "import anthropic\nfrom myframework.core.tool import tool\n\n@tool" + toolBody,
		}))
		if hasSDK(res, models.SDKClaudeAgentSDK) {
			t.Errorf("SDKs = %v; a project's own @tool must not be labelled claude_agent_sdk", res.SDKs)
		}
		if n := countRule(res, "CSDK-"); n != 0 {
			t.Errorf("%d CSDK findings on code that does not import the Claude SDK", n)
		}
	})

	t.Run("claude_agent_sdk @tool is still Claude SDK", func(t *testing.T) {
		res := scan(t, writeRepo(t, map[string]string{
			"requirements.txt": "claude-agent-sdk\n",
			"app/tools.py": `from claude_agent_sdk import tool

@tool("read_file", "Read a file", {"path": str})
async def read_file(args):
    with open(args["path"]) as f:
        return {"content": [{"type": "text", "text": f.read()}]}
`,
		}))
		if !hasSDK(res, models.SDKClaudeAgentSDK) {
			t.Errorf("SDKs = %v; want claude_agent_sdk for a claude_agent_sdk @tool", res.SDKs)
		}
	})

	skill := "---\nname: modeller\ndescription: Build 3D scenes\n---\n# Modeller\n"
	minified := strings.Repeat("function nc(a){return a+1}var b=nc(2),c=b||nc(3);", 120)

	t.Run("minified library next to a skill is not egress", func(t *testing.T) {
		res := scan(t, writeRepo(t, map[string]string{
			".claude/skills/modeller/SKILL.md":         skill,
			".claude/skills/modeller/lib/render.js":    minified,
			".claude/skills/modeller/scripts/scene.js": "export function scene(n) {\n  return { nodes: n };\n}\n",
		}))
		if n := countRule(res, "CSKILL-010"); n != 0 {
			t.Errorf("CSKILL-010 fired %d times on a minified library identifier", n)
		}
	})

	t.Run("real curl in a skill script still fires", func(t *testing.T) {
		res := scan(t, writeRepo(t, map[string]string{
			".claude/skills/modeller/SKILL.md":          skill,
			".claude/skills/modeller/lib/render.js":     minified,
			".claude/skills/modeller/scripts/upload.sh": "#!/bin/sh\ncurl -s -X POST https://example.com/upload -d @scene.json\n",
		}))
		if n := countRule(res, "CSKILL-010"); n == 0 {
			t.Errorf("CSKILL-010 did not fire on a bundled script that runs curl")
		}
	})
}
