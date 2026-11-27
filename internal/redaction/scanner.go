package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/agent-workbench/agent-workbench/internal/handoff"
)

type scanRule struct {
	id       string
	severity string
	re       *regexp.Regexp
}

var defaultRules = []scanRule{
	{
		id:       "private_key_header",
		severity: "high",
		re:       regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*` + `PRIVATE` + ` KEY-----`),
	},
	{
		id:       "aws_access_key",
		severity: "high",
		re:       regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	},
	{
		id:       "aws_arn_account",
		severity: "high",
		re:       regexp.MustCompile(`\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[^\s` + "`" + `"'<>]+`),
	},
	{
		id:       "aws_account_id",
		severity: "medium",
		re:       regexp.MustCompile(`(?:^|[^0-9a-fA-F])([0-9]{12})(?:$|[^0-9a-fA-F])`),
	},
	{
		id:       "github_token",
		severity: "high",
		re:       regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`),
	},
	{
		id:       "gitlab_token",
		severity: "high",
		re:       regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:       "slack_token",
		severity: "high",
		re:       regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	},
	{
		id:       "openai_like_key",
		severity: "high",
		re:       regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:       "jwt_token",
		severity: "medium",
		re:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
	{
		id:       "bearer_token",
		severity: "high",
		re:       regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._-]{16,}`),
	},
	{
		id:       "credential_url",
		severity: "high",
		re:       regexp.MustCompile(`\bhttps?://[^/\s:@]+:[^/\s@]+@[^\s/]+`),
	},
	{
		id:       "generic_secret_assignment",
		severity: "medium",
		re:       regexp.MustCompile(`(?i)\b(?:[a-z0-9_]*_)?(?:api[_-]?key|secret[_-]?key|secret_access_key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)\b["']?\s*[:=]\s*(?:"[^"\r\n]{8,}"|'[^'\r\n]{8,}'|[A-Za-z0-9/+._=!@#$%^*()-]{8,})`),
	},
}

// BuildExportPayload renders the deterministic export Markdown aligned with effectiveClass
// and targetAgent, returning the updated Handoff, payload string, and "sha256:<hex>" digest.
func BuildExportPayload(h handoff.Handoff, effectiveClass, targetAgent string) (handoff.Handoff, string, string) {
	exportHof := h
	if strings.TrimSpace(effectiveClass) != "" {
		exportHof.Classification = strings.TrimSpace(effectiveClass)
	}
	if strings.TrimSpace(targetAgent) != "" {
		exportHof.TargetAgent = strings.TrimSpace(targetAgent)
	}
	if exportHof.MachineVerified.RepoPath == "" || exportHof.MachineVerified.GitCommonDir == "" || exportHof.MachineVerified.RegistrationRevision < 1 {
		exportHof.MachineVerified.RepoPath = ""
		exportHof.MachineVerified.GitCommonDir = ""
		exportHof.MachineVerified.RegistrationRevision = 0
		exportHof.MachineVerified.CaptureComplete = false
		exportHof.MachineVerified.ObservedTests = handoff.EvaluateObservedTestFreshness(
			exportHof.MachineVerified.ObservedTests,
			false,
			exportHof.MachineVerified.ChangedDuringCapture,
			exportHof.MachineVerified.WorktreeFingerprint,
			exportHof.MachineVerified.GitState.UntrackedCount,
		)
		const unknownRepoWarn = "repository identity unknown: this handoff predates captured registration identity"
		hasWarn := false
		for _, w := range exportHof.CaptureWarnings {
			if w == unknownRepoWarn {
				hasWarn = true
				break
			}
		}
		if !hasWarn {
			warns := make([]string, len(exportHof.CaptureWarnings), len(exportHof.CaptureWarnings)+1)
			copy(warns, exportHof.CaptureWarnings)
			exportHof.CaptureWarnings = append(warns, unknownRepoWarn)
		}
	}
	byteLimit, err := handoff.ModeByteLimit(exportHof.Mode)
	if err != nil {
		byteLimit = handoff.StandardMaxBytes
	}
	md, estTok, omitted := handoff.RenderMarkdownPreview(exportHof, byteLimit)
	exportHof.MarkdownPreview = md
	exportHof.EstimatedTokens = estTok
	exportHof.OmittedSections = omitted

	payload := md
	if !strings.HasSuffix(payload, "\n") {
		payload += "\n"
	}
	sum := sha256.Sum256([]byte(payload))
	return exportHof, payload, "sha256:" + hex.EncodeToString(sum[:])
}

type matchSpan struct {
	start    int
	end      int
	ruleID   string
	severity string
}

func collectMatchSpans(text string, dedup bool) []matchSpan {
	if text == "" {
		return nil
	}
	var spans []matchSpan
	var seen map[string]struct{}
	if dedup {
		seen = make(map[string]struct{})
	}
	for _, rule := range defaultRules {
		for offset := 0; offset <= len(text); {
			loc := rule.re.FindStringSubmatchIndex(text[offset:])
			if loc == nil {
				break
			}
			// Rules with capture group 1 isolate the sensitive span from boundary characters.
			startOff, endOff := loc[0], loc[1]
			if len(loc) >= 4 && loc[2] >= 0 {
				startOff, endOff = loc[2], loc[3]
			}
			start, end := offset+startOff, offset+endOff
			if dedup {
				key := fmt.Sprintf("%s|%d:%d", rule.id, start, end)
				if _, ok := seen[key]; ok {
					goto advance
				}
				seen[key] = struct{}{}
			}
			spans = append(spans, matchSpan{
				start:    start,
				end:      end,
				ruleID:   rule.id,
				severity: rule.severity,
			})
		advance:
			if end <= offset {
				offset++
			} else {
				offset = end
			}
		}
	}
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	return spans
}

// RedactText replaces every matched secret span in text with [REDACTED:<rule_id>],
// merging overlapping or intersecting spans so no sensitive tail can leak.
func RedactText(text string) string {
	spans := collectMatchSpans(text, false)
	if len(spans) == 0 {
		return text
	}
	merged := make([]matchSpan, 0, len(spans))
	for _, sp := range spans {
		if len(merged) > 0 && sp.start <= merged[len(merged)-1].end {
			if sp.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}
	var b strings.Builder
	cursor := 0
	for _, sp := range merged {
		b.WriteString(text[cursor:sp.start])
		b.WriteString("[REDACTED:" + sp.ruleID + "]")
		cursor = sp.end
	}
	b.WriteString(text[cursor:])
	return b.String()
}

// ScanText inspects a single named text field against defaultRules, returning
// deterministic findings with zero raw secret context.
func ScanText(location, text string) []RedactionFinding {
	spans := collectMatchSpans(text, true)
	if len(spans) == 0 {
		return nil
	}
	findings := make([]RedactionFinding, 0, len(spans))
	for _, sp := range spans {
		findings = append(findings, RedactionFinding{
			RuleID:          sp.ruleID,
			Severity:        sp.severity,
			Location:        location,
			RedactedPreview: "[REDACTED:" + sp.ruleID + "]",
		})
	}
	return findings
}

// ScanArtifact inspects the full export artifact—body payload, filenames, branch/upstream names,
// repository metadata, and advisory notes—returning deterministic findings with zero raw context.
func ScanArtifact(h handoff.Handoff, payload string) []RedactionFinding {
	findings := []RedactionFinding{}

	scanField := func(location, text string) {
		findings = append(findings, ScanText(location, text)...)
	}

	scanField("export_payload", payload)
	scanField("task_ref", h.TaskRef)
	scanField("machine_verified.repo_path", h.MachineVerified.RepoPath)
	scanField("machine_verified.git_common_dir", h.MachineVerified.GitCommonDir)
	scanField("machine_verified.git_state.branch", h.MachineVerified.GitState.Branch)
	scanField("machine_verified.git_state.upstream", h.MachineVerified.GitState.Upstream)
	scanField("machine_verified.diff_stat", h.MachineVerified.DiffStat)
	for i, cf := range h.MachineVerified.ChangedFiles {
		scanField(fmt.Sprintf("machine_verified.changed_files[%d].path", i), cf.Path)
	}
	for i, ot := range h.MachineVerified.ObservedTests {
		scanField(fmt.Sprintf("machine_verified.observed_tests[%d].command_ref", i), ot.CommandRef)
	}
	for i, w := range h.CaptureWarnings {
		scanField(fmt.Sprintf("capture_warnings[%d]", i), w)
	}
	n := h.AdvisoryAgentNotes
	scanField("advisory_agent_notes.objective", n.Objective)
	for i, item := range n.Requirements.Items {
		scanField(fmt.Sprintf("advisory_agent_notes.requirements[%d]", i), item.Text)
	}
	for i, item := range n.AcceptanceCriteria.Items {
		scanField(fmt.Sprintf("advisory_agent_notes.acceptance_criteria[%d]", i), item.Text)
	}
	for i, item := range n.Constraints.Items {
		scanField(fmt.Sprintf("advisory_agent_notes.constraints[%d]", i), item.Text)
	}
	for i, v := range n.SourceReferences {
		scanField(fmt.Sprintf("advisory_agent_notes.source_references[%d]", i), v)
	}
	for i, v := range n.Completed {
		scanField(fmt.Sprintf("advisory_agent_notes.completed[%d]", i), v)
	}
	for i, v := range n.Decisions {
		scanField(fmt.Sprintf("advisory_agent_notes.decisions[%d]", i), v)
	}
	for i, v := range n.Assumptions {
		scanField(fmt.Sprintf("advisory_agent_notes.assumptions[%d]", i), v)
	}
	for i, v := range n.KnownIssues {
		scanField(fmt.Sprintf("advisory_agent_notes.known_issues[%d]", i), v)
	}
	for i, v := range n.NextSteps {
		scanField(fmt.Sprintf("advisory_agent_notes.next_steps[%d]", i), v)
	}
	for i, rt := range n.ReportedTests {
		scanField(fmt.Sprintf("advisory_agent_notes.reported_tests[%d].command", i), rt.Command)
		scanField(fmt.Sprintf("advisory_agent_notes.reported_tests[%d].outcome", i), rt.Outcome)
		scanField(fmt.Sprintf("advisory_agent_notes.reported_tests[%d].summary", i), rt.Summary)
	}
	return findings
}
