package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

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
		re:       regexp.MustCompile(`(?i)\b(?:[a-z0-9_]*_)?(?:api[_-]?key|secret[_-]?key|secret_access_key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)\b\s*[:=]\s*["']?[A-Za-z0-9/+._=-]{8,}["']?`),
	},
}

// BuildExportPayload constructs the deterministic sanitized export Markdown payload
// and returns both the payload string and its "sha256:<hex>" digest.
func BuildExportPayload(h handoff.Handoff) (string, string) {
	payload := h.MarkdownPreview
	if !strings.HasSuffix(payload, "\n") {
		payload += "\n"
	}
	sum := sha256.Sum256([]byte(payload))
	return payload, "sha256:" + hex.EncodeToString(sum[:])
}

type matchSpan struct {
	start    int
	end      int
	ruleID   string
	severity string
}

// ScanArtifact inspects the full export artifact—body payload, filenames, branch/upstream names,
// repository metadata, and advisory notes—returning deterministic findings with masked previews.
func ScanArtifact(h handoff.Handoff, payload string) []RedactionFinding {
	findings := []RedactionFinding{}

	scanField := func(location, text string) {
		if text == "" {
			return
		}
		var spans []matchSpan
		seen := make(map[string]struct{})
		for _, rule := range defaultRules {
			for _, loc := range rule.re.FindAllStringIndex(text, -1) {
				key := fmt.Sprintf("%s|%d:%d", rule.id, loc[0], loc[1])
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				spans = append(spans, matchSpan{
					start:    loc[0],
					end:      loc[1],
					ruleID:   rule.id,
					severity: rule.severity,
				})
			}
		}
		if len(spans) == 0 {
			return
		}
		sort.Slice(spans, func(i, j int) bool {
			if spans[i].start != spans[j].start {
				return spans[i].start < spans[j].start
			}
			return spans[i].end > spans[j].end
		})
		for _, sp := range spans {
			findings = append(findings, RedactionFinding{
				RuleID:          sp.ruleID,
				Severity:        sp.severity,
				Location:        location,
				RedactedPreview: maskSpan(text, sp, spans),
			})
		}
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

func maskSpan(text string, target matchSpan, all []matchSpan) string {
	ctxStart := target.start - 16
	if ctxStart < 0 {
		ctxStart = 0
	}
	for ctxStart < target.start && !utf8.RuneStart(text[ctxStart]) {
		ctxStart++
	}
	ctxEnd := target.end + 16
	if ctxEnd > len(text) {
		ctxEnd = len(text)
	}
	for ctxEnd > target.end && ctxEnd < len(text) && !utf8.RuneStart(text[ctxEnd]) {
		ctxEnd--
	}

	var b strings.Builder
	cursor := ctxStart
	for _, sp := range all {
		if sp.end <= cursor || sp.start >= ctxEnd {
			continue
		}
		s := sp.start
		if s < cursor {
			s = cursor
		}
		e := sp.end
		if e > ctxEnd {
			e = ctxEnd
		}
		if s > cursor {
			b.WriteString(strings.ReplaceAll(text[cursor:s], "\n", " "))
		}
		b.WriteString("[REDACTED:" + sp.ruleID + "]")
		cursor = e
	}
	if cursor < ctxEnd {
		b.WriteString(strings.ReplaceAll(text[cursor:ctxEnd], "\n", " "))
	}
	return b.String()
}
