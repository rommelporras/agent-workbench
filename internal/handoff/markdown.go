package handoff

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// RenderMarkdownPreview builds a deterministic, untrusted-safe Markdown handoff preview
// within maxBytes, reserving space for the mandatory Verification Contract and truncating
// only the preceding body on valid UTF-8 rune boundaries if needed.
func RenderMarkdownPreview(h Handoff, maxBytes int) (markdown string, estTokens int, omitted []string) {
	if maxBytes <= 0 {
		maxBytes = StandardMaxBytes
	}
	omitted = []string{}
	drop := make(map[string]bool)

	dropOrder := []string{
		"assumptions",
		"decisions",
		"completed",
		"source_references",
		"known_issues",
		"reported_tests",
		"next_steps",
		"changed_files",
	}

	contractSection := "\n## Verification Contract\n\n" + h.VerificationContract + "\n"
	body := formatHandoffBody(h, drop)

	for _, sec := range dropOrder {
		if len(body)+len(contractSection) <= maxBytes {
			break
		}
		if hasSectionContent(h, sec) {
			drop[sec] = true
			omitted = append(omitted, sec)
			body = formatHandoffBody(h, drop)
		}
	}

	if len(body)+len(contractSection) > maxBytes {
		const marker = "\n...[truncated to budget]\n"
		bodyBudget := maxBytes - len(contractSection) - len(marker)
		if bodyBudget > 0 {
			body = truncateUTF8Bytes(body, bodyBudget) + marker
			omitted = append(omitted, "truncated_to_budget")
		} else {
			// Extremely tiny maxBytes: preserve valid UTF-8 without exceeding maxBytes.
			rendered := truncateUTF8Bytes(body+contractSection, maxBytes)
			estTokens = (len(rendered) + 3) / 4
			return rendered, estTokens, append(omitted, "truncated_to_budget")
		}
	}

	rendered := body + contractSection
	estTokens = (len(rendered) + 3) / 4
	return rendered, estTokens, omitted
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	// Verify valid rune boundary in case of invalid sequence; step back until ValidString.
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	return s[:cut]
}

func hasSectionContent(h Handoff, sec string) bool {
	n := h.AdvisoryAgentNotes
	switch sec {
	case "assumptions":
		return len(n.Assumptions) > 0
	case "decisions":
		return len(n.Decisions) > 0
	case "completed":
		return len(n.Completed) > 0
	case "source_references":
		return len(n.SourceReferences) > 0
	case "known_issues":
		return len(n.KnownIssues) > 0
	case "reported_tests":
		return len(n.ReportedTests) > 0
	case "next_steps":
		return len(n.NextSteps) > 0
	case "changed_files":
		return len(h.MachineVerified.ChangedFiles) > 0
	default:
		return false
	}
}

func escapePlainTextLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

func formatHandoffBody(h Handoff, drop map[string]bool) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Handoff (%s · %s)\n\n", h.HandoffKind, h.ID)
	fmt.Fprintf(&b, "- **Scope / Classification:** `%s` / `%s` (policy_revision=%d)\n", h.Scope, h.Classification, h.PolicyRevision)
	fmt.Fprintf(&b, "- **Task:** `%s` (`%s`)\n", escapePlainTextLine(h.TaskRef), h.TaskID)
	fmt.Fprintf(&b, "- **Agents:** `%s` -> `%s` (mode: `%s`)\n", h.SourceAgent, h.TargetAgent, h.Mode)
	if h.NotesCheckpointID != "" && h.NotesCheckpointID != h.SourceCheckpointID {
		fmt.Fprintf(&b, "- **Advisory Notes Source:** `%s` (notes_revision=%d; carried forward)\n", h.NotesCheckpointID, h.SourceNotesRevision)
	}
	if h.SourceCheckpointID != "" {
		fmt.Fprintf(&b, "- **Source Checkpoint:** `%s` (notes_revision=%d)\n", h.SourceCheckpointID, h.SourceNotesRevision)
	} else {
		fmt.Fprintf(&b, "- **Source Checkpoint:** `unknown` (notes_revision=%d)\n", h.SourceNotesRevision)
	}
	if h.LiveCheckpointID != "" {
		fmt.Fprintf(&b, "- **Live Checkpoint:** `%s`\n", h.LiveCheckpointID)
	}

	b.WriteString("\n## Machine-Verified State\n\n")
	if h.MachineVerified.RepoPath == "" || h.MachineVerified.GitCommonDir == "" || h.MachineVerified.RegistrationRevision < 1 {
		b.WriteString("- **Repository:** unknown\n")
	} else {
		fmt.Fprintf(&b, "- **Repository:** `%s` (registration_revision=%d)\n", escapePlainTextLine(h.MachineVerified.RepoPath), h.MachineVerified.RegistrationRevision)
	}
	fmt.Fprintf(&b, "- **Branch / HEAD:** `%s` / `%s` (`%s`)\n", escapePlainTextLine(h.MachineVerified.GitState.Branch), h.MachineVerified.GitState.Head, h.MachineVerified.GitState.HeadState)
	if h.MachineVerified.GitState.HasUpstream {
		fmt.Fprintf(&b, "- **Upstream:** `%s` (ahead=%d, behind=%d)\n", escapePlainTextLine(h.MachineVerified.GitState.Upstream), h.MachineVerified.GitState.Ahead, h.MachineVerified.GitState.Behind)
	}
	fmt.Fprintf(&b, "- **Worktree Changes:** staged=%d, unstaged=%d, unmerged=%d, untracked=%d\n",
		h.MachineVerified.GitState.StagedCount, h.MachineVerified.GitState.UnstagedCount,
		h.MachineVerified.GitState.UnmergedCount, h.MachineVerified.GitState.UntrackedCount)
	if h.MachineVerified.DiffStat != "" {
		fmt.Fprintf(&b, "- **Diff Stat:** `%s`\n", escapePlainTextLine(h.MachineVerified.DiffStat))
	}
	if !drop["changed_files"] && len(h.MachineVerified.ChangedFiles) > 0 {
		if h.MachineVerified.ChangedFilesTruncated {
			fmt.Fprintf(&b, "- **Changed Files (showing %d of %d; truncated):**\n", len(h.MachineVerified.ChangedFiles), h.MachineVerified.ChangedFilesTotal)
		} else {
			b.WriteString("- **Changed Files:**\n")
		}
		for _, cf := range h.MachineVerified.ChangedFiles {
			fmt.Fprintf(&b, "  - `[%s%s]` `%s`\n", cf.IndexStatus, cf.WorktreeStatus, escapePlainTextLine(cf.Path))
		}
	}
	fmt.Fprintf(&b, "- **Capture Complete:** `%t` (changed_during_capture=`%t`)\n", h.MachineVerified.CaptureComplete, h.MachineVerified.ChangedDuringCapture)
	if h.MachineVerified.WorktreeFingerprint != "" {
		fmt.Fprintf(&b, "- **Fingerprint (v%d):** `%s`\n", h.MachineVerified.FingerprintVersion, h.MachineVerified.WorktreeFingerprint)
	} else {
		fmt.Fprintf(&b, "- **Fingerprint (v%d):** `unknown`\n", h.MachineVerified.FingerprintVersion)
	}
	if len(h.MachineVerified.ObservedTests) == 0 {
		b.WriteString("- **Observed Tests (Workbench):** none observed\n")
	} else {
		b.WriteString("- **Observed Tests (Workbench):**\n")
		for _, ot := range h.MachineVerified.ObservedTests {
			if ot.DurationMS > 0 {
				fmt.Fprintf(&b, "  - `%s` status=`%s` exit=%d duration_ms=%d fp=`%s`\n", escapePlainTextLine(ot.CommandRef), ot.Status, ot.ExitCode, ot.DurationMS, ot.TestWorktreeFingerprint)
			} else {
				fmt.Fprintf(&b, "  - `%s` status=`%s` exit=%d fp=`%s`\n", escapePlainTextLine(ot.CommandRef), ot.Status, ot.ExitCode, ot.TestWorktreeFingerprint)
			}
		}
	}
	if len(h.CaptureWarnings) > 0 {
		b.WriteString("- **Capture Warnings:**\n")
		for _, w := range h.CaptureWarnings {
			fmt.Fprintf(&b, "  - %s\n", escapePlainTextLine(w))
		}
	}

	b.WriteString("\n## Advisory Agent Notes (Unverified)\n\n")
	obj := strings.TrimSpace(h.AdvisoryAgentNotes.Objective)
	if obj == "" {
		obj = "unknown"
	}
	fmt.Fprintf(&b, "- **Objective:** %s\n", escapePlainTextLine(obj))
	writeStructuredList(&b, "Requirements", h.AdvisoryAgentNotes.Requirements)
	writeStructuredList(&b, "Acceptance Criteria", h.AdvisoryAgentNotes.AcceptanceCriteria)
	writeStructuredList(&b, "Constraints", h.AdvisoryAgentNotes.Constraints)

	if !drop["completed"] {
		writeBulletList(&b, "Completed (Advisory)", h.AdvisoryAgentNotes.Completed)
	}
	if !drop["decisions"] {
		writeBulletList(&b, "Decisions (Advisory)", h.AdvisoryAgentNotes.Decisions)
	}
	if !drop["assumptions"] {
		writeBulletList(&b, "Assumptions (Advisory)", h.AdvisoryAgentNotes.Assumptions)
	}
	if !drop["known_issues"] {
		writeBulletList(&b, "Known Issues (Advisory)", h.AdvisoryAgentNotes.KnownIssues)
	}
	if !drop["next_steps"] {
		writeBulletList(&b, "Next Steps (Advisory)", h.AdvisoryAgentNotes.NextSteps)
	}
	if !drop["source_references"] {
		writeBulletList(&b, "Source References (Advisory)", h.AdvisoryAgentNotes.SourceReferences)
	}
	if !drop["reported_tests"] && len(h.AdvisoryAgentNotes.ReportedTests) > 0 {
		b.WriteString("- **Reported Tests (Unverified Claim):**\n")
		for _, rt := range h.AdvisoryAgentNotes.ReportedTests {
			fmt.Fprintf(&b, "  - `%s` -> %s (%s) [%s]\n", escapePlainTextLine(rt.Command), escapePlainTextLine(rt.Outcome), escapePlainTextLine(rt.Summary), rt.Provenance)
		}
	}
	return b.String()
}

func writeStructuredList(b *strings.Builder, label string, sl StructuredList) {
	fmt.Fprintf(b, "- **%s (`list_state=%s`):**\n", label, sl.ListState)
	if len(sl.Items) == 0 {
		fmt.Fprintf(b, "  - (%s)\n", sl.ListState)
		return
	}
	for _, item := range sl.Items {
		fmt.Fprintf(b, "  - [%s] %s\n", item.Provenance, escapePlainTextLine(item.Text))
	}
}

func writeBulletList(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "- **%s:**\n", label)
	for _, it := range items {
		fmt.Fprintf(b, "  - %s\n", escapePlainTextLine(it))
	}
}
