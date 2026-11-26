package configstudio

import (
	"path"
	"strings"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

// mandatoryExcludeGlobs always override include_globs for BOTH browsing/diffs and snapshots.
// Matched case-insensitively to protect Windows/9p/drvfs mounts as well as Linux ext4.
var mandatoryExcludeGlobs = []string{
	"sessions/**",
	"**/sessions/**",
	"logs/**",
	"**/logs/**",
	"identities/**",
	"**/identities/**",
	"brain/**",
	"**/brain/**",
	"session-env/**",
	"**/session-env/**",
	"cache/**",
	"**/cache/**",
	"tmp/**",
	"**/tmp/**",
	".git/**",
	"**/.git/**",
	"conversation_summaries.db*",
	"**/conversation_summaries.db*",
	"*history*",
	"**/*history*",
	"*history*/**",
	"**/*history*/**",
	".env",
	"**/.env",
	".envrc",
	"**/.envrc",
	".env*/**",
	"**/.env*/**",
	"*credentials*",
	"**/*credentials*",
	"*credentials*/**",
	"**/*credentials*/**",
	"*secret*",
	"**/*secret*",
	"*secret*/**",
	"**/*secret*/**",
	"*token*",
	"**/*token*",
	"*token*/**",
	"**/*token*/**",
	"*api-key*",
	"**/*api-key*",
	"*api-key*/**",
	"**/*api-key*/**",
	"*api_key*",
	"**/*api_key*",
	"*api_key*/**",
	"**/*api_key*/**",
	"*.key",
	"**/*.key",
	"*.pem",
	"**/*.pem",
	".netrc",
	"**/.netrc",
}

// EvaluateEligibility checks whether relPath is permitted for browsing/diffs and snapshots.
// Mandatory exclusions always override include_globs for both browsing and snapshots.
func EvaluateEligibility(root project.ConfigRoot, relPath string) (browseAllowed bool, snapshotAllowed bool, reason string) {
	clean := path.Clean(strings.TrimPrefix(relPath, "./"))
	if clean == "." || clean == ".." || clean == "" || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return false, false, "invalid relative path"
	}

	if isMandatoryExcluded(clean) {
		return false, false, "excluded by mandatory runtime/secret policy"
	}
	for _, pat := range root.ExcludeGlobs {
		if MatchGlob(pat, clean) {
			return false, false, "excluded by exclude_globs (" + pat + ")"
		}
	}

	if len(root.IncludeGlobs) == 0 {
		return false, false, "include_globs is empty"
	}
	included := false
	for _, pat := range root.IncludeGlobs {
		if MatchGlob(pat, clean) {
			included = true
			break
		}
	}
	if !included {
		return false, false, "not matched by include_globs"
	}

	for _, pat := range root.SnapshotExcludeGlobs {
		if MatchGlob(pat, clean) {
			return true, false, "excluded from snapshots by snapshot_exclude_globs (" + pat + ")"
		}
	}
	return true, true, ""
}

func isMandatoryExcluded(relPath string) bool {
	low := strings.ToLower(relPath)
	base := path.Base(low)
	if (strings.HasPrefix(base, ".env.") || strings.HasPrefix(base, ".env-") || strings.HasPrefix(base, ".env_")) &&
		base != ".env.example" && base != ".env.template" {
		return true
	}
	if !strings.HasSuffix(base, ".pub") && (strings.Contains(base, "id_rsa") || strings.Contains(base, "id_ed25519")) {
		return true
	}
	for _, pat := range mandatoryExcludeGlobs {
		if matchGlobFold(pat, low, true) {
			return true
		}
	}
	return false
}

// MatchGlob matches a slash-separated relative path against a glob supporting *, ?, and **.
func MatchGlob(pattern, relPath string) bool {
	return matchGlobFold(pattern, relPath, false)
}

func matchGlobFold(pattern, relPath string, foldCase bool) bool {
	pat := strings.TrimPrefix(path.Clean(pattern), "./")
	p := strings.TrimPrefix(path.Clean(relPath), "./")
	if foldCase {
		pat = strings.ToLower(pat)
		p = strings.ToLower(p)
	}
	if pat == "" || pat == "." {
		return false
	}
	return matchSegments(strings.Split(pat, "/"), strings.Split(p, "/"))
}

func matchSegments(patSegs, pathSegs []string) bool {
	if len(patSegs) == 0 {
		return len(pathSegs) == 0
	}
	if patSegs[0] == "**" {
		for len(patSegs) > 1 && patSegs[1] == "**" {
			patSegs = patSegs[1:]
		}
		if len(patSegs) == 1 {
			return true
		}
		for i := 0; i <= len(pathSegs); i++ {
			if matchSegments(patSegs[1:], pathSegs[i:]) {
				return true
			}
		}
		return false
	}
	if len(pathSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(patSegs[1:], pathSegs[1:])
}
