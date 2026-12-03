package board

import (
	"io/fs"
	"slices"
	"strings"
	"unicode"
)

// Match literal single-backtick spans against status names. References never
// become filesystem paths or Git arguments.
func changedReferences(line string, changed map[string]bool) []string {
	var matches []string
	for len(changed) > 0 {
		start := strings.IndexByte(line, '`')
		if start < 0 {
			break
		}
		line = line[start:]
		width := len(line) - len(strings.TrimLeft(line, "`"))
		line = line[width:]
		end := 0
		for {
			i := strings.IndexByte(line[end:], '`')
			if i < 0 {
				return matches
			}
			i += end
			end = len(line) - len(strings.TrimLeft(line[i:], "`"))
			if end-i != width {
				continue
			}
			name := strings.TrimPrefix(line[:i], "./")
			if width == 1 && fs.ValidPath(name) && strings.IndexFunc(name, unicode.IsControl) < 0 && changed[name] && !slices.Contains(matches, name) {
				matches = append(matches, name)
			}
			line = line[end:]
			break
		}
	}
	return matches
}
