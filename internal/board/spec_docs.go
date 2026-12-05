package board

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	maxSpecDirEntries  = 256
	maxSpecSubdirs     = 16
	specDocPrefixBytes = 4096
)

// discoverSpecDocsAt reads bounded title/status metadata from docs/*spec*.md and
// docs/specs/<one-dir>/*.md inside an already-pinned rootFD without following symlinks.
func discoverSpecDocsAt(rootFD int) ([]SpecDocSummary, bool) {
	docsFD, err := syscall.Openat(rootFD, "docs", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	docsFile := os.NewFile(uintptr(docsFD), "docs")
	defer docsFile.Close()

	var docsST syscall.Stat_t
	if err := syscall.Fstat(docsFD, &docsST); err != nil || docsST.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, false
	}

	incomplete := false
	names, err := docsFile.Readdirnames(maxSpecDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, true
	}
	if len(names) > maxSpecDirEntries {
		names = names[:maxSpecDirEntries]
		incomplete = true
	}
	sort.Strings(names)

	var candidates []string
	var hasSpecsDir bool
	for _, name := range names {
		if name == "specs" {
			hasSpecsDir = true
			continue
		}
		if strings.HasSuffix(name, ".md") && strings.Contains(name, "spec") {
			candidates = append(candidates, path.Join("docs", name))
		}
	}

	var specsFile *os.File
	var subdirFiles []*os.File
	defer func() {
		for _, f := range subdirFiles {
			_ = f.Close()
		}
		if specsFile != nil {
			_ = specsFile.Close()
		}
	}()

	subdirMap := make(map[string]*os.File)
	if hasSpecsDir {
		specsFD, err := syscall.Openat(docsFD, "specs", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err == nil {
			var specsST syscall.Stat_t
			if err := syscall.Fstat(specsFD, &specsST); err == nil && specsST.Mode&syscall.S_IFMT == syscall.S_IFDIR {
				specsFile = os.NewFile(uintptr(specsFD), "docs/specs")
				subNames, rerr := specsFile.Readdirnames(maxSpecDirEntries + 1)
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					incomplete = true
				} else {
					if len(subNames) > maxSpecDirEntries {
						subNames = subNames[:maxSpecDirEntries]
						incomplete = true
					}
					sort.Strings(subNames)
					var subCount int
					for _, sub := range subNames {
						subFD, serr := syscall.Openat(specsFD, sub, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
						if serr != nil {
							continue
						}
						var subST syscall.Stat_t
						if ferr := syscall.Fstat(subFD, &subST); ferr != nil || subST.Mode&syscall.S_IFMT != syscall.S_IFDIR {
							_ = syscall.Close(subFD)
							continue
						}
						if subCount >= maxSpecSubdirs {
							_ = syscall.Close(subFD)
							incomplete = true
							break
						}
						subCount++
						sf := os.NewFile(uintptr(subFD), path.Join("docs/specs", sub))
						subdirFiles = append(subdirFiles, sf)
						subdirMap[sub] = sf

						leafNames, lerr := sf.Readdirnames(maxSpecDirEntries + 1)
						if lerr != nil && !errors.Is(lerr, io.EOF) {
							incomplete = true
							continue
						}
						if len(leafNames) > maxSpecDirEntries {
							leafNames = leafNames[:maxSpecDirEntries]
							incomplete = true
						}
						sort.Strings(leafNames)
						for _, leaf := range leafNames {
							if strings.HasSuffix(leaf, ".md") {
								candidates = append(candidates, path.Join("docs/specs", sub, leaf))
							}
						}
					}
				}
			} else {
				_ = syscall.Close(specsFD)
			}
		}
	}

	sort.Strings(candidates)
	if len(candidates) > MaxSpecDocs {
		candidates = candidates[:MaxSpecDocs]
		incomplete = true
	}

	out := make([]SpecDocSummary, 0, len(candidates))
	for _, relPath := range candidates {
		parts := strings.Split(relPath, "/")
		var (
			parentFD int
			leafName string
		)
		switch len(parts) {
		case 2:
			parentFD = docsFD
			leafName = parts[1]
		case 4:
			sf, ok := subdirMap[parts[2]]
			if !ok {
				continue
			}
			parentFD = int(sf.Fd())
			leafName = parts[3]
		default:
			continue
		}
		if summary, ok := readSpecDocSummaryAt(parentFD, leafName, relPath); ok {
			out = append(out, summary)
		}
	}
	return out, incomplete
}

func readSpecDocSummaryAt(dirFD int, name, relPath string) (SpecDocSummary, bool) {
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return SpecDocSummary{}, false
	}
	f := os.NewFile(uintptr(fd), relPath)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return SpecDocSummary{}, false
	}

	raw, err := io.ReadAll(io.LimitReader(f, specDocPrefixBytes+1))
	if err != nil {
		return SpecDocSummary{}, false
	}
	truncated := len(raw) > specDocPrefixBytes
	if truncated {
		raw = raw[:specDocPrefixBytes]
		// Trim at most 3 trailing incomplete UTF-8 continuation bytes at the prefix boundary.
		for trim := 0; trim < utf8.UTFMax-1 && len(raw) > 0 && !utf8.Valid(raw); trim++ {
			r, _ := utf8.DecodeLastRune(raw)
			if r != utf8.RuneError {
				break
			}
			raw = raw[:len(raw)-1]
		}
	}
	if !utf8.Valid(raw) {
		return SpecDocSummary{}, false
	}

	if truncated {
		// Parse only complete lines when truncated mid-line.
		if idx := bytes.LastIndexByte(raw, '\n'); idx >= 0 {
			raw = raw[:idx]
		} else {
			raw = nil
		}
	}

	var title, statusHint string
	for _, rawLine := range bytes.Split(raw, []byte("\n")) {
		line := strings.TrimSpace(strings.TrimSuffix(string(rawLine), "\r"))
		if line == "" {
			continue
		}
		if title == "" && strings.HasPrefix(line, "# ") {
			title = normalizeInlineText(strings.TrimSpace(line[2:]), MaxSpecTitleBytes)
			continue
		}
		if statusHint == "" {
			if stLine, ok := extractSpecStatusHint(line); ok {
				statusHint = normalizeInlineText(stLine, MaxSpecStatusBytes)
			}
		}
		if title != "" && statusHint != "" {
			break
		}
	}
	if title == "" {
		title = path.Base(relPath)
	}
	return SpecDocSummary{
		RelPath:    relPath,
		Title:      title,
		StatusHint: statusHint,
	}, true
}

func extractSpecStatusHint(line string) (string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(line, ">"))
	for _, prefix := range []string{"**Status:**", "Status:"} {
		if strings.HasPrefix(trimmed, prefix) {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
			return val, val != ""
		}
	}
	return "", false
}
