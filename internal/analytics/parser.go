package analytics

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/project"
)

type parsedUsageEvent struct {
	day        string
	model      string
	sessionKey string
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

type fileScanResult struct {
	key              fileKey
	malformedLines   int
	requests         int
	inputTokens      int64
	outputTokens     int64
	cacheReadTokens  int64
	cacheWriteTokens int64
	events           []parsedUsageEvent
	sessions         map[string]struct{}
}

type rootScanResult struct {
	summary  RootSummary
	files    []fileScanResult
	events   []parsedUsageEvent
	sessions map[string]struct{}
}

type fileKey struct {
	dev uint64
	ino uint64
}

type scanCacheKey struct {
	key fileKey
	ext string
}

type cachedFileScan struct {
	fsr       fileScanResult
	size      int64
	mtimeNano int64
	ctimeNano int64
}

func scanUsageRoot(root UsageRoot, cutoff time.Time, scanCache map[scanCacheKey]cachedFileScan) rootScanResult {
	res := rootScanResult{
		summary: RootSummary{
			RootID:     root.ID,
			Scope:      root.Scope,
			Tool:       root.Tool,
			Label:      root.Label,
			Disabled:   root.Disabled,
			Accessible: !root.Disabled,
		},
		sessions: make(map[string]struct{}),
	}
	if root.Disabled {
		return res
	}

	rootDir, err := project.OpenAbsDirChainNoFollow(root.ResolvedPath)
	if err != nil {
		res.summary.Accessible = false
		res.summary.Warning = classifyOpenErr(err)
		return res
	}
	defer rootDir.Close()

	var rootSt syscall.Stat_t
	if err := syscall.Fstat(int(rootDir.Fd()), &rootSt); err != nil || rootSt.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		res.summary.Accessible = false
		res.summary.Warning = "root_inaccessible"
		return res
	}

	var totalBytes int64
	var visitedEntries int
	seenInRoot := make(map[fileKey]bool)
	walkDirFD(int(rootDir.Fd()), 0, cutoff, &totalBytes, &visitedEntries, seenInRoot, scanCache, &res)
	return res
}

func classifyOpenErr(err error) string {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return "root_symlink_blocked"
	case errors.Is(err, syscall.ENOENT):
		return "root_missing"
	case errors.Is(err, project.ErrInsecurePermissions), errors.Is(err, syscall.ENOTDIR):
		return "root_not_directory"
	default:
		return "root_inaccessible"
	}
}

func walkDirFD(dirFD, depth int, cutoff time.Time, totalBytes *int64, visitedEntries *int, seenFiles map[fileKey]bool, scanCache map[scanCacheKey]cachedFileScan, res *rootScanResult) {
	if depth > MaxWalkDepth || *visitedEntries >= MaxEntriesPerRoot || res.summary.FilesScanned >= MaxFilesPerRoot || *totalBytes >= MaxRootBytes {
		res.summary.Truncated = true
		return
	}
	remaining := MaxEntriesPerRoot - *visitedEntries
	if remaining <= 0 {
		res.summary.Truncated = true
		return
	}

	dupFD, err := syscall.Openat(dirFD, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		res.summary.FilesSkipped++
		return
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	defer f.Close()

	names, err := f.Readdirnames(remaining + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		res.summary.FilesSkipped++
		return
	}
	if len(names) > remaining {
		res.summary.Truncated = true
		names = names[:remaining]
	}
	sort.Strings(names)

	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		*visitedEntries++
		if *visitedEntries > MaxEntriesPerRoot || res.summary.FilesScanned >= MaxFilesPerRoot || *totalBytes >= MaxRootBytes {
			res.summary.Truncated = true
			return
		}

		childFD, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			res.summary.FilesSkipped++
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(childFD, &st); err != nil {
			_ = syscall.Close(childFD)
			res.summary.FilesSkipped++
			continue
		}

		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if depth+1 > MaxWalkDepth {
				_ = syscall.Close(childFD)
				res.summary.Truncated = true
				continue
			}
			walkDirFD(childFD, depth+1, cutoff, totalBytes, visitedEntries, seenFiles, scanCache, res)
			_ = syscall.Close(childFD)
		case syscall.S_IFREG:
			ext := strings.ToLower(filepath.Ext(name))
			if ext != ".jsonl" && ext != ".json" {
				_ = syscall.Close(childFD)
				continue
			}
			fk := fileKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}
			if seenFiles != nil {
				if seenFiles[fk] {
					_ = syscall.Close(childFD)
					continue
				}
				seenFiles[fk] = true
			}
			if st.Size > MaxFileBytes {
				_ = syscall.Close(childFD)
				res.summary.FilesSkipped++
				continue
			}
			mtimeNano := st.Mtim.Sec*1e9 + st.Mtim.Nsec
			ctimeNano := st.Ctim.Sec*1e9 + st.Ctim.Nsec
			cacheKey := scanCacheKey{key: fk, ext: ext}
			if scanCache != nil {
				if cached, ok := scanCache[cacheKey]; ok && cached.size == st.Size && cached.mtimeNano == mtimeNano && cached.ctimeNano == ctimeNano {
					_ = syscall.Close(childFD)
					res.files = append(res.files, cached.fsr)
					continue
				}
			}
			cf := os.NewFile(uintptr(childFD), name)
			fsr, complete := scanUsageFile(cf, ext, st, cutoff, totalBytes, res)
			_ = cf.Close()
			if fsr != nil {
				res.files = append(res.files, *fsr)
				if complete && scanCache != nil {
					scanCache[cacheKey] = cachedFileScan{
						fsr:       *fsr,
						size:      st.Size,
						mtimeNano: mtimeNano,
						ctimeNano: ctimeNano,
					}
				}
			}
		default:
			_ = syscall.Close(childFD)
			res.summary.FilesSkipped++
		}
	}
}

func scanUsageFile(f *os.File, ext string, st syscall.Stat_t, cutoff time.Time, totalBytes *int64, res *rootScanResult) (*fileScanResult, bool) {
	if *totalBytes+st.Size > MaxRootBytes && *totalBytes > 0 {
		res.summary.Truncated = true
		return nil, false
	}
	remaining := MaxRootBytes - *totalBytes
	if remaining <= 0 {
		res.summary.Truncated = true
		return nil, false
	}
	limit := min(int64(MaxFileBytes), remaining)

	fsr := &fileScanResult{
		key:      fileKey{dev: uint64(st.Dev), ino: uint64(st.Ino)},
		sessions: make(map[string]struct{}),
	}

	if ext == ".json" {
		raw, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(raw)) > limit {
			res.summary.FilesSkipped++
			return nil, false
		}
		*totalBytes += int64(len(raw))
		res.summary.FilesScanned++
		parseJSONDocument(raw, st, cutoff, fsr)
		return fsr, true
	}

	res.summary.FilesScanned++
	reader := bufio.NewReaderSize(io.LimitReader(f, limit+1), 64*1024)
	for {
		line, consumed, needDrain, err := readBoundedLine(reader, MaxLineBytes)
		*totalBytes += int64(consumed)
		if *totalBytes > MaxRootBytes {
			res.summary.Truncated = true
			return fsr, false
		}
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				parseUsageRecord(trimmed, st, cutoff, fsr)
			}
		}
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				fsr.malformedLines++
				if needDrain {
					discarded, discardErr := discardUntilNewline(reader)
					*totalBytes += int64(discarded)
					if *totalBytes > MaxRootBytes {
						res.summary.Truncated = true
						return fsr, false
					}
					if discardErr != nil && !errors.Is(discardErr, io.EOF) {
						return fsr, false
					}
				}
				continue
			}
			return fsr, errors.Is(err, io.EOF)
		}
	}
}

var errLineTooLong = errors.New("line exceeds max bytes")

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, int, bool, error) {
	var buf []byte
	consumed := 0
	for {
		frag, err := r.ReadSlice('\n')
		consumed += len(frag)
		buf = append(buf, frag...)
		if len(buf) > maxBytes {
			return nil, consumed, errors.Is(err, bufio.ErrBufferFull), errLineTooLong
		}
		if err == nil || !errors.Is(err, bufio.ErrBufferFull) {
			return buf, consumed, false, err
		}
	}
}

func discardUntilNewline(r *bufio.Reader) (int, error) {
	consumed := 0
	for {
		frag, err := r.ReadSlice('\n')
		consumed += len(frag)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return consumed, err
		}
	}
}

func parseJSONDocument(raw []byte, st syscall.Stat_t, cutoff time.Time, fsr *fileScanResult) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			fsr.malformedLines++
			return
		}
		for _, item := range items {
			parseUsageRecord(item, st, cutoff, fsr)
		}
		return
	}
	parseUsageRecord(trimmed, st, cutoff, fsr)
}

func parseUsageRecord(raw []byte, st syscall.Stat_t, cutoff time.Time, fsr *fileScanResult) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		fsr.malformedLines++
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		fsr.malformedLines++
		return
	}

	usageMap := extractUsageMap(obj)
	if usageMap == nil {
		return
	}

	inTok := readTokenField(usageMap, "input_tokens", "prompt_tokens", "input")
	outTok := readTokenField(usageMap, "output_tokens", "completion_tokens", "output")
	cacheRead := readTokenField(usageMap, "cache_read_input_tokens", "cached_tokens", "cache_read_tokens", "cache_read")
	cacheWrite := readTokenField(usageMap, "cache_creation_input_tokens", "cache_write_tokens", "cache_write")
	if inTok == 0 && outTok == 0 && cacheRead == 0 && cacheWrite == 0 {
		return
	}

	ts := extractTimestamp(obj, st)
	if ts.Before(cutoff) {
		return
	}

	day := ts.UTC().Format("2006-01-02")
	model := sanitizeModel(extractRawString(obj, "model"))
	if model == "unknown" {
		if msg, ok := obj["message"].(map[string]any); ok {
			model = sanitizeModel(extractRawString(msg, "model"))
		}
	}

	sessRaw := extractString(obj, "session_id", "sessionId", "conversation_id", "thread_id")
	var sessKey string
	if sessRaw != "" {
		sum := sha256.Sum256([]byte(sessRaw))
		sessKey = hex.EncodeToString(sum[:8])
		fsr.sessions[sessKey] = struct{}{}
	}

	fsr.requests++
	fsr.inputTokens += inTok
	fsr.outputTokens += outTok
	fsr.cacheReadTokens += cacheRead
	fsr.cacheWriteTokens += cacheWrite
	fsr.events = append(fsr.events, parsedUsageEvent{
		day:        day,
		model:      model,
		sessionKey: sessKey,
		input:      inTok,
		output:     outTok,
		cacheRead:  cacheRead,
		cacheWrite: cacheWrite,
	})
}

func extractUsageMap(obj map[string]any) map[string]any {
	for _, key := range []string{"usage", "token_usage", "metrics"} {
		if sub, ok := obj[key].(map[string]any); ok {
			return sub
		}
	}
	if msg, ok := obj["message"].(map[string]any); ok {
		if sub, ok := msg["usage"].(map[string]any); ok {
			return sub
		}
	}
	for _, k := range []string{"input_tokens", "prompt_tokens", "output_tokens", "completion_tokens"} {
		if _, ok := obj[k]; ok {
			return obj
		}
	}
	return nil
}

func readTokenField(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		val, ok := m[k]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case json.Number:
			if n, err := v.Int64(); err == nil && n > 0 {
				return n
			}
			if f, err := v.Float64(); err == nil && f > 0 {
				return int64(f)
			}
		case float64:
			if v > 0 {
				return int64(v)
			}
		case int64:
			if v > 0 {
				return v
			}
		}
	}
	return 0
}

func extractTimestamp(obj map[string]any, st syscall.Stat_t) time.Time {
	for _, key := range []string{"timestamp", "created_at", "ts", "time"} {
		val, ok := obj[key]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
				if t, err := time.Parse(layout, strings.TrimSpace(v)); err == nil {
					return t.UTC()
				}
			}
		case json.Number:
			if sec, err := v.Int64(); err == nil && sec > 0 {
				if sec > 1_000_000_000_000 {
					return time.UnixMilli(sec).UTC()
				}
				return time.Unix(sec, 0).UTC()
			}
		}
	}
	return time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
}

func extractString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func extractRawString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := obj[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func sanitizeModel(raw string) string {
	if len(raw) == 0 || len(raw) > 64 {
		return "unknown"
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-') {
			return "unknown"
		}
	}
	return raw
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
