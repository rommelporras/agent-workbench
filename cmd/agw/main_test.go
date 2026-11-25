package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIRejectsUnexpectedPositionalArgs(t *testing.T) {
	for _, cmd := range []string{"serve", "doctor"} {
		var outBuf, errBuf bytes.Buffer
		code := run([]string{cmd, "47822"}, &outBuf, &errBuf)
		if code != 2 || !strings.Contains(errBuf.String(), "unexpected arguments") {
			t.Fatalf("%s with positional arg: expected exit 2, got %d (stderr=%q)", cmd, code, errBuf.String())
		}
	}
}

func TestCLIVersionAndDoctor(t *testing.T) {
	var outBuf, errBuf bytes.Buffer
	if code := run([]string{"version"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "agw ") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--port", "47821"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "127.0.0.1:47821") {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}
