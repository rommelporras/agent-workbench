package configstudio

import (
	"errors"
	"strings"
	"testing"
)

func TestBuildUnifiedDiffBoundedSkewedDimensionsAndByteCap(t *testing.T) {
	// Skewed dimensions: n=1, m=250_000 -> n*m=250_000, but (n+1)*(m+1)=500_002 > maxDPCells.
	// Must take fallback path cleanly and enforce maxBytes early without full allocation.
	oldBytes := []byte("old-single-line\n")
	newBytes := []byte(strings.Repeat("x\n", 250_000))

	if _, err := buildUnifiedDiffBounded("big.txt", oldBytes, newBytes, 1024); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for oversized skewed diff, got %v", err)
	}

	// Small diff within byte cap succeeds.
	diffText, err := buildUnifiedDiffBounded("small.txt", []byte("a\nb\n"), []byte("a\nc\n"), 1024)
	if err != nil {
		t.Fatalf("unexpected error for small bounded diff: %v", err)
	}
	if !strings.Contains(diffText, "-b\n") || !strings.Contains(diffText, "+c\n") {
		t.Fatalf("unexpected diff output: %q", diffText)
	}
}
