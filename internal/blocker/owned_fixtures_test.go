package blocker

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestOwnedFixtureMarkers asserts that each capture we generated ourselves
// actually contains the protocol its name claims.
//
// This exists because a generator script can succeed, write a plausible pcap,
// and still have failed to exercise the protocol: a client silently falls back
// to TCP, an option is rejected, a tracker is never reached. The resulting
// fixture is worse than no fixture, because the detection-rate test it feeds
// will pass while checking nothing. One such near-miss already happened during
// development: the first MSE run recorded 64 KiB segmentation-offload
// superframes rather than wire-sized packets, which would have produced
// flattering and meaningless detection rates.
//
// Running the assertions here rather than only at generation time also catches
// a bad *re*-generation later, which is when nobody is watching.
func TestOwnedFixtureMarkers(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; fixture marker assertions skipped")
	}

	script := filepath.Join("..", "..", "test", "tools", "verify-fixtures.py")
	dir := filepath.Join("..", "..", "test", "testdata", "pcap", "true-positive")

	out, err := exec.Command(python, script, dir).CombinedOutput()
	t.Logf("verify-fixtures.py output:\n%s", out)
	if err != nil {
		t.Errorf("owned fixtures failed their own protocol assertions: %v", err)
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "FAIL") || strings.HasPrefix(line, "MISSING") {
				t.Errorf("  %s", line)
			}
		}
	}
}
