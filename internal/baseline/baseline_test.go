package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sockmap/Sigilscan/internal/finding"
)

func sample(rule, path, secret string) finding.Finding {
	return finding.Finding{RuleID: rule, Path: path, Secret: secret, Fingerprint: finding.Fingerprint(rule, path, secret, false)}
}

func TestRoundTripHidesOnlyKnownFindings(t *testing.T) {
	known := []finding.Finding{sample("b", "x", "one"), sample("a", "x", "two"), sample("a", "x", "two")}
	encoded, err := Encode(known)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(encoded), "fingerprint") != 2 || strings.Contains(string(encoded), "two") {
		t.Fatalf("got %s", encoded)
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	moved := sample("a", "y", "two")
	fresh, hidden := loaded.Filter(append(known, moved))
	if hidden != 3 || len(fresh) != 1 || fresh[0].Path != "y" {
		t.Fatalf("got %d hidden, %+v", hidden, fresh)
	}
}

func TestLoadRejectsDamage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if _, err := Load(path); err == nil {
		t.Error("a missing baseline must be an error")
	}
	for _, text := range []string{"", "[]", `{"version":2,"entries":[]}`, `{"version":1,"extra":1}`} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestGuessableFingerprintsKeepFewBits(t *testing.T) {
	seen := map[string]bool{}
	for i := range 200000 {
		seen[finding.Fingerprint("generic-password", "a", strings.Repeat("x", i%7)+string(rune(i+40)), true)] = true
	}
	if len(seen) > 1<<16 {
		t.Fatalf("a password fingerprint has %d values, which would confirm guesses", len(seen))
	}
}
