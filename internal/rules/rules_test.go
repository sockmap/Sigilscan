package rules

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestCRC32Base62PadsAndMatchesKnownSums(t *testing.T) {
	if got := CRC32Base62(""); got != "000000" {
		t.Fatalf("empty body: got %s", got)
	}
	if got := CRC32Base62("123456789"); decodeBase62(got) != 0xCBF43926 {
		t.Fatalf("check value: got %s", got)
	}
}

func decodeBase62(text string) uint32 {
	value := uint32(0)
	for i := 0; i < len(text); i++ {
		value = value*62 + uint32(strings.IndexByte(base62Alphabet, text[i]))
	}
	return value
}

func TestCRC32LittleEndianHexUsesReversedBytes(t *testing.T) {
	if got := CRC32LittleEndianHex("123456789"); got != "2639f4cb" {
		t.Fatalf("got %s", got)
	}
}

func TestBase58CheckKnownVector(t *testing.T) {
	key, err := hex.DecodeString("80" + "0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D")
	if err != nil {
		t.Fatal(err)
	}
	encoded := Base58CheckEncode(key)
	if encoded != "5HueCGU8rMjxEXxiPuD5BDku"+"4MkFqeZyd4dZ1jvhTVqvbTLvyTJ" {
		t.Fatalf("got %s", encoded)
	}
	decoded, ok := Base58CheckDecode(encoded)
	if !ok || !bytes.Equal(decoded, key) {
		t.Fatal("round trip failed")
	}
}

func TestBase58CheckRejectsDamage(t *testing.T) {
	encoded := Base58CheckEncode([]byte{0, 0, 1, 2, 3, 4, 5})
	if !strings.HasPrefix(encoded, "11") {
		t.Fatalf("leading zero bytes were lost: %s", encoded)
	}
	for _, text := range []string{"", "1", "0OIl", encoded[:len(encoded)-1], encoded + "2"} {
		if _, ok := Base58CheckDecode(text); ok {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestBech32KnownVectors(t *testing.T) {
	valid := []string{
		"A12UEL5L", "a12uel5l",
		"an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
		"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
	}
	for _, text := range valid {
		if !Bech32Valid(text) {
			t.Errorf("rejected %q", text)
		}
	}
	for _, text := range []string{"", "1", "a1", "A12uEL5L", "A12UEL5M", "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3x", "\x20" + "1nwldj5b"} {
		if Bech32Valid(text) {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestBuiltinRulesAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, rule := range Builtin() {
		if seen[rule.ID] {
			t.Errorf("%s is defined twice", rule.ID)
		}
		seen[rule.ID] = true
		if rule.Name == "" || rule.Description == "" || rule.Remediation == "" || len(rule.Keywords) == 0 || rule.Reach == 0 {
			t.Errorf("%s is incomplete", rule.ID)
		}
		if rule.Severity == 0 || rule.Confidence == 0 {
			t.Errorf("%s has no severity or confidence", rule.ID)
		}
		if rule.Pattern.MatchString("") {
			t.Errorf("%s matches empty text", rule.ID)
		}
		for _, keyword := range rule.Keywords {
			if keyword != strings.ToLower(keyword) {
				t.Errorf("%s keyword %q must be lowercase", rule.ID, keyword)
			}
		}
		for _, group := range rule.SecretGroups {
			if group > rule.Pattern.NumSubexp() {
				t.Errorf("%s has no group %d", rule.ID, group)
			}
		}
	}
	if !slices.IsSortedFunc(Builtin(), func(a, b *Rule) int {
		return strings.Compare(genericRank(a), genericRank(b))
	}) {
		t.Error("generic rules must come last so specific rules win")
	}
}

func genericRank(rule *Rule) string {
	if strings.HasPrefix(rule.ID, "generic-") {
		return "1"
	}
	return "0"
}

func TestPlaceholders(t *testing.T) {
	for _, value := range []string{"", "${TOKEN}", "$TOKEN", "<token>", "{{ token }}", "changeme123", "xxxxxxxxxxxx", "aaaaaaaaaa", "123456789", "%PASSWORD%", "abcdefghij"} {
		if !LooksLikeValuePlaceholder(value) {
			t.Errorf("%q should be a placeholder", value)
		}
	}
	for _, value := range []string{"Velvet#e0Uxk77", "h2J9qLm4Xz", "%x9Lm2Qp"} {
		if LooksLikeValuePlaceholder(value) {
			t.Errorf("%q should not be a placeholder", value)
		}
	}
}

func TestEntropy(t *testing.T) {
	for text, want := range map[string]float64{"": 0, "aaaa": 0, "abab": 1, "abcd": 2} {
		if got := Entropy(text); got != want {
			t.Errorf("%q: got %v, want %v", text, got, want)
		}
	}
}
