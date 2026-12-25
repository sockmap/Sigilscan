package detect_test

import (
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/sockmap/Sigilscan/internal/corpus"
	"github.com/sockmap/Sigilscan/internal/detect"
	"github.com/sockmap/Sigilscan/internal/finding"
	"github.com/sockmap/Sigilscan/internal/rules"
)

func builtin() *detect.Detector {
	return detect.New(detect.Options{Rules: rules.Builtin()})
}

func single(t *testing.T, path, content string) finding.Finding {
	t.Helper()
	result := builtin().Scan(path, []byte(content))
	if len(result.Findings) != 1 {
		t.Fatalf("want one finding, got %+v", result.Findings)
	}
	return result.Findings[0]
}

func none(t *testing.T, path, content string) {
	t.Helper()
	if result := builtin().Scan(path, []byte(content)); len(result.Findings) != 0 {
		t.Fatalf("want no finding, got %+v", result.Findings)
	}
}

func TestChecksumDecidesConfidence(t *testing.T) {
	b := corpus.NewBuilder(1)
	good := b.GitHubToken()
	found := single(t, "a.ts", `x = "`+good+`"`)
	if found.Checksum != finding.ChecksumValid || found.Confidence != finding.ConfidenceHigh || found.RuleID != "github-token" {
		t.Fatalf("got %+v", found)
	}
	last := byte('A')
	if good[len(good)-1] == last {
		last = 'B'
	}
	damaged := good[:len(good)-1] + string(last)
	found = single(t, "a.ts", `token = "`+damaged+`"`)
	if found.Checksum != finding.ChecksumInvalid || found.Confidence != finding.ConfidenceLow || found.RuleID != "github-token" {
		t.Fatalf("got %+v", found)
	}
}

func TestTokenInsideLongerTokenIsIgnored(t *testing.T) {
	token := corpus.NewBuilder(2).GitHubToken()
	none(t, "a.ts", `x = "`+token+`A"`)
	none(t, "a.ts", `x = "z`+token+`"`)
	single(t, "a.env", "TOKEN="+token)
	single(t, "a.txt", token)
}

func TestLineAndColumnCountCharacters(t *testing.T) {
	token := corpus.NewBuilder(3).NPMToken()
	found := single(t, "a.txt", "one\r\ntwo\n\u00e9\u00e9 "+token+"\n")
	if found.Line != 3 || found.Column != 4 {
		t.Fatalf("got %d:%d", found.Line, found.Column)
	}
}

func TestSnippetHidesEverySecretOnTheLine(t *testing.T) {
	b := corpus.NewBuilder(4)
	first, second, damaged := b.GitHubToken(), b.NPMToken(), "gh"+"p_"+b.Text("abcdefgh0123456789", 36)
	unknown := b.Text("abcdefghijkmnpqrstuvwxyz0123456789", 32)
	line := "a=" + first + " b=" + second + " c=" + damaged + " d=" + first + " e=" + unknown
	result := builtin().Scan("a.txt", []byte(line))
	if len(result.Findings) != 4 {
		t.Fatalf("got %d findings", len(result.Findings))
	}
	for _, found := range result.Findings {
		for _, secret := range []string{first, second, damaged, unknown} {
			for start := 4; start+8 <= len(secret); start++ {
				if strings.Contains(found.Snippet, secret[start:start+8]) {
					t.Fatalf("snippet leaks part of a secret: %s", found.Snippet)
				}
			}
		}
	}
}

func TestSnippetNeutralisesTerminalEscapes(t *testing.T) {
	token := corpus.NewBuilder(5).GitHubToken()
	found := single(t, "a.txt", "\x1b[2J\u202e"+token+"\x07")
	if strings.ContainsAny(found.Snippet, "\x1b\x07\u202e") {
		t.Fatalf("got %q", found.Snippet)
	}
}

func TestPrivateKeys(t *testing.T) {
	b := corpus.NewBuilder(6)
	pem := b.PEM("RSA PRIVATE KEY")
	found := single(t, "a.pem", "x\n"+pem+"\n")
	if found.Line != 2 || found.Confidence != finding.ConfidenceHigh || !strings.HasPrefix(found.Snippet, "-----BEGIN ") {
		t.Fatalf("got %+v", found)
	}
	single(t, "a.json", `{"k":"`+strings.ReplaceAll(pem, "\n", `\n`)+`"}`)
	truncated := single(t, "a.pem", pem[:400])
	if truncated.Confidence != finding.ConfidenceLow {
		t.Fatalf("a key without an end should be low confidence, got %v", truncated.Confidence)
	}
	none(t, "a.pem", b.PEM("PUBLIC KEY"))
	none(t, "a.md", "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----")
	none(t, "a.md", "-----BEGIN PRIVATE KEY-----")
}

func TestStructuralChecks(t *testing.T) {
	b := corpus.NewBuilder(7)
	single(t, "a.ts", `session = "`+b.JWT()+`"`)
	none(t, "a.ts", `x = "eyJub3QiOiJqd3QifQ.eyJzdWIiOiIxMjM0NTY3ODkwIn0.`+b.Text("abcXYZ019", 30)+`"`)
	single(t, "a.ts", `wallet = "`+b.WalletKey()+`"`)
	key := b.AgeKey()
	if found := single(t, "a.txt", key); found.Checksum != finding.ChecksumValid {
		t.Fatalf("got %+v", found)
	}
}

func TestGenericValues(t *testing.T) {
	b := corpus.NewBuilder(8)
	password := b.Password()
	single(t, "a.yaml", "db_password: "+password)
	single(t, "a.cs", `string password = "`+password+`";`)
	single(t, "a.ts", `const password: string = "`+password+`"`)
	none(t, "a.go", "password := loadPassword2024Value")
	none(t, "a.ts", "password: PasswordField1x9")
	none(t, "a.yaml", "password_file: /run/secrets/db1x9")
	none(t, "a.yaml", "password: ${DB_PASSWORD}")
}

func TestConnectionURLs(t *testing.T) {
	password := corpus.NewBuilder(9).Text("abcdefgh2345", 12)
	found := single(t, "a.txt", "postgres://app:"+password+"@db/app")
	if strings.Contains(found.Snippet, password) || !strings.Contains(found.Snippet, "postgres://app:") {
		t.Fatalf("got %q", found.Snippet)
	}
	if weak := single(t, "a.txt", "postgres://postgres:postgres@localhost/app"); weak.Confidence != finding.ConfidenceLow {
		t.Fatalf("got %v", weak.Confidence)
	}
	none(t, "a.txt", "https://host:8443/path@v2")
}

func TestInlineAllow(t *testing.T) {
	token := corpus.NewBuilder(10).GitHubToken()
	cases := map[string]int{
		"t=" + token + " # sigilscan:allow":                                0,
		"t=" + token + " # sigilscan:allow=github-token":                   0,
		"t=" + token + " # sigilscan:allow=npm-token,github-token because": 0,
		"t=" + token + " # sigilscan:allow=npm-token":                      1,
		"t=" + token + " # sigilscan:allowed":                              1,
		"# sigilscan:allow-next-line\nt=" + token:                          0,
		"# sigilscan:allow-next-line=github-token\nt=" + token:             0,
		"# sigilscan:allow-next-line\n\nt=" + token:                        1,
		"# sigilscan:allow\nt=" + token:                                    1,
		"t=" + token + " # sigilscan:allow-next-line":                      1,
	}
	for content, want := range cases {
		result := builtin().Scan("a.txt", []byte(content))
		if len(result.Findings) != want || result.InlineAllowed != 1-want {
			t.Errorf("%q: got %d findings, %d allowed", content, len(result.Findings), result.InlineAllowed)
		}
	}
}

func TestAllowPatterns(t *testing.T) {
	token := corpus.NewBuilder(11).GitHubToken()
	d := detect.New(detect.Options{Rules: rules.Builtin(), AllowPatterns: []*regexp.Regexp{regexp.MustCompile("^" + token[:8])}})
	result := d.Scan("a.txt", []byte(token))
	if len(result.Findings) != 0 || result.ConfigAllowed != 1 {
		t.Fatalf("got %+v", result)
	}
}

func TestSecretsAreFoundInOneHugeLine(t *testing.T) {
	b := corpus.NewBuilder(12)
	filler := strings.Repeat("token,secret,password;", 40000)
	first, second := b.GitHubToken(), b.NPMToken()
	result := builtin().Scan("a.min.js", []byte(filler+`"`+first+`"`+filler+`"`+second+`"`+filler))
	if len(result.Findings) != 2 {
		t.Fatalf("got %d", len(result.Findings))
	}
}

func TestManySecretsInOneFile(t *testing.T) {
	b := corpus.NewBuilder(13)
	var content strings.Builder
	for range 5000 {
		content.WriteString("k=" + b.GitHubToken() + "\n")
	}
	if result := builtin().Scan("a.txt", []byte(content.String())); len(result.Findings) != 5000 {
		t.Fatalf("got %d", len(result.Findings))
	}
}

func TestDecodeText(t *testing.T) {
	units := utf16.Encode([]rune("p\u00e4ss"))
	little, big := []byte{0xFF, 0xFE}, []byte{0xFE, 0xFF}
	for _, unit := range units {
		little = binary.LittleEndian.AppendUint16(little, unit)
		big = binary.BigEndian.AppendUint16(big, unit)
	}
	for name, raw := range map[string][]byte{"little": little, "big": big, "bom": []byte("\xEF\xBB\xBFp\u00e4ss"), "odd": append(little, 1)} {
		if got, ok := detect.DecodeText(raw); !ok || string(got) != "p\u00e4ss" {
			t.Errorf("%s: got %q %v", name, got, ok)
		}
	}
	if _, ok := detect.DecodeText([]byte("a\x00b")); ok {
		t.Error("binary content was treated as text")
	}
	if got, ok := detect.DecodeText(nil); !ok || len(got) != 0 {
		t.Error("an empty file is text")
	}
}

func TestCorpusQualityDoesNotRegress(t *testing.T) {
	for seed := uint64(1); seed <= 3; seed++ {
		files := corpus.Generate(seed, 5)
		var visible []finding.Finding
		d := builtin()
		for _, file := range files {
			content, ok := detect.DecodeText(file.Content)
			if !ok {
				t.Fatalf("%s is not text", file.Path)
			}
			for _, found := range d.Scan(file.Path, content).Findings {
				if found.Confidence >= finding.ConfidenceMedium {
					visible = append(visible, found)
				}
			}
		}
		score := corpus.Evaluate(files, visible)
		if score.Precision() < 0.92 || score.Recall() < 0.82 {
			t.Errorf("seed %d\n%s", seed, score)
		}
	}
}

func FuzzScan(f *testing.F) {
	b := corpus.NewBuilder(14)
	for _, seed := range []string{
		"", b.GitHubToken(), "password: " + b.Password(), b.PEM("PRIVATE KEY"), b.PEM("PRIVATE KEY")[:90], b.JWT(),
		"postgres://a:" + b.Password() + "@h", b.WalletKey() + " wif", b.AgeKey(), "-----BEGIN PRIVATE KEY----------END", "\xff\xfe\x00",
		"discord " + b.DiscordToken(), b.GrafanaToken(), "://:::@", "password=\"\"", "sigilscan:allow",
	} {
		f.Add([]byte(seed))
	}
	d := builtin()
	f.Fuzz(func(t *testing.T, raw []byte) {
		content, ok := detect.DecodeText(raw)
		if !ok {
			return
		}
		for _, found := range d.Scan("fuzz.env", content).Findings {
			if found.Line < 1 || found.Column < 1 || found.Secret == "" {
				t.Fatalf("bad position: %+v", found)
			}
			if len(found.Secret) >= 8 && strings.Contains(found.Snippet, found.Secret) {
				t.Fatalf("the snippet leaks the secret: %q", found.Snippet)
			}
			if strings.ContainsAny(found.Snippet+found.Redacted, "\x1b\n\r\x00") {
				t.Fatalf("control characters survive: %q", found.Snippet)
			}
		}
	})
}
