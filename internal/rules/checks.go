package rules

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"path"
	"strings"
)

func checkCRC32Base62(prefixLength int) func(Match) Verdict {
	return func(m Match) Verdict {
		body := m.Secret[prefixLength : len(m.Secret)-6]
		if CRC32Base62(body) == m.Secret[len(m.Secret)-6:] {
			return Verified
		}
		return Mismatch
	}
}

func checkGrafana(m Match) Verdict {
	split := strings.LastIndexByte(m.Secret, '_')
	if CRC32LittleEndianHex(m.Secret[:split]) == m.Secret[split+1:] {
		return Verified
	}
	return Mismatch
}

func checkAge(m Match) Verdict {
	if Bech32Valid(m.Secret) {
		return Verified
	}
	return Mismatch
}

func checkWalletKey(m Match) Verdict {
	payload, ok := Base58CheckDecode(m.Secret)
	if ok && payload[0] == 0x80 && (len(payload) == 33 || len(payload) == 34 && payload[33] == 1) {
		return Verified
	}
	return Rejected
}

func checkJWT(m Match) Verdict {
	header, err := base64.RawURLEncoding.DecodeString(strings.SplitN(m.Secret, ".", 2)[0])
	if err != nil {
		return Rejected
	}
	var fields struct {
		Algorithm string `json:"alg"`
	}
	if json.Unmarshal(header, &fields) != nil || fields.Algorithm == "" {
		return Rejected
	}
	return Unchecked
}

func checkDiscord(m Match) Verdict {
	id, err := base64.RawStdEncoding.DecodeString(strings.SplitN(m.Secret, ".", 2)[0])
	if err != nil || len(id) < 17 || len(id) > 20 {
		return Rejected
	}
	for _, b := range id {
		if b < '0' || b > '9' {
			return Rejected
		}
	}
	return WellFormed
}

func checkAzureKey(m Match) Verdict {
	key, err := base64.StdEncoding.DecodeString(m.Secret)
	if err != nil || len(key) != 64 {
		return Rejected
	}
	return WellFormed
}

func checkAWSSecret(m Match) Verdict {
	classes := countClasses(m.Secret)
	if classes.upper == 0 || classes.lower == 0 || classes.digit == 0 {
		return Rejected
	}
	return Unchecked
}

var commonPasswords = map[string]bool{
	"postgres": true, "password": true, "root": true, "secret": true, "guest": true, "admin": true,
	"pass": true, "test": true, "user": true, "mysql": true, "mongo": true, "redis": true, "rabbitmq": true, "passwd": true,
}

func checkConnectionURL(m Match) Verdict {
	user, password := m.Groups[2], m.Secret
	if LooksLikeValuePlaceholder(password) || strings.ContainsAny(password, "{}[]") || password[0] == ':' {
		return Rejected
	}
	if strings.EqualFold(user, password) || commonPasswords[strings.ToLower(password)] {
		return Weak
	}
	return Unchecked
}

var keyExclusions = []string{
	"public", "tokeniz", "_url", "_uri", "url_", "endpoint", "path", "file", "dir", "length", "expir", "ttl", "count",
	"header", "field", "regex", "pattern", "format", "label", "hint", "error", "message", "policy", "param", "name",
	"hash", "digest", "checksum", "strength", "type", "limit", "version", "prefix",
}

var unquotedExtensions = map[string]bool{
	".env": true, ".yml": true, ".yaml": true, ".ini": true, ".cfg": true, ".conf": true, ".config": true,
	".properties": true, ".toml": true, ".sh": true, ".bash": true, ".zsh": true, ".tfvars": true, ".txt": true,
	".envrc": true, ".npmrc": true, ".pypirc": true, ".cnf": true, "": true,
}

func allowsUnquoted(filePath string) bool {
	base := strings.ToLower(path.Base(filePath))
	return strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "dockerfile") || unquotedExtensions[path.Ext(base)]
}

func assignmentIsPlausible(m Match) bool {
	key := strings.ToLower(m.Groups[1])
	unquoted := m.Groups[2] == ""
	if unquoted && !allowsUnquoted(m.Path) {
		return false
	}
	if containsAny(key, keyExclusions) || LooksLikeValuePlaceholder(m.Secret) {
		return false
	}
	lowered := strings.ToLower(m.Secret)
	return !strings.Contains(lowered, "://") && !strings.HasPrefix(lowered, "/") && !strings.HasPrefix(lowered, "./") &&
		!strings.Contains(key, lowered)
}

func checkPassword(m Match) Verdict {
	classes := countClasses(m.Secret)
	if !assignmentIsPlausible(m) || classes.space > 0 || classes.variety() < 2 {
		return Rejected
	}
	if classes.digit == 0 && classes.symbol == 0 {
		return Rejected
	}
	return Unchecked
}

func checkGenericSecret(m Match) Verdict {
	classes := countClasses(m.Secret)
	if !assignmentIsPlausible(m) || classes.space > 0 || classes.digit < 2 || classes.lower+classes.upper < 2 {
		return Rejected
	}
	return Unchecked
}

const (
	maxKeyBytes  = 16 << 10
	minKeyBase64 = 60
)

func extendPrivateKey(content []byte, start, end int) (int, int, bool) {
	limit := min(len(content), end+maxKeyBytes)
	tail := content[end:limit]
	stop := bytes.Index(tail, []byte("-----END"))
	if stop < 0 {
		return start, limit, false
	}
	footer := bytes.Index(tail[stop+8:], []byte("-----"))
	if footer < 0 || footer > 40 {
		return start, end + stop, true
	}
	return start, end + stop + 8 + footer + 5, true
}

func checkPrivateKey(m Match) Verdict {
	header := strings.Index(m.Secret, "KEY-----")
	if block := strings.Index(m.Secret, "KEY BLOCK-----"); block >= 0 {
		header = block + len("KEY BLOCK-----") - len("KEY-----")
	}
	if header < 0 {
		return Rejected
	}
	body := m.Secret[header+len("KEY-----"):]
	if footer := strings.Index(body, "-----END"); footer >= 0 {
		body = body[:footer]
	}
	encrypted := strings.Contains(m.Secret, "ENCRYPTED")
	encoded := keyBase64(body)
	if len(encoded) < minKeyBase64 || LooksLikeTokenPlaceholder(encoded[:minKeyBase64]) && !strings.HasPrefix(encoded, "b3BlbnNzaC1rZXktdjE") {
		return Rejected
	}
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return Weak
	}
	var sequence asn1.RawValue
	if _, err := asn1.Unmarshal(decoded, &sequence); err == nil && !encrypted {
		return WellFormed
	}
	if bytes.HasPrefix(decoded, []byte("openssh-key-v1\x00")) {
		return WellFormed
	}
	return Unchecked
}

func keyBase64(body string) string {
	body = strings.NewReplacer(`\r`, "\n", `\n`, "\n").Replace(body)
	var encoded strings.Builder
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.Trim(line, " \t\r\"',;\\")
		if strings.Contains(line, ":") || strings.HasPrefix(line, "=") {
			continue
		}
		for i := 0; i < len(line); i++ {
			b := line[i]
			if b == '=' {
				break
			}
			if !base64Bytes.Has(b) {
				return ""
			}
			encoded.WriteByte(b)
		}
	}
	return encoded.String()
}

var base64Bytes = NewByteSet(base62Alphabet + "+/")
