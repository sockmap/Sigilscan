package corpus

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"strings"

	"github.com/sockmap/Sigilscan/internal/rules"
)

const (
	digits    = "0123456789"
	uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowercase = "abcdefghijklmnopqrstuvwxyz"
	alnum     = digits + uppercase + lowercase
	urlSafe   = alnum + "-_"
	hexDigits = "0123456789abcdef"
)

type Builder struct {
	random *rand.Rand
}

func NewBuilder(seed uint64) *Builder {
	return &Builder{random: rand.New(rand.NewPCG(seed, 0x5161))}
}

func (b *Builder) Text(alphabet string, length int) string {
	out := make([]byte, length)
	for i := range out {
		out[i] = alphabet[b.random.IntN(len(alphabet))]
	}
	return string(out)
}

func (b *Builder) Bytes(length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(b.random.IntN(256))
	}
	return out
}

func (b *Builder) Pick(options ...string) string {
	return options[b.random.IntN(len(options))]
}

func (b *Builder) GitHubToken() string {
	body := b.Text(alnum, 30)
	return "gh" + b.Pick("p", "o", "u", "s", "r") + "_" + body + rules.CRC32Base62(body)
}

func (b *Builder) NPMToken() string {
	body := b.Text(alnum, 30)
	return "npm" + "_" + body + rules.CRC32Base62(body)
}

func (b *Builder) GrafanaToken() string {
	body := "gl" + "sa_" + b.Text(alnum, 32)
	return body + "_" + rules.CRC32LittleEndianHex(body)
}

func (b *Builder) AgeKey() string {
	values := make([]byte, 52)
	for i := range values {
		values[i] = byte(b.random.IntN(32))
	}
	return strings.ToUpper(rules.Bech32Encode("age-secret-key-", values))
}

func (b *Builder) WalletKey() string {
	payload := append([]byte{0x80}, b.Bytes(32)...)
	return rules.Base58CheckEncode(append(payload, 1))
}

func (b *Builder) AWSKeyID() string {
	return b.Pick("AK", "AS") + "IA" + b.Text(uppercase+"234567", 16)
}

func (b *Builder) AWSSecret() string {
	return base64.StdEncoding.EncodeToString(b.Bytes(30))
}

func (b *Builder) SlackToken() string {
	return "xo" + "xb-" + b.Text("123456789", 12) + "-" + b.Text("123456789", 12) + "-" + b.Text(alnum, 24)
}

func (b *Builder) SlackWebhook() string {
	return "T" + b.Text(uppercase+digits, 10) + "/B" + b.Text(uppercase+digits, 10) + "/" + b.Text(alnum, 24)
}

func (b *Builder) StripeKey(mode string) string {
	return b.Pick("sk", "rk") + "_" + mode + "_" + b.Text(alnum, 24+b.random.IntN(75))
}

func (b *Builder) DiscordToken() string {
	id := b.Pick("1", "2", "3", "4", "5", "6", "7", "8", "9") + b.Text(digits, 17)
	return base64.RawStdEncoding.EncodeToString([]byte(id)) + "." + b.Text(urlSafe, 6) + "." + b.Text(alnum, 38)
}

func (b *Builder) JWT() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + b.Text(digits, 10) + `","iat":17` + b.Text(digits, 8) + `}`))
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(b.Bytes(32))
}

func (b *Builder) PEM(label string) string {
	der := append([]byte{0x30, 0x82, 0x02, 0x58}, b.Bytes(600)...)
	encoded := base64.StdEncoding.EncodeToString(der)
	var out strings.Builder
	out.WriteString("-----BEGIN " + label + "-----\n")
	for len(encoded) > 64 {
		out.WriteString(encoded[:64] + "\n")
		encoded = encoded[64:]
	}
	out.WriteString(encoded + "\n-----END " + label + "-----")
	return out.String()
}

func (b *Builder) Password() string {
	return b.Pick("Harbor", "Falcon", "quiet", "Velvet", "copper") + b.Pick("!", "#", "%", "^", "*") + b.Text(alnum, 6) + b.Text(digits, 2)
}

func (b *Builder) Hex(length int) string {
	return hex.EncodeToString(b.Bytes(length))
}
