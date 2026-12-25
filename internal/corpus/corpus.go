package corpus

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

type Planted struct {
	Kind string
	Line int
}

type File struct {
	Path    string
	Content []byte
	Planted []Planted
}

type sample struct {
	kind  string
	key   string
	value string
}

type container struct {
	extension string
	render    func(key, value string) string
}

var containers = []container{
	{".env", func(key, value string) string { return strings.ToUpper(key) + "=" + value }},
	{".yaml", func(key, value string) string { return "  " + key + ": \"" + value + "\"" }},
	{".json", func(key, value string) string { return "  \"" + key + "\": \"" + value + "\"," }},
	{".ts", func(key, value string) string { return "const " + camel(key) + ": string = \"" + value + "\";" }},
	{".py", func(key, value string) string { return key + " = '" + value + "'" }},
	{".properties", func(key, value string) string { return strings.ReplaceAll(key, "_", ".") + "=" + value }},
	{".go", func(key, value string) string { return "\t" + camel(key) + " := \"" + value + "\"" }},
	{".sh", func(key, value string) string { return "export " + strings.ToUpper(key) + "='" + value + "'" }},
	{".min.js", func(key, value string) string {
		return strings.Repeat("function a(b){return b+1}", 40) + "var c={" + key + ":\"" + value + "\"};" + strings.Repeat("a(2);", 90)
	}},
}

func camel(key string) string {
	parts := strings.Split(key, "_")
	for i := 1; i < len(parts); i++ {
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	return strings.Join(parts, "")
}

func (b *Builder) detectableSamples() []sample {
	return []sample{
		{"github-token", "github_token", b.GitHubToken()},
		{"github-fine-grained-token", "gh_auth", "github" + "_pat_" + b.Text(alnum, 22) + "_" + b.Text(alnum, 59)},
		{"npm-token", "registry_auth", b.NPMToken()},
		{"gitlab-token", "gitlab_token", "gl" + "pat-" + b.Text(alnum, 20)},
		{"aws-access-key-id", "aws_access_key_id", b.AWSKeyID()},
		{"aws-secret-access-key", "aws_secret_access_key", b.AWSSecret()},
		{"slack-token", "slack_bot_token", b.SlackToken()},
		{"slack-webhook", "slack_url", "https://hooks.slack" + ".com/services/" + b.SlackWebhook()},
		{"stripe-live-key", "stripe_key", b.StripeKey("live")},
		{"stripe-test-key", "stripe_test", b.StripeKey("test")},
		{"google-api-key", "maps_key", "AI" + "za" + b.Text(alnum, 35)},
		{"openai-key", "openai", "sk" + "-proj-" + b.Text(alnum, 40) + "T3Blb" + "kFJ" + b.Text(alnum, 40)},
		{"anthropic-key", "anthropic", "sk" + "-ant-api03-" + b.Text(alnum, 93) + "AA"},
		{"sendgrid-key", "mail_key", "S" + "G." + b.Text(alnum, 22) + "." + b.Text(alnum, 43)},
		{"telegram-bot-token", "telegram", b.Text("123456789", 10) + ":A" + "A" + b.Text(alnum, 33)},
		{"discord-bot-token", "discord_bot", b.DiscordToken()},
		{"pypi-token", "upload_auth", "pypi" + "-AgEIcHlwaS5vcmc" + b.Text(alnum, 120)},
		{"digitalocean-token", "do_pat", "dop" + "_v1_" + b.Text(hexDigits, 64)},
		{"grafana-service-token", "grafana", b.GrafanaToken()},
		{"huggingface-token", "hub_auth", "h" + "f_" + b.Text(uppercase+lowercase, 34)},
		{"shopify-token", "shop_admin", "shp" + "at_" + b.Text(hexDigits, 32)},
		{"vault-token", "vault_auth", "hv" + "s." + b.Text(alnum, 95)},
		{"azure-storage-key", "blob_store", "DefaultEndpointsProtocol=https;AccountName=files;Account" + "Key=" + base64.StdEncoding.EncodeToString(b.Bytes(64))},
		{"age-secret-key", "sops_identity", b.AgeKey()},
		{"bitcoin-private-key", "wallet_wif", b.WalletKey()},
		{"jwt", "session", b.JWT()},
		{"connection-url", "database_url", b.Pick("postgres", "mysql", "amqp", "mongodb+srv") + "://service:" + b.Text(alnum, 14) + "@db.internal:5432/app"},
		{"generic-password", "database_password", b.Password()},
		{"generic-secret", "webhook_secret", b.Text(alnum, 40)},
	}
}

func (b *Builder) negativeLines() []string {
	badBody := b.Text(alnum, 36)
	digest := b.Hex(32)
	return []string{
		`commit = "` + b.Hex(20) + `"`,
		`sha256 = "` + digest + `"`,
		`token_hash: "` + digest + `"`,
		`"integrity": "sha512-` + base64.StdEncoding.EncodeToString(b.Bytes(64)) + `",`,
		`request_id: "` + b.Hex(4) + "-" + b.Hex(2) + "-" + b.Hex(2) + "-" + b.Hex(2) + "-" + b.Hex(6) + `"`,
		`src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(b.Bytes(120)) + `"`,
		`GITHUB_TOKEN="gh` + `p_` + badBody + `"`,
		`token = "gh` + `p_` + strings.Repeat("x", 36) + `"`,
		`password = "${DB_PASSWORD}"`,
		`password: "changeme-please1"`,
		`password = os.environ["DB_PASSWORD"]`,
		`const token = process.env.API_TOKEN_2024_PRIMARY;`,
		`api_key: "<your-api-key-goes-here-1>"`,
		`password_hint: "Use at least 12 characters"`,
		`label: "Enter your password: 8 to 64 characters"`,
		`passwordField.value = getPassword(user1)`,
		`token_url = "https://auth.internal/oauth2/token/v2"`,
		`secret_name = "projects/42/secrets/db-main-v7"`,
		`url = "https://docs.internal:8443/guide@v2"`,
		`url = "postgres://user:${PASSWORD}@localhost/app"`,
		`dev_url = "postgres://postgres:postgres@localhost:5432/dev"`,
		`AWS_ACCESS_KEY_ID=AK` + `IAIOSFODNN7EXAMPLE`,
		`max_tokens: 4096, tokenizer: "cl100k_base_v2_extended"`,
		`-----BEGIN PUBLIC KEY-----`,
		`Paste the block that starts with -----BEGIN PRIVATE KEY----- here.`,
		`public_key = "ssh-ed25519 ` + base64.StdEncoding.EncodeToString(b.Bytes(51)) + `"`,
		`color_tokens = ["neutral-100", "neutral-200", "accent-500"]`,
		`csrfToken: string | undefined`,
		`const passwordStrength = "very-strong-2";`,
		`next_page_token: "` + b.Text(alnum, 40) + `"`,
		`credential_id = "` + b.Text(alnum, 24) + `"`,
		`author = "S` + `G.team <team@service.internal>"`,
	}
}

func (b *Builder) hardFiles(index int) []File {
	password := b.Password()
	token := b.GitHubToken()
	secret := b.Text(alnum, 32)
	return []File{
		b.withPlanted(fmt.Sprintf("hard/k8s-%03d.yaml", index), "xml-or-encoded", "kind: Secret\ndata:\n  db: ", base64.StdEncoding.EncodeToString([]byte(password)), "\n"),
		b.withPlanted(fmt.Sprintf("hard/settings-%03d.xml", index), "xml-or-encoded", "<server>\n  <password>", password, "</password>\n</server>\n"),
		b.withPlanted(fmt.Sprintf("hard/split-%03d.py", index), "split-literal", "head = 1\nauth = '"+token[:14]+"' + '", token[14:], "'\n"),
		b.withPlanted(fmt.Sprintf("hard/prose-%03d.md", index), "prose", "# Access\n\nLog in as admin, the password is ", password, " until Friday.\n"),
		b.withPlanted(fmt.Sprintf("hard/short-%03d.ini", index), "short-password", "[db]\npassword = ", b.Text(alnum, 6), "\n"),
		b.withPlanted(fmt.Sprintf("hard/odd-name-%03d.rb", index), "unusual-name", "CONFIG = {\n  salt_value: '", secret, "'\n}\n"),
	}
}

func (b *Builder) withPlanted(path, kind, before, value, after string) File {
	return File{
		Path:    path,
		Content: []byte(before + value + after),
		Planted: []Planted{{Kind: kind, Line: strings.Count(before, "\n") + 1}},
	}
}

func (b *Builder) filler() string {
	return b.Pick(
		"region = eu-central", "retries = 5", "log level is info", "// see the runbook for details",
		"export const pageSize = 25;", "timeout: 30s", "enabled: true", "name: ingest-worker",
	)
}

func Generate(seed uint64, rounds int) []File {
	b := NewBuilder(seed)
	var files []File
	for round := range rounds {
		for _, sample := range b.detectableSamples() {
			box := containers[b.random.IntN(len(containers))]
			lines := []string{b.filler(), b.filler(), box.render(sample.key, sample.value), b.filler()}
			content := []byte(strings.Join(lines, "\n") + "\n")
			if round%5 == 4 && box.extension == ".env" {
				content = encodeUTF16(string(content))
			}
			files = append(files, File{
				Path:    fmt.Sprintf("src/%s-%03d%s", sample.kind, round, box.extension),
				Content: content,
				Planted: []Planted{{Kind: sample.kind, Line: 3}},
			})
		}
		label := b.Pick("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")
		files = append(files,
			b.withPlanted(fmt.Sprintf("keys/server-%03d.pem", round), "private-key", "", b.PEM(label), "\n"),
			b.withPlanted(fmt.Sprintf("keys/account-%03d.json", round), "private-key", "{\n  \"private_key\": \"", strings.ReplaceAll(b.PEM(label), "\n", `\n`), "\"\n}\n"),
		)
		for index, line := range b.negativeLines() {
			extension := b.Pick(".yaml", ".ts", ".py", ".toml", ".md", ".env")
			files = append(files, File{
				Path:    fmt.Sprintf("clean/case-%02d-%03d%s", index, round, extension),
				Content: []byte(b.filler() + "\n" + line + "\n" + b.filler() + "\n"),
			})
		}
		files = append(files, b.hardFiles(round)...)
	}
	return files
}

func encodeUTF16(text string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}
