package rules

import (
	"regexp"

	"github.com/sockmap/Sigilscan/internal/finding"
)

const (
	low      = finding.SeverityLow
	medium   = finding.SeverityMedium
	high     = finding.SeverityHigh
	critical = finding.SeverityCritical

	likely  = finding.ConfidenceMedium
	certain = finding.ConfidenceHigh
)

var (
	wordBytes  = NewByteSet(base62Alphabet + "_")
	urlBytes   = NewByteSet(base62Alphabet + "_-")
	base64Edge = NewByteSet(base62Alphabet + "+/=")
	alnumBytes = NewByteSet(base62Alphabet)
)

const assignment = `["'\x60]?\]?\s*(?::\s*[A-Za-z]+\s*)?(?::=|=>|=|:)\s*`
const quotedOrBare = `(?:["'\x60]([^"'\x60\r\n]{8,200})["'\x60]|([^\s"'\x60;,<>(){}\[\]\\]{8,200}))`

const (
	rotate       = "Revoke the credential at the provider, issue a new one, and load it from the environment or a secret manager."
	rewriteNotes = " Removing the line is not enough once it has been pushed: every clone still holds it."
)

func Builtin() []*Rule {
	return []*Rule{
		{
			ID: "github-token", Name: "GitHub token", Severity: critical, Confidence: certain,
			Description: "A classic personal, OAuth, app or refresh token for the GitHub API.",
			Remediation: "Revoke it under GitHub settings, Developer settings, then create a fine-grained token with a short expiry." + rewriteNotes,
			Keywords:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			Pattern:     regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`),
			Reach:       48, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 4,
			ChecksumNote: "The last six characters are a base62 CRC32 of the token body.",
			Check:        checkCRC32Base62(4),
		},
		{
			ID: "github-fine-grained-token", Name: "GitHub fine-grained token", Severity: critical, Confidence: certain,
			Description: "A fine-grained personal access token for the GitHub API.",
			Remediation: "Revoke it under GitHub settings, Developer settings, Fine-grained tokens." + rewriteNotes,
			Keywords:    []string{"github_pat_"},
			Pattern:     regexp.MustCompile(`github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`),
			Reach:       110, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 11,
		},
		{
			ID: "npm-token", Name: "npm access token", Severity: critical, Confidence: certain,
			Description: "A token that can read or publish packages on the npm registry.",
			Remediation: "Run npm token revoke, then review recent publishes of the packages it could reach." + rewriteNotes,
			Keywords:    []string{"npm_"},
			Pattern:     regexp.MustCompile(`npm_[A-Za-z0-9]{36}`),
			Reach:       48, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 4,
			ChecksumNote: "The last six characters are a base62 CRC32 of the token body.",
			Check:        checkCRC32Base62(4),
		},
		{
			ID: "gitlab-token", Name: "GitLab access token", Severity: critical, Confidence: certain,
			Description: "A personal, project or group access token for GitLab.",
			Remediation: "Revoke it under GitLab preferences, Access tokens." + rewriteNotes,
			Keywords:    []string{"glpat-"},
			Pattern:     regexp.MustCompile(`glpat-(?:[A-Za-z0-9_-]{27,300}\.[0-9a-z]{9}|[A-Za-z0-9_-]{20})`),
			Reach:       330, TokenBytes: urlBytes, MinEntropy: 3, VisiblePrefix: 6,
		},
		{
			ID: "aws-access-key-id", Name: "AWS access key ID", Severity: high, Confidence: certain,
			Description: "The identifier half of an AWS access key. It usually sits next to its secret.",
			Remediation: "Deactivate the key in IAM, check CloudTrail for its use, then delete it." + rewriteNotes,
			Keywords:    []string{"akia", "asia"},
			Pattern:     regexp.MustCompile(`(?:AKIA|ASIA)[A-Z2-7]{16}`),
			Reach:       24, TokenBytes: base64Edge, MinEntropy: 2.8, VisiblePrefix: 4,
		},
		{
			ID: "aws-secret-access-key", Name: "AWS secret access key", Severity: critical, Confidence: certain,
			Description: "The secret half of an AWS access key.",
			Remediation: "Deactivate the key in IAM, check CloudTrail for its use, then delete it." + rewriteNotes,
			Keywords:    []string{"aws_secret", "awssecret", "secret_access_key", "secretaccesskey", "secret-access-key"},
			Pattern:     regexp.MustCompile(`(?i)(?:aws_?secret|secret[_-]?access[_-]?key)[a-z0-9_]{0,24}["']?\s*(?:=>|:=|=|:)\s*["']?([A-Za-z0-9/+=]{40})`),
			Reach:       120, TokenBytes: base64Edge, MinEntropy: 4, SecretGroups: []int{1},
			Check: checkAWSSecret,
		},
		{
			ID: "slack-token", Name: "Slack token", Severity: high, Confidence: certain,
			Description: "A bot, user or app token for the Slack API.",
			Remediation: "Revoke it with auth.revoke or regenerate it in the Slack app settings." + rewriteNotes,
			Keywords:    []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"},
			Pattern:     regexp.MustCompile(`xox[baprs]-[0-9]{8,14}-[A-Za-z0-9-]{16,120}|xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,14}-[a-f0-9]{64}`),
			Reach:       180, TokenBytes: urlBytes, MinEntropy: 2.8, VisiblePrefix: 5,
		},
		{
			ID: "slack-webhook", Name: "Slack incoming webhook", Severity: medium, Confidence: certain,
			Description: "A URL that lets anybody holding it post into a Slack channel.",
			Remediation: "Remove the webhook in the Slack app settings and create a new one." + rewriteNotes,
			Keywords:    []string{"hooks.slack.com/"},
			Pattern:     regexp.MustCompile(`hooks\.slack\.com/services/(T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24})`),
			Reach:       110, TokenBytes: wordBytes, MinEntropy: 3, SecretGroups: []int{1},
		},
		{
			ID: "stripe-live-key", Name: "Stripe live key", Severity: critical, Confidence: certain,
			Description: "A live secret or restricted key that can move money or read customers.",
			Remediation: "Roll the key in the Stripe dashboard and review recent API requests." + rewriteNotes,
			Keywords:    []string{"sk_live_", "rk_live_"},
			Pattern:     regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{24,200}`),
			Reach:       220, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 8,
		},
		{
			ID: "stripe-test-key", Name: "Stripe test key", Severity: low, Confidence: certain,
			Description: "A test-mode key. It cannot move real money but still exposes test data.",
			Remediation: "Roll the key in the Stripe dashboard." + rewriteNotes,
			Keywords:    []string{"sk_test_", "rk_test_"},
			Pattern:     regexp.MustCompile(`[sr]k_test_[A-Za-z0-9]{24,200}`),
			Reach:       220, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 8,
		},
		{
			ID: "google-api-key", Name: "Google API key", Severity: high, Confidence: certain,
			Description: "A key for Google Cloud or Google Maps Platform APIs. Browser keys can be public when restricted.",
			Remediation: "Regenerate the key in the Google Cloud console and add API and referrer restrictions." + rewriteNotes,
			Keywords:    []string{"aiza"},
			Pattern:     regexp.MustCompile(`AIza[A-Za-z0-9_-]{35}`),
			Reach:       48, TokenBytes: urlBytes, MinEntropy: 3, VisiblePrefix: 4,
		},
		{
			ID: "openai-key", Name: "OpenAI API key", Severity: high, Confidence: certain,
			Description: "A key that can spend credit on the OpenAI API.",
			Remediation: "Delete the key in the OpenAI dashboard and check usage." + rewriteNotes,
			Keywords:    []string{"t3blbkfj"},
			Pattern:     regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,90}T3BlbkFJ[A-Za-z0-9_-]{20,90}`),
			Lead:        110, Reach: 110, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 3,
		},
		{
			ID: "anthropic-key", Name: "Anthropic API key", Severity: high, Confidence: certain,
			Description: "A key that can spend credit on the Anthropic API.",
			Remediation: "Delete the key in the Claude console and check usage." + rewriteNotes,
			Keywords:    []string{"sk-ant-"},
			Pattern:     regexp.MustCompile(`sk-ant-[a-z]{3,8}[0-9]{2}-[A-Za-z0-9_-]{80,120}`),
			Reach:       150, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 7,
		},
		{
			ID: "sendgrid-key", Name: "SendGrid API key", Severity: high, Confidence: certain,
			Description: "A key that can send mail as your domain.",
			Remediation: "Delete the key in SendGrid settings and create a scoped one." + rewriteNotes,
			Keywords:    []string{"sg."},
			Pattern:     regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`),
			Reach:       76, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 3,
		},
		{
			ID: "telegram-bot-token", Name: "Telegram bot token", Severity: high, Confidence: certain,
			Description: "A token that fully controls a Telegram bot.",
			Remediation: "Send /revoke to BotFather and use the new token." + rewriteNotes,
			Keywords:    []string{":aa"},
			Pattern:     regexp.MustCompile(`[0-9]{8,10}:AA[A-Za-z0-9_-]{33}`),
			Lead:        12, Reach: 44, TokenBytes: urlBytes, MinEntropy: 3.5,
		},
		{
			ID: "discord-bot-token", Name: "Discord bot token", Severity: high, Confidence: certain,
			Description: "A token that fully controls a Discord bot.",
			Remediation: "Reset the token on the Bot page of the Discord developer portal." + rewriteNotes,
			Keywords:    []string{"discord", "bot_token", "bot-token", "bottoken"},
			Pattern:     regexp.MustCompile(`[MNO][A-Za-z0-9]{22,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}`),
			Lead:        120, Reach: 200, TokenBytes: urlBytes, MinEntropy: 3.5,
			Check: checkDiscord,
		},
		{
			ID: "pypi-token", Name: "PyPI upload token", Severity: critical, Confidence: certain,
			Description: "A token that can upload packages to PyPI.",
			Remediation: "Remove the token in PyPI account settings and review recent releases." + rewriteNotes,
			Keywords:    []string{"pypi-ageichlwas5vcmc"},
			Pattern:     regexp.MustCompile(`pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,240}`),
			Reach:       280, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 5,
		},
		{
			ID: "digitalocean-token", Name: "DigitalOcean token", Severity: critical, Confidence: certain,
			Description: "A personal, OAuth or refresh token for the DigitalOcean API.",
			Remediation: "Delete the token on the API page of the DigitalOcean control panel." + rewriteNotes,
			Keywords:    []string{"dop_v1_", "doo_v1_", "dor_v1_"},
			Pattern:     regexp.MustCompile(`do[opr]_v1_[a-f0-9]{64}`),
			Reach:       80, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 7,
		},
		{
			ID: "grafana-service-token", Name: "Grafana service account token", Severity: high, Confidence: certain,
			Description: "A service account token for a Grafana instance.",
			Remediation: "Delete the token under Administration, Service accounts." + rewriteNotes,
			Keywords:    []string{"glsa_"},
			Pattern:     regexp.MustCompile(`glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}`),
			Reach:       56, TokenBytes: wordBytes, MinEntropy: 3, VisiblePrefix: 5,
			ChecksumNote: "The last eight characters are a little-endian CRC32 of everything before them.",
			Check:        checkGrafana,
		},
		{
			ID: "huggingface-token", Name: "Hugging Face token", Severity: high, Confidence: certain,
			Description: "A user access token for Hugging Face.",
			Remediation: "Invalidate the token in Hugging Face settings, Access tokens." + rewriteNotes,
			Keywords:    []string{"hf_"},
			Pattern:     regexp.MustCompile(`hf_[A-Za-z]{34}`),
			Reach:       44, TokenBytes: wordBytes, MinEntropy: 3.2, VisiblePrefix: 3,
		},
		{
			ID: "shopify-token", Name: "Shopify access token", Severity: high, Confidence: certain,
			Description: "An admin, custom app or partner token for a Shopify store.",
			Remediation: "Uninstall or rotate the app credentials in the Shopify admin." + rewriteNotes,
			Keywords:    []string{"shpat_", "shpca_", "shppa_", "shpss_"},
			Pattern:     regexp.MustCompile(`shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}`),
			Reach:       44, TokenBytes: wordBytes, MinEntropy: 2.8, VisiblePrefix: 6,
		},
		{
			ID: "vault-token", Name: "HashiCorp Vault token", Severity: critical, Confidence: certain,
			Description: "A service or batch token for HashiCorp Vault.",
			Remediation: "Run vault token revoke and check the audit log." + rewriteNotes,
			Keywords:    []string{"hvs.", "hvb."},
			Pattern:     regexp.MustCompile(`hv[sb]\.[A-Za-z0-9_-]{90,300}`),
			Reach:       320, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 4,
		},
		{
			ID: "azure-storage-key", Name: "Azure storage account key", Severity: critical, Confidence: certain,
			Description: "A key with full access to an Azure storage account.",
			Remediation: "Rotate both account keys in the Azure portal, or move to managed identities." + rewriteNotes,
			Keywords:    []string{"accountkey"},
			Pattern:     regexp.MustCompile(`(?i)accountkey["']?\s*[=:]\s*["']?([A-Za-z0-9+/]{86}==)`),
			Reach:       130, TokenBytes: base64Edge, MinEntropy: 4, SecretGroups: []int{1},
			Check: checkAzureKey,
		},
		{
			ID: "age-secret-key", Name: "age secret key", Severity: critical, Confidence: certain,
			Description: "The private half of an age encryption key pair.",
			Remediation: "Generate a new key, re-encrypt every file for it, and treat old ciphertext as readable.",
			Keywords:    []string{"age-secret-key-1"},
			Pattern:     regexp.MustCompile(`AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}`),
			Reach:       84, TokenBytes: urlBytes, MinEntropy: 3, VisiblePrefix: 16,
			ChecksumNote: "The key is bech32 text with a six character checksum.",
			Check:        checkAge,
		},
		{
			ID: "bitcoin-private-key", Name: "Bitcoin private key", Severity: critical, Confidence: certain,
			Description: "A wallet import format private key. Whoever reads it can spend the coins.",
			Remediation: "Move the funds to a new address now. The key cannot be revoked.",
			Keywords:    []string{"wif", "privkey", "priv_key", "private_key", "privatekey", "private key", "bitcoin", "wallet"},
			Pattern:     regexp.MustCompile(`5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51}`),
			Lead:        100, Reach: 160, TokenBytes: alnumBytes, MinEntropy: 3.5,
			ChecksumNote: "The key is base58check text with a four byte double SHA-256 checksum.",
			Check:        checkWalletKey,
		},
		{
			ID: "private-key", Name: "Private key", Severity: critical, Confidence: certain,
			Description: "A PEM encoded private key for TLS, SSH, signing or PGP.",
			Remediation: "Generate a new key pair, replace the public half everywhere, and revoke any certificate that used it." + rewriteNotes,
			Keywords:    []string{"-----begin"},
			Pattern:     regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----`),
			Reach:       64, VisiblePrefix: 11,
			Extend: extendPrivateKey,
			Check:  checkPrivateKey,
		},
		{
			ID: "jwt", Name: "JSON web token", Severity: medium, Confidence: likely,
			Description: "A signed token. It may have expired already, which Sigilscan does not evaluate.",
			Remediation: "End the session it belongs to, or rotate the signing key when it does not expire." + rewriteNotes,
			Keywords:    []string{"eyj"},
			Pattern:     regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,600}\.eyJ[A-Za-z0-9_-]{10,900}\.[A-Za-z0-9_-]{20,700}`),
			Reach:       2300, TokenBytes: urlBytes, MinEntropy: 3.5, VisiblePrefix: 3,
			Check: checkJWT,
		},
		{
			ID: "connection-url", Name: "Password in a connection URL", Severity: high, Confidence: likely,
			Description: "A URL that carries a user name and password, such as a database address.",
			Remediation: "Change the password on the server and build the URL from the environment at start-up." + rewriteNotes,
			Keywords:    []string{"://"},
			Pattern:     regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]{1,20})://([^\s:/@"'<>\x60]{0,64}):([^\s/@"'<>\x60]{3,128})@[A-Za-z0-9.\-\[]+`),
			Lead:        24, Reach: 330, CanFollow: credentialsFollow, SecretGroups: []int{3}, Guessable: true,
			Check: checkConnectionURL,
		},
		{
			ID: "generic-password", Name: "Hard-coded password", Severity: high, Confidence: likely,
			Description: "A literal value assigned to a name that reads like a password.",
			Remediation: "Change the password and load it from the environment or a secret manager." + rewriteNotes,
			Keywords:    []string{"password", "passwd", "passphrase", "pwd"},
			Pattern:     regexp.MustCompile(`(?i)([a-z0-9_.\-]{0,64}(?:password|passwd|passphrase|pwd)[a-z0-9_.\-]{0,40})` + assignment + quotedOrBare),
			Lead:        64, Reach: 320, CanFollow: assignmentFollows, MinEntropy: 2.5, SecretGroups: []int{2, 3}, Guessable: true,
			Check: checkPassword,
		},
		{
			ID: "generic-secret", Name: "Hard-coded secret", Severity: high, Confidence: likely,
			Description: "A random-looking value assigned to a name such as token, secret or api_key.",
			Remediation: rotate + rewriteNotes,
			Keywords:    []string{"secret", "token", "api_key", "apikey", "api-key", "access_key", "accesskey", "auth_key", "authkey", "signing_key", "encryption_key", "credential"},
			Pattern:     regexp.MustCompile(`(?i)([a-z0-9_.\-]{0,64}(?:secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|signing[_-]?key|encryption[_-]?key|credential)[a-z0-9_.\-]{0,40})` + assignment + `(?:["'\x60]([^"'\x60\r\n]{16,200})["'\x60]|([^\s"'\x60;,<>(){}\[\]\\]{16,200}))`),
			Lead:        64, Reach: 320, CanFollow: assignmentFollows, MinEntropy: 3.5, SecretGroups: []int{2, 3}, Guessable: true,
			Check: checkGenericSecret,
		},
	}
}
