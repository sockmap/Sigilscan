package rules

import "strings"

var tokenPlaceholders = []string{"example", "xxxx", "****", "....", "your_", "your-", "placeholder", "redacted"}

var valuePlaceholders = []string{
	"example", "xxxx", "****", "....", "your", "placeholder", "redacted", "changeme", "change_me", "change-me",
	"dummy", "insert", "replace", "todo", "sample", "fixme", "notreal", "not-real",
	"${", "{{", "$(", "%(", "#{", "<%", "process.env", "os.environ", "getenv", "env.", "secrets.", "vault:", "keyvault",
}

const sequenceLimit = 8

func LooksLikeTokenPlaceholder(token string) bool {
	return containsAny(strings.ToLower(token), tokenPlaceholders) || longestRun(token) >= sequenceLimit
}

func LooksLikeValuePlaceholder(value string) bool {
	if value == "" || value[0] == '$' || value[0] == '<' || value[0] == '%' && strings.HasSuffix(value, "%") {
		return true
	}
	return containsAny(strings.ToLower(value), valuePlaceholders) || longestRun(value) >= sequenceLimit
}

func containsAny(text string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func longestRun(text string) int {
	longest, same, rising := 1, 1, 1
	for i := 1; i < len(text); i++ {
		switch int(text[i]) - int(text[i-1]) {
		case 0:
			same, rising = same+1, 1
		case 1:
			same, rising = 1, rising+1
		default:
			same, rising = 1, 1
		}
		longest = max(longest, same, rising)
	}
	return longest
}

type classCount struct {
	lower, upper, digit, symbol, space int
}

func countClasses(text string) classCount {
	var count classCount
	for i := 0; i < len(text); i++ {
		switch b := text[i]; {
		case b >= 'a' && b <= 'z':
			count.lower++
		case b >= 'A' && b <= 'Z':
			count.upper++
		case b >= '0' && b <= '9':
			count.digit++
		case b == ' ' || b == '\t':
			count.space++
		case b != '_' && b != '-' && b != '.':
			count.symbol++
		}
	}
	return count
}

func (c classCount) variety() int {
	kinds := 0
	for _, count := range []int{c.lower, c.upper, c.digit, c.symbol} {
		if count > 0 {
			kinds++
		}
	}
	return kinds
}
