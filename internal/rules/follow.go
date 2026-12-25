package rules

import "bytes"

var keyBytes = NewByteSet(base62Alphabet + "_.-")

func credentialsFollow(rest []byte) bool {
	return bytes.IndexByte(rest, '@') > 0
}

func assignmentFollows(rest []byte) bool {
	i := 0
	for i < len(rest) && keyBytes.Has(rest[i]) {
		i++
	}
	if i < len(rest) && (rest[i] == '"' || rest[i] == '\'' || rest[i] == '`') {
		i++
	}
	if i < len(rest) && rest[i] == ']' {
		i++
	}
	for i < len(rest) && (rest[i] == ' ' || rest[i] >= '\t' && rest[i] <= '\r') {
		i++
	}
	return i < len(rest) && (rest[i] == ':' || rest[i] == '=')
}
