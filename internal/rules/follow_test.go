package rules

import (
	"regexp"
	"strings"
	"testing"
)

func TestAssignmentFollowsNeverHidesAMatch(t *testing.T) {
	pattern := regexp.MustCompile(`^(?i)[a-z0-9_.\-]{0,40}` + assignment + quotedOrBare)
	keys := []string{"", "s", "_primary-2.x"}
	joins := []string{"=", ":", ": ", " = ", " := ", " => ", "\" : ", "'] = ", "`: ", "\t=\n ", ": string = ", " ", ", ", "(", "\"", "]", ""}
	values := []string{"\"abcd1234\"", "'abcd 1234'", "abcd1234", "(abcd1234)"}
	matched := 0
	for _, key := range keys {
		for _, join := range joins {
			for _, value := range values {
				rest := key + join + value
				if pattern.MatchString(rest) {
					matched++
					if !assignmentFollows([]byte(rest)) {
						t.Errorf("%q matches the rule but was skipped", rest)
					}
				}
			}
		}
	}
	if matched < 60 {
		t.Fatalf("only %d samples matched, so this proves little", matched)
	}
	for _, rest := range []string{"", " is wrong", "s, and more", strings.Repeat("a", 100), "\"", "]"} {
		if assignmentFollows([]byte(rest)) {
			t.Errorf("%q is not an assignment", rest)
		}
	}
}
