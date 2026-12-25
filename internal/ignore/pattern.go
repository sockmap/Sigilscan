package ignore

import (
	"strings"
)

type pattern struct {
	negated       bool
	directoryOnly bool
	anchored      bool
	segments      []string
}

func parsePattern(line string, fold bool) (pattern, bool) {
	line = trimTrailingSpaces(strings.TrimSuffix(line, "\r"))
	if line == "" || line[0] == '#' {
		return pattern{}, false
	}
	var p pattern
	if line[0] == '!' {
		p.negated = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		p.directoryOnly = true
		line = line[:len(line)-1]
	}
	if line == "" {
		return pattern{}, false
	}
	p.anchored = strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	if fold {
		line = strings.ToLower(line)
	}
	p.segments = strings.Split(line, "/")
	return p, true
}

func trimTrailingSpaces(line string) string {
	end := len(line)
	for end > 0 && line[end-1] == ' ' {
		backslashes := 0
		for i := end - 2; i >= 0 && line[i] == '\\'; i-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			break
		}
		end--
	}
	return line[:end]
}

func (p pattern) matches(relative string, isDirectory bool) bool {
	if p.directoryOnly && !isDirectory {
		return false
	}
	if !p.anchored {
		return matchSegment(p.segments[0], relative[strings.LastIndexByte(relative, '/')+1:])
	}
	return matchPath(p.segments, strings.Split(relative, "/"))
}

func matchPath(segments, names []string) bool {
	s, n := 0, 0
	resumeSegment, resumeName := -1, 0
	for n < len(names) {
		switch {
		case s < len(segments) && segments[s] == "**":
			if s == len(segments)-1 {
				return true
			}
			resumeSegment, resumeName = s, n
			s++
		case s < len(segments) && matchSegment(segments[s], names[n]):
			s++
			n++
		case resumeSegment >= 0:
			resumeName++
			s, n = resumeSegment+1, resumeName
		default:
			return false
		}
	}
	return s == len(segments)
}

func matchSegment(glob, name string) bool {
	g, n := 0, 0
	resumeGlob, resumeName := -1, 0
	for n < len(name) {
		if g < len(glob) && glob[g] == '*' {
			resumeGlob, resumeName = g, n
			g++
			continue
		}
		if width, ok := matchOne(glob[g:], name[n]); ok {
			g += width
			n++
			continue
		}
		if resumeGlob < 0 {
			return false
		}
		resumeName++
		g, n = resumeGlob+1, resumeName
	}
	for g < len(glob) && glob[g] == '*' {
		g++
	}
	return g == len(glob)
}

func matchOne(glob string, b byte) (int, bool) {
	if glob == "" {
		return 0, false
	}
	switch glob[0] {
	case '?':
		return 1, true
	case '\\':
		if len(glob) < 2 {
			return 0, false
		}
		return 2, glob[1] == b
	case '[':
		return matchClass(glob, b)
	default:
		return 1, glob[0] == b
	}
}

func matchClass(glob string, b byte) (int, bool) {
	i := 1
	negated := false
	if i < len(glob) && (glob[i] == '!' || glob[i] == '^') {
		negated = true
		i++
	}
	matched := false
	for first := true; ; first = false {
		if i >= len(glob) {
			return 0, false
		}
		if glob[i] == ']' && !first {
			return i + 1, matched != negated
		}
		if name, width, ok := namedClass(glob[i:]); ok {
			matched = matched || inNamedClass(name, b)
			i += width
			continue
		}
		low, width, ok := classByte(glob[i:])
		if !ok {
			return 0, false
		}
		i += width
		high := low
		if i+1 < len(glob) && glob[i] == '-' && glob[i+1] != ']' {
			high, width, ok = classByte(glob[i+1:])
			if !ok {
				return 0, false
			}
			i += 1 + width
		}
		matched = matched || low <= b && b <= high
	}
}

func classByte(glob string) (byte, int, bool) {
	if glob[0] != '\\' {
		return glob[0], 1, true
	}
	if len(glob) < 2 {
		return 0, 0, false
	}
	return glob[1], 2, true
}

func namedClass(glob string) (string, int, bool) {
	if !strings.HasPrefix(glob, "[:") {
		return "", 0, false
	}
	end := strings.Index(glob, ":]")
	if end < 2 {
		return "", 0, false
	}
	return glob[2:end], end + 2, true
}

func inNamedClass(name string, b byte) bool {
	lower, upper, digit := b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9'
	switch name {
	case "alpha":
		return lower || upper
	case "alnum":
		return lower || upper || digit
	case "digit":
		return digit
	case "lower":
		return lower
	case "upper":
		return upper
	case "space":
		return b == ' ' || b >= '\t' && b <= '\r'
	case "xdigit":
		return digit || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
	case "punct":
		return b > ' ' && b < 0x7f && !lower && !upper && !digit
	default:
		return false
	}
}
