package rules

import "strings"

// shellQuote wraps s in POSIX single quotes, escaping any embedded single quote
// as '\” so spaces, $, backticks, $(), backslashes, and newlines are never interpreted.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellArg returns s unquoted when it consists solely of safe identifier characters,
// otherwise returning shellQuote(s).
func shellArg(s string) string {
	if s == "" {
		return "''"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isSafe := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !isSafe {
			return shellQuote(s)
		}
	}
	return s
}
