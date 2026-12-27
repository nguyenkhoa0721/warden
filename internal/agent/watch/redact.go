package watch

import "regexp"

var secretPatterns = []struct {
	re   *regexp.Regexp
	with string
}{
	// name=value and name: value, including environment assignments.
	{regexp.MustCompile(`(?i)([\w-]*(?:passw(?:or)?d|passwd|pwd\b|secret|token|api[_-]?key|access[_-]?key|credential|authorization)[\w-]*["']?\s*[=:]\s*)(?:(?:bearer|basic)\s+)?("[^"]*"|'[^']*'|[^\s"']+)`), "${1}***"},
	// --password value
	{regexp.MustCompile(`(?i)(--?[\w-]*(?:password|passwd|secret|token|api-?key)\s+)([^\s-]\S*)`), "${1}***"},
	{regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}`), "${1}***"},
	// scheme://user:password@host
	{regexp.MustCompile(`([a-zA-Z][\w+.-]*://[^/\s:@]*:)[^/\s@]+@`), "${1}***@"},
	// mysql -pSECRET
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mariadb|sshpass)\b.*?\s-p\s*)([^\s-]\S*)`), "${1}***"},
}

// Redact hides what looks like a secret in a command line. It is best effort:
// it lowers the chance of a secret leaving the host, it cannot rule it out.
func Redact(s string) string {
	for _, p := range secretPatterns {
		s = p.re.ReplaceAllString(s, p.with)
	}
	return s
}
