package store

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Environments are the environments a service record can belong to.
var Environments = []string{"production", "staging", "development"}

// DefaultEnvironment is used when a caller does not name one.
const DefaultEnvironment = "production"

const maxDisplayNameLength = 128

var keyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ValidationError describes a rejected field. Callers turn it into a 400.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string { return e.Field + ": " + e.Message }

func invalid(field, format string, args ...any) *ValidationError {
	return &ValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// ValidateKey checks a service key: a lowercase slug, at most 64 characters.
func ValidateKey(key string) error {
	if !keyPattern.MatchString(key) {
		return invalid("key", "must be 1-64 characters of a-z, 0-9 and -, starting with a letter or digit")
	}
	return nil
}

// ValidateEnvironment checks an environment name, filling in the default when
// the caller left it empty. It returns the environment to use.
func ValidateEnvironment(env string) (string, error) {
	env = strings.TrimSpace(env)
	if env == "" {
		return DefaultEnvironment, nil
	}
	for _, allowed := range Environments {
		if env == allowed {
			return env, nil
		}
	}
	return "", invalid("environment", "must be one of %s", strings.Join(Environments, ", "))
}

// ValidateDisplayName checks the human-readable label shown in the panel.
func ValidateDisplayName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", invalid("displayName", "must not be empty")
	}
	if len([]rune(name)) > maxDisplayNameLength {
		return "", invalid("displayName", "must be at most %d characters", maxDisplayNameLength)
	}
	return name, nil
}

// NormalizeBaseURL validates the endpoint an admin entered and returns the
// canonical form stored and served: an absolute http(s) URL with a host and a
// path that ends in a slash, so clients can join relative paths onto it.
//
// This is the one place that decides what an acceptable endpoint is; the admin
// API must not be able to store anything this function would reject.
func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", invalid("baseUrl", "must not be empty")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", invalid("baseUrl", "is not a valid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", invalid("baseUrl", "must be an absolute http:// or https:// URL")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", invalid("baseUrl", "must include a host")
	}
	if u.User != nil {
		return "", invalid("baseUrl", "must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", invalid("baseUrl", "must not contain a query string")
	}
	if u.Fragment != "" {
		return "", invalid("baseUrl", "must not contain a fragment")
	}

	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}
