package main

import (
	"net/url"
	"path"
	"strings"
)

// parseRedirect accepts only absolute https/http URLs without userinfo or fragment
// and without dot segments.
func parseRedirect(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errInvalidRedirect
	}
	if hasDotSegment(parsed.Path) {
		return nil, errInvalidRedirect
	}
	// A query string would be carried into the redirect and can smuggle another
	// destination past a prefix allowlist ("?next=//evil").
	if parsed.RawQuery != "" {
		return nil, errInvalidRedirect
	}

	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		host := strings.ToLower(parsed.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return nil, errInvalidRedirect
		}
	default:
		return nil, errInvalidRedirect
	}

	return parsed, nil
}

type redirectError string

func (e redirectError) Error() string { return string(e) }

const errInvalidRedirect = redirectError("invalid redirect_uri")

func hasDotSegment(rawPath string) bool {
	for _, segment := range strings.Split(rawPath, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}

	return false
}

// allowedRedirect checks the single global allowlist.
func allowedRedirect(raw string, prefixes []string) bool {
	parsed, err := parseRedirect(raw)
	if err != nil {
		return false
	}

	for _, prefix := range prefixes {
		if prefix != "" && redirectMatches(parsed, prefix) {
			return true
		}
	}

	return false
}

func redirectMatches(request *url.URL, prefix string) bool {
	allowed, err := url.Parse(prefix)
	if err != nil || allowed.Host == "" || strings.ToLower(allowed.Scheme) != strings.ToLower(request.Scheme) {
		return false
	}
	if normalizedHost(allowed) != normalizedHost(request) {
		return false
	}

	requestPath := request.Path
	if requestPath == "" {
		requestPath = "/"
	}
	requestPath = path.Clean(requestPath)

	allowedPath := path.Clean("/" + strings.TrimPrefix(allowed.Path, "/"))
	if allowedPath == "/" {
		return true
	}

	return requestPath == allowedPath || strings.HasPrefix(requestPath, allowedPath+"/")
}

func normalizedHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()

	if (strings.EqualFold(u.Scheme, "https") && port == "443") || (strings.EqualFold(u.Scheme, "http") && port == "80") {
		port = ""
	}
	if port == "" {
		return host
	}

	return host + ":" + port
}
