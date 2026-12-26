package manage

import (
	"net"
	"net/url"
	"strings"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
)

type (
	// ValidateURIHandler validates that redirectURI is contained in baseURI
	ValidateURIHandler      func(baseURI, redirectURI string) error
	ExtractExtensionHandler func(*oauth2.TokenGenerateRequest, oauth2.ExtendableTokenInfo)
)

// DefaultValidateURI validates that redirectURI is allowed by the registered baseURI (the client Domain).
//
// redirectURI is accepted only when all of the following hold:
//   - baseURI and redirectURI both parse and both have a non-empty scheme and host;
//   - redirectURI carries no userinfo ("user@host");
//   - neither URI carries a fragment (RFC 6749 Section 3.1.2: the redirection
//     endpoint URI must not include a fragment component);
//   - the schemes are equal (case-insensitive);
//   - the effective ports are equal (an omitted port means the scheme default, 80 for http and 443 for https);
//   - the hosts are equal (case-insensitive, ignoring a trailing dot), or the redirect host is a
//     subdomain of the base host on a DNS label boundary (e.g. "app.example.com" for "example.com").
//     Subdomains are never allowed when the base host is an IP address.
//
// Unlike earlier v4 releases, a plain string suffix match is not used, so lookalike hosts such as
// "evilexample.com" or "example.com.evil.com" are rejected for a base of "https://example.com".
func DefaultValidateURI(baseURI string, redirectURI string) error {
	base, err := url.Parse(baseURI)
	if err != nil {
		return err
	}

	redirect, err := url.Parse(redirectURI)
	if err != nil {
		return err
	}

	if base.Scheme == "" || redirect.Scheme == "" ||
		base.Host == "" || redirect.Host == "" ||
		base.Hostname() == "" || redirect.Hostname() == "" {
		return errors.ErrInvalidRedirectURI
	}
	if redirect.User != nil {
		return errors.ErrInvalidRedirectURI
	}
	// A literal "#" starts a fragment; an encoded "%23" in the path is fine.
	// url.Parse drops an empty trailing fragment, so check the raw strings.
	if strings.Contains(baseURI, "#") || strings.Contains(redirectURI, "#") {
		return errors.ErrInvalidRedirectURI
	}
	if !strings.EqualFold(redirect.Scheme, base.Scheme) {
		return errors.ErrInvalidRedirectURI
	}
	if effectivePort(redirect) != effectivePort(base) {
		return errors.ErrInvalidRedirectURI
	}

	baseHost := normalizeHost(base.Hostname())
	redirectHost := normalizeHost(redirect.Hostname())
	if baseHost == "" || redirectHost == "" {
		return errors.ErrInvalidRedirectURI
	}
	if redirectHost == baseHost {
		return nil
	}
	if net.ParseIP(baseHost) == nil && strings.HasSuffix(redirectHost, "."+baseHost) {
		return nil
	}
	return errors.ErrInvalidRedirectURI
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// effectivePort returns the explicit port, or the default port of http/https when omitted.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}
