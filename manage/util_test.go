package manage_test

import (
	"testing"

	"github.com/go-oauth2/oauth2/v4/manage"

	. "github.com/smartystreets/goconvey/convey"
)

func TestUtil(t *testing.T) {
	Convey("Util Test", t, func() {
		Convey("ValidateURI Test", func() {
			err := manage.DefaultValidateURI("http://www.example.com", "http://www.example.com/cb?code=xxx")
			So(err, ShouldBeNil)
		})
	})
}

func TestDefaultValidateURISecurity(t *testing.T) {
	cases := []struct {
		name     string
		base     string
		redirect string
		wantOK   bool
	}{
		// valid
		{"exact host with path", "https://example.com", "https://example.com/cb", true},
		{"existing expectation", "http://www.example.com", "http://www.example.com/cb?code=xxx", true},
		{"localhost domain", "http://localhost", "http://localhost/oauth2", true},
		{"subdomain", "https://example.com", "https://app.example.com/cb", true},
		{"nested subdomain", "https://example.com", "https://a.b.example.com/cb", true},
		{"case-insensitive scheme and host", "https://Example.COM", "HTTPS://app.example.com/cb", true},
		{"trailing dot on redirect host", "https://example.com", "https://example.com./cb", true},
		{"explicit default https port", "https://example.com", "https://example.com:443/cb", true},
		{"explicit default http port on base", "http://localhost:80", "http://localhost/oauth2", true},
		{"same explicit port", "http://localhost:8080", "http://localhost:8080/cb", true},
		{"same custom scheme", "myapp://callback", "myapp://callback/done", true},
		{"ip exact match", "http://127.0.0.1", "http://127.0.0.1:80/cb", true},
		{"ipv6 exact match", "http://[::1]:8080", "http://[::1]:8080/cb", true},

		// lookalike domains
		{"lookalike evilexample", "https://example.com", "https://evilexample.com/cb", false},
		{"lookalike fake-example", "https://example.com", "https://fake-example.com/cb", false},
		{"lookalike notexample", "https://example.com", "https://notexample.com/steal", false},
		{"suffix-prefix trick", "https://example.com", "https://example.com.evil.com/cb", false},
		{"suffix-prefix subdomain trick", "https://example.com", "https://app.example.com.evil.com/cb", false},
		{"parent domain of base", "https://app.example.com", "https://example.com/cb", false},

		// scheme
		{"scheme downgrade", "https://example.com", "http://example.com/cb", false},
		{"scheme upgrade", "http://example.com", "https://example.com/cb", false},
		{"custom scheme mismatch", "myapp://callback", "https://callback/done", false},
		{"redirect without scheme", "https://example.com", "//example.com/cb", false},
		{"javascript scheme", "https://example.com", "javascript://example.com/%0aalert(1)", false},

		// port
		{"port mismatch", "https://example.com:8443", "https://example.com:9443/cb", false},
		{"port added", "https://example.com", "https://example.com:8443/cb", false},
		{"port dropped", "https://example.com:8443", "https://example.com/cb", false},
		{"localhost port added", "http://localhost", "http://localhost:8080/oauth2", false},

		// empty base / host
		{"empty base", "", "https://evil.com/cb", false},
		{"base without scheme", "example.com", "https://example.com/cb", false},
		{"base path only", "/example.com", "https://evil.com/cb", false},
		{"empty redirect", "https://example.com", "", false},
		{"relative redirect", "https://example.com", "/cb", false},

		// userinfo
		{"userinfo trick", "https://example.com", "https://example.com@evil.com/cb", false},
		{"userinfo on legit host", "https://example.com", "https://user@example.com/cb", false},

		// IP suffix tricks
		{"ip numeric prefix", "http://127.0.0.1", "http://1.127.0.0.1/cb", false},
		{"ip subdomain", "http://127.0.0.1", "http://evil.127.0.0.1/cb", false},
		{"ipv6 subdomain", "http://[::1]", "http://[::2]/cb", false},
	}

	for _, c := range cases {
		err := manage.DefaultValidateURI(c.base, c.redirect)
		if c.wantOK && err != nil {
			t.Errorf("%s: DefaultValidateURI(%q, %q) = %v, want nil", c.name, c.base, c.redirect, err)
		}
		if !c.wantOK && err == nil {
			t.Errorf("%s: DefaultValidateURI(%q, %q) = nil, want error", c.name, c.base, c.redirect)
		}
	}
}

func TestDefaultValidateURIParseError(t *testing.T) {
	if err := manage.DefaultValidateURI("https://example.com", "http://[::1/cb"); err == nil {
		t.Error("expected parse error for malformed redirect URI")
	}
	if err := manage.DefaultValidateURI("http://[::1", "https://example.com/cb"); err == nil {
		t.Error("expected parse error for malformed base URI")
	}
}

func TestDefaultValidateURIRejectsFragment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		base     string
		redirect string
		wantErr  bool
	}{
		{"fragment in redirect", "https://example.com", "https://example.com/cb#frag", true},
		{"empty fragment in redirect", "https://example.com", "https://example.com/cb#", true},
		{"fragment with query in redirect", "https://example.com", "https://example.com/cb?x=1#frag", true},
		{"fragment in base", "https://example.com#frag", "https://example.com/cb", true},
		{"encoded hash in path", "https://example.com", "https://example.com/cb%23frag", false},
		{"plain redirect", "https://example.com", "https://example.com/cb?x=1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := manage.DefaultValidateURI(tc.base, tc.redirect)
			if tc.wantErr && err == nil {
				t.Fatalf("DefaultValidateURI(%q, %q) = nil, want error", tc.base, tc.redirect)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("DefaultValidateURI(%q, %q) = %v, want nil", tc.base, tc.redirect, err)
			}
		})
	}
}
