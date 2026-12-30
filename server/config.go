package server

import (
	"net/http"
	"time"

	"github.com/go-oauth2/oauth2/v4"
)

// Config configuration parameters
type Config struct {
	TokenType                   string                // token type
	AllowGetAccessRequest       bool                  // to allow GET requests for the token
	AllowedResponseTypes        []oauth2.ResponseType // allow the authorization type
	AllowedGrantTypes           []oauth2.GrantType    // allow the grant type
	AllowedCodeChallengeMethods []oauth2.CodeChallengeMethod
	ForcePKCE                   bool
	TrustedIDJAGIssuers         []string                  // iss allowlist
	IDJAGAudience               string                    // expected aud (RFC 8414 issuer identifier)
	IDJAGClockSkew              time.Duration             // default 60s applied at runtime
	IDJAGAllowPublicClients     bool                      // default false
	IDJAGIssuerKeyResolver      IssuerKeyResolver         // required when JWTBearer enabled
	IDJAGAuthorizationHandler   IDJAGAuthorizationHandler // policy hook
	IDJAGReplayStore            oauth2.AssertionReplayStore
	DeviceVerificationURI       string        // user verification page for device authorization
	DeviceCodeExp               time.Duration // device code lifetime, default 10 minutes
	DevicePollingInterval       time.Duration // minimum device token polling interval, default 5 seconds
}

// NewConfig create to configuration instance
func NewConfig() *Config {
	return &Config{
		TokenType:            "Bearer",
		AllowedResponseTypes: []oauth2.ResponseType{oauth2.Code, oauth2.Token},
		AllowedGrantTypes: []oauth2.GrantType{
			oauth2.AuthorizationCode,
			oauth2.PasswordCredentials,
			oauth2.ClientCredentials,
			oauth2.Refreshing,
		},
		AllowedCodeChallengeMethods: []oauth2.CodeChallengeMethod{
			oauth2.CodeChallengePlain,
			oauth2.CodeChallengeS256,
		},
		DeviceCodeExp:         time.Minute * 10,
		DevicePollingInterval: time.Second * 5,
	}
}

// AuthorizeRequest authorization request
type AuthorizeRequest struct {
	ResponseType        oauth2.ResponseType
	ClientID            string
	Scope               string
	RedirectURI         string
	State               string
	UserID              string
	CodeChallenge       string
	CodeChallengeMethod oauth2.CodeChallengeMethod
	AccessTokenExp      time.Duration
	Request             *http.Request
}
