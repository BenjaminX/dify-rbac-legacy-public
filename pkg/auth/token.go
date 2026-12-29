package auth

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-kratos/kratos/v2/errors"
	km "github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/auth/jwt"
	"github.com/go-kratos/kratos/v2/transport"

	goJwt "github.com/golang-jwt/jwt/v5"
)

var (
	ErrUnauthorized = errors.Unauthorized("UNAUTHORIZED", "Unauthorized")
)

const (
	CookieAccessToken    = "access_token"
	CookieWebAccessToken = "webapp_access_token"
	CookieRefreshToken   = "refresh_token"
)

type tokenVerifier struct {
	jwtKey         string
	verifier       func(token string, key string) (goJwt.Claims, bool)
	tokenExtractor func(HeaderReader) string
}

type HeaderReader interface {
	Get(key string) string
}

func extractFromCookie(header HeaderReader, cookieName string) string {
	cookieHeader := header.Get("Cookie")
	cookies, err := http.ParseCookie(cookieHeader)
	if err != nil {
		return ""
	}
	ret := ""
	for _, cookie := range cookies {
		if cookie.Name == cookieName || cookie.Name == fmt.Sprintf("__Host-%s", cookieName) {
			ret = cookie.Value
		}
	}
	return ret
}

func extractTokenFromCookie(header HeaderReader) string {
	return extractFromCookie(header, CookieAccessToken)
}

func extractTokenFromHeader(header HeaderReader) string {
	tokenLine := header.Get("Authorization")
	if tokenLine == "" {
		return ""
	}
	tokenParts := strings.SplitN(tokenLine, " ", 2)
	if len(tokenParts) < 2 || !strings.EqualFold(tokenParts[0], "Bearer") {
		return ""
	}
	return tokenParts[1]
}

func FromCookie() *tokenVerifier {
	return &tokenVerifier{
		jwtKey:         "",
		verifier:       nil,
		tokenExtractor: extractTokenFromCookie,
	}
}

func FromHeader() *tokenVerifier {
	return &tokenVerifier{
		jwtKey:         "",
		verifier:       nil,
		tokenExtractor: extractTokenFromHeader,
	}
}

func FromCookieOrHeader() *tokenVerifier {
	return &tokenVerifier{
		jwtKey:   "",
		verifier: nil,
		tokenExtractor: func(header HeaderReader) string {
			token := extractTokenFromCookie(header)
			if token == "" {
				return extractTokenFromHeader(header)
			}
			return token
		},
	}
}

func (b *tokenVerifier) WithKey(jwtKey string) *tokenVerifier {
	b.jwtKey = jwtKey
	return b
}

func (b *tokenVerifier) WithVerifier(verifier func(token string, key string) (goJwt.Claims, bool)) *tokenVerifier {
	b.verifier = verifier
	return b
}

func (b *tokenVerifier) VerifyAccessToken(header HeaderReader) (goJwt.Claims, error) {
	token := b.tokenExtractor(header)
	claim, ok := b.verifier(token, b.jwtKey)
	if !ok {
		return nil, ErrUnauthorized
	}
	return claim, nil
}

func (b *tokenVerifier) VerifyAccessTokenWithContext(ctx context.Context, header HeaderReader) (context.Context, error) {
	claim, err := b.VerifyAccessToken(header)
	if err != nil {
		return nil, err
	}
	return jwt.NewContext(ctx, claim), nil
}

func (b *tokenVerifier) AsMiddleware() km.Middleware {
	return func() km.Middleware {
		return func(handler km.Handler) km.Handler {
			return func(ctx context.Context, req any) (reply any, err error) {
				if tr, ok := transport.FromServerContext(ctx); ok {
					jwtToken := b.tokenExtractor(tr.RequestHeader())
					claim, ok := b.verifier(jwtToken, b.jwtKey)
					if !ok {
						return nil, ErrUnauthorized
					}
					ctx = jwt.NewContext(ctx, claim)
					return handler(ctx, req)
				}
				return nil, ErrUnauthorized
			}

		}
	}()
}
