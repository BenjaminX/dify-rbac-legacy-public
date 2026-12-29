package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestEnterpriseRBACJWTRequireMatchingSecret(t *testing.T) {
	const (
		enterpriseSecret = "enterprise-secret"
		otherSecret      = "passport-secret"
		userID           = "user-123"
		sessionID        = "session-456"
	)

	accessToken, err := GenerateFinalToken(userID, sessionID, enterpriseSecret, true, time.Hour)
	require.NoError(t, err)

	headers := mapHeader{
		"Cookie": fmt.Sprintf("%s=%s", CookieAccessToken, accessToken),
	}

	verifier := FromCookieOrHeader().
		WithKey(enterpriseSecret).
		WithVerifier(ValidateDynamic)

	claims, err := verifier.VerifyAccessToken(headers)
	require.NoError(t, err)

	claimsMap, ok := claims.(*jwt.MapClaims)
	require.True(t, ok)
	require.Equal(t, userID, (*claimsMap)["user_id"])
	require.Equal(t, sessionID, (*claimsMap)["sid"])
	require.Equal(t, true, (*claimsMap)["is_mfa_verified"])

	wrongVerifier := FromCookieOrHeader().
		WithKey(otherSecret).
		WithVerifier(ValidateDynamic)

	_, err = wrongVerifier.VerifyAccessToken(headers)
	require.ErrorIs(t, err, ErrUnauthorized)
}
