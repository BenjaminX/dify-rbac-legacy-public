package testdb

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/langgenius/rbac/pkg/apis/common"
)

func TestParseMySQLTestDSN(t *testing.T) {
	cfg, err := parseMySQLTestDSN("root:secret@tcp(127.0.0.1:3306)/rbac_test?loc=UTC")
	require.NoError(t, err)
	require.Equal(t, "root", cfg.User)
	require.Equal(t, "secret", cfg.Passwd)
	require.Equal(t, "127.0.0.1:3306", cfg.Addr)
	require.Equal(t, "rbac_test", cfg.DBName)
	require.True(t, cfg.AllowNativePasswords)
	require.True(t, cfg.ParseTime)
	formatted := cfg.FormatDSN()
	require.Equal(t, 1, strings.Count(formatted, "charset="), "expected single charset param in %q", formatted)
	require.Contains(t, formatted, "charset=utf8mb4")

	// Existing charset and TLS settings must be preserved without duplication.
	cfgWithCharsetAndTLS, err := parseMySQLTestDSN("root:secret@tcp(127.0.0.1:3306)/rbac_test?charset=utf8mb4&tls=skip-verify&loc=UTC")
	require.NoError(t, err)
	require.Equal(t, "skip-verify", cfgWithCharsetAndTLS.TLSConfig)
	formattedWithTLS := cfgWithCharsetAndTLS.FormatDSN()
	require.Equal(t, 1, strings.Count(formattedWithTLS, "charset="), "expected no duplicate charset param in %q", formattedWithTLS)
	require.Contains(t, formattedWithTLS, "tls=skip-verify")

	_, err = parseMySQLTestDSN("://invalid-dsn")
	require.Error(t, err)
}

func TestNewTestDataSourceForTestDefaultsToSQLite(t *testing.T) {
	t.Setenv(mysqlDSNEnv, "")
	require.False(t, IsMySQL())

	ds := NewTestDataSourceForTest(t)
	require.Equal(t, common.DBDriver(testDriver), ds.GetDriver())

	src, err := ds.GetSource()
	require.NoError(t, err)
	require.Contains(t, src, "mode=memory")
}
