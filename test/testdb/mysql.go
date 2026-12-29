package testdb

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"

	"github.com/langgenius/rbac/pkg/apis/common"
)

const mysqlDSNEnv = "TEST_MYSQL_DSN"

var (
	mysqlAdminMu  sync.Mutex
	mysqlAdminDBs = make(map[string]*sql.DB)
)

type mysqlTestDataSource struct {
	source string
}

func (m *mysqlTestDataSource) GetDriver() common.DBDriver {
	return common.EngineMySQL
}

func (m *mysqlTestDataSource) GetSource() (string, error) {
	return m.source, nil
}

// IsMySQL reports whether tests are configured to run against MySQL via TEST_MYSQL_DSN.
func IsMySQL() bool {
	return strings.TrimSpace(os.Getenv(mysqlDSNEnv)) != ""
}

// MySQLDSN returns the configured TEST_MYSQL_DSN value.
func MySQLDSN() string {
	return strings.TrimSpace(os.Getenv(mysqlDSNEnv))
}

// NewTestDataSourceForTest returns an isolated test DataSource bound to t's lifecycle.
// When TEST_MYSQL_DSN is unset, it returns an isolated in-memory SQLite database.
// When TEST_MYSQL_DSN is set, it creates an isolated MySQL database with utf8mb4
// charset/collation and drops it automatically in t.Cleanup.
func NewTestDataSourceForTest(t testing.TB) common.DataSource {
	t.Helper()
	if !IsMySQL() {
		return NewUniqueTestDataSource()
	}
	return newIsolatedMySQLDataSource(t, MySQLDSN())
}

// NewMySQLDataSourceForTest creates an isolated MySQL database for t from rawDSN
// and drops it in t.Cleanup.
func NewMySQLDataSourceForTest(t testing.TB, rawDSN string) common.DataSource {
	t.Helper()
	return newIsolatedMySQLDataSource(t, rawDSN)
}

func newIsolatedMySQLDataSource(t testing.TB, rawDSN string) common.DataSource {
	t.Helper()

	cfg, err := parseMySQLTestDSN(rawDSN)
	if err != nil {
		t.Fatalf("parse %s: %v", mysqlDSNEnv, err)
	}

	adminDB, err := getMySQLAdminDB(cfg)
	if err != nil {
		t.Fatalf("open mysql admin db: %v", err)
	}

	dbName := "rbac_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	createStmt := fmt.Sprintf(
		"CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
		dbName,
	)
	if _, err := adminDB.Exec(createStmt); err != nil {
		t.Fatalf("create isolated mysql database %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		if _, err := adminDB.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", dbName)); err != nil {
			t.Errorf("drop isolated mysql database %s: %v", dbName, err)
		}
	})

	testCfg := cfg.Clone()
	testCfg.DBName = dbName
	return &mysqlTestDataSource{source: testCfg.FormatDSN()}
}

func parseMySQLTestDSN(rawDSN string) (*mysql.Config, error) {
	cfg, err := mysql.ParseDSN(rawDSN)
	if err != nil {
		return nil, err
	}
	cfg.AllowNativePasswords = true
	cfg.ParseTime = true
	if cfg.Collation == "" && !strings.Contains(cfg.FormatDSN(), "charset=") {
		if err := cfg.Apply(mysql.Charset("utf8mb4", "")); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func getMySQLAdminDB(cfg *mysql.Config) (*sql.DB, error) {
	adminCfg := cfg.Clone()
	adminCfg.DBName = ""
	dsn := adminCfg.FormatDSN()

	mysqlAdminMu.Lock()
	defer mysqlAdminMu.Unlock()

	if db, ok := mysqlAdminDBs[dsn]; ok {
		return db, nil
	}
	db, err := sql.Open(string(common.EngineMySQL), dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	mysqlAdminDBs[dsn] = db
	return db, nil
}
