// Command sync-rbac-role-permission synchronizes persisted built-in role
// permissions and migrates obsolete editor full-access default bindings.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/lib/pq"
)

const (
	defaultPort = "5432"
	defaultDB   = "enterprise5"
)

func main() {
	dryRun := flag.Bool("dry-run", false, "Preview changes without writing to the database")
	flag.Parse()
	if err := run(*dryRun); err != nil {
		log.Fatal(err)
	}
}

func run(dryRun bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, err := sql.Open("postgres", dataSourceName())
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	return syncPermissions(ctx, db, env("DB_SCHEMA", "titok"), dryRun)
}

// All permission updates and binding migration share one transaction so a
// missing replacement or failed insert cannot leave permissions half migrated.
func syncPermissions(ctx context.Context, db *sql.DB, schema string, dryRun bool) error {
	if schema == "" {
		return fmt.Errorf("database schema must not be empty")
	}
	schema = pq.QuoteIdentifier(schema)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: dryRun})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	plan, err := inspectBindingMigration(ctx, tx, schema)
	if err != nil {
		return err
	}
	log.Printf("editor bindings pending: templates=%d workspaces=%d", plan.templates, plan.workspaces)
	pending, err := synchronizeRoleKeys(ctx, tx, schema, !dryRun)
	if err != nil {
		return err
	}
	log.Printf("role permission rows requiring updates: %d", pending)
	if dryRun {
		return tx.Commit()
	}
	if err := migrateEditorBindings(ctx, tx, schema, plan); err != nil {
		return err
	}
	differences, err := synchronizeRoleKeys(ctx, tx, schema, false)
	if err != nil {
		return err
	}
	if differences != 0 {
		return fmt.Errorf("%d role permission differences remain", differences)
	}
	return tx.Commit()
}

func synchronizeRoleKeys(ctx context.Context, tx *sql.Tx, schema string, apply bool) (int, error) {
	total := 0
	for _, role := range biz.BuiltinRBACRoles() {
		keys, err := json.Marshal(role.PermissionKeys)
		if err != nil {
			return 0, err
		}
		for _, target := range []struct{ table, predicate string }{
			{"rbac_role_templates", "id=$1"},
			{"rbac_roles", "role_template_id=$1 AND is_builtin AND category='global_system_default'"},
		} {
			where := target.predicate + " AND permission_keys IS DISTINCT FROM $2::jsonb"
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+"."+target.table+" WHERE "+where, role.RoleTemplateID, string(keys)).Scan(&count); err != nil {
				return 0, err
			}
			total += count
			if apply && count != 0 {
				if _, err := tx.ExecContext(ctx, "UPDATE "+schema+"."+target.table+" SET permission_keys=$2::jsonb WHERE "+where, role.RoleTemplateID, string(keys)); err != nil {
					return 0, err
				}
			}
		}
	}
	return total, nil
}

func dataSourceName() string {
	host := env("DB_HOST", "localhost")
	port := env("DB_PORT", defaultPort)
	database := env("ENTERPRISE_DB_NAME", defaultDB)
	user := env("ENTERPRISE_DB_USER", env("DB_USERNAME", "postgres"))
	password := os.Getenv("ENTERPRISE_DB_PASS")
	if password == "" {
		password = os.Getenv("PASSWORD")
	}
	if password == "" {
		password = os.Getenv("DB_PASSWORD")
	}
	sslMode := env("DB_SSL_MODE", "require")
	connectTimeout := env("DB_CONNECT_TIMEOUT", "15")

	dsn := url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(host, port),
		Path:   "/" + database,
		User:   url.UserPassword(user, password),
	}
	query := dsn.Query()
	query.Set("sslmode", sslMode)
	query.Set("connect_timeout", connectTimeout)
	dsn.RawQuery = query.Encode()
	return dsn.String()
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
