package data

import (
	"context"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/langgenius/rbac/pkg/apis/common"
	"github.com/langgenius/rbac/pkg/data/rbac/ent"
	db "github.com/langgenius/rbac/pkg/observability/db"
)

// This package contains shared data-layer helpers used by the standalone RBAC
// service. The service currently owns a single RBAC database client.

type EnterpriseClient *ent.Client
func NewEnterpriseClientWithMigrate(cfg common.DataSource) (EnterpriseClient, error) {
	client, err := NewEnterpriseClient(cfg)
	if err != nil {
		return nil, err
	}
	if err = client.Schema.Create(context.Background()); err != nil {
		return nil, err
	}
	return client, nil
}

func NewEnterpriseClient(cfg common.DataSource) (EnterpriseClient, error) {
	source, err := cfg.GetSource()
	if err != nil {
		return nil, err
	}
	driverName := normalizeDriver(cfg.GetDriver())
	drv, err := db.OpenInstrumented(driverName, source,
		db.DefaultConfig(driverName, "enterprise"),
	)
	if err != nil {
		return nil, err
	}
	return ent.NewClient(ent.Driver(drv)), nil
}

func normalizeDriver(driver common.DBDriver) string {
	if driver == common.EngineTiDB {
		return string(common.EngineMySQL)
	}
	return string(driver)
}

// UUIDFieldInArray creates a predicate for "field = ANY(array)" using PostgreSQL array parameter.
// This avoids the 65535 parameter limit by passing the entire array as a single parameter.
func UUIDFieldInArray(field string, values []uuid.UUID) func(*sql.Selector) {
	return func(s *sql.Selector) {
		if len(values) == 0 {
			// IN empty set => always false
			s.Where(sql.P(func(b *sql.Builder) { b.WriteString("FALSE") }))
			return
		}

		if s.Dialect() == dialect.Postgres {
			s.Where(sql.P(func(b *sql.Builder) {
				b.Ident(s.C(field)).WriteString(" = ANY(").Arg(pq.Array(values)).WriteByte(')')
			}))
			return
		}
		s.Where(inValuesPredicate(s, field, values, false))
	}
}

// UUIDFieldNotInArray creates a predicate for "field <> ALL(array)" using PostgreSQL array parameter.
// This is equivalent to "field NOT IN (...)" but avoids the 65535 parameter limit.
func UUIDFieldNotInArray(field string, values []uuid.UUID) func(*sql.Selector) {
	return func(s *sql.Selector) {
		if len(values) == 0 {
			// NOT IN empty set => always true (no filtering needed)
			return
		}

		if s.Dialect() == dialect.Postgres {
			s.Where(sql.P(func(b *sql.Builder) {
				b.Ident(s.C(field)).WriteString(" <> ALL(").Arg(pq.Array(values)).WriteByte(')')
			}))
			return
		}
		s.Where(inValuesPredicate(s, field, values, true))
	}
}

func inValuesPredicate(s *sql.Selector, field string, values []uuid.UUID, negated bool) *sql.Predicate {
	return sql.P(func(b *sql.Builder) {
		b.Ident(s.C(field))
		if negated {
			b.WriteString(" NOT IN (")
		} else {
			b.WriteString(" IN (")
		}
		for i, v := range values {
			if i > 0 {
				b.WriteString(", ")
			}
			b.Arg(v)
		}
		b.WriteByte(')')
	})
}
