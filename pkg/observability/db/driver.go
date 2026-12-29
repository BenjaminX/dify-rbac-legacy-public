// Package db provides an Ent dialect.Driver wrapper that adds OTel tracing,
// slow-query detection, and connection pool metrics to every database operation.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	tracerName             = "enterprise/db"
	defaultSlowThreshold   = 200 * time.Millisecond
	slowThresholdEnv       = "DB_SLOW_QUERY_THRESHOLD"
	defaultMaxOpenConns    = 50
	defaultMaxIdleConns    = 25
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute
	maxOpenConnsEnv        = "DB_MAX_OPEN_CONNS"
	maxIdleConnsEnv        = "DB_MAX_IDLE_CONNS"
	connMaxLifetimeEnv     = "DB_CONN_MAX_LIFETIME"
	connMaxIdleTimeEnv     = "DB_CONN_MAX_IDLE_TIME"
)

// Config controls the instrumented driver behaviour.
type Config struct {
	SlowThreshold    time.Duration // Queries slower than this trigger a warning log + span event.
	DBSystem         string        // e.g. "postgres", "mysql" — used as db.system span attribute.
	DBName           string        // Logical database name — used as db.name span attribute.
	CollectPoolStats bool          // Whether to export sql.DB pool gauges/counters via OTel metrics.
	MaxOpenConns     int           // Maximum open connections to the database (0 leaves sql.DB default).
	MaxIdleConns     int           // Maximum idle connections in the pool (0 leaves sql.DB default).
	ConnMaxLifetime  time.Duration // Maximum lifetime of a connection (0 leaves sql.DB default).
	ConnMaxIdleTime  time.Duration // Maximum idle time of a connection (0 leaves sql.DB default).
}

// DefaultConfig returns a Config with sensible defaults for the given driver
// and database name. Slow-query threshold and connection-pool limits can be
// overridden via environment variables:
//   - DB_SLOW_QUERY_THRESHOLD (default 200ms)
//   - DB_MAX_OPEN_CONNS       (default 50)
//   - DB_MAX_IDLE_CONNS       (default 25)
//   - DB_CONN_MAX_LIFETIME    (default 30m)
//   - DB_CONN_MAX_IDLE_TIME   (default 5m)
func DefaultConfig(dbSystem, dbName string) Config {
	maxOpenConns := parsePositiveIntEnv(maxOpenConnsEnv, defaultMaxOpenConns)
	maxIdleConns := parsePositiveIntEnv(maxIdleConnsEnv, defaultMaxIdleConns)
	if maxOpenConns > 0 && maxIdleConns > maxOpenConns {
		maxIdleConns = maxOpenConns
	}
	return Config{
		SlowThreshold:    parsePositiveDurationEnv(slowThresholdEnv, defaultSlowThreshold),
		DBSystem:         dbSystem,
		DBName:           dbName,
		CollectPoolStats: true,
		MaxOpenConns:     maxOpenConns,
		MaxIdleConns:     maxIdleConns,
		ConnMaxLifetime:  parsePositiveDurationEnv(connMaxLifetimeEnv, defaultConnMaxLifetime),
		ConnMaxIdleTime:  parsePositiveDurationEnv(connMaxIdleTimeEnv, defaultConnMaxIdleTime),
	}
}

func parsePositiveDurationEnv(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

func parsePositiveIntEnv(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func configurePool(db *sql.DB, driverName string, cfg Config) {
	// Skip pool tuning for SQLite: test suites explicitly control SQLite
	// connection settings (e.g. single-connection or shared-cache :memory:
	// databases), and applying idle/lifetime eviction here could drop
	// in-memory state unexpectedly.
	if normalizeDialect(driverName) == dialect.SQLite {
		return
	}
	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		maxIdle := cfg.MaxIdleConns
		if cfg.MaxOpenConns > 0 && maxIdle > cfg.MaxOpenConns {
			maxIdle = cfg.MaxOpenConns
		}
		db.SetMaxIdleConns(maxIdle)
	}
	if cfg.ConnMaxLifetime > 0 {
		db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime > 0 {
		db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)
	}
}

// OpenInstrumented opens a *sql.DB, wraps it with OTel tracing and metrics,
// and returns an Ent dialect.Driver ready for ent.NewClient(ent.Driver(drv)).
//
// All resources (pool stats goroutine, sql.DB) are cleaned up when the
// returned driver's Close() method is called (typically via ent.Client.Close()).
func OpenInstrumented(driverName, source string, cfg Config) (dialect.Driver, error) {
	db, err := sql.Open(driverName, source)
	if err != nil {
		return nil, fmt.Errorf("observability/db: open db: %w", err)
	}
	configurePool(db, driverName, cfg)

	inner := entsql.OpenDB(normalizeDialect(driverName), db)

	ctx, cancel := context.WithCancel(context.Background())
	if cfg.CollectPoolStats {
		go collectPoolStats(ctx, db, cfg)
	}

	wrapped := &instrumentedDriver{
		inner:  inner,
		cfg:    cfg,
		tracer: otel.Tracer(tracerName),
		cancel: cancel,
	}
	return wrapped, nil
}

// instrumentedDriver wraps an Ent dialect.Driver, creating an OTel span for
// every Exec/Query/Tx call and detecting slow queries.
type instrumentedDriver struct {
	inner  dialect.Driver
	cfg    Config
	tracer trace.Tracer
	cancel context.CancelFunc
}

func (d *instrumentedDriver) Exec(ctx context.Context, query string, args, v any) error {
	return d.traced(ctx, query, func(ctx context.Context) error {
		return d.inner.Exec(ctx, query, args, v)
	})
}

func (d *instrumentedDriver) Query(ctx context.Context, query string, args, v any) error {
	return d.traced(ctx, query, func(ctx context.Context) error {
		return d.inner.Query(ctx, query, args, v)
	})
}

func (d *instrumentedDriver) Tx(ctx context.Context) (dialect.Tx, error) {
	ctx, span := d.tracer.Start(ctx, "DB TX",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("db.system", d.cfg.DBSystem),
			attribute.String("db.name", d.cfg.DBName),
			attribute.String("db.operation", "TX"),
		),
	)

	tx, err := d.inner.Tx(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)
		span.End()
		return nil, err
	}

	return &instrumentedTx{inner: tx, cfg: d.cfg, tracer: d.tracer, txSpan: span}, nil
}

func (d *instrumentedDriver) Close() error {
	if d.cancel != nil {
		d.cancel()
	}
	return d.inner.Close()
}
func (d *instrumentedDriver) Dialect() string { return d.inner.Dialect() }

// traced wraps a single SQL operation in an OTel span with db.* attributes
// and logs a warning when the query exceeds the slow threshold.
func (d *instrumentedDriver) traced(ctx context.Context, query string, fn func(context.Context) error) error {
	op := extractOp(query)

	ctx, span := d.tracer.Start(ctx, "DB "+op,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("db.system", d.cfg.DBSystem),
			attribute.String("db.name", d.cfg.DBName),
			attribute.String("db.operation", op),
			attribute.String("db.statement", sanitizeQuery(query)),
		),
	)
	defer span.End()

	start := timeNow()
	err := fn(ctx)
	elapsed := timeSince(start)

	span.SetAttributes(attribute.Int64("db.duration_ms", elapsed.Milliseconds()))

	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)
	}

	if d.cfg.SlowThreshold > 0 && elapsed >= d.cfg.SlowThreshold {
		span.AddEvent("slow_query", trace.WithAttributes(
			attribute.Int64("duration_ms", elapsed.Milliseconds()),
		))
		slog.WarnContext(ctx, "slow query detected",
			"operation", op,
			"duration_ms", elapsed.Milliseconds(),
			"threshold_ms", d.cfg.SlowThreshold.Milliseconds(),
			"statement", sanitizeQuery(query),
		)
	}

	return err
}

// extractOp returns the first SQL keyword (SELECT, INSERT, UPDATE, ...).
func extractOp(query string) string {
	query = strings.TrimSpace(query)
	if idx := strings.IndexByte(query, ' '); idx > 0 {
		return strings.ToUpper(query[:idx])
	}
	return "UNKNOWN"
}

// sanitizeQuery truncates long queries to avoid bloating span attributes.
// Ent uses parameterized queries ($1, $2, ...) — actual values are in the
// args parameter and are NOT recorded in span attributes.
func sanitizeQuery(query string) string {
	if len(query) > 256 {
		return query[:256] + "..."
	}
	return query
}

// normalizeDialect maps common driver names to Ent dialect constants.
func normalizeDialect(driverName string) string {
	switch driverName {
	case "postgres", "pgx":
		return dialect.Postgres
	case "mysql", "tidb":
		return dialect.MySQL
	case "sqlite3":
		return dialect.SQLite
	default:
		return driverName
	}
}
