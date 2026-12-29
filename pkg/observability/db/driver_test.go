package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// --- helpers ----------------------------------------------------------------

func setupTracer(t *testing.T) (*tracetest.SpanRecorder, trace.Tracer) {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	t.Cleanup(func() { tp.Shutdown(context.Background()) })
	return sr, tp.Tracer("test")
}

func testConfig() Config {
	return Config{
		SlowThreshold: 100 * time.Millisecond,
		DBSystem:      "postgres",
		DBName:        "testdb",
	}
}

// --- mock driver / tx -------------------------------------------------------

type mockDriver struct {
	execErr  error
	queryErr error
	txErr    error
	tx       dialect.Tx
}

func (m *mockDriver) Exec(_ context.Context, _ string, _, _ any) error  { return m.execErr }
func (m *mockDriver) Query(_ context.Context, _ string, _, _ any) error { return m.queryErr }
func (m *mockDriver) Tx(_ context.Context) (dialect.Tx, error) {
	if m.txErr != nil {
		return nil, m.txErr
	}
	return m.tx, nil
}
func (m *mockDriver) Close() error    { return nil }
func (m *mockDriver) Dialect() string { return dialect.Postgres }

type mockTx struct {
	execErr     error
	queryErr    error
	commitErr   error
	rollbackErr error
}

func (m *mockTx) Exec(_ context.Context, _ string, _, _ any) error  { return m.execErr }
func (m *mockTx) Query(_ context.Context, _ string, _, _ any) error { return m.queryErr }
func (m *mockTx) Commit() error                                     { return m.commitErr }
func (m *mockTx) Rollback() error                                   { return m.rollbackErr }

// --- DefaultConfig env override ---------------------------------------------

func TestDefaultConfig_EnvOverride(t *testing.T) {
	t.Run("no env uses default", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != defaultSlowThreshold {
			t.Errorf("SlowThreshold = %v, want %v", cfg.SlowThreshold, defaultSlowThreshold)
		}
	})

	t.Run("valid env overrides", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "500ms")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != 500*time.Millisecond {
			t.Errorf("SlowThreshold = %v, want 500ms", cfg.SlowThreshold)
		}
	})

	t.Run("duration with seconds", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "1s")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != time.Second {
			t.Errorf("SlowThreshold = %v, want 1s", cfg.SlowThreshold)
		}
	})

	t.Run("invalid env falls back to default", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "not-a-duration")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != defaultSlowThreshold {
			t.Errorf("SlowThreshold = %v, want %v", cfg.SlowThreshold, defaultSlowThreshold)
		}
	})

	t.Run("zero duration falls back to default", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "0s")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != defaultSlowThreshold {
			t.Errorf("SlowThreshold = %v, want %v", cfg.SlowThreshold, defaultSlowThreshold)
		}
	})

	t.Run("negative duration falls back to default", func(t *testing.T) {
		t.Setenv(slowThresholdEnv, "-100ms")
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != defaultSlowThreshold {
			t.Errorf("SlowThreshold = %v, want %v", cfg.SlowThreshold, defaultSlowThreshold)
		}
	})

	t.Run("unset env falls back to default", func(t *testing.T) {
		os.Unsetenv(slowThresholdEnv)
		cfg := DefaultConfig("postgres", "testdb")
		if cfg.SlowThreshold != defaultSlowThreshold {
			t.Errorf("SlowThreshold = %v, want %v", cfg.SlowThreshold, defaultSlowThreshold)
		}
	})
}

func TestDefaultConfig_PoolSettings(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv(maxOpenConnsEnv, "")
		t.Setenv(maxIdleConnsEnv, "")
		t.Setenv(connMaxLifetimeEnv, "")
		t.Setenv(connMaxIdleTimeEnv, "")

		cfg := DefaultConfig("postgres", "enterprise")
		if cfg.MaxOpenConns != defaultMaxOpenConns {
			t.Errorf("MaxOpenConns = %d, want %d", cfg.MaxOpenConns, defaultMaxOpenConns)
		}
		if cfg.MaxIdleConns != defaultMaxIdleConns {
			t.Errorf("MaxIdleConns = %d, want %d", cfg.MaxIdleConns, defaultMaxIdleConns)
		}
		if cfg.ConnMaxLifetime != defaultConnMaxLifetime {
			t.Errorf("ConnMaxLifetime = %v, want %v", cfg.ConnMaxLifetime, defaultConnMaxLifetime)
		}
		if cfg.ConnMaxIdleTime != defaultConnMaxIdleTime {
			t.Errorf("ConnMaxIdleTime = %v, want %v", cfg.ConnMaxIdleTime, defaultConnMaxIdleTime)
		}
	})

	t.Run("valid env overrides", func(t *testing.T) {
		t.Setenv(maxOpenConnsEnv, "80")
		t.Setenv(maxIdleConnsEnv, "30")
		t.Setenv(connMaxLifetimeEnv, "45m")
		t.Setenv(connMaxIdleTimeEnv, "10m")

		cfg := DefaultConfig("postgres", "enterprise")
		if cfg.MaxOpenConns != 80 {
			t.Errorf("MaxOpenConns = %d, want 80", cfg.MaxOpenConns)
		}
		if cfg.MaxIdleConns != 30 {
			t.Errorf("MaxIdleConns = %d, want 30", cfg.MaxIdleConns)
		}
		if cfg.ConnMaxLifetime != 45*time.Minute {
			t.Errorf("ConnMaxLifetime = %v, want 45m", cfg.ConnMaxLifetime)
		}
		if cfg.ConnMaxIdleTime != 10*time.Minute {
			t.Errorf("ConnMaxIdleTime = %v, want 10m", cfg.ConnMaxIdleTime)
		}
	})

	t.Run("clamps idle conns to max open conns", func(t *testing.T) {
		t.Setenv(maxOpenConnsEnv, "10")
		t.Setenv(maxIdleConnsEnv, "")

		cfg := DefaultConfig("postgres", "enterprise")
		if cfg.MaxOpenConns != 10 || cfg.MaxIdleConns != 10 {
			t.Errorf("got open=%d idle=%d, want 10/10", cfg.MaxOpenConns, cfg.MaxIdleConns)
		}
	})

	t.Run("invalid or non-positive env falls back to defaults", func(t *testing.T) {
		t.Setenv(maxOpenConnsEnv, "0")
		t.Setenv(maxIdleConnsEnv, "-5")
		t.Setenv(connMaxLifetimeEnv, "bad")
		t.Setenv(connMaxIdleTimeEnv, "-1m")

		cfg := DefaultConfig("postgres", "enterprise")
		if cfg.MaxOpenConns != defaultMaxOpenConns {
			t.Errorf("MaxOpenConns = %d, want %d", cfg.MaxOpenConns, defaultMaxOpenConns)
		}
		if cfg.MaxIdleConns != defaultMaxIdleConns {
			t.Errorf("MaxIdleConns = %d, want %d", cfg.MaxIdleConns, defaultMaxIdleConns)
		}
		if cfg.ConnMaxLifetime != defaultConnMaxLifetime {
			t.Errorf("ConnMaxLifetime = %v, want %v", cfg.ConnMaxLifetime, defaultConnMaxLifetime)
		}
		if cfg.ConnMaxIdleTime != defaultConnMaxIdleTime {
			t.Errorf("ConnMaxIdleTime = %v, want %v", cfg.ConnMaxIdleTime, defaultConnMaxIdleTime)
		}
	})
}

type noopSQLDriver struct{}
type noopSQLConn struct{}

func (noopSQLDriver) Open(string) (driver.Conn, error) { return noopSQLConn{}, nil }
func (noopSQLConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (noopSQLConn) Close() error              { return nil }
func (noopSQLConn) Begin() (driver.Tx, error) { return nil, errors.New("not implemented") }

var registerNoopDriverOnce sync.Once

func TestOpenInstrumented_PoolConfiguration(t *testing.T) {
	registerNoopDriverOnce.Do(func() {
		sql.Register("testpoolpg", noopSQLDriver{})
	})

	t.Run("applies pool settings for non-sqlite driver", func(t *testing.T) {
		cfg := Config{
			SlowThreshold:    defaultSlowThreshold,
			DBSystem:         "postgres",
			DBName:           "enterprise",
			CollectPoolStats: false,
			MaxOpenConns:     42,
			MaxIdleConns:     12,
			ConnMaxLifetime:  15 * time.Minute,
			ConnMaxIdleTime:  3 * time.Minute,
		}
		drv, err := OpenInstrumented("testpoolpg", "dsn", cfg)
		if err != nil {
			t.Fatalf("OpenInstrumented: %v", err)
		}
		t.Cleanup(func() { _ = drv.Close() })

		inst, ok := drv.(*instrumentedDriver)
		if !ok {
			t.Fatalf("expected *instrumentedDriver, got %T", drv)
		}
		entDrv, ok := inst.inner.(*entsql.Driver)
		if !ok {
			t.Fatalf("expected *entsql.Driver, got %T", inst.inner)
		}
		if got := entDrv.DB().Stats().MaxOpenConnections; got != 42 {
			t.Fatalf("MaxOpenConnections = %d, want 42", got)
		}
	})

	t.Run("skips pool tuning for sqlite3", func(t *testing.T) {
		rawDB, err := sql.Open("testpoolpg", "dsn")
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		t.Cleanup(func() { _ = rawDB.Close() })

		configurePool(rawDB, "sqlite3", DefaultConfig("sqlite3", "test"))
		if got := rawDB.Stats().MaxOpenConnections; got != 0 {
			t.Fatalf("expected sqlite3 pool to remain untouched (0), got %d", got)
		}
	})
}

// --- extractOp / sanitizeQuery ----------------------------------------------

func TestExtractOp(t *testing.T) {
	tests := []struct {
		query string
		want  string
	}{
		{"SELECT * FROM users", "SELECT"},
		{"  insert INTO users VALUES ($1)", "INSERT"},
		{"UPDATE users SET name=$1", "UPDATE"},
		{"DELETE FROM users WHERE id=$1", "DELETE"},
		{"", "UNKNOWN"},
		{"SINGLEWORD", "UNKNOWN"},
	}
	for _, tt := range tests {
		if got := extractOp(tt.query); got != tt.want {
			t.Errorf("extractOp(%q) = %q, want %q", tt.query, got, tt.want)
		}
	}
}

func TestSanitizeQuery(t *testing.T) {
	short := "SELECT id FROM users WHERE active = $1"
	if got := sanitizeQuery(short); got != short {
		t.Errorf("sanitizeQuery should return short query unchanged, got %q", got)
	}

	long := make([]byte, 300)
	for i := range long {
		long[i] = 'x'
	}
	got := sanitizeQuery(string(long))
	if len(got) != 259 { // 256 + len("...")
		t.Errorf("sanitizeQuery should truncate to 256+..., got len=%d", len(got))
	}
}

// --- instrumentedDriver.Exec ------------------------------------------------

func TestDriverExec_SpanAttributes(t *testing.T) {
	sr, tracer := setupTracer(t)
	drv := &instrumentedDriver{
		inner:  &mockDriver{},
		cfg:    testConfig(),
		tracer: tracer,
	}

	if err := drv.Exec(context.Background(), "INSERT INTO users VALUES ($1)", nil, nil); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}

	s := spans[0]
	if s.Name() != "DB INSERT" {
		t.Errorf("span name = %q, want %q", s.Name(), "DB INSERT")
	}

	assertSpanAttr(t, s, "db.system", "postgres")
	assertSpanAttr(t, s, "db.name", "testdb")
	assertSpanAttr(t, s, "db.operation", "INSERT")
}

func TestDriverExec_Error(t *testing.T) {
	sr, tracer := setupTracer(t)
	drv := &instrumentedDriver{
		inner:  &mockDriver{execErr: errors.New("connection refused")},
		cfg:    testConfig(),
		tracer: tracer,
	}

	err := drv.Exec(context.Background(), "INSERT INTO users VALUES ($1)", nil, nil)
	if err == nil {
		t.Fatal("expected error")
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Status().Code != codes.Error {
		t.Errorf("span status = %v, want Error", spans[0].Status().Code)
	}
}

// --- instrumentedDriver.Query -----------------------------------------------

func TestDriverQuery_SpanAttributes(t *testing.T) {
	sr, tracer := setupTracer(t)
	drv := &instrumentedDriver{
		inner:  &mockDriver{},
		cfg:    testConfig(),
		tracer: tracer,
	}

	if err := drv.Query(context.Background(), "SELECT id FROM users WHERE active = $1", nil, nil); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name() != "DB SELECT" {
		t.Errorf("span name = %q, want %q", spans[0].Name(), "DB SELECT")
	}
}

// --- slow query detection ---------------------------------------------------

func TestDriverExec_SlowQuery(t *testing.T) {
	origNow := timeNow
	origSince := timeSince
	t.Cleanup(func() { timeNow = origNow; timeSince = origSince })

	fakeStart := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return fakeStart }
	timeSince = func(_ time.Time) time.Duration { return 500 * time.Millisecond }

	sr, tracer := setupTracer(t)
	drv := &instrumentedDriver{
		inner:  &mockDriver{},
		cfg:    testConfig(), // SlowThreshold = 100ms
		tracer: tracer,
	}

	if err := drv.Exec(context.Background(), "SELECT 1", nil, nil); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}

	events := spans[0].Events()
	found := false
	for _, e := range events {
		if e.Name == "slow_query" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected slow_query span event, not found")
	}
}

func TestTxExec_SlowQuery(t *testing.T) {
	origNow := timeNow
	origSince := timeSince
	t.Cleanup(func() { timeNow = origNow; timeSince = origSince })

	fakeStart := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return fakeStart }
	timeSince = func(_ time.Time) time.Duration { return 500 * time.Millisecond }

	sr, tracer := setupTracer(t)
	mt := &mockTx{}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(), // SlowThreshold = 100ms
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Exec(context.Background(), "SELECT 1", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans (QUERY + TX), got %d", len(spans))
	}
	assertHasEvent(t, spans[0], "slow_query")
}

// --- Tx / Commit / Rollback -------------------------------------------------

func TestDriverTx_CommitSpans(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Exec(context.Background(), "UPDATE users SET name=$1 WHERE id=$2", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans (UPDATE + TX), got %d", len(spans))
	}

	if spans[0].Name() != "DB UPDATE" {
		t.Errorf("first span = %q, want %q", spans[0].Name(), "DB UPDATE")
	}
	if spans[1].Name() != "DB TX" {
		t.Errorf("second span = %q, want %q", spans[1].Name(), "DB TX")
	}
}

func TestDriverTx_Rollback(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span (TX), got %d", len(spans))
	}

	assertSpanAttr(t, spans[0], "db.tx.rollback", true)
}

func TestDriverTx_CommitError(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{commitErr: errors.New("commit failed")}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("expected commit error")
	}
	// Commit failure should not end tx span immediately.
	if ended := sr.Ended(); len(ended) != 0 {
		t.Fatalf("expected 0 ended spans after failed commit, got %d", len(ended))
	}
	// Caller can rollback and keep tx-level outcomes on the same parent span.
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback after failed commit: %v", err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 ended span (TX), got %d", len(spans))
	}
	if spans[0].Status().Code != codes.Error {
		t.Errorf("span status = %v, want Error", spans[0].Status().Code)
	}
	assertSpanAttr(t, spans[0], "db.tx.rollback", true)
	assertHasEvent(t, spans[0], "exception")
}

func TestDriverTx_RollbackError(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{rollbackErr: errors.New("rollback failed")}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err == nil {
		t.Fatal("expected rollback error")
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span (TX), got %d", len(spans))
	}
	if spans[0].Status().Code != codes.Error {
		t.Errorf("span status = %v, want Error", spans[0].Status().Code)
	}
	assertSpanAttr(t, spans[0], "db.tx.rollback", true)
	assertHasEvent(t, spans[0], "exception")
}

func TestDriverTx_RollbackTwice_EndIdempotent(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected tx span to end once, got %d ended spans", len(spans))
	}
}

func TestDriverTx_Error(t *testing.T) {
	sr, tracer := setupTracer(t)
	drv := &instrumentedDriver{
		inner:  &mockDriver{txErr: errors.New("too many connections")},
		cfg:    testConfig(),
		tracer: tracer,
	}

	_, err := drv.Tx(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Status().Code != codes.Error {
		t.Errorf("span status = %v, want Error", spans[0].Status().Code)
	}
}

// --- Tx statement span parenting -------------------------------------------

func TestDriverTx_StatementSpanIsChildOfTxSpan(t *testing.T) {
	sr, tracer := setupTracer(t)
	mt := &mockTx{}
	drv := &instrumentedDriver{
		inner:  &mockDriver{tx: mt},
		cfg:    testConfig(),
		tracer: tracer,
	}

	tx, err := drv.Tx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Exec(context.Background(), "INSERT INTO orders VALUES ($1)", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Query(context.Background(), "SELECT id FROM orders", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	spans := sr.Ended()
	if len(spans) != 3 {
		t.Fatalf("expected 3 spans (INSERT + SELECT + TX), got %d", len(spans))
	}

	txSpan := spans[2]
	if txSpan.Name() != "DB TX" {
		t.Fatalf("last span = %q, want %q", txSpan.Name(), "DB TX")
	}
	txSpanID := txSpan.SpanContext().SpanID()

	for _, s := range spans[:2] {
		parentID := s.Parent().SpanID()
		if parentID != txSpanID {
			t.Errorf("span %q parent = %s, want tx span %s", s.Name(), parentID, txSpanID)
		}
	}
}

// --- assertion helpers ------------------------------------------------------

func assertSpanAttr(t *testing.T, s sdktrace.ReadOnlySpan, key string, want any) {
	t.Helper()
	for _, a := range s.Attributes() {
		if string(a.Key) == key {
			switch w := want.(type) {
			case string:
				if a.Value.AsString() != w {
					t.Errorf("attr %q = %q, want %q", key, a.Value.AsString(), w)
				}
			case bool:
				if a.Value.AsBool() != w {
					t.Errorf("attr %q = %v, want %v", key, a.Value.AsBool(), w)
				}
			}
			return
		}
	}
	t.Errorf("attribute %q not found", key)
}

func assertHasEvent(t *testing.T, s sdktrace.ReadOnlySpan, name string) {
	t.Helper()
	for _, e := range s.Events() {
		if e.Name == name {
			return
		}
	}
	t.Errorf("event %q not found", name)
}
