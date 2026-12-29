package data

import (
	"context"
	stdsql "database/sql"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	entmigrate "entgo.io/ent/dialect/sql/schema"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/migrate"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	_ "github.com/mattn/go-sqlite3"
)

const (
	maxPostgresIdentifierBytes = 63
	maxMySQLInnoDBKeyBytes     = 3072
)

type expectedIndex struct {
	table   string
	name    string
	columns []string
	unique  bool
}

var expectedAddedIndexes = []expectedIndex{
	{
		table:   "rbac_roles",
		name:    "rbacrole_tenant_id",
		columns: []string{"tenant_id"},
	},
	{
		table:   "rbac_roles",
		name:    "rbacrole_role_template_id_tenant_id",
		columns: []string{"role_template_id", "tenant_id"},
	},
	{
		table:   "rbac_bindings",
		name:    "rbacbinding_tenant_id_role_id",
		columns: []string{"tenant_id", "role_id"},
	},
	{
		table:   "rbac_bindings",
		name:    "rbacbinding_account_id_tenant_id",
		columns: []string{"account_id", "tenant_id"},
	},
	{
		table:   "rbac_audits",
		name:    "rbacaudit_tenant_id_event_type",
		columns: []string{"tenant_id", "event_type"},
	},
	{
		table:   "rbac_resource_whitelist_members",
		name:    "idx_rbac_whitelist_member_tenant_account_type",
		columns: []string{"tenant_id", "account_id", "resource_type"},
	},
}

// estimateMySQLUTF8MB4IndexKeyBytes estimates the worst-case MySQL/TiDB InnoDB
// secondary index key length in bytes under utf8mb4 (4 bytes/char).
func estimateMySQLUTF8MB4IndexKeyBytes(idx *entmigrate.Index) int {
	total := 0
	for _, col := range idx.Columns {
		switch col.Type {
		case field.TypeUUID:
			// Ent maps UUID to char(36) binary under the table charset (utf8mb4).
			total += 36 * 4
		case field.TypeString:
			size := col.Size
			if size <= 0 || size > 255 {
				size = 255
			}
			// VARCHAR length prefix (2 bytes) + 4 bytes per utf8mb4 char.
			total += int(size)*4 + 2
		case field.TypeEnum:
			if len(col.Enums) <= 255 {
				total += 1
			} else {
				total += 2
			}
		case field.TypeBool, field.TypeInt8, field.TypeUint8:
			total += 1
		case field.TypeInt16, field.TypeUint16:
			total += 2
		case field.TypeInt32, field.TypeUint32, field.TypeFloat32:
			total += 4
		case field.TypeInt, field.TypeInt64, field.TypeUint, field.TypeUint64, field.TypeFloat64, field.TypeTime:
			total += 8
		default:
			total += 255*4 + 2
		}
		if col.Nullable {
			total++
		}
	}
	return total
}

func TestRBACSchemaIndexesMetadataAndLimits(t *testing.T) {
	tablesByName := make(map[string]*entmigrate.Table, len(migrate.Tables))
	indexesByTable := make(map[string]map[string]*entmigrate.Index, len(migrate.Tables))

	for _, tbl := range migrate.Tables {
		tablesByName[tbl.Name] = tbl
		idxMap := make(map[string]*entmigrate.Index, len(tbl.Indexes))
		for _, idx := range tbl.Indexes {
			idxMap[idx.Name] = idx
			// Guard every table/index against MySQL/TiDB utf8mb4 3072-byte key limit.
			if keyBytes := estimateMySQLUTF8MB4IndexKeyBytes(idx); keyBytes > maxMySQLInnoDBKeyBytes {
				t.Errorf("index %q on %s exceeds MySQL/TiDB utf8mb4 %d-byte key limit (estimated %d bytes)",
					idx.Name, tbl.Name, maxMySQLInnoDBKeyBytes, keyBytes)
			}
		}
		indexesByTable[tbl.Name] = idxMap
	}

	// rbac_role_templates intentionally has no secondary indexes.
	if tplTable, ok := tablesByName["rbac_role_templates"]; !ok {
		t.Fatalf("table %q not found in migrate.Tables", "rbac_role_templates")
	} else if len(tplTable.Indexes) != 0 {
		t.Errorf("expected rbac_role_templates to have no secondary indexes, got %d", len(tplTable.Indexes))
	}

	for _, want := range expectedAddedIndexes {
		// PostgreSQL truncates identifiers at 63 bytes; MySQL rejects > 64 bytes.
		if len(want.name) > maxPostgresIdentifierBytes {
			t.Errorf("index %q on %s exceeds %d-byte PostgreSQL identifier limit (%d bytes)",
				want.name, want.table, maxPostgresIdentifierBytes, len(want.name))
		}
		idxMap, ok := indexesByTable[want.table]
		if !ok {
			t.Fatalf("table %q not found in migrate.Tables", want.table)
		}
		got, ok := idxMap[want.name]
		if !ok {
			t.Fatalf("index %q not found on table %q in migrate.Tables", want.name, want.table)
		}
		if got.Unique != want.unique {
			t.Errorf("index %q on %s: unique=%v, want %v", want.name, want.table, got.Unique, want.unique)
		}
		cols := make([]string, 0, len(got.Columns))
		for _, c := range got.Columns {
			cols = append(cols, c.Name)
		}
		if !slices.Equal(cols, want.columns) {
			t.Errorf("index %q on %s: columns=%v, want %v", want.name, want.table, cols, want.columns)
		}
	}
}

type recordedSQL struct {
	op    string
	query string
	args  []any
}

type sqlRecorderDriver struct {
	dialect.Driver
	mu      sync.Mutex
	records []recordedSQL
}

func (d *sqlRecorderDriver) record(op, query string, args any) {
	var argSlice []any
	if s, ok := args.([]any); ok {
		argSlice = append([]any(nil), s...)
	}
	d.mu.Lock()
	d.records = append(d.records, recordedSQL{op: op, query: query, args: argSlice})
	d.mu.Unlock()
}

func (d *sqlRecorderDriver) reset() {
	d.mu.Lock()
	d.records = nil
	d.mu.Unlock()
}

func (d *sqlRecorderDriver) snapshot() []recordedSQL {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]recordedSQL(nil), d.records...)
}

func (d *sqlRecorderDriver) Exec(ctx context.Context, query string, args, v any) error {
	d.record("exec", query, args)
	return d.Driver.Exec(ctx, query, args, v)
}

func (d *sqlRecorderDriver) Query(ctx context.Context, query string, args, v any) error {
	d.record("query", query, args)
	return d.Driver.Query(ctx, query, args, v)
}

func (d *sqlRecorderDriver) Tx(ctx context.Context) (dialect.Tx, error) {
	tx, err := d.Driver.Tx(ctx)
	if err != nil {
		return nil, err
	}
	return &sqlRecorderTx{Tx: tx, recorder: d}, nil
}

type sqlRecorderTx struct {
	dialect.Tx
	recorder *sqlRecorderDriver
}

func (t *sqlRecorderTx) Exec(ctx context.Context, query string, args, v any) error {
	t.recorder.record("exec", query, args)
	return t.Tx.Exec(ctx, query, args, v)
}

func (t *sqlRecorderTx) Query(ctx context.Context, query string, args, v any) error {
	t.recorder.record("query", query, args)
	return t.Tx.Query(ctx, query, args, v)
}

func isDDLStatement(query string) bool {
	upper := strings.ToUpper(strings.TrimSpace(query))
	return strings.HasPrefix(upper, "CREATE ") ||
		strings.HasPrefix(upper, "ALTER ") ||
		strings.HasPrefix(upper, "DROP ")
}

func TestRBACSchemaIndexesMigrationIdempotencyAndQueryPlans(t *testing.T) {
	ctx := context.Background()
	dsn := fmt.Sprintf("file:idx-test-%s?mode=memory&cache=shared&_fk=1", uuid.NewString())
	drv, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { drv.Close() })

	recorder := &sqlRecorderDriver{Driver: drv}
	client := enterprise_ent.NewClient(enterprise_ent.Driver(recorder))
	if err := client.Schema.Create(ctx); err != nil {
		t.Fatalf("initial Schema.Create failed: %v", err)
	}

	// Seed baseline rows to verify upgrade migration preserves existing data
	// and to support executing real repository methods below.
	tenantID := uuid.New()
	otherTenantID := uuid.New()
	ownerTemplateID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)
	customTemplateID := uuid.New()
	accountID := uuid.New()
	resourceID := uuid.New()

	if err := client.RBACRoleTemplate.Create().
		SetID(customTemplateID).
		SetType("workspace").
		SetCategory("global_custom").
		SetName("Custom Template").
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	ownerRole, err := client.RBACRole.Create().
		SetTenantID(tenantID).
		SetRoleTemplateID(ownerTemplateID).
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalSystemDefault).
		SetName("Workspace Owner").
		SetIsBuiltin(true).
		Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deletableRole, err := client.RBACRole.Create().
		SetTenantID(tenantID).
		SetRoleTemplateID(customTemplateID).
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalCustom).
		SetName("Custom Role").
		Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RBACBinding.Create().
		SetTenantID(tenantID).
		SetAccountID(accountID).
		SetRoleID(ownerRole.ID).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.RBACBinding.Create().
		SetTenantID(tenantID).
		SetAccountID(accountID).
		SetRoleID(deletableRole.ID).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.RBACAudit.Create().
		SetTenantID(tenantID).
		SetAccountID(accountID).
		SetEventType(accessPolicyBootstrapEventType).
		SetResourceType(accessPolicyBootstrapResourceType).
		SetAction(accessPolicyBootstrapAction).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.RBACResourceWhitelistMember.Create().
		SetTenantID(tenantID).
		SetResourceType("app").
		SetResourceID(resourceID).
		SetAccountID(accountID).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}

	rawDB := drv.DB()

	// Simulate an existing deployment created before these 6 indexes existed:
	// drop all newly added indexes, then re-run Schema.Create.
	for _, idx := range expectedAddedIndexes {
		if _, err := rawDB.ExecContext(ctx, fmt.Sprintf(`DROP INDEX "%s"`, idx.name)); err != nil {
			t.Fatalf("drop index %q: %v", idx.name, err)
		}
	}

	recorder.reset()
	if err := client.Schema.Create(ctx); err != nil {
		t.Fatalf("upgrade Schema.Create failed: %v", err)
	}
	var upgradeDDL int
	for _, rec := range recorder.snapshot() {
		if isDDLStatement(rec.query) {
			upgradeDDL++
		}
	}
	if upgradeDDL != len(expectedAddedIndexes) {
		t.Fatalf("expected upgrade Schema.Create to issue %d CREATE INDEX DDL statements, got %d", len(expectedAddedIndexes), upgradeDDL)
	}

	// Second Schema.Create must be a true zero-DDL no-op.
	recorder.reset()
	if err := client.Schema.Create(ctx); err != nil {
		t.Fatalf("second Schema.Create failed: %v", err)
	}
	for _, rec := range recorder.snapshot() {
		if isDDLStatement(rec.query) {
			t.Errorf("second Schema.Create unexpectedly executed DDL: %s", rec.query)
		}
	}

	// Verify pre-existing data survived migration.
	if n, err := client.RBACRole.Query().Where(rbacrole.IDEQ(ownerRole.ID)).Count(ctx); err != nil || n != 1 {
		t.Fatalf("expected existing role row after migration, got count=%d err=%v", n, err)
	}

	// Verify actual indexes created in SQLite match expected column sequences.
	for _, want := range expectedAddedIndexes {
		cols := sqliteIndexColumns(t, rawDB, want.name)
		if !slices.Equal(cols, want.columns) {
			t.Errorf("SQLite index %q on %s: columns=%v, want %v", want.name, want.table, cols, want.columns)
		}
	}

	// Seed realistic multi-tenant / multi-role / multi-resource cardinality and
	// run ANALYZE so SQLite's cost-based planner uses real selectivity statistics
	// rather than 1-row heuristics (which favor ORDER BY / DISTINCT prefix indexes).
	rbacRepository := NewRBACRepo(&Data{enterpriseClient: client}, nil).(*rbacRepo)
	policyRepository := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil).(*accessPolicyRepo)
	if err := rbacRepository.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
		t.Fatal(err)
	}
	extraRoles := make([]*enterprise_ent.RBACRoleCreate, 0, 200)
	for i := 0; i < 20; i++ {
		tID := uuid.New()
		for j := 0; j < 10; j++ {
			extraRoles = append(extraRoles, client.RBACRole.Create().
				SetTenantID(tID).
				SetType(rbacrole.TypeWorkspace).
				SetCategory(rbacrole.CategoryGlobalCustom).
				SetName(fmt.Sprintf("role-%d-%d", i, j)))
		}
	}
	if err := client.RBACRole.CreateBulk(extraRoles...).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	extraBindings := make([]*enterprise_ent.RBACBindingCreate, 0, 400)
	for i := 0; i < 40; i++ {
		r, err := client.RBACRole.Create().
			SetTenantID(tenantID).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalCustom).
			SetName(fmt.Sprintf("tenant-role-%d", i)).
			Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 10; j++ {
			extraBindings = append(extraBindings, client.RBACBinding.Create().
				SetTenantID(tenantID).
				SetAccountID(uuid.New()).
				SetRoleID(r.ID))
		}
	}
	if err := client.RBACBinding.CreateBulk(extraBindings...).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	extraAudits := make([]*enterprise_ent.RBACAuditCreate, 0, 100)
	for i := 0; i < 100; i++ {
		extraAudits = append(extraAudits, client.RBACAudit.Create().
			SetTenantID(tenantID).
			SetAccountID(accountID).
			SetEventType(fmt.Sprintf("event_%d", i)).
			SetResourceType(accessPolicyBootstrapResourceType).
			SetAction("update"))
	}
	if err := client.RBACAudit.CreateBulk(extraAudits...).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	extraWhitelist := make([]*enterprise_ent.RBACResourceWhitelistMemberCreate, 0, 200)
	for i := 0; i < 200; i++ {
		extraWhitelist = append(extraWhitelist, client.RBACResourceWhitelistMember.Create().
			SetTenantID(tenantID).
			SetResourceType("app").
			SetResourceID(uuid.New()).
			SetAccountID(uuid.New()))
	}
	if err := client.RBACResourceWhitelistMember.CreateBulk(extraWhitelist...).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatalf("ANALYZE failed: %v", err)
	}

	// Exercise real repository / Ent query builders, capture the exact SQL they emit,
	// and verify SQLite's EXPLAIN QUERY PLAN selects the expected index for each path.

	assertPlanUsesIndex := func(t *testing.T, recs []recordedSQL, tableSubstr, opPrefix, wantIndex string) {
		t.Helper()
		var matched []recordedSQL
		for _, rec := range recs {
			upper := strings.ToUpper(strings.TrimSpace(rec.query))
			if strings.HasPrefix(upper, opPrefix) && strings.Contains(rec.query, tableSubstr) {
				matched = append(matched, rec)
			}
		}
		if len(matched) == 0 {
			t.Fatalf("no recorded %s statement targeting %s (recorded %d statements)", opPrefix, tableSubstr, len(recs))
		}
		for _, rec := range matched {
			plan := explainQueryPlan(t, rawDB, rec.query, rec.args...)
			if !strings.Contains(plan, wantIndex) {
				t.Errorf("recorded SQL did not use expected index %q:\nSQL:  %s\nPlan: %s", wantIndex, rec.query, plan)
			}
		}
	}

	t.Run("rbac_roles_ensure_builtin", func(t *testing.T) {
		recorder.reset()
		if err := rbacRepository.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_roles`", "SELECT ", "rbacrole_role_template_id_tenant_id")
	})

	t.Run("rbac_roles_list_by_tenant", func(t *testing.T) {
		recorder.reset()
		if _, _, err := rbacRepository.ListRoles(ctx, tenantID.String(), biz.RBACListOption{
			PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 20},
		}); err != nil {
			t.Fatal(err)
		}
		// ListRoles first calls ensureBuiltinRoles (role_template_id_tenant_id), then COUNT + SELECT by tenant_id.
		var tenantQueries []recordedSQL
		for _, rec := range recorder.snapshot() {
			if strings.Contains(rec.query, "`rbac_roles`") && !strings.Contains(rec.query, "role_template_id") {
				tenantQueries = append(tenantQueries, rec)
			}
		}
		assertPlanUsesIndex(t, tenantQueries, "`rbac_roles`", "SELECT ", "rbacrole_tenant_id")
	})

	t.Run("rbac_roles_name_exists", func(t *testing.T) {
		recorder.reset()
		if _, err := rbacRepository.RoleNameExists(ctx, tenantID.String(), biz.RBACRoleTypeWorkspace, "Workspace Owner"); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_roles`", "SELECT ", "rbacrole_tenant_id")
	})

	t.Run("resource_admin_account_ids", func(t *testing.T) {
		recorder.reset()
		if _, err := policyRepository.resourceAdminAccountIDs(ctx, tenantID); err != nil {
			t.Fatal(err)
		}
		recs := recorder.snapshot()
		assertPlanUsesIndex(t, recs, "`rbac_roles`", "SELECT ", "rbacrole_role_template_id_tenant_id")
		assertPlanUsesIndex(t, recs, "`rbac_bindings`", "SELECT ", "rbacbinding_tenant_id_role_id")
	})

	t.Run("rbac_bindings_count_and_list_by_role", func(t *testing.T) {
		recorder.reset()
		if _, err := rbacRepository.CountBindingsByRoleID(ctx, tenantID.String(), ownerRole.ID.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := rbacRepository.ListBindingsByRoleID(ctx, tenantID.String(), ownerRole.ID.String()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := rbacRepository.ListBindingsByRoleIDPage(ctx, tenantID.String(), ownerRole.ID.String(), biz.RBACListOption{
			PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 20},
		}); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_bindings`", "SELECT ", "rbacbinding_tenant_id_role_id")
	})

	t.Run("rbac_bindings_cross_tenant_by_account", func(t *testing.T) {
		// Matches POST /inner/api/rbac/accounts/rbac-roles query shape via real Ent query builder.
		recorder.reset()
		var rows []struct {
			TenantID uuid.UUID `json:"tenant_id"`
			RoleID   uuid.UUID `json:"role_id"`
		}
		if err := client.RBACBinding.Query().
			Where(
				rbacbinding.AccountIDEQ(accountID),
				rbacbinding.TenantIDIn(tenantID, otherTenantID),
			).
			Select(rbacbinding.FieldTenantID, rbacbinding.FieldRoleID).
			Scan(ctx, &rows); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_bindings`", "SELECT ", "rbacbinding_account_id_tenant_id")
	})

	t.Run("rbac_audits_bootstrap_markers", func(t *testing.T) {
		recorder.reset()
		if _, err := policyRepository.hasAccessPolicyBootstrapMarker(ctx, tenantID); err != nil {
			t.Fatal(err)
		}
		if _, err := policyRepository.hasWorkspaceAccessPolicyBootstrapMarker(ctx, tenantID); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_audits`", "SELECT ", "rbacaudit_tenant_id_event_type")
	})

	t.Run("rbac_whitelist_list_resources_by_account", func(t *testing.T) {
		recorder.reset()
		if _, err := policyRepository.ListResourceWhitelistResourceIDs(ctx, tenantID.String(), biz.RBACResourceTypeApp, accountID.String()); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_resource_whitelist_members`", "SELECT ", "idx_rbac_whitelist_member_tenant_account_type")
	})

	t.Run("rbac_whitelist_delete_by_tenant_account", func(t *testing.T) {
		recorder.reset()
		if err := policyRepository.DeleteMemberAccessPolicyBindings(ctx, tenantID.String(), accountID.String()); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_resource_whitelist_members`", "DELETE ", "idx_rbac_whitelist_member_tenant_account_type")
	})

	t.Run("rbac_roles_clear_role_template_on_delete", func(t *testing.T) {
		recorder.reset()
		if err := rbacRepository.DeleteRoleTemplate(ctx, customTemplateID.String()); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_roles`", "UPDATE ", "rbacrole_role_template_id_tenant_id")
	})

	t.Run("rbac_bindings_delete_by_role", func(t *testing.T) {
		recorder.reset()
		if err := rbacRepository.DeleteRole(ctx, tenantID.String(), deletableRole.ID.String()); err != nil {
			t.Fatal(err)
		}
		assertPlanUsesIndex(t, recorder.snapshot(), "`rbac_bindings`", "DELETE ", "rbacbinding_tenant_id_role_id")
	})
}

func sqliteIndexColumns(t *testing.T, db *stdsql.DB, indexName string) []string {
	t.Helper()
	rows, err := db.Query(fmt.Sprintf(`PRAGMA index_info("%s")`, indexName))
	if err != nil {
		t.Fatalf("PRAGMA index_info(%q): %v", indexName, err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var seqno, cid int
		var name string
		if err := rows.Scan(&seqno, &cid, &name); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return cols
}

func explainQueryPlan(t *testing.T, db *stdsql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN failed for %q: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
