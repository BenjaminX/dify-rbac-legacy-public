package data

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/enttest"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/test/testdb"
	_ "github.com/mattn/go-sqlite3"
)

func TestListBoundRolesByAccountsReadOnly(t *testing.T) {
	ctx := context.Background()
	var statements []string
	ds := testdb.NewTestDataSourceForTest(t)
	source, err := ds.GetSource()
	if err != nil {
		t.Fatal(err)
	}
	client := enttest.Open(t, string(ds.GetDriver()), source,
		enttest.WithOptions(enterprise_ent.Debug(), enterprise_ent.Log(func(args ...any) {
			statements = append(statements, fmt.Sprint(args...))
		})))
	t.Cleanup(func() { client.Close() })
	repo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
	uc := biz.NewRBACUsecase(repo, nil, nil)
	tenantID, otherTenantID := uuid.New(), uuid.New()
	accountID, emptyAccountID := uuid.New(), uuid.New()
	createRole := func(tenant uuid.UUID, name string, createdAt time.Time) uuid.UUID {
		t.Helper()
		role, err := client.RBACRole.Create().SetTenantID(tenant).
			SetName(name).SetType(rbacrole.TypeWorkspace).SetCategory(rbacrole.CategoryGlobalCustom).
			SetPermissionKeys([]string{}).SetCreatedAt(createdAt).Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return role.ID
	}
	bind := func(account, role uuid.UUID) {
		t.Helper()
		if err := client.RBACBinding.Create().SetTenantID(tenantID).SetAccountID(account).SetRoleID(role).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A bound role outside the first 1000 rows must still be returned.
	olderCreatedAt := time.Date(2025, 1, 1, 0, 0, 1, 0, time.UTC)
	newerCreatedAt := time.Date(2025, 1, 1, 0, 0, 2, 0, time.UTC)
	for i := 0; i < 1001; i++ {
		createRole(tenantID, fmt.Sprintf("unbound-%d", i), olderCreatedAt)
	}
	first := createRole(tenantID, "bound-a", newerCreatedAt)
	second := createRole(tenantID, "bound-b", newerCreatedAt)
	foreign := createRole(otherTenantID, "foreign", newerCreatedAt)
	bind(accountID, first)
	bind(accountID, second)
	bind(accountID, foreign)    // Corrupt cross-tenant bindings must not expose roles.
	bind(accountID, uuid.New()) // Missing roles are ignored.

	checkQueries := func(want int) {
		t.Helper()
		if len(statements) != want {
			t.Fatalf("got %d database statements, want %d: %v", len(statements), want, statements)
		}
		for _, statement := range statements {
			if !strings.Contains(statement, "query=SELECT") || strings.Contains(statement, "COUNT(") {
				t.Fatalf("expected read-only lookup without count, got %s", statement)
			}
		}
	}
	statements = nil
	result, err := uc.ListBoundRolesByAccounts(ctx, tenantID.String(), []string{accountID.String(), emptyAccountID.String(), accountID.String()})
	if err != nil {
		t.Fatal(err)
	}
	checkQueries(2)
	roles := result[accountID.String()]
	if len(result) != 2 || len(roles) != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if roles[0].ID > roles[1].ID {
		t.Fatal("roles are not sorted")
	}
	gotIDs := map[string]bool{roles[0].ID: true, roles[1].ID: true}
	if !gotIDs[first.String()] || !gotIDs[second.String()] {
		t.Fatalf("unexpected roles: %+v", roles)
	}
	if empty := result[emptyAccountID.String()]; empty == nil || len(empty) != 0 {
		t.Fatalf("expected empty slice, got %v", empty)
	}

	statements = nil
	result, err = uc.ListBoundRolesByAccounts(ctx, tenantID.String(), []string{emptyAccountID.String()})
	if err != nil {
		t.Fatal(err)
	}
	checkQueries(1)
	if result[emptyAccountID.String()] == nil {
		t.Fatal("missing empty account result")
	}

	statements = nil
	result, err = uc.ListBoundRolesByAccounts(ctx, tenantID.String(), nil)
	if err != nil || len(result) != 0 {
		t.Fatalf("empty request: %v, %v", result, err)
	}
	checkQueries(0)
}

type lookupRecordingDriver struct {
	dialect.Driver
	queries []string
	calls   [][]any
	failAt  int
}

func (d *lookupRecordingDriver) Query(ctx context.Context, query string, args, result any) error {
	values := args.([]any)
	d.queries = append(d.queries, query)
	d.calls = append(d.calls, append([]any(nil), values...))
	if d.failAt == len(d.calls) {
		return errors.New("lookup failed")
	}
	// Exercise real Ent SQL generation without depending on SQLite's lower
	// variable limit or creating tens of thousands of fixture records.
	query = strings.SplitN(query, " WHERE ", 2)[0] + " WHERE 0"
	return d.Driver.Query(ctx, query, []any{}, result)
}

func TestRoleLookupsBatchSQLParameters(t *testing.T) {
	cases := []struct {
		kind             string
		hasLeadingScope  bool
		forbidPermColumn bool
		requireSelect    []string
	}{
		{kind: "members", hasLeadingScope: true},
		{kind: "roles", hasLeadingScope: true},
		{kind: "account_tenants", hasLeadingScope: true, requireSelect: []string{"tenant_id", "role_id"}},
		{kind: "role_summaries", hasLeadingScope: false, forbidPermColumn: true},
		{kind: "tenant_role_summaries", hasLeadingScope: true, forbidPermColumn: true},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			ctx := context.Background()
			ds := testdb.NewTestDataSourceForTest(t)
			source, err := ds.GetSource()
			if err != nil {
				t.Fatal(err)
			}
			driver, err := sql.Open(string(ds.GetDriver()), source)
			if err != nil {
				t.Fatal(err)
			}
			schemaClient := enterprise_ent.NewClient(enterprise_ent.Driver(driver))
			if err := schemaClient.Schema.Create(ctx); err != nil {
				t.Fatal(err)
			}
			recorder := &lookupRecordingDriver{Driver: driver}
			client := enterprise_ent.NewClient(enterprise_ent.Driver(recorder))
			t.Cleanup(func() { client.Close() })
			repo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
			scopeID := uuid.NewString()
			ids := make([]string, 65_536)
			for i := range ids {
				ids[i] = uuid.NewString()
			}
			// A duplicate across the boundary must not create another parameter.
			ids = append(ids, ids[0])
			lookup := func() error {
				switch tc.kind {
				case "members":
					_, err := repo.ListBindingsByAccounts(ctx, scopeID, ids)
					return err
				case "roles":
					_, err := repo.GetRolesByTenantAndIDs(ctx, scopeID, ids)
					return err
				case "account_tenants":
					_, err := repo.ListBindingsByAccountAndTenants(ctx, scopeID, ids)
					return err
				case "role_summaries":
					_, err := repo.GetRoleSummariesByIDs(ctx, ids)
					return err
				case "tenant_role_summaries":
					_, err := repo.GetRoleSummariesByTenantAndIDs(ctx, scopeID, ids)
					return err
				default:
					t.Fatalf("unknown kind: %s", tc.kind)
					return nil
				}
			}
			if err := lookup(); err != nil {
				t.Fatal(err)
			}
			var got []string
			offset := 0
			if tc.hasLeadingScope {
				offset = 1
			}
			for i, call := range recorder.calls {
				if tc.hasLeadingScope && call[0] != uuid.MustParse(scopeID) {
					t.Fatalf("leading scope ID missing in batch %d: %v", i, call[0])
				}
				for _, value := range call[offset:] {
					got = append(got, value.(uuid.UUID).String())
				}
			}
			wantFirst := 60_000 + offset
			wantSecond := 5_536 + offset
			if len(recorder.calls) != 2 || len(recorder.calls[0]) != wantFirst || len(recorder.calls[1]) != wantSecond {
				t.Fatalf("unexpected batch sizes: got %d batches (%d, %d), want 2 (%d, %d)",
					len(recorder.calls), len(recorder.calls[0]), len(recorder.calls[len(recorder.calls)-1]), wantFirst, wantSecond)
			}
			if !reflect.DeepEqual(got, ids[:len(ids)-1]) {
				t.Fatal("IDs lost, duplicated, or reordered")
			}
			for _, q := range recorder.queries {
				if tc.forbidPermColumn && strings.Contains(q, "permission_keys") {
					t.Fatalf("summary query must exclude permission_keys: %s", q)
				}
				for _, col := range tc.requireSelect {
					if !strings.Contains(q, col) {
						t.Fatalf("query missing expected column %s: %s", col, q)
					}
				}
			}
			recorder.calls = nil
			recorder.queries = nil
			recorder.failAt = 2
			if err := lookup(); err == nil {
				t.Fatal("expected second batch error")
			}
		})
	}
}

func TestListBoundRoleSummariesByAccountTenantsReadOnly(t *testing.T) {
	ctx := context.Background()
	var statements []string
	client := enttest.Open(t, "sqlite3", "file:"+uuid.NewString()+"?mode=memory&cache=shared&_fk=1",
		enttest.WithOptions(enterprise_ent.Debug(), enterprise_ent.Log(func(args ...any) {
			statements = append(statements, fmt.Sprint(args...))
		})))
	t.Cleanup(func() { client.Close() })
	repo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
	uc := biz.NewRBACUsecase(repo, nil, nil)

	accountID := uuid.New()
	otherAccountID := uuid.New()
	tenantA := uuid.New()
	tenantB := uuid.New()
	tenantEmpty := uuid.New()
	tenantForeign := uuid.New()

	createRole := func(tenant uuid.UUID, name string, templateID *uuid.UUID, isBuiltin bool, perms []string) uuid.UUID {
		t.Helper()
		builder := client.RBACRole.Create().
			SetTenantID(tenant).
			SetName(name).
			SetDescription("desc-" + name).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalCustom).
			SetIsBuiltin(isBuiltin).
			SetPermissionKeys(perms)
		if templateID != nil {
			builder.SetRoleTemplateID(*templateID)
			builder.SetCategory(rbacrole.CategoryGlobalSystemDefault)
		}
		role, err := builder.Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return role.ID
	}
	bind := func(tenant, account, role uuid.UUID) {
		t.Helper()
		if err := client.RBACBinding.Create().
			SetTenantID(tenant).
			SetAccountID(account).
			SetRoleID(role).
			Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}

	ownerTpl := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)
	editorTpl := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor)
	memberTpl := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceMember)

	roleAMember := createRole(tenantA, "成员", &memberTpl, true, []string{biz.RBACPermissionAppLibraryAccess})
	roleAOwner := createRole(tenantA, "所有者", &ownerTpl, true, []string{biz.RBACPermissionWorkspaceRoleManage})
	roleACustom := createRole(tenantA, "Custom A", nil, false, []string{biz.RBACPermissionAppCreate})
	roleBEditor := createRole(tenantB, "编辑者", &editorTpl, true, []string{biz.RBACPermissionAppCreate})
	roleForeign := createRole(tenantForeign, "Foreign Role", nil, false, []string{biz.RBACPermissionWorkspaceRoleManage})
	roleOtherAccount := createRole(tenantA, "Other Account Role", nil, false, []string{biz.RBACPermissionAppCreate})

	// Bind roles in unsorted order in tenantA.
	bind(tenantA, accountID, roleACustom)
	bind(tenantA, accountID, roleAMember)
	bind(tenantA, accountID, roleAOwner)
	bind(tenantA, otherAccountID, roleOtherAccount)

	// Bind valid role + corrupt cross-tenant role + missing role in tenantB.
	bind(tenantB, accountID, roleBEditor)
	bind(tenantB, accountID, roleForeign)
	bind(tenantB, accountID, uuid.New())

	statements = nil
	result, err := uc.ListBoundRoleSummariesByAccountTenants(
		ctx,
		strings.ToUpper(accountID.String()),
		[]string{strings.ToUpper(tenantA.String()), tenantB.String(), tenantEmpty.String(), tenantA.String()},
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(statements) != 2 {
		t.Fatalf("got %d SQL statements, want 2: %v", len(statements), statements)
	}
	for _, stmt := range statements {
		if !strings.Contains(stmt, "query=SELECT") || strings.Contains(stmt, "COUNT(") {
			t.Fatalf("expected read-only SELECT without COUNT, got: %s", stmt)
		}
	}
	if !strings.Contains(statements[0], "tenant_id") || !strings.Contains(statements[0], "role_id") {
		t.Fatalf("binding query must select tenant_id and role_id: %s", statements[0])
	}
	if strings.Contains(statements[0], "`id`") || strings.Contains(statements[0], `"id"`) || strings.Contains(statements[0], "created_at") {
		t.Fatalf("binding query must only select tenant_id and role_id: %s", statements[0])
	}
	if strings.Contains(statements[1], "permission_keys") {
		t.Fatalf("role summary query must exclude permission_keys: %s", statements[1])
	}

	if len(result) != 3 {
		t.Fatalf("expected 3 tenants in result, got %d: %+v", len(result), result)
	}
	rolesA := result[tenantA.String()]
	if len(rolesA) != 3 {
		t.Fatalf("expected 3 roles in tenantA, got %d: %+v", len(rolesA), rolesA)
	}
	// Builtin roles must precede custom roles in canonical SortRBACRoles order: Owner -> Member -> Custom.
	if rolesA[0].ID != roleAOwner.String() || rolesA[1].ID != roleAMember.String() || rolesA[2].ID != roleACustom.String() {
		t.Fatalf("unexpected tenantA role order: [%s, %s, %s]", rolesA[0].ID, rolesA[1].ID, rolesA[2].ID)
	}
	for _, role := range rolesA {
		if len(role.PermissionKeys) != 0 {
			t.Fatalf("expected empty PermissionKeys on summary role %s, got %v", role.ID, role.PermissionKeys)
		}
	}

	rolesB := result[tenantB.String()]
	if len(rolesB) != 1 || rolesB[0].ID != roleBEditor.String() {
		t.Fatalf("expected only tenantB's editor role (cross-tenant corrupt binding filtered), got %+v", rolesB)
	}
	if rolesB[0].RoleTag != biz.RBACRoleTagWorkspaceEditor || len(rolesB[0].PermissionKeys) != 0 {
		t.Fatalf("unexpected tenantB role summary: %+v", rolesB[0])
	}

	rolesEmpty := result[tenantEmpty.String()]
	if rolesEmpty == nil || len(rolesEmpty) != 0 {
		t.Fatalf("expected non-nil empty slice for unbound tenant, got %#v", rolesEmpty)
	}

	// Unbound tenant skips the second rbac_roles SQL query entirely.
	statements = nil
	result, err = uc.ListBoundRoleSummariesByAccountTenants(ctx, accountID.String(), []string{tenantEmpty.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 1 {
		t.Fatalf("expected 1 SQL query when no bindings exist, got %d: %v", len(statements), statements)
	}
	if result[tenantEmpty.String()] == nil || len(result[tenantEmpty.String()]) != 0 {
		t.Fatalf("expected non-nil empty slice for unbound tenant, got %#v", result[tenantEmpty.String()])
	}

	// Empty tenant list executes 0 SQL statements.
	statements = nil
	result, err = uc.ListBoundRoleSummariesByAccountTenants(ctx, accountID.String(), nil)
	if err != nil || len(result) != 0 {
		t.Fatalf("unexpected result for empty tenant list: %v, %v", result, err)
	}
	if len(statements) != 0 {
		t.Fatalf("expected 0 SQL queries for empty tenant list, got %d", len(statements))
	}
}

func TestListBoundRoleSummariesByAccountsExcludesPermissionKeys(t *testing.T) {
	ctx := context.Background()
	var statements []string
	client := enttest.Open(t, "sqlite3", "file:"+uuid.NewString()+"?mode=memory&cache=shared&_fk=1",
		enttest.WithOptions(enterprise_ent.Debug(), enterprise_ent.Log(func(args ...any) {
			statements = append(statements, fmt.Sprint(args...))
		})))
	t.Cleanup(func() { client.Close() })
	repo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
	uc := biz.NewRBACUsecase(repo, nil, nil)

	tenantID := uuid.New()
	accountID := uuid.New()
	emptyAccountID := uuid.New()
	role, err := client.RBACRole.Create().
		SetTenantID(tenantID).
		SetName("Ops").
		SetDescription("ops role").
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalCustom).
		SetPermissionKeys([]string{biz.RBACPermissionAppCreate, biz.RBACPermissionDatasetCreate}).
		Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RBACBinding.Create().
		SetTenantID(tenantID).
		SetAccountID(accountID).
		SetRoleID(role.ID).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}

	statements = nil
	summaryResult, err := uc.ListBoundRoleSummariesByAccounts(ctx, tenantID.String(), []string{accountID.String(), emptyAccountID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 2 {
		t.Fatalf("got %d SQL statements, want 2: %v", len(statements), statements)
	}
	if strings.Contains(statements[1], "permission_keys") {
		t.Fatalf("summary query must exclude permission_keys column: %s", statements[1])
	}
	roles := summaryResult[accountID.String()]
	if len(roles) != 1 || roles[0].ID != role.ID.String() || roles[0].Name != "Ops" || roles[0].Type != biz.RBACRoleTypeWorkspace {
		t.Fatalf("unexpected summary roles: %+v", roles)
	}
	if len(roles[0].PermissionKeys) != 0 {
		t.Fatalf("expected summary role to have empty PermissionKeys, got %v", roles[0].PermissionKeys)
	}
	if summaryResult[emptyAccountID.String()] == nil || len(summaryResult[emptyAccountID.String()]) != 0 {
		t.Fatalf("expected non-nil empty slice for unbound account, got %#v", summaryResult[emptyAccountID.String()])
	}

	// Contrast with full lookup which includes permission_keys.
	statements = nil
	fullResult, err := uc.ListBoundRolesByAccounts(ctx, tenantID.String(), []string{accountID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 2 || !strings.Contains(statements[1], "permission_keys") {
		t.Fatalf("expected full query to select permission_keys: %v", statements)
	}
	if len(fullResult[accountID.String()]) != 1 || len(fullResult[accountID.String()][0].PermissionKeys) != 2 {
		t.Fatalf("expected full role to keep 2 permission keys, got %+v", fullResult[accountID.String()])
	}

	// Uppercase and mixed-case UUID inputs must resolve consistently in both
	// summary and full lookup paths rather than returning empty slices.
	upperAccountID := strings.ToUpper(accountID.String())
	lowerAccountID := accountID.String()

	summaryUpperOnly, err := uc.ListBoundRoleSummariesByAccounts(ctx, tenantID.String(), []string{upperAccountID})
	if err != nil {
		t.Fatal(err)
	}
	if len(summaryUpperOnly[upperAccountID]) != 1 || summaryUpperOnly[upperAccountID][0].ID != role.ID.String() {
		t.Fatalf("summary uppercase-only lookup failed: %+v", summaryUpperOnly)
	}

	summaryMixed, err := uc.ListBoundRoleSummariesByAccounts(ctx, tenantID.String(), []string{upperAccountID, lowerAccountID})
	if err != nil {
		t.Fatal(err)
	}
	if len(summaryMixed[upperAccountID]) != 1 || len(summaryMixed[lowerAccountID]) != 1 ||
		summaryMixed[upperAccountID][0].ID != role.ID.String() || summaryMixed[lowerAccountID][0].ID != role.ID.String() {
		t.Fatalf("summary mixed-case lookup returned inconsistent results: %+v", summaryMixed)
	}

	fullUpperOnly, err := uc.ListBoundRolesByAccounts(ctx, tenantID.String(), []string{upperAccountID})
	if err != nil {
		t.Fatal(err)
	}
	if len(fullUpperOnly[upperAccountID]) != 1 || len(fullUpperOnly[upperAccountID][0].PermissionKeys) != 2 {
		t.Fatalf("full uppercase-only lookup failed: %+v", fullUpperOnly)
	}

	fullMixed, err := uc.ListBoundRolesByAccounts(ctx, tenantID.String(), []string{upperAccountID, lowerAccountID})
	if err != nil {
		t.Fatal(err)
	}
	if len(fullMixed[upperAccountID]) != 1 || len(fullMixed[lowerAccountID]) != 1 ||
		len(fullMixed[upperAccountID][0].PermissionKeys) != 2 || len(fullMixed[lowerAccountID][0].PermissionKeys) != 2 {
		t.Fatalf("full mixed-case lookup returned inconsistent results: %+v", fullMixed)
	}
}
