package data

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/langgenius/rbac/pkg/apis/common"
	"github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/migrate"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaudit"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacresourcewhitelistmember"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacroletemplate"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicymemberbinding"
	"github.com/langgenius/rbac/test/testdb"
)

func TestMySQLSchemaMigrationAndIndexes(t *testing.T) {
	if !testdb.IsMySQL() {
		t.Skip("set TEST_MYSQL_DSN to run MySQL schema migration tests")
	}

	ctx := context.Background()
	ds := testdb.NewTestDataSourceForTest(t)
	rawDSN, err := ds.GetSource()
	require.NoError(t, err)

	parsed, err := mysql.ParseDSN(rawDSN)
	require.NoError(t, err)

	targetDS := ds
	if parsed.Net == "" || parsed.Net == "tcp" {
		host, portStr, err := net.SplitHostPort(parsed.Addr)
		require.NoError(t, err)
		port, err := strconv.Atoi(portStr)
		require.NoError(t, err)

		queryParams := url.Values{}
		for k, v := range parsed.Params {
			queryParams.Set(k, v)
		}
		if queryParams.Get("charset") == "" {
			queryParams.Set("charset", "utf8mb4")
		}
		if parsed.Collation != "" && queryParams.Get("collation") == "" {
			queryParams.Set("collation", parsed.Collation)
		}
		queryParams.Set("parseTime", "true")
		if queryParams.Get("loc") == "" {
			if parsed.Loc != nil {
				queryParams.Set("loc", parsed.Loc.String())
			} else {
				queryParams.Set("loc", "UTC")
			}
		}
		tlsEnabled := false
		if parsed.TLSConfig != "" {
			if parsed.TLSConfig == "true" {
				tlsEnabled = true
			} else {
				queryParams.Set("tls", parsed.TLSConfig)
			}
		}

		// Exercise the production ConfigFromDbInstance -> MySQLDataSource -> NewEnterpriseClientWithMigrate path.
		targetDS, err = common.ConfigFromDbInstance(
			&common.DbInstance{
				Engine: string(common.EngineMySQL),
				Host:   host,
				Port:   int32(port),
				DialectOptions: &common.DialectOptions{
					Mysql: &common.MysqlOptions{
						Params: queryParams.Encode(),
						Tls:    tlsEnabled,
					},
				},
			},
			&common.DatabaseRef{
				Name:     parsed.DBName,
				User:     parsed.User,
				Password: parsed.Passwd,
			},
		)
		require.NoError(t, err)
	}

	entClient, err := NewEnterpriseClientWithMigrate(targetDS)
	require.NoError(t, err)
	client := (*ent.Client)(entClient)
	t.Cleanup(func() { _ = client.Close() })

	// Idempotent re-migration must succeed without creating duplicate indexes or errors.
	require.NoError(t, client.Schema.Create(ctx))

	verifyDSN, err := targetDS.GetSource()
	require.NoError(t, err)
	rawDB, err := sql.Open(string(common.EngineMySQL), verifyDSN)
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })

	// Verify all Ent tables exist and use utf8mb4 collation.
	rows, err := rawDB.QueryContext(ctx, `
		SELECT TABLE_NAME, TABLE_COLLATION
		FROM INFORMATION_SCHEMA.TABLES
		WHERE TABLE_SCHEMA = DATABASE()
	`)
	require.NoError(t, err)
	defer rows.Close()

	tableCollations := make(map[string]string)
	for rows.Next() {
		var name, collation string
		require.NoError(t, rows.Scan(&name, &collation))
		tableCollations[name] = collation
	}
	require.NoError(t, rows.Err())

	for _, tbl := range migrate.Tables {
		collation, ok := tableCollations[tbl.Name]
		require.True(t, ok, "expected table %s to exist in MySQL", tbl.Name)
		require.True(t, strings.HasPrefix(collation, "utf8mb4"), "expected table %s to use utf8mb4 collation, got %q", tbl.Name, collation)
	}

	// Verify MySQL index names stay within MySQL's 64-byte identifier limit and
	// match the expected columns/uniqueness without duplicates after re-migration.
	type indexKey struct {
		table  string
		unique bool
		cols   string
	}
	type indexMeta struct {
		table  string
		name   string
		unique bool
		cols   []string
	}
	idxRows, err := rawDB.QueryContext(ctx, `
		SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, COLUMN_NAME
		FROM INFORMATION_SCHEMA.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND INDEX_NAME <> 'PRIMARY'
		ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX
	`)
	require.NoError(t, err)
	defer idxRows.Close()

	byTableAndName := make(map[string]*indexMeta)
	for idxRows.Next() {
		var table, indexName, columnName string
		var nonUnique int
		require.NoError(t, idxRows.Scan(&table, &indexName, &nonUnique, &columnName))
		require.LessOrEqual(t, len(indexName), 64, "mysql index %s.%s exceeds 64-byte identifier limit", table, indexName)
		key := table + "." + indexName
		meta, ok := byTableAndName[key]
		if !ok {
			meta = &indexMeta{
				table:  table,
				name:   indexName,
				unique: nonUnique == 0,
			}
			byTableAndName[key] = meta
		}
		meta.cols = append(meta.cols, columnName)
	}
	require.NoError(t, idxRows.Err())

	actualByDef := make(map[indexKey][]string)
	for _, meta := range byTableAndName {
		def := indexKey{
			table:  meta.table,
			unique: meta.unique,
			cols:   strings.Join(meta.cols, ","),
		}
		actualByDef[def] = append(actualByDef[def], meta.name)
	}

	for _, tbl := range migrate.Tables {
		for _, idx := range tbl.Indexes {
			cols := make([]string, 0, len(idx.Columns))
			for _, col := range idx.Columns {
				cols = append(cols, col.Name)
			}
			def := indexKey{
				table:  tbl.Name,
				unique: idx.Unique,
				cols:   strings.Join(cols, ","),
			}
			names := actualByDef[def]
			require.Len(t, names, 1, "expected exactly 1 index on %s (%s) unique=%v, got %v", tbl.Name, def.cols, idx.Unique, names)
		}
	}
}

func TestUUIDFieldInAndNotInArray(t *testing.T) {
	ctx := context.Background()
	entClient, err := NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	require.NoError(t, err)
	client := (*ent.Client)(entClient)
	t.Cleanup(func() { _ = client.Close() })

	tenantID := uuid.New()
	id1, id2, id3 := uuid.New(), uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{id1, id2, id3} {
		require.NoError(t, client.RBACRole.Create().
			SetID(id).
			SetTenantID(tenantID).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalCustom).
			SetName("role-"+strconv.Itoa(i)).
			SetPermissionKeys([]string{}).
			Exec(ctx))
	}

	// Empty IN => always false (0 rows)
	got, err := client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID), UUIDFieldInArray(rbacrole.FieldID, nil)).
		All(ctx)
	require.NoError(t, err)
	require.Empty(t, got)

	// Non-empty IN => matching rows
	got, err = client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID), UUIDFieldInArray(rbacrole.FieldID, []uuid.UUID{id1, id3})).
		All(ctx)
	require.NoError(t, err)
	gotIDs := make([]uuid.UUID, 0, len(got))
	for _, r := range got {
		gotIDs = append(gotIDs, r.ID)
	}
	require.ElementsMatch(t, []uuid.UUID{id1, id3}, gotIDs)

	// Empty NOT IN => no filtering (all 3 rows)
	got, err = client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID), UUIDFieldNotInArray(rbacrole.FieldID, nil)).
		All(ctx)
	require.NoError(t, err)
	require.Len(t, got, 3)

	// Non-empty NOT IN => excluded rows omitted
	got, err = client.RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tenantID), UUIDFieldNotInArray(rbacrole.FieldID, []uuid.UUID{id2})).
		All(ctx)
	require.NoError(t, err)
	gotIDs = gotIDs[:0]
	for _, r := range got {
		gotIDs = append(gotIDs, r.ID)
	}
	require.ElementsMatch(t, []uuid.UUID{id1, id3}, gotIDs)
}

func TestWithTxCommitAndRollback(t *testing.T) {
	ctx := context.Background()
	entClient, err := NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	require.NoError(t, err)
	client := (*ent.Client)(entClient)
	t.Cleanup(func() { _ = client.Close() })

	repo := &fakeTransactionalRepository{client: client}

	// Returned error must roll back all writes in the transaction.
	rollbackID := uuid.New()
	wantErr := errors.New("abort tx")
	err = WithTx(ctx, repo, func(ctx context.Context, tx fakeTransactionalRepository) error {
		if err := tx.client.RBACRoleTemplate.Create().
			SetID(rollbackID).
			SetName("rolled-back").
			SetType(rbacroletemplate.TypeWorkspace).
			SetCategory(rbacroletemplate.CategoryGlobalCustom).
			SetPermissionKeys([]string{"workspace.member.manage"}).
			Exec(ctx); err != nil {
			return err
		}
		return wantErr
	})
	require.ErrorIs(t, err, wantErr)
	exists, err := client.RBACRoleTemplate.Query().Where(rbacroletemplate.IDEQ(rollbackID)).Exist(ctx)
	require.NoError(t, err)
	require.False(t, exists)

	// Nil error must commit writes.
	commitID := uuid.New()
	err = WithTx(ctx, repo, func(ctx context.Context, tx fakeTransactionalRepository) error {
		return tx.client.RBACRoleTemplate.Create().
			SetID(commitID).
			SetName("committed").
			SetType(rbacroletemplate.TypeWorkspace).
			SetCategory(rbacroletemplate.CategoryGlobalCustom).
			SetPermissionKeys([]string{"workspace.member.manage"}).
			Exec(ctx)
	})
	require.NoError(t, err)
	exists, err = client.RBACRoleTemplate.Query().Where(rbacroletemplate.IDEQ(commitID)).Exist(ctx)
	require.NoError(t, err)
	require.True(t, exists)
}

func TestUpsertOnConflictAndUTF8MB4JSON(t *testing.T) {
	ctx := context.Background()
	entClient, err := NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	require.NoError(t, err)
	client := (*ent.Client)(entClient)
	t.Cleanup(func() { _ = client.Close() })

	// 1. RBACRoleTemplate conflict with OnConflictColumns(id).DoNothing() and .Ignore()
	// plus utf8mb4 (Chinese + 4-byte emoji) and JSON slice round-trip.
	tplID := uuid.New()
	originalName := "所有者 🔐"
	originalKeys := []string{"workspace.member.manage", "app.acl.edit"}
	require.NoError(t, client.RBACRoleTemplate.Create().
		SetID(tplID).
		SetType(rbacroletemplate.TypeWorkspace).
		SetCategory(rbacroletemplate.CategoryGlobalSystemDefault).
		SetName(originalName).
		SetDescription("initial").
		SetPermissionKeys(originalKeys).
		SetIsBuiltin(true).
		Exec(ctx))

	newTplID := uuid.New()
	require.NoError(t, client.RBACRoleTemplate.CreateBulk(
		client.RBACRoleTemplate.Create().
			SetID(tplID).
			SetType(rbacroletemplate.TypeWorkspace).
			SetCategory(rbacroletemplate.CategoryGlobalCustom).
			SetName("conflicting-do-nothing").
			SetPermissionKeys([]string{"other.key"}),
		client.RBACRoleTemplate.Create().
			SetID(newTplID).
			SetType(rbacroletemplate.TypeWorkspace).
			SetCategory(rbacroletemplate.CategoryGlobalCustom).
			SetName("inserted-alongside-conflict").
			SetPermissionKeys([]string{"workspace.member.manage"}),
	).OnConflictColumns(rbacroletemplate.FieldID).DoNothing().Exec(ctx))

	require.NoError(t, client.RBACRoleTemplate.CreateBulk(
		client.RBACRoleTemplate.Create().
			SetID(tplID).
			SetType(rbacroletemplate.TypeWorkspace).
			SetCategory(rbacroletemplate.CategoryGlobalCustom).
			SetName("conflicting-ignore").
			SetPermissionKeys([]string{"other.key"}),
	).OnConflictColumns(rbacroletemplate.FieldID).Ignore().Exec(ctx))

	gotTpl, err := client.RBACRoleTemplate.Get(ctx, tplID)
	require.NoError(t, err)
	require.Equal(t, originalName, gotTpl.Name)
	require.True(t, slices.Equal(originalKeys, gotTpl.PermissionKeys))

	count, err := client.RBACRoleTemplate.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, count)

	// 2. Composite unique index conflicts (including indexes whose raw Ent names exceed 64 bytes).
	tenantID := uuid.New()
	accountID := uuid.New()
	roleID := uuid.New()
	resourceID := uuid.New()
	wsPolicyID := uuid.New()

	for range 2 {
		require.NoError(t, client.RBACBinding.CreateBulk(
			client.RBACBinding.Create().
				SetTenantID(tenantID).
				SetAccountID(accountID).
				SetRoleID(roleID),
		).OnConflictColumns(
			rbacbinding.FieldTenantID,
			rbacbinding.FieldAccountID,
			rbacbinding.FieldRoleID,
		).Ignore().Exec(ctx))

		require.NoError(t, client.RBACAccessPolicy.CreateBulk(
			client.RBACAccessPolicy.Create().
				SetTenantID(tenantID).
				SetResourceType(rbacaccesspolicy.ResourceTypeApp).
				SetPolicyKey("app.full_access").
				SetName("Full Access").
				SetPermissionKeys([]string{"app.acl.edit"}),
		).OnConflictColumns(
			rbacaccesspolicy.FieldTenantID,
			rbacaccesspolicy.FieldResourceType,
			rbacaccesspolicy.FieldPolicyKey,
		).Ignore().Exec(ctx))

		require.NoError(t, client.RBACResourceWhitelistMember.CreateBulk(
			client.RBACResourceWhitelistMember.Create().
				SetTenantID(tenantID).
				SetResourceType("app").
				SetResourceID(resourceID).
				SetAccountID(accountID),
		).OnConflictColumns(
			rbacresourcewhitelistmember.FieldTenantID,
			rbacresourcewhitelistmember.FieldResourceType,
			rbacresourcewhitelistmember.FieldResourceID,
			rbacresourcewhitelistmember.FieldAccountID,
		).Ignore().Exec(ctx))

		require.NoError(t, client.RBACWorkspaceAccessPolicyMemberBinding.CreateBulk(
			client.RBACWorkspaceAccessPolicyMemberBinding.Create().
				SetWorkspaceAccessPolicyID(wsPolicyID).
				SetAccountID(accountID),
		).OnConflictColumns(
			rbacworkspaceaccesspolicymemberbinding.FieldWorkspaceAccessPolicyID,
			rbacworkspaceaccesspolicymemberbinding.FieldAccountID,
		).Ignore().Exec(ctx))
	}

	bindingCount, err := client.RBACBinding.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, bindingCount)

	policyCount, err := client.RBACAccessPolicy.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, policyCount)

	wlCount, err := client.RBACResourceWhitelistMember.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, wlCount)

	wsMemberCount, err := client.RBACWorkspaceAccessPolicyMemberBinding.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, wsMemberCount)

	// 3. JSON map round-trip on rbac_audits (nullable JSON column).
	auditRow, err := client.RBACAudit.Create().
		SetTenantID(tenantID).
		SetAccountID(accountID).
		SetEventType("rbac.mysql.test").
		SetResourceType("app").
		SetAction("upsert").
		SetDetail(map[string]any{"label": "测试 🧪", "count": float64(2)}).
		Save(ctx)
	require.NoError(t, err)

	fetchedAudit, err := client.RBACAudit.Query().Where(rbacaudit.IDEQ(auditRow.ID)).Only(ctx)
	require.NoError(t, err)
	require.Equal(t, "测试 🧪", fetchedAudit.Detail["label"])
	require.Equal(t, float64(2), fetchedAudit.Detail["count"])
}
