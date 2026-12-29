package main

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

// Run with TEST_POSTGRES_DSN pointing to a disposable PostgreSQL database.
// Each test uses an isolated schema and removes it on completion.
func TestSyncPermissions(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_POSTGRES_DSN to run PostgreSQL integration tests")
	}
	for _, scenario := range []string{"migrate", "existing_replacement", "dry_run", "missing_policy", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			db, err := sql.Open("postgres", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			schema := "sync_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec("CREATE SCHEMA " + schema)
			defer db.Exec("DROP SCHEMA " + schema + " CASCADE")
			exec(strings.ReplaceAll(`
CREATE TABLE S.rbac_role_templates(id uuid PRIMARY KEY, permission_keys jsonb);
CREATE TABLE S.rbac_roles(id uuid PRIMARY KEY,tenant_id uuid,name text,role_template_id uuid,is_builtin bool,category text,permission_keys jsonb);
CREATE TABLE S.rbac_access_policy_templates(id uuid PRIMARY KEY,resource_type text,policy_key text,is_builtin bool,category text);
CREATE TABLE S.rbac_access_policy_template_role_bindings(id uuid PRIMARY KEY,access_policy_template_id uuid,role_template_id uuid,created_at timestamptz,UNIQUE(access_policy_template_id,role_template_id));
CREATE TABLE S.rbac_access_policies(id uuid PRIMARY KEY,tenant_id uuid,resource_type text,policy_key text,is_builtin bool,category text);
CREATE TABLE S.rbac_workspace_access_policies(id uuid PRIMARY KEY,tenant_id uuid,resource_type text,access_policy_id uuid,created_at timestamptz,UNIQUE(tenant_id,resource_type,access_policy_id));
CREATE TABLE S.rbac_workspace_access_policy_role_bindings(id uuid PRIMARY KEY,workspace_access_policy_id uuid,role_id uuid,is_locked bool,created_at timestamptz,UNIQUE(workspace_access_policy_id,role_id));`, "S.", schema+"."))
			editor := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor).String()
			tenant, role, custom, manager := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
			full, edit, attachment, fullTpl, editTpl := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
			for _, r := range biz.BuiltinRBACRoles() {
				exec("INSERT INTO "+schema+".rbac_role_templates VALUES ($1,'[]')", r.RoleTemplateID)
			}
			exec("INSERT INTO "+schema+".rbac_roles VALUES ($1,$2,'editor',$3,true,'global_system_default','[\"app.acl.access_point_manage\"]'),($4,$2,'custom copy',$3,false,'global_custom','[]'),($5,$2,'manager',$6,true,'global_system_default','[]')", role, tenant, editor, custom, manager, biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager))
			exec("INSERT INTO "+schema+".rbac_access_policy_templates VALUES ($1,'app','app.full_access',true,'global_system_default'),($2,'app','app.can_edit',true,'global_system_default')", fullTpl, editTpl)
			exec("INSERT INTO "+schema+".rbac_access_policy_template_role_bindings VALUES ($1,$2,$3,now())", uuid.NewString(), fullTpl, editor)
			exec("INSERT INTO "+schema+".rbac_access_policies VALUES ($1,$2,'app','app.full_access',true,'global_system_default')", full, tenant)
			if scenario != "missing_policy" {
				exec("INSERT INTO "+schema+".rbac_access_policies VALUES ($1,$2,'app','app.can_edit',true,'global_system_default')", edit, tenant)
			}
			exec("INSERT INTO "+schema+".rbac_workspace_access_policies VALUES ($1,$2,'app',$3,now())", attachment, tenant, full)
			for _, rid := range []string{role, custom, manager} {
				exec("INSERT INTO "+schema+".rbac_workspace_access_policy_role_bindings VALUES ($1,$2,$3,true,now())", uuid.NewString(), attachment, rid)
			}
			if scenario == "existing_replacement" {
				a := uuid.NewString()
				exec("INSERT INTO "+schema+".rbac_workspace_access_policies VALUES ($1,$2,'app',$3,now())", a, tenant, edit)
				exec("INSERT INTO "+schema+".rbac_workspace_access_policy_role_bindings VALUES ($1,$2,$3,false,now())", uuid.NewString(), a, role)
				exec("INSERT INTO "+schema+".rbac_access_policy_template_role_bindings VALUES ($1,$2,$3,now())", uuid.NewString(), editTpl, editor)
			}
			if scenario == "rollback" {
				exec("ALTER TABLE " + schema + ".rbac_workspace_access_policy_role_bindings ADD CONSTRAINT fail_new_binding CHECK (role_id <> '" + role + "' OR workspace_access_policy_id = '" + attachment + "')")
			}
			err = syncPermissions(context.Background(), db, schema, scenario == "dry_run")
			if scenario == "missing_policy" || scenario == "rollback" {
				if err == nil {
					t.Fatal("missing replacement policy must abort")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			count := func(q string, args ...any) int {
				t.Helper()
				var n int
				if err := db.QueryRow(strings.ReplaceAll(q, "S.", schema+"."), args...).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			unchanged := scenario == "dry_run" || scenario == "missing_policy" || scenario == "rollback"
			wantOld := 0
			if unchanged {
				wantOld = 1
			}
			if got := count("SELECT count(*) FROM S.rbac_workspace_access_policy_role_bindings WHERE workspace_access_policy_id=$1 AND role_id=$2", attachment, role); got != wantOld {
				t.Fatalf("old editor grant: got %d want %d", got, wantOld)
			}
			if got := count("SELECT count(*) FROM S.rbac_access_policy_template_role_bindings WHERE access_policy_template_id=$1 AND role_template_id=$2", fullTpl, editor); got != wantOld {
				t.Fatalf("old template grant: got %d want %d", got, wantOld)
			}
			if got := count("SELECT count(*) FROM S.rbac_workspace_access_policy_role_bindings WHERE workspace_access_policy_id=$1 AND role_id IN ($2,$3)", attachment, custom, manager); got != 2 {
				t.Fatal("custom or manager grant changed")
			}
			if unchanged {
				if count("SELECT count(*) FROM S.rbac_roles WHERE id=$1 AND permission_keys='[\"app.acl.access_point_manage\"]'::jsonb", role) != 1 {
					t.Fatal("role writes not rolled back")
				}
			} else {
				if count("SELECT count(*) FROM S.rbac_workspace_access_policy_role_bindings b JOIN S.rbac_workspace_access_policies a ON a.id=b.workspace_access_policy_id WHERE b.role_id=$1 AND a.access_policy_id=$2", role, edit) != 1 {
					t.Fatal("missing edit grant")
				}
				if count("SELECT count(*) FROM S.rbac_roles WHERE id=$1 AND permission_keys ? 'app.acl.access_point_manage'", role) != 0 {
					t.Fatal("stale role permission")
				}
				if err := syncPermissions(context.Background(), db, schema, false); err != nil {
					t.Fatalf("repeat run: %v", err)
				}
				if count("SELECT count(*) FROM S.rbac_workspace_access_policy_role_bindings WHERE role_id=$1", role) != 1 {
					t.Fatal("repeat run changed grants")
				}
			}
		})
	}
}
