package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"

	"github.com/langgenius/rbac/pkg/rbac/biz"
)

// This is the specific retirement of editor's former full-access default,
// not a reset of configurable policy bindings to today's defaults. Resource
// and member grants, custom roles, and other built-in roles are preserved.
const oldTemplateBindings = `
 SELECT b.id,b.role_template_id,b.created_at,replacement.id AS replacement_id
 FROM S.rbac_access_policy_template_role_bindings b
 JOIN S.rbac_access_policy_templates old ON old.id=b.access_policy_template_id
 LEFT JOIN S.rbac_access_policy_templates replacement
   ON replacement.resource_type='app' AND replacement.policy_key='app.can_edit'
   AND replacement.is_builtin AND replacement.category='global_system_default'
 WHERE b.role_template_id=$1 AND old.resource_type='app'
   AND old.policy_key='app.full_access' AND old.is_builtin
   AND old.category='global_system_default'`

const oldWorkspaceBindings = `
 SELECT b.id,b.role_id,b.is_locked,b.created_at,a.tenant_id,replacement.id AS replacement_id
 FROM S.rbac_workspace_access_policy_role_bindings b
 JOIN S.rbac_workspace_access_policies a ON a.id=b.workspace_access_policy_id
 JOIN S.rbac_roles r ON r.id=b.role_id AND r.tenant_id=a.tenant_id
 JOIN S.rbac_access_policies old ON old.id=a.access_policy_id AND old.tenant_id=a.tenant_id
 LEFT JOIN S.rbac_access_policies replacement
   ON replacement.tenant_id=a.tenant_id AND replacement.resource_type='app'
   AND replacement.policy_key='app.can_edit' AND replacement.is_builtin
   AND replacement.category='global_system_default'
 WHERE r.role_template_id=$1 AND r.is_builtin AND r.category='global_system_default'
   AND a.resource_type='app' AND old.resource_type='app'
   AND old.policy_key='app.full_access' AND old.is_builtin
   AND old.category='global_system_default'`

type bindingMigration struct{ templates, workspaces int }

func inspectBindingMigration(ctx context.Context, tx *sql.Tx, schema string) (bindingMigration, error) {
	var plan bindingMigration
	for _, item := range []struct {
		query string
		count *int
	}{
		{oldTemplateBindings, &plan.templates}, {oldWorkspaceBindings, &plan.workspaces},
	} {
		var missing int
		query := strings.ReplaceAll("SELECT count(*),count(*) FILTER (WHERE replacement_id IS NULL) FROM ("+item.query+") targets", "S.", schema+".")
		if err := tx.QueryRowContext(ctx, query, biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor)).Scan(item.count, &missing); err != nil {
			return plan, err
		}
		if missing != 0 {
			return plan, fmt.Errorf("%d obsolete editor bindings lack a built-in app.can_edit replacement; refusing migration", missing)
		}
	}
	return plan, nil
}

func migrateEditorBindings(ctx context.Context, tx *sql.Tx, schema string, plan bindingMigration) error {
	editor := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor)
	statements := []struct {
		name, sql string
		deleted   int
	}{
		{"insert replacement template bindings", `WITH targets AS (` + oldTemplateBindings + `)
   INSERT INTO S.rbac_access_policy_template_role_bindings(id,access_policy_template_id,role_template_id,created_at)
   SELECT gen_random_uuid(),replacement_id,role_template_id,created_at FROM targets
   ON CONFLICT (access_policy_template_id,role_template_id) DO NOTHING`, -1},
		{"remove old template bindings", `DELETE FROM S.rbac_access_policy_template_role_bindings WHERE id IN (SELECT id FROM (` + oldTemplateBindings + `) targets)`, plan.templates},
		{"insert replacement workspace attachments", `WITH targets AS (` + oldWorkspaceBindings + `)
   INSERT INTO S.rbac_workspace_access_policies(id,tenant_id,resource_type,access_policy_id,created_at)
   SELECT gen_random_uuid(),tenant_id,'app',replacement_id,CURRENT_TIMESTAMP
   FROM (SELECT DISTINCT tenant_id,replacement_id FROM targets) replacements
   ON CONFLICT (tenant_id,resource_type,access_policy_id) DO NOTHING`, -1},
		{"insert replacement workspace bindings", `WITH targets AS (` + oldWorkspaceBindings + `)
   INSERT INTO S.rbac_workspace_access_policy_role_bindings(id,workspace_access_policy_id,role_id,is_locked,created_at)
   SELECT gen_random_uuid(),a.id,t.role_id,t.is_locked,t.created_at FROM targets t
   JOIN S.rbac_workspace_access_policies a ON a.tenant_id=t.tenant_id AND a.resource_type='app' AND a.access_policy_id=t.replacement_id
   ON CONFLICT (workspace_access_policy_id,role_id) DO NOTHING`, -1},
		{"remove old workspace bindings", `DELETE FROM S.rbac_workspace_access_policy_role_bindings WHERE id IN (SELECT id FROM (` + oldWorkspaceBindings + `) targets)`, plan.workspaces},
	}
	for _, stmt := range statements {
		result, err := tx.ExecContext(ctx, strings.ReplaceAll(stmt.sql, "S.", schema+"."), editor)
		if err != nil {
			return fmt.Errorf("%s: %w", stmt.name, err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if stmt.deleted >= 0 && n != int64(stmt.deleted) {
			return fmt.Errorf("%s: expected %d rows, got %d; retry after concurrent changes", stmt.name, stmt.deleted, n)
		}
		log.Printf("%s: %d", stmt.name, n)
	}
	remaining, err := inspectBindingMigration(ctx, tx, schema)
	if err != nil {
		return err
	}
	if remaining.templates != 0 || remaining.workspaces != 0 {
		return fmt.Errorf("obsolete editor bindings remain: %+v", remaining)
	}
	return nil
}
