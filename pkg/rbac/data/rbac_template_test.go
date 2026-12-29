package data

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacroletemplate"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/test/testdb"
	"github.com/stretchr/testify/require"
)

func TestListRolesAndTemplatesBackfillHumanInputPermissions(t *testing.T) {
	ctx := t.Context()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	require.NoError(t, err)
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()
	repo := NewRBACRepo(&Data{enterpriseClient: client}, nil)
	tenantID := uuid.New()
	wantRoles := make(map[string][]string)
	wantTemplates := make(map[string][]string)
	for _, role := range biz.BuiltinRBACRoles() {
		// Seed the previous release's defaults with only the HITL permissions missing.
		oldKeys := slices.DeleteFunc(slices.Clone(role.PermissionKeys), func(key string) bool {
			return key == biz.RBACPermissionChannelManage || key == biz.RBACPermissionContactManage || key == biz.RBACPermissionContactView
		})
		templateID := uuid.MustParse(role.RoleTemplateID)
		err := client.RBACRoleTemplate.Create().SetID(templateID).
			SetType(rbacroletemplate.TypeWorkspace).SetCategory(rbacroletemplate.CategoryGlobalSystemDefault).
			SetName(role.Name).SetIsBuiltin(true).SetPermissionKeys(oldKeys).Exec(ctx)
		require.NoError(t, err)
		row, err := client.RBACRole.Create().SetTenantID(tenantID).SetRoleTemplateID(templateID).
			SetType(rbacrole.TypeWorkspace).SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName(role.Name).SetIsBuiltin(true).SetPermissionKeys(oldKeys).Save(ctx)
		require.NoError(t, err)
		wantTemplates[role.RoleTemplateID] = role.PermissionKeys
		wantRoles[row.ID.String()] = role.PermissionKeys
	}

	copyKeys := []string{biz.RBACPermissionAppACLEdit}
	editorID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor)
	copyRole, err := client.RBACRole.Create().SetTenantID(tenantID).SetRoleTemplateID(editorID).
		SetType(rbacrole.TypeWorkspace).SetName("Editor copy").SetPermissionKeys(copyKeys).Save(ctx)
	require.NoError(t, err)
	copyTemplate, err := client.RBACRoleTemplate.Create().SetType(rbacroletemplate.TypeWorkspace).
		SetName("Editor copy").SetPermissionKeys(copyKeys).Save(ctx)
	require.NoError(t, err)
	wantRoles[copyRole.ID.String()] = copyKeys
	wantTemplates[copyTemplate.ID.String()] = copyKeys

	opt := biz.RBACListOption{PageOption: bizpagination.PageOption{PageNumber: 1, ResultPerPage: 100}}
	for range 2 {
		roles, _, err := repo.ListRoles(ctx, tenantID.String(), opt)
		require.NoError(t, err)
		require.Len(t, roles, len(wantRoles))
		for _, role := range roles {
			require.Contains(t, wantRoles, role.ID)
			require.ElementsMatch(t, wantRoles[role.ID], role.PermissionKeys, "role %s", role.Name)
		}
		templates, _, err := repo.ListRoleTemplates(ctx, opt)
		require.NoError(t, err)
		require.Len(t, templates, len(wantTemplates))
		for _, tmpl := range templates {
			require.Contains(t, wantTemplates, tmpl.ID)
			require.ElementsMatch(t, wantTemplates[tmpl.ID], tmpl.PermissionKeys, "template %s", tmpl.Name)
		}
	}
}

func TestEnsureGlobalRoleTemplatesBackfillsMissingBuiltinTemplates(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()

	data := &Data{enterpriseClient: client}
	repo := NewRBACRepo(data, nil).(*rbacRepo)
	ownerTemplateID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)

	if err := client.RBACRoleTemplate.Create().
		SetID(ownerTemplateID).
		SetType(rbacroletemplate.TypeWorkspace).
		SetCategory(rbacroletemplate.CategoryGlobalSystemDefault).
		SetName("stale owner").
		SetDescription("admin edited description").
		SetPermissionKeys([]string{"workspace.member.manage"}).
		SetIsBuiltin(false).
		Exec(ctx); err != nil {
		t.Fatalf("seed existing owner template: %v", err)
	}

	templates, _, err := repo.ListRoleTemplates(ctx, biz.RBACListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 100,
		},
	})
	if err != nil {
		t.Fatalf("ListRoleTemplates: %v", err)
	}

	templatesByID := make(map[string]*biz.RBACRoleTemplate, len(templates))
	for _, tmpl := range templates {
		templatesByID[tmpl.ID] = tmpl
	}

	datasetOperatorTemplateID := biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceDatasetOperator).String()
	if templatesByID[datasetOperatorTemplateID] == nil {
		t.Fatalf("expected dataset operator template %s to be backfilled", datasetOperatorTemplateID)
	}

	owner := templatesByID[ownerTemplateID.String()]
	if owner == nil {
		t.Fatalf("expected owner template %s to exist", ownerTemplateID)
	}
	if owner.Name != "所有者" {
		t.Fatalf("expected owner template name to be repaired, got %q", owner.Name)
	}
	if owner.Description != "admin edited description" {
		t.Fatalf("expected owner template description to be preserved, got %q", owner.Description)
	}
	if !owner.IsBuiltin {
		t.Fatal("expected owner template to be repaired as builtin")
	}
	if !slices.Contains(owner.PermissionKeys, biz.RBACPermissionAgentTagManage) {
		t.Fatal("existing owner template must acquire agent tag management")
	}
}

func TestEnsureBuiltinRolesBackfillsAgentTagManagementWithoutGrantingCustomRoles(t *testing.T) {
	ctx := context.Background()
	entClient, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatalf("NewEnterpriseClientWithMigrate: %v", err)
	}
	client := (*enterprise_ent.Client)(entClient)
	defer client.Close()
	repo := NewRBACRepo(&Data{enterpriseClient: client}, nil).(*rbacRepo)
	tenantID := uuid.New()
	for _, code := range []biz.RBACRoleCode{biz.RBACRoleCodeWorkspaceOwner, biz.RBACRoleCodeWorkspaceManager, biz.RBACRoleCodeWorkspaceEditor} {
		_, err := client.RBACRole.Create().
			SetTenantID(tenantID).
			SetRoleTemplateID(biz.BuiltinRBACRoleTemplateID(code)).
			SetType(rbacrole.TypeWorkspace).
			SetCategory(rbacrole.CategoryGlobalSystemDefault).
			SetName(string(code)).
			SetPermissionKeys([]string{biz.RBACPermissionAppTagManage}).
			SetIsBuiltin(true).
			Save(ctx)
		if err != nil {
			t.Fatalf("seed stale %s: %v", code, err)
		}
	}
	custom, err := client.RBACRole.Create().
		SetTenantID(tenantID).
		SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalCustom).
		SetName("App tag curator").
		SetPermissionKeys([]string{biz.RBACPermissionAppTagManage}).
		Save(ctx)
	if err != nil {
		t.Fatalf("seed custom role: %v", err)
	}
	if err := repo.ensureBuiltinRoles(ctx, tenantID.String()); err != nil {
		t.Fatalf("ensureBuiltinRoles: %v", err)
	}
	roles, err := client.RBACRole.Query().Where(rbacrole.TenantIDEQ(tenantID)).All(ctx)
	if err != nil {
		t.Fatalf("query roles: %v", err)
	}
	for _, role := range roles {
		want := role.IsBuiltin && role.RoleTemplateID != nil && slices.Contains(
			[]uuid.UUID{
				biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner),
				biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager),
				biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor),
			}, *role.RoleTemplateID,
		)
		if got := slices.Contains(role.PermissionKeys, biz.RBACPermissionAgentTagManage); got != want {
			t.Errorf("%s: agent tag management granted = %v, want %v", role.Name, got, want)
		}
		if role.ID == custom.ID && !slices.Equal(role.PermissionKeys, custom.PermissionKeys) {
			t.Errorf("custom role changed from %v to %v", custom.PermissionKeys, role.PermissionKeys)
		}
	}
}
