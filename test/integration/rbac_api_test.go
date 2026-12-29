package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"
	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestListRoles_ReturnsBuiltinRoles(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	reply, err := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: f.TenantID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if reply == nil || reply.Data == nil {
		t.Fatal("ListRoles returned nil reply or data")
	}
	if len(reply.Data) != 6 {
		t.Fatalf("expected 6 built-in roles, got %d", len(reply.Data))
	}

	tags := make(map[biz.RBACRoleTag]bool)
	for _, role := range reply.Data {
		if !role.IsBuiltin {
			t.Errorf("expected all roles to be builtin, got non-builtin role %q", role.Id)
		}
		if role.RoleTag == "" {
			t.Errorf("expected role %q to have a non-empty role_tag", role.Name)
		}
		tags[biz.RBACRoleTag(role.RoleTag)] = true
	}

	expectedTags := []biz.RBACRoleTag{
		biz.RBACRoleTagWorkspaceOwner,
		biz.RBACRoleTagWorkspaceManager,
		biz.RBACRoleTagWorkspaceEditor,
		biz.RBACRoleTagWorkspaceMember,
		biz.RBACRoleTagWorkspaceDatasetOperator,
		biz.RBACRoleTagWorkspaceNoAccess,
	}
	for _, tag := range expectedTags {
		if !tags[tag] {
			t.Errorf("expected role_tag %q in response", tag)
		}
	}
}

func TestListRoles_ExcludeOwner(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	excludeOwner := false
	reply, err := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId:  f.TenantID,
		IncludeOwner: &excludeOwner,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(reply.Data) != 5 {
		t.Fatalf("expected 5 roles (owner excluded), got %d", len(reply.Data))
	}
	for _, role := range reply.Data {
		if biz.RBACRoleTag(role.RoleTag) == biz.RBACRoleTagWorkspaceOwner {
			t.Error("owner role should have been excluded")
		}
	}
}

func TestGetRole_ReturnsRole(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	listReply, err := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: f.TenantID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(listReply.Data) == 0 {
		t.Fatal("no roles to test GetRole")
	}

	roleID := listReply.Data[0].Id
	getReply, err := f.Client.GetRole(ctx, &v1.GetRoleReq{Id: roleID}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("GetRole: %v", err)
	}
	if getReply.Role == nil {
		t.Fatal("GetRole returned nil role")
	}
	if getReply.Role.Id != roleID {
		t.Fatalf("expected role id %q, got %q", roleID, getReply.Role.Id)
	}
	if getReply.Role.RoleTag == "" {
		t.Error("expected built-in role to have a non-empty role_tag")
	}
}

func TestCreateAndDeleteRole(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	role, err := f.Client.CreateRole(ctx, &v1.CreateRoleReq{
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Test Custom Role",
		Description:    "A role created during integration test",
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
		WorkspaceId:    f.TenantID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if role == nil {
		t.Fatal("CreateRole returned nil")
	}
	if role.Id == "" {
		t.Fatal("created role has empty id")
	}
	if role.Name != "Test Custom Role" {
		t.Fatalf("expected name %q, got %q", "Test Custom Role", role.Name)
	}
	if role.IsBuiltin {
		t.Error("custom role should not be builtin")
	}
	if role.Category != string(biz.RBACRoleCategoryGlobalCustom) {
		t.Errorf("expected category %q, got %q", biz.RBACRoleCategoryGlobalCustom, role.Category)
	}

	deleteReply, err := f.Client.DeleteRole(ctx, &v1.DeleteRoleReq{Id: role.Id}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	if deleteReply.Message != "success" {
		t.Errorf("expected success message, got %q", deleteReply.Message)
	}

	_, err = f.Client.GetRole(ctx, &v1.GetRoleReq{Id: role.Id}, f.AuthOpts()...)
	if err == nil {
		t.Error("expected error when getting deleted role")
	}
}

func TestUpdateRole(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	role, err := f.Client.CreateRole(ctx, &v1.CreateRoleReq{
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Role To Update",
		Description:    "Before update",
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
		WorkspaceId:    f.TenantID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	updated, err := f.Client.UpdateRole(ctx, &v1.UpdateRoleReq{
		Id:             role.Id,
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Updated Role Name",
		Description:    "After update",
		PermissionKeys: []string{biz.RBACPermissionAppCreate, biz.RBACPermissionDatasetCreate},
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	if updated.Name != "Updated Role Name" {
		t.Fatalf("expected name %q, got %q", "Updated Role Name", updated.Name)
	}
	if updated.Description != "After update" {
		t.Fatalf("expected description %q, got %q", "After update", updated.Description)
	}
	if len(updated.PermissionKeys) != 2 {
		t.Fatalf("expected 2 permission keys, got %d", len(updated.PermissionKeys))
	}
}

func TestCopyRole(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	listReply, _ := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: f.TenantID,
	}, f.AuthOpts()...)

	var ownerRoleID string
	for _, r := range listReply.Data {
		if biz.RBACRoleTag(r.RoleTag) == biz.RBACRoleTagWorkspaceOwner {
			ownerRoleID = r.Id
			break
		}
	}
	if ownerRoleID == "" {
		t.Fatal("could not find owner role to copy")
	}

	copied, err := f.Client.CopyRole(ctx, &v1.CopyRoleReq{
		Id: ownerRoleID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("CopyRole: %v", err)
	}
	if copied == nil {
		t.Fatal("CopyRole returned nil")
	}
	if copied.Id == ownerRoleID {
		t.Error("copied role should have a different id")
	}
	if copied.IsBuiltin {
		t.Error("copied role should not be builtin")
	}
	if copied.Category != string(biz.RBACRoleCategoryGlobalCustom) {
		t.Errorf("expected category %q, got %q", biz.RBACRoleCategoryGlobalCustom, copied.Category)
	}
}

func TestListRoleTemplates(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	reply, err := f.Client.ListRoleTemplates(ctx, &v1.ListRoleTemplatesReq{}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("ListRoleTemplates: %v", err)
	}
	if reply == nil || reply.Data == nil {
		t.Fatal("ListRoleTemplates returned nil reply or data")
	}
	if len(reply.Data) != 6 {
		t.Fatalf("expected 6 built-in role templates, got %d", len(reply.Data))
	}

	for _, role := range reply.Data {
		if !role.IsBuiltin {
			t.Errorf("expected all role templates to be builtin, got non-builtin %q", role.Id)
		}
		if role.RoleTag == "" {
			t.Errorf("expected role template %q to have a non-empty role_tag", role.Name)
		}
	}
}

func TestGetRoleTemplate(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	listReply, err := f.Client.ListRoleTemplates(ctx, &v1.ListRoleTemplatesReq{}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("ListRoleTemplates: %v", err)
	}
	if len(listReply.Data) == 0 {
		t.Fatal("no role templates to test")
	}

	tmplID := listReply.Data[0].Id
	getReply, err := f.Client.GetRoleTemplate(ctx, &v1.GetRoleTemplateReq{Id: tmplID}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("GetRoleTemplate: %v", err)
	}
	if getReply.Role == nil {
		t.Fatal("GetRoleTemplate returned nil role")
	}
	if getReply.Role.Id != tmplID {
		t.Fatalf("expected template id %q, got %q", tmplID, getReply.Role.Id)
	}
}

func TestCreateAndDeleteRoleTemplate(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	role, err := f.Client.CreateRoleTemplate(ctx, &v1.CreateRoleTemplateReq{
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Custom Template",
		Description:    "A custom role template",
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("CreateRoleTemplate: %v", err)
	}
	if role == nil {
		t.Fatal("CreateRoleTemplate returned nil")
	}
	if role.Name != "Custom Template" {
		t.Fatalf("expected name %q, got %q", "Custom Template", role.Name)
	}

	deleteReply, err := f.Client.DeleteRoleTemplate(ctx, &v1.DeleteRoleTemplateReq{Id: role.Id}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("DeleteRoleTemplate: %v", err)
	}
	if deleteReply.Message != "success" {
		t.Errorf("expected success message, got %q", deleteReply.Message)
	}
}

func TestGetRolePermissionCatalog(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	reply, err := f.Client.GetRolePermissionCatalog(ctx, &v1.GetRolePermissionCatalogReq{}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("GetRolePermissionCatalog: %v", err)
	}
	if reply == nil || reply.Groups == nil {
		t.Fatal("GetRolePermissionCatalog returned nil reply or groups")
	}
	if len(reply.Groups) == 0 {
		t.Fatal("expected at least one permission catalog group")
	}
}

func TestUnauthenticatedRequest(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	_, err := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: f.TenantID,
	})
	if err == nil {
		t.Error("expected error for unauthenticated request")
	}
}

func TestListRoles_InvalidWorkspaceID(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	_, err := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: "",
	}, f.AuthOpts()...)
	if err == nil {
		t.Error("expected error for empty workspace_id")
	}
}

func TestCreateRole_DuplicateName(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	_, err := f.Client.CreateRole(ctx, &v1.CreateRoleReq{
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Duplicate Role",
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
		WorkspaceId:    f.TenantID,
	}, f.AuthOpts()...)
	if err != nil {
		t.Fatalf("first CreateRole: %v", err)
	}

	_, err = f.Client.CreateRole(ctx, &v1.CreateRoleReq{
		Type:           string(biz.RBACRoleTypeWorkspace),
		Name:           "Duplicate Role",
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
		WorkspaceId:    f.TenantID,
	}, f.AuthOpts()...)
	if err == nil {
		t.Error("expected error for duplicate role name")
	}
}

func TestDeleteBuiltinRole_ShouldFail(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	listReply, _ := f.Client.ListRoles(ctx, &v1.ListRolesReq{
		WorkspaceId: f.TenantID,
	}, f.AuthOpts()...)

	var ownerRoleID string
	for _, r := range listReply.Data {
		if biz.RBACRoleTag(r.RoleTag) == biz.RBACRoleTagWorkspaceOwner {
			ownerRoleID = r.Id
			break
		}
	}

	_, err := f.Client.DeleteRole(ctx, &v1.DeleteRoleReq{Id: ownerRoleID}, f.AuthOpts()...)
	if err == nil {
		t.Error("expected error when deleting built-in role")
	}
}

func TestGetRole_NotFound(t *testing.T) {
	f := NewTestFixture(t)
	ctx := context.Background()

	_, err := f.Client.GetRole(ctx, &v1.GetRoleReq{Id: uuid.NewString()}, f.AuthOpts()...)
	if err == nil {
		t.Error("expected error for non-existent role")
	}
}
