package service

import (
	"testing"

	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestResolveListRolesIncludeOwner(t *testing.T) {
	t.Helper()

	cases := []struct {
		name string
		req  *v1.ListRolesReq
		want bool
	}{
		{
			name: "nil request defaults to include owner",
			req:  nil,
			want: true,
		},
		{
			name: "unset optional bool defaults to include owner",
			req:  &v1.ListRolesReq{},
			want: true,
		},
		{
			name: "explicit false excludes owner",
			req: func() *v1.ListRolesReq {
				v := false
				return &v1.ListRolesReq{IncludeOwner: &v}
			}(),
			want: false,
		},
		{
			name: "explicit true includes owner",
			req: func() *v1.ListRolesReq {
				v := true
				return &v1.ListRolesReq{IncludeOwner: &v}
			}(),
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveListRolesIncludeOwner(tc.req)
			if got == nil {
				t.Fatalf("got nil pointer")
			}
			if *got != tc.want {
				t.Fatalf("got %v want %v", *got, tc.want)
			}
		})
	}
}

func TestConvertRBACRoleTemplateToReplyOwnerIncludesResourcePermissionKeys(t *testing.T) {
	role := &biz.RBACRoleTemplate{
		ID:             biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
		Type:           biz.RBACRoleTypeWorkspace,
		Category:       biz.RBACRoleCategoryGlobalSystemDefault,
		PermissionKeys: []string{biz.RBACPermissionAppACLPreview, biz.RBACPermissionWorkspaceMemberManage},
		IsBuiltin:      true,
	}

	got := convertRBACRoleTemplateToReply(role, biz.LocaleEN, true)

	if biz.RBACRoleTag(got.GetRoleTag()) != biz.RBACRoleTagWorkspaceOwner {
		t.Fatalf("role_tag = %q, want %q", got.GetRoleTag(), biz.RBACRoleTagWorkspaceOwner)
	}
	for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeApp) {
		if !containsString(got.GetPermissionKeys(), key) {
			t.Fatalf("owner template response missing app permission key %q in %+v", key, got.GetPermissionKeys())
		}
	}
	for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeDataset) {
		if !containsString(got.GetPermissionKeys(), key) {
			t.Fatalf("owner template response missing dataset permission key %q in %+v", key, got.GetPermissionKeys())
		}
	}
	if countString(got.GetPermissionKeys(), biz.RBACPermissionAppACLPreview) != 1 {
		t.Fatalf("expected app preview key to be deduped, got %+v", got.GetPermissionKeys())
	}
}

func TestConvertRBACRoleTemplateToReplyNonOwnerKeepsStoredPermissionKeys(t *testing.T) {
	role := &biz.RBACRoleTemplate{
		ID:             biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager).String(),
		Type:           biz.RBACRoleTypeWorkspace,
		Category:       biz.RBACRoleCategoryGlobalSystemDefault,
		PermissionKeys: []string{biz.RBACPermissionWorkspaceMemberManage},
		IsBuiltin:      true,
	}

	got := convertRBACRoleTemplateToReply(role, biz.LocaleEN, true)

	if biz.RBACRoleTag(got.GetRoleTag()) != biz.RBACRoleTagWorkspaceManager {
		t.Fatalf("role_tag = %q, want %q", got.GetRoleTag(), biz.RBACRoleTagWorkspaceManager)
	}
	if len(got.GetPermissionKeys()) != 1 || got.GetPermissionKeys()[0] != biz.RBACPermissionWorkspaceMemberManage {
		t.Fatalf("permission_keys = %+v, want stored keys only", got.GetPermissionKeys())
	}
}

func TestConvertRBACRoleTemplateToReplyFiltersBillingPermissionKeys(t *testing.T) {
	role := &biz.RBACRoleTemplate{
		ID:       biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
		Type:     biz.RBACRoleTypeWorkspace,
		Category: biz.RBACRoleCategoryGlobalSystemDefault,
		PermissionKeys: []string{
			biz.RBACPermissionWorkspaceMemberManage,
			biz.RBACPermissionBillingView,
			biz.RBACPermissionBillingSubscriptionManage,
			biz.RBACPermissionBillingManage,
		},
		IsBuiltin: true,
	}

	got := convertRBACRoleTemplateToReply(role, biz.LocaleEN, false)

	for _, key := range []string{
		biz.RBACPermissionBillingView,
		biz.RBACPermissionBillingSubscriptionManage,
		biz.RBACPermissionBillingManage,
	} {
		if containsString(got.GetPermissionKeys(), key) {
			t.Fatalf("expected billing permission key %q to be filtered, got %+v", key, got.GetPermissionKeys())
		}
	}
	if !containsString(got.GetPermissionKeys(), biz.RBACPermissionWorkspaceMemberManage) {
		t.Fatalf("expected non-billing permission key to remain, got %+v", got.GetPermissionKeys())
	}
	if !containsString(got.GetPermissionKeys(), biz.RBACPermissionAppACLEdit) {
		t.Fatalf("expected owner resource permissions to still be expanded, got %+v", got.GetPermissionKeys())
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func countString(items []string, want string) int {
	count := 0
	for _, item := range items {
		if item == want {
			count++
		}
	}
	return count
}
