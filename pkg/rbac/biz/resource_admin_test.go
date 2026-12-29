package biz

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestWorkspaceAdminAlwaysAccessesResources(t *testing.T) {
	for _, copied := range []bool{false, true} {
		t.Run(map[bool]string{false: "admin", true: "copied_admin"}[copied], func(t *testing.T) {
			tenant, account, roleID := uuid.NewString(), uuid.NewString(), uuid.NewString()
			role := &RBACRole{ID: roleID, TenantID: tenant, Type: RBACRoleTypeWorkspace, RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceManager).String(), IsBuiltin: !copied, Category: RBACRoleCategoryGlobalSystemDefault}
			if copied {
				role.Category = RBACRoleCategoryGlobalCustom
			}
			repo := &stubRBACRepoForTest{roles: []*RBACRole{role}, bindings: []*RBACBinding{{AccountID: account, RoleID: roleID}}}
			uc := &RBACUsecase{repo: repo, accessPolicyRepo: newFakeAccessPolicyRepo()}
			for _, resourceType := range ListACLScopedResourceTypes() {
				keys := ListAccessPolicyPermissionKeys(resourceType)
				got, err := uc.TestPermission(context.Background(), tenant, account, RBACPermissionScopeResource, keys[0], resourceType, uuid.NewString())
				if err != nil {
					t.Fatal(err)
				}
				if got.Allowed == copied {
					t.Fatalf("copied=%v allowed=%v", copied, got.Allowed)
				}
				scope, err := uc.GetResourceWhitelistScope(context.Background(), tenant, resourceType, account)
				if err != nil {
					t.Fatal(err)
				}
				if scope.Unrestricted == copied {
					t.Fatalf("copied=%v scope=%+v", copied, scope)
				}
				if !copied {
					invalid, err := uc.TestPermission(context.Background(), tenant, account, RBACPermissionScopeResource, "workspace.member.manage", resourceType, uuid.NewString())
					if err != nil || invalid.Allowed {
						t.Fatalf("admin granted mismatched resource permission: %+v %v", invalid, err)
					}
					snapshot, err := uc.buildResourcePermissionScope(context.Background(), tenant, account, resourceType, []string{uuid.NewString()})
					if err != nil {
						t.Fatal(err)
					}
					for _, key := range keys {
						if !slices.Contains(snapshot.DefaultPermissionKeys, key) {
							t.Errorf("admin snapshot missing %s", key)
						}
					}
				}
			}
		})
	}
}
