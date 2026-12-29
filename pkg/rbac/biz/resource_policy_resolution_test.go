package biz

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestResourcePolicyOverridesAgreeAcrossPermissionAPIs(t *testing.T) {
	for _, typ := range ListACLScopedResourceTypes() {
		for _, scenario := range []string{"explicit", "default", "empty", "multiple", "mixed_default", "not_whitelisted", "owner", "admin", "no_policy", "resource_role"} {
			t.Run(string(typ)+"/"+scenario, func(t *testing.T) {
				ctx := context.Background()
				tenant, account, roleID, rid := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
				keys := ListAccessPolicyPermissionKeys(typ)
				limited, inherited, extra := keys[0], keys[1], keys[2]
				role := &RBACRole{ID: roleID, TenantID: tenant, Type: RBACRoleTypeWorkspace, PermissionKeys: []string{inherited, RBACPermissionPluginInstall}}
				if scenario == "owner" || scenario == "admin" {
					code := RBACRoleCodeWorkspaceOwner
					if scenario == "admin" {
						code = RBACRoleCodeWorkspaceManager
					}
					role.RoleTemplateID = BuiltinRBACRoleTemplateID(code).String()
					role.IsBuiltin = true
					role.Category = RBACRoleCategoryGlobalSystemDefault
				}
				rr := &stubRBACRepoForTest{roles: []*RBACRole{role}, bindings: []*RBACBinding{{RoleID: roleID, AccountID: account}}}
				ap := newFakeAccessPolicyRepo()
				uc := &RBACUsecase{repo: rr, accessPolicyRepo: ap}
				ap.policies[tenant+"|workspace"] = &AccessPolicy{ID: "workspace", TenantID: tenant, ResourceType: typ, PolicyKey: "workspace", PermissionKeys: []string{extra}}
				ap.wsBindings[wsAttachmentKey(tenant, typ, "workspace")] = []*AccessPolicyRoleBinding{{TenantID: tenant, ResourceType: typ, AccessPolicyID: "workspace", RoleID: roleID}}
				if scenario != "not_whitelisted" && scenario != "owner" && scenario != "admin" {
					ap.resourceWhitelist[attachmentKey(tenant, typ, rid, "")] = []string{account}
				}
				bind := func(id string, policyKeys []string) {
					ap.policies[tenant+"|"+id] = &AccessPolicy{ID: id, TenantID: tenant, ResourceType: typ, PolicyKey: id, PermissionKeys: policyKeys, IsDefault: id == "default"}
					ap.memberBindings[attachmentKey(tenant, typ, rid, id)] = []*AccessPolicyMemberBinding{{TenantID: tenant, ResourceType: typ, ResourceID: rid, AccountID: account, AccessPolicyID: id}}
				}
				bind("explicit", []string{limited})
				want := []string{limited}
				switch scenario {
				case "default":
					delete(ap.memberBindings, attachmentKey(tenant, typ, rid, "explicit"))
					bind("default", nil)
					want = []string{inherited, extra}
					slices.Sort(want)
				case "empty":
					bind("explicit", nil)
					want = []string{}
				case "multiple":
					bind("extra", []string{extra})
					want = []string{limited, extra}
					slices.Sort(want)
				case "mixed_default":
					bind("default", nil)
				case "not_whitelisted":
					want = []string{}
				case "owner", "admin", "no_policy", "resource_role":
					want = keys
				}
				// A broad resource role binding must not override an explicit member policy.
				ap.policies[tenant+"|broad"] = &AccessPolicy{ID: "broad", TenantID: tenant, ResourceType: typ, PolicyKey: "broad", PermissionKeys: keys}
				ap.bindings[attachmentKey(tenant, typ, rid, "broad")] = []*AccessPolicyRoleBinding{{TenantID: tenant, ResourceType: typ, ResourceID: rid, RoleID: roleID, AccessPolicyID: "broad"}}
				if scenario == "no_policy" || scenario == "resource_role" {
					delete(ap.memberBindings, attachmentKey(tenant, typ, rid, "explicit"))
					want = keys
					if scenario == "no_policy" {
						delete(ap.bindings, attachmentKey(tenant, typ, rid, "broad"))
						want = []string{inherited, extra}
						slices.Sort(want)
					}
				}
				if scenario == "explicit" {
					if _, err := uc.ReplaceResourceUserAccessPolicyIDs(ctx, tenant, typ, rid, account, []string{"explicit"}); err != nil {
						t.Fatal(err)
					}
				}
				batch, err := uc.listEffectiveResourcePermissionKeysByIDs(ctx, tenant, account, typ, []string{rid})
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(batch[rid], want) {
					t.Fatalf("batch got %v want %v", batch[rid], want)
				}
				scope, err := uc.buildResourcePermissionScope(ctx, tenant, account, typ, []string{rid})
				if err != nil {
					t.Fatal(err)
				}
				actual := scope.DefaultPermissionKeys
				for _, override := range scope.Overrides {
					if override.ResourceID == rid {
						actual = override.PermissionKeys
					}
				}
				if !slices.Equal(actual, want) {
					t.Fatalf("snapshot got %v want %v", actual, want)
				}
				for _, key := range keys {
					decision, err := uc.TestPermission(ctx, tenant, account, RBACPermissionScopeResource, key, typ, rid)
					if err != nil {
						t.Fatal(err)
					}
					if decision.Allowed != slices.Contains(want, key) {
						t.Fatalf("check %s = %v want %v", key, decision.Allowed, slices.Contains(want, key))
					}
				}
				if scenario == "explicit" {
					bind("default", nil)
					if _, err := uc.ReplaceResourceUserAccessPolicyIDs(ctx, tenant, typ, rid, account, []string{"default"}); err != nil {
						t.Fatal(err)
					}
					updated, err := uc.listEffectiveResourcePermissionKeysByIDs(ctx, tenant, account, typ, []string{rid})
					if err != nil {
						t.Fatal(err)
					}
					expected := []string{inherited, extra}
					slices.Sort(expected)
					if !slices.Equal(updated[rid], expected) {
						t.Fatalf("reset to default got %v want %v", updated[rid], expected)
					}
					decision, err := uc.TestPermission(ctx, tenant, account, RBACPermissionScopeResource, inherited, typ, rid)
					if err != nil || !decision.Allowed {
						t.Fatalf("reset check: %+v %v", decision, err)
					}
				}
				function, err := uc.TestPermission(ctx, tenant, account, RBACPermissionScopeFunction, RBACPermissionPluginInstall, "", "")
				if err != nil || !function.Allowed {
					t.Fatalf("workspace permission changed: %+v %v", function, err)
				}
			})
		}
	}
}
