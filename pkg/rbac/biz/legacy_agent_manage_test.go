package biz

import (
	"context"
	"slices"
	"testing"
)

func newLegacyMigrationFixture(t *testing.T) (*RBACUsecase, *fakeRBACRepo, *fakeAccessPolicyRepo) {
	t.Helper()
	rbacRepo := &fakeRBACRepo{knownRoleIDs: map[string]struct{}{}}
	policyRepo := newFakeAccessPolicyRepo()
	uc := NewRBACUsecase(rbacRepo, policyRepo, &fakeAccessPolicyTemplateRepo{})
	return uc, rbacRepo, policyRepo
}

func seedFullAccessPolicy(ctx context.Context, policyRepo *fakeAccessPolicyRepo, tenantID string) *AccessPolicy {
	_ = policyRepo.EnsureBuiltinAccessPolicies(ctx, tenantID)
	for _, p := range policyRepo.policies {
		if p.TenantID == tenantID && p.ResourceType == RBACResourceTypeAgent && p.PolicyKey == string(AccessPolicyAgentFullAccess) {
			return p
		}
	}
	return nil
}

func seedRole(rbacRepo *fakeRBACRepo, id, tenantID string, builtin bool, keys ...string) *RBACRole {
	role := &RBACRole{ID: id, TenantID: tenantID, Name: id, IsBuiltin: builtin, PermissionKeys: keys}
	rbacRepo.roles = append(rbacRepo.roles, role)
	rbacRepo.knownRoleIDs[id] = struct{}{}
	return role
}

func assertHoldsEveryAgentKey(t *testing.T, keys []string) {
	t.Helper()
	if slices.Contains(keys, legacyAgentManageKey) {
		t.Fatalf("legacy key survived: %v", keys)
	}
	want := append([]string{RBACPermissionAgentCreate}, ListAccessPolicyPermissionKeys(RBACResourceTypeAgent)...)
	for _, key := range want {
		if !slices.Contains(keys, key) {
			t.Fatalf("missing %s after migration: %v", key, keys)
		}
	}
}

func TestMigrateLegacyAgentRolesApplyRepairsRoleAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	uc, rbacRepo, policyRepo := newLegacyMigrationFixture(t)
	policy := seedFullAccessPolicy(ctx, policyRepo, "t1")
	seedRole(rbacRepo, "ops", "t1", false, "workspace.member_manage", legacyAgentManageKey)
	seedRole(rbacRepo, "clean", "t1", false, RBACPermissionAgentCreate)
	seedRole(rbacRepo, "builtin", "t1", true, legacyAgentManageKey)

	report, err := uc.MigrateLegacyAgentRoles(ctx, "t1", true)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(report.Roles) != 1 || report.Roles[0].RoleID != "ops" {
		t.Fatalf("only the custom role holding the key is reported: %+v", report)
	}
	if len(rbacRepo.updatedRoles) != 1 {
		t.Fatalf("expected one role update, got %d", len(rbacRepo.updatedRoles))
	}
	keys := rbacRepo.updatedRoles[0].PermissionKeys
	assertHoldsEveryAgentKey(t, keys)
	if !slices.Contains(keys, "workspace.member_manage") {
		t.Fatalf("unrelated keys must survive: %v", keys)
	}
	bindings := policyRepo.wsBindings[wsAttachmentKey("t1", RBACResourceTypeAgent, policy.ID)]
	if len(bindings) != 1 || bindings[0].RoleID != "ops" {
		t.Fatalf("bindings after apply = %+v", bindings)
	}

	again, err := uc.MigrateLegacyAgentRoles(ctx, "t1", true)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if len(again.Roles) != 0 || len(rbacRepo.updatedRoles) != 1 {
		t.Fatalf("second run must be a no-op: report=%+v updates=%d", again, len(rbacRepo.updatedRoles))
	}
}

func seedRoleTemplate(rbacRepo *fakeRBACRepo, id string, builtin bool, keys ...string) *RBACRoleTemplate {
	tpl := &RBACRoleTemplate{ID: id, Name: id, IsBuiltin: builtin, PermissionKeys: keys}
	rbacRepo.roleTemplates = append(rbacRepo.roleTemplates, tpl)
	return tpl
}

func TestMigrateLegacyAgentRoleTemplatesApplyIsIdempotent(t *testing.T) {
	ctx := context.Background()
	uc, rbacRepo, policyRepo := newLegacyMigrationFixture(t)
	seedFullAccessPolicy(ctx, policyRepo, "t1")
	seedRoleTemplate(rbacRepo, "custom", false, "workspace.member_manage", legacyAgentManageKey)
	seedRoleTemplate(rbacRepo, "builtin", true, legacyAgentManageKey)
	seedRoleTemplate(rbacRepo, "clean", false, RBACPermissionAgentCreate)

	report, err := uc.MigrateLegacyAgentRoles(ctx, "t1", true)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(report.RoleTemplates) != 1 || report.RoleTemplates[0].RoleID != "custom" {
		t.Fatalf("only the custom template holding the key is reported: %+v", report.RoleTemplates)
	}
	if len(report.RoleTemplates[0].BoundPolicies) != 0 {
		t.Fatalf("templates have no policy bindings: %+v", report.RoleTemplates[0])
	}
	if len(rbacRepo.updatedRoleTemplates) != 1 {
		t.Fatalf("expected one template update, got %d", len(rbacRepo.updatedRoleTemplates))
	}
	keys := rbacRepo.updatedRoleTemplates[0].PermissionKeys
	assertHoldsEveryAgentKey(t, keys)
	if !slices.Contains(keys, "workspace.member_manage") {
		t.Fatalf("unrelated template keys must survive: %v", keys)
	}
	for _, tpl := range rbacRepo.roleTemplates {
		if tpl.ID == "builtin" && !slices.Contains(tpl.PermissionKeys, legacyAgentManageKey) {
			t.Fatalf("builtin template must be untouched: %+v", tpl)
		}
	}

	again, err := uc.MigrateLegacyAgentRoles(ctx, "t1", true)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if len(again.RoleTemplates) != 0 || len(rbacRepo.updatedRoleTemplates) != 1 {
		t.Fatalf("second run must be a no-op: report=%+v updates=%d", again.RoleTemplates, len(rbacRepo.updatedRoleTemplates))
	}
}
