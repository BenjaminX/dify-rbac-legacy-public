package data

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/test/testdb"
)

type copiedRoleFixture struct {
	t        *testing.T
	ctx      context.Context
	client   *enterprise_ent.Client
	uc       *biz.RBACUsecase
	roles    biz.RBACRepo
	policies biz.AccessPolicyRepo
	tenantID string
	builtin  map[biz.RBACRoleCode]*biz.RBACRole
}

func newCopiedRoleFixture(t *testing.T) *copiedRoleFixture {
	t.Helper()
	ctx := context.Background()
	ec, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	client := (*enterprise_ent.Client)(ec)
	t.Cleanup(func() { client.Close() })
	d := &Data{enterpriseClient: client}
	templates := NewAccessPolicyTemplateRepo(d, nil)
	policies := NewAccessPolicyRepo(d, nil, templates)
	roles := NewRBACRepo(d, nil)
	f := &copiedRoleFixture{
		t:        t,
		ctx:      ctx,
		client:   client,
		uc:       biz.NewRBACUsecase(roles, policies, templates),
		roles:    roles,
		policies: policies,
		tenantID: uuid.NewString(),
		builtin:  map[biz.RBACRoleCode]*biz.RBACRole{},
	}
	listed, _, err := f.uc.ListRoles(ctx, f.tenantID, biz.RBACListOption{PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 100}})
	if err != nil {
		t.Fatal(err)
	}
	if err := policies.SeedWorkspaceAccessPoliciesFromTemplates(ctx, f.tenantID); err != nil {
		t.Fatal(err)
	}
	for _, role := range listed {
		if code, ok := biz.BuiltinRBACRoleCodeByTemplateID(role.RoleTemplateID); ok && role.IsBuiltin {
			f.builtin[code] = role
		}
	}
	if f.workspaceRuleCount(f.builtin[biz.RBACRoleCodeWorkspaceManager].ID) == 0 {
		t.Fatal("fixture must seed workspace rules for built-in roles")
	}
	return f
}

func (f *copiedRoleFixture) role(id string) *biz.RBACRole {
	f.t.Helper()
	role, err := f.uc.GetRole(f.ctx, f.tenantID, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return role
}

func (f *copiedRoleFixture) workspaceRules(roleID string) []*biz.AccessPolicyWithBinding {
	f.t.Helper()
	var rules []*biz.AccessPolicyWithBinding
	for _, resourceType := range biz.ListACLScopedResourceTypes() {
		found, err := f.policies.ListWorkspaceAccessPoliciesForRoles(f.ctx, f.tenantID, resourceType, []string{roleID})
		if err != nil {
			f.t.Fatal(err)
		}
		rules = append(rules, found...)
	}
	return rules
}

func (f *copiedRoleFixture) workspaceRuleCount(roleID string) int {
	f.t.Helper()
	n, err := f.policies.CountWorkspaceRoleBindingsByRoleID(f.ctx, f.tenantID, roleID)
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// access is what a role grants on apps, knowledge bases and agents: its
// resource ticks plus the keys of its workspace rules.
func (f *copiedRoleFixture) access(roleID string) []string {
	f.t.Helper()
	resourceKeys := map[string]struct{}{}
	for _, resourceType := range biz.ListACLScopedResourceTypes() {
		for _, key := range biz.ListAccessPolicyPermissionKeys(resourceType) {
			resourceKeys[key] = struct{}{}
		}
	}
	granted := map[string]struct{}{}
	for _, key := range f.role(roleID).PermissionKeys {
		if _, ok := resourceKeys[key]; ok {
			granted[key] = struct{}{}
		}
	}
	for _, rule := range f.workspaceRules(roleID) {
		if rule.Policy.IsDefault {
			continue
		}
		for _, key := range rule.Policy.PermissionKeys {
			granted[key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(granted))
	for key := range granted {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (f *copiedRoleFixture) copyRole(sourceID string, copyMember bool) *biz.RBACRole {
	f.t.Helper()
	copied, err := f.uc.CopyRole(f.ctx, f.tenantID, sourceID, copyMember)
	if err != nil {
		f.t.Fatal(err)
	}
	return copied
}

func (f *copiedRoleFixture) untick(roleID, key string) {
	f.t.Helper()
	role := f.role(roleID)
	role.PermissionKeys = slices.DeleteFunc(slices.Clone(role.PermissionKeys), func(k string) bool { return k == key })
	if _, err := f.uc.UpdateRole(f.ctx, role); err != nil {
		f.t.Fatal(err)
	}
}

func (f *copiedRoleFixture) createCustomRole(name string, keys []string) string {
	f.t.Helper()
	role, err := f.client.RBACRole.Create().SetTenantID(uuid.MustParse(f.tenantID)).SetType(rbacrole.TypeWorkspace).
		SetCategory(rbacrole.CategoryGlobalCustom).SetName(name).SetPermissionKeys(keys).Save(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return role.ID.String()
}

// attachWorkspaceRules gives targetID every workspace rule sourceID has, as
// CopyRole did before ENG-1596.
func (f *copiedRoleFixture) attachWorkspaceRules(sourceID, targetID string) {
	f.t.Helper()
	for _, rule := range f.workspaceRules(sourceID) {
		f.addWorkspaceRule(rule.Policy, targetID)
	}
}

func (f *copiedRoleFixture) addWorkspaceRule(policy *biz.AccessPolicy, roleID string) {
	f.t.Helper()
	f.setWorkspaceRuleRoles(policy, append(f.workspaceRuleRoles(policy), roleID))
}

func (f *copiedRoleFixture) workspaceRuleRoles(policy *biz.AccessPolicy) []string {
	f.t.Helper()
	bindings, err := f.policies.ListWorkspaceAccessPolicyRoleBindings(f.ctx, f.tenantID, policy.ResourceType, policy.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	roleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		roleIDs = append(roleIDs, binding.RoleID)
	}
	return roleIDs
}

func (f *copiedRoleFixture) setWorkspaceRuleRoles(policy *biz.AccessPolicy, roleIDs []string) {
	f.t.Helper()
	if _, err := f.policies.ReplaceWorkspaceAccessPolicyRoleBindings(f.ctx, f.tenantID, policy.ResourceType, policy.ID, roleIDs); err != nil {
		f.t.Fatal(err)
	}
}

func (f *copiedRoleFixture) workspacePolicy(resourceType biz.RBACResourceType, policyKey string) *biz.AccessPolicy {
	f.t.Helper()
	policies, err := f.policies.ListWorkspaceAccessPolicies(f.ctx, f.tenantID, resourceType)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, policy := range policies {
		if policy.PolicyKey == policyKey {
			return policy
		}
	}
	f.t.Fatalf("workspace policy %s not attached", policyKey)
	return nil
}

func TestCopyRoleTurnsWorkspaceRulesIntoTicks(t *testing.T) {
	for _, code := range []biz.RBACRoleCode{
		biz.RBACRoleCodeWorkspaceOwner,
		biz.RBACRoleCodeWorkspaceManager,
		biz.RBACRoleCodeWorkspaceEditor,
		biz.RBACRoleCodeWorkspaceMember,
		biz.RBACRoleCodeWorkspaceDatasetOperator,
	} {
		t.Run(string(code), func(t *testing.T) {
			f := newCopiedRoleFixture(t)
			source := f.builtin[code]
			copied := f.copyRole(source.ID, false)
			if got, want := f.access(copied.ID), f.access(source.ID); !slices.Equal(got, want) {
				t.Fatalf("copy must start with the source's access\ngot  %v\nwant %v", got, want)
			}
			if n := f.workspaceRuleCount(copied.ID); n != 0 {
				t.Fatalf("copy has %d workspace rules", n)
			}
			if code != biz.RBACRoleCodeWorkspaceEditor {
				return
			}
			f.untick(copied.ID, biz.RBACPermissionAppACLEdit)
			if slices.Contains(f.access(copied.ID), biz.RBACPermissionAppACLEdit) {
				t.Fatal("unticking edit on a copied Editor must remove that access")
			}
		})
	}
}

func TestCopyRoleFromUpgradedEditor(t *testing.T) {
	f := newCopiedRoleFixture(t)
	editor := f.builtin[biz.RBACRoleCodeWorkspaceEditor]
	canEdit := f.workspacePolicy(biz.RBACResourceTypeApp, "app.can_edit")
	f.setWorkspaceRuleRoles(canEdit, slices.DeleteFunc(f.workspaceRuleRoles(canEdit), func(id string) bool { return id == editor.ID }))
	f.addWorkspaceRule(f.workspacePolicy(biz.RBACResourceTypeApp, "app.full_access"), editor.ID)

	copied := f.copyRole(editor.ID, false)
	ticks := f.role(copied.ID).PermissionKeys
	for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeApp) {
		if !slices.Contains(ticks, key) {
			t.Fatalf("copy of an upgraded Editor is missing app permission %s", key)
		}
	}
	if n := f.workspaceRuleCount(copied.ID); n != 0 {
		t.Fatalf("copy has %d workspace rules", n)
	}
}

func TestCopyRoleRebuildsAnOldCopy(t *testing.T) {
	f := newCopiedRoleFixture(t)
	admin := f.builtin[biz.RBACRoleCodeWorkspaceManager]
	oldKeys := slices.DeleteFunc(slices.Clone(admin.PermissionKeys), func(k string) bool { return k == biz.RBACPermissionAppACLEdit })
	oldCopy := f.createCustomRole("Admin copy", oldKeys)
	f.attachWorkspaceRules(admin.ID, oldCopy)
	accountID := uuid.NewString()
	if _, err := f.roles.CreateBindingsByAccount(f.ctx, f.tenantID, accountID, []string{oldCopy}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.access(oldCopy), biz.RBACPermissionAppACLEdit) {
		t.Fatal("setup: the old copy must still grant edit through its rule")
	}

	rebuilt := f.copyRole(oldCopy, true)
	if got, want := f.access(rebuilt.ID), f.access(oldCopy); !slices.Equal(got, want) {
		t.Fatalf("rebuilt copy must keep the old copy's access\ngot  %v\nwant %v", got, want)
	}
	if n := f.workspaceRuleCount(rebuilt.ID); n != 0 {
		t.Fatalf("rebuilt copy has %d workspace rules", n)
	}
	bindings, err := f.roles.ListBindingsByRoleID(f.ctx, f.tenantID, rebuilt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 1 || bindings[0].AccountID != accountID {
		t.Fatalf("rebuilt copy must take the old copy's members, got %+v", bindings)
	}
	f.untick(rebuilt.ID, biz.RBACPermissionAppACLEdit)
	if slices.Contains(f.access(rebuilt.ID), biz.RBACPermissionAppACLEdit) {
		t.Fatal("unticking edit on the rebuilt copy must remove that access")
	}
}

func TestCopyRoleWithoutRulesKeepsTicks(t *testing.T) {
	f := newCopiedRoleFixture(t)
	keys := []string{biz.RBACPermissionAppACLEdit, biz.RBACPermissionAppACLViewLayout}
	source := f.createCustomRole("Plain", keys)
	copied := f.copyRole(source, false)
	if got := f.role(copied.ID).PermissionKeys; !slices.Equal(got, f.role(source).PermissionKeys) {
		t.Fatalf("copy of a role without rules must keep its ticks, got %v", got)
	}
}
