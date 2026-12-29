package biz

import (
	"context"
	"slices"
	"strings"

	"github.com/langgenius/rbac/pkg/pagination"
)

const (
	legacyAgentManageKey       = "agent.manage"
	skipReasonPolicyRowMissing = "agent.full_access policy row does not exist for this tenant yet"
	legacyMigrationPageSize    = 1000
)

type LegacyAgentMigrationReport struct {
	Roles         []LegacyAgentRoleMigration
	RoleTemplates []LegacyAgentRoleMigration
}

type LegacyAgentRoleMigration struct {
	RoleID        string
	RoleName      string
	AddedKeys     []string
	RemovedKeys   []string
	BoundPolicies []string
	Skipped       string
}

type legacyAgentManage struct {
	Key                 string
	ReplacementKeys     []string
	ReplacementPolicies []AccessPolicyKey
}

func legacyAgentManageReplacement() legacyAgentManage {
	return legacyAgentManage{
		Key:                 legacyAgentManageKey,
		ReplacementKeys:     append([]string{RBACPermissionAgentCreate}, ListAccessPolicyPermissionKeys(RBACResourceTypeAgent)...),
		ReplacementPolicies: []AccessPolicyKey{AccessPolicyAgentFullAccess},
	}
}

func (uc *RBACUsecase) MigrateLegacyAgentRoles(ctx context.Context, tenantID string, apply bool) (LegacyAgentMigrationReport, error) {
	report := LegacyAgentMigrationReport{
		Roles:         []LegacyAgentRoleMigration{},
		RoleTemplates: []LegacyAgentRoleMigration{},
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return report, invalidArgument("tenant_id is required")
	}
	if apply {
		if err := uc.ensureBuiltinAccessPoliciesOnce(ctx, tenantID); err != nil {
			return report, err
		}
	}
	legacy := legacyAgentManageReplacement()

	roles, err := uc.migrateLegacyAgentRoles(ctx, tenantID, legacy, apply)
	report.Roles = roles
	if err != nil {
		return report, err
	}
	templates, err := uc.migrateLegacyAgentRoleTemplates(ctx, legacy, apply)
	report.RoleTemplates = templates
	if err != nil {
		return report, err
	}
	return report, nil
}

func (uc *RBACUsecase) migrateLegacyAgentRoles(ctx context.Context, tenantID string, legacy legacyAgentManage, apply bool) ([]LegacyAgentRoleMigration, error) {
	report := []LegacyAgentRoleMigration{}
	roles, err := uc.listAllRoles(ctx, tenantID)
	if err != nil {
		return report, err
	}
	var policy *AccessPolicy
	policyAvailable := false
	policyLooked := false
	for _, role := range roles {
		if role == nil || role.IsBuiltin {
			continue
		}
		plan := planLegacyAgentRoleMigration(role, legacy)
		if plan == nil {
			continue
		}
		if len(plan.BoundPolicies) > 0 && !policyLooked {
			policy, policyAvailable, err = uc.resolveReplacementPolicy(ctx, tenantID, legacy.ReplacementPolicies[0], apply)
			if err != nil {
				return report, err
			}
			policyLooked = true
		}
		if len(plan.BoundPolicies) > 0 && !policyAvailable {
			plan.Skipped = skipReasonPolicyRowMissing
			report = append(report, *plan)
			continue
		}
		if apply {
			if err := uc.applyLegacyAgentRoleMigration(ctx, tenantID, role, plan, policy); err != nil {
				return report, err
			}
		}
		report = append(report, *plan)
	}
	return report, nil
}

func (uc *RBACUsecase) migrateLegacyAgentRoleTemplates(ctx context.Context, legacy legacyAgentManage, apply bool) ([]LegacyAgentRoleMigration, error) {
	report := []LegacyAgentRoleMigration{}
	templates, err := uc.listAllRoleTemplates(ctx)
	if err != nil {
		return report, err
	}
	for _, tpl := range templates {
		plan := planLegacyAgentTemplateMigration(tpl, legacy)
		if plan == nil {
			continue
		}
		if apply {
			updated := *tpl
			updated.PermissionKeys = rewriteLegacyAgentKeys(tpl.PermissionKeys, plan)
			if _, err := uc.repo.UpdateRoleTemplate(ctx, &updated); err != nil {
				return report, err
			}
		}
		report = append(report, *plan)
	}
	return report, nil
}

func listAllPages[T any](fetch func(page int32) ([]T, *pagination.Pagination, error)) ([]T, error) {
	var all []T
	for page := int32(1); ; page++ {
		items, pg, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return all, nil
		}
		all = append(all, items...)
		if pg == nil || page >= pg.TotalPages {
			return all, nil
		}
	}
}

func legacyMigrationPageOption(page int32) RBACListOption {
	return RBACListOption{PageOption: pagination.PageOption{PageNumber: page, ResultPerPage: legacyMigrationPageSize}}
}

func (uc *RBACUsecase) listAllRoles(ctx context.Context, tenantID string) ([]*RBACRole, error) {
	return listAllPages(func(page int32) ([]*RBACRole, *pagination.Pagination, error) {
		return uc.repo.ListRoles(ctx, tenantID, legacyMigrationPageOption(page))
	})
}

func (uc *RBACUsecase) listAllRoleTemplates(ctx context.Context) ([]*RBACRoleTemplate, error) {
	return listAllPages(func(page int32) ([]*RBACRoleTemplate, *pagination.Pagination, error) {
		return uc.repo.ListRoleTemplates(ctx, legacyMigrationPageOption(page))
	})
}

func planLegacyAgentTemplateMigration(tpl *RBACRoleTemplate, legacy legacyAgentManage) *LegacyAgentRoleMigration {
	if tpl == nil || tpl.IsBuiltin || !slices.Contains(tpl.PermissionKeys, legacy.Key) {
		return nil
	}
	plan := &LegacyAgentRoleMigration{
		RoleID:      tpl.ID,
		RoleName:    tpl.Name,
		RemovedKeys: []string{legacy.Key},
	}
	for _, key := range legacy.ReplacementKeys {
		if !slices.Contains(tpl.PermissionKeys, key) {
			plan.AddedKeys = append(plan.AddedKeys, key)
		}
	}
	return plan
}

func rewriteLegacyAgentKeys(keys []string, plan *LegacyAgentRoleMigration) []string {
	out := make([]string, 0, len(keys)+len(plan.AddedKeys))
	for _, key := range keys {
		if !slices.Contains(plan.RemovedKeys, key) {
			out = append(out, key)
		}
	}
	return append(out, plan.AddedKeys...)
}

func planLegacyAgentRoleMigration(role *RBACRole, legacy legacyAgentManage) *LegacyAgentRoleMigration {
	if !slices.Contains(role.PermissionKeys, legacy.Key) {
		return nil
	}
	plan := &LegacyAgentRoleMigration{
		RoleID:      role.ID,
		RoleName:    role.Name,
		RemovedKeys: []string{legacy.Key},
	}
	for _, key := range legacy.ReplacementKeys {
		if !slices.Contains(role.PermissionKeys, key) {
			plan.AddedKeys = append(plan.AddedKeys, key)
		}
	}
	for _, policyKey := range legacy.ReplacementPolicies {
		plan.BoundPolicies = append(plan.BoundPolicies, string(policyKey))
	}
	return plan
}

func (uc *RBACUsecase) resolveReplacementPolicy(ctx context.Context, tenantID string, policyKey AccessPolicyKey, apply bool) (*AccessPolicy, bool, error) {
	policy, err := uc.findWorkspacePolicyByKey(ctx, tenantID, RBACResourceTypeAgent, policyKey)
	if err != nil {
		return nil, false, err
	}
	if policy != nil || apply {
		return policy, policy != nil, nil
	}
	_, seeded := LookupBuiltinAccessPolicy(string(policyKey))
	return nil, seeded, nil
}

func (uc *RBACUsecase) findWorkspacePolicyByKey(ctx context.Context, tenantID string, resourceType RBACResourceType, policyKey AccessPolicyKey) (*AccessPolicy, error) {
	policies, _, err := uc.accessPolicyRepo.ListAccessPolicies(ctx, tenantID, AccessPolicyListOption{
		PageOption:   pagination.PageOption{PageNumber: 1, ResultPerPage: legacyMigrationPageSize},
		ResourceType: resourceType,
	})
	if err != nil {
		return nil, err
	}
	for _, item := range policies {
		if item != nil && item.PolicyKey == string(policyKey) {
			return item, nil
		}
	}
	return nil, nil
}

func (uc *RBACUsecase) applyLegacyAgentRoleMigration(ctx context.Context, tenantID string, role *RBACRole, plan *LegacyAgentRoleMigration, policy *AccessPolicy) error {
	if policy != nil {
		bindings, err := uc.accessPolicyRepo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeAgent, policy.ID)
		if err != nil {
			return err
		}
		roleIDs := make([]string, 0, len(bindings)+1)
		for _, b := range bindings {
			if b != nil {
				roleIDs = append(roleIDs, b.RoleID)
			}
		}
		if !slices.Contains(roleIDs, role.ID) {
			roleIDs = append(roleIDs, role.ID)
			if _, err := uc.accessPolicyRepo.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeAgent, policy.ID, roleIDs); err != nil {
				return err
			}
		}
	}
	updated := *role
	updated.PermissionKeys = rewriteLegacyAgentKeys(role.PermissionKeys, plan)
	_, err := uc.repo.UpdateRole(ctx, &updated)
	return err
}
