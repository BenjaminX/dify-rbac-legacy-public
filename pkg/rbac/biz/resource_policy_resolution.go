package biz

// Resource member assignments take precedence over resource role assignments.
// Explicit policies replace inherited permissions. The virtual default policy
// is used only when no explicit policy is selected (including legacy mixed data).
func resourcePoliciesForResolution(rolePolicies []*AccessPolicyWithBinding, memberPolicies []*AccessPolicy) []*AccessPolicy {
	policies := make([]*AccessPolicy, 0, len(memberPolicies))
	for _, p := range memberPolicies {
		if p != nil {
			policies = append(policies, p)
		}
	}
	if len(policies) > 0 {
		return policies
	}
	for _, binding := range rolePolicies {
		if binding != nil && binding.Policy != nil {
			policies = append(policies, binding.Policy)
		}
	}
	return policies
}

func hasExplicitResourcePolicy(policies []*AccessPolicy) bool {
	for _, p := range policies {
		if p != nil && !p.IsDefault {
			return true
		}
	}
	return false
}

func resolveResourcePermissionKeys(rolePolicies []*AccessPolicyWithBinding, memberPolicies []*AccessPolicy, defaults []string) []string {
	policies := resourcePoliciesForResolution(rolePolicies, memberPolicies)
	if hasExplicitResourcePolicy(policies) {
		return aggregatePermissionKeysFromPolicies(nil, policies, nil)
	}
	return append([]string{}, defaults...)
}

func isResourceAccessAdministrator(role *RBACRole) bool {
	return IsCanonicalWorkspaceOwnerRole(role) || (role != nil && role.IsBuiltin && role.Type == RBACRoleTypeWorkspace && role.Category == RBACRoleCategoryGlobalSystemDefault && role.RoleTemplateID == BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceManager).String())
}
