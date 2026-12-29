package biz

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/errors"
)

// --- Fake implementations --------------------------------------------------

// fakeAccessPolicyRepo is an in-memory AccessPolicyRepo used by tests in
// this package. It intentionally keeps logic minimal and deterministic.
// Bindings are keyed by (tenant, resource_type, resource_id, policy_id) to
// mirror the rbac_resource_access_policies attachment scoping. Workspace-
// level bindings use a parallel (tenant, resource_type, policy_id) key.
type fakeAccessPolicyRepo struct {
	policies                map[string]*AccessPolicy
	resourcePolicies        map[string][]*AccessPolicy
	bindings                map[string][]*AccessPolicyRoleBinding
	memberBindings          map[string][]*AccessPolicyMemberBinding
	workspacePolicies       map[string][]*AccessPolicy
	wsBindings              map[string][]*AccessPolicyRoleBinding
	wsMemberBindings        map[string][]*AccessPolicyMemberBinding
	resourceWhitelist       map[string][]string
	resourceWhitelistScope  map[string]string
	workspaceSeedDone       map[string]struct{}
	workspaceSeedCalls      map[string]int
	bootstrapCalls          map[string]int
	roleResourceListCalls   int
	memberResourceListCalls int
	batchReplaceCalls       int
	singleReplaceCalls      int
}

func newFakeAccessPolicyRepo() *fakeAccessPolicyRepo {
	return &fakeAccessPolicyRepo{
		policies:               map[string]*AccessPolicy{},
		resourcePolicies:       map[string][]*AccessPolicy{},
		bindings:               map[string][]*AccessPolicyRoleBinding{},
		memberBindings:         map[string][]*AccessPolicyMemberBinding{},
		workspacePolicies:      map[string][]*AccessPolicy{},
		wsBindings:             map[string][]*AccessPolicyRoleBinding{},
		wsMemberBindings:       map[string][]*AccessPolicyMemberBinding{},
		resourceWhitelist:      map[string][]string{},
		resourceWhitelistScope: map[string]string{},
		workspaceSeedDone:      map[string]struct{}{},
		workspaceSeedCalls:     map[string]int{},
		bootstrapCalls:         map[string]int{},
	}
}

// DeleteMemberAccessPolicyBindings mirrors the real repo: it drops every
// per-resource + workspace member binding and whitelist entry owned by
// accountID inside the tenant. Tenant scoping relies on the key prefix
// (attachmentKey/wsAttachmentKey start with "<tenantID>|").
func (r *fakeAccessPolicyRepo) DeleteMemberAccessPolicyBindings(_ context.Context, tenantID, accountID string) error {
	prefix := tenantID + "|"
	filterMember := func(rows []*AccessPolicyMemberBinding) []*AccessPolicyMemberBinding {
		kept := make([]*AccessPolicyMemberBinding, 0, len(rows))
		for _, b := range rows {
			if b != nil && b.AccountID == accountID {
				continue
			}
			kept = append(kept, b)
		}
		return kept
	}
	for key, rows := range r.memberBindings {
		if strings.HasPrefix(key, prefix) {
			r.memberBindings[key] = filterMember(rows)
		}
	}
	for key, rows := range r.wsMemberBindings {
		if strings.HasPrefix(key, prefix) {
			r.wsMemberBindings[key] = filterMember(rows)
		}
	}
	for key, accounts := range r.resourceWhitelist {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		kept := make([]string, 0, len(accounts))
		for _, acct := range accounts {
			if acct != accountID {
				kept = append(kept, acct)
			}
		}
		r.resourceWhitelist[key] = kept
	}
	return nil
}

func attachmentKey(tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) string {
	return tenantID + "|" + string(resourceType) + "|" + resourceID + "|" + accessPolicyID
}

func wsAttachmentKey(tenantID string, resourceType RBACResourceType, accessPolicyID string) string {
	return tenantID + "|" + string(resourceType) + "|" + accessPolicyID
}

func (r *fakeAccessPolicyRepo) EnsureBuiltinAccessPolicies(_ context.Context, tenantID string) error {
	if r.bootstrapCalls == nil {
		r.bootstrapCalls = map[string]int{}
	}
	r.bootstrapCalls[tenantID]++
	for _, def := range BuiltinAccessPolicies() {
		key := tenantID + "|" + def.PolicyKey
		if _, ok := r.policies[key]; ok {
			continue
		}
		r.policies[key] = &AccessPolicy{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			ResourceType:   def.ResourceType,
			PolicyKey:      def.PolicyKey,
			Name:           def.Name,
			Description:    def.Description,
			PermissionKeys: append([]string(nil), def.PermissionKeys...),
			IsBuiltin:      true,
			Category:       RBACRoleCategoryGlobalSystemDefault,
		}
	}
	return nil
}

func (r *fakeAccessPolicyRepo) ListAccessPolicies(_ context.Context, tenantID string, opt AccessPolicyListOption) ([]*AccessPolicy, *pagination.Pagination, error) {
	var out []*AccessPolicy
	for _, p := range r.policies {
		if p.TenantID != tenantID {
			continue
		}
		if opt.ResourceType != "" && p.ResourceType != opt.ResourceType {
			continue
		}
		out = append(out, p)
	}
	return out, pagination.BuildPagination(int32(len(out)), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *fakeAccessPolicyRepo) GetAccessPolicy(_ context.Context, tenantID, id string) (*AccessPolicy, error) {
	if strings.EqualFold(strings.TrimSpace(id), "default") {
		return &AccessPolicy{
			ID:             "default",
			TenantID:       tenantID,
			ResourceType:   RBACResourceTypeGlobal,
			PolicyKey:      "default",
			Name:           "default",
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       RBACRoleCategoryGlobalCustom,
		}, nil
	}
	for _, p := range r.policies {
		if p.TenantID == tenantID && p.ID == id {
			return p, nil
		}
	}
	return nil, nil
}

func (r *fakeAccessPolicyRepo) GetAccessPolicyByID(_ context.Context, id string) (*AccessPolicy, error) {
	if strings.EqualFold(strings.TrimSpace(id), "default") {
		return &AccessPolicy{
			ID:             "default",
			ResourceType:   RBACResourceTypeGlobal,
			PolicyKey:      "default",
			Name:           "default",
			PermissionKeys: []string{},
			IsBuiltin:      false,
			IsDefault:      true,
			Category:       RBACRoleCategoryGlobalCustom,
		}, nil
	}
	for _, p := range r.policies {
		if p.ID == id {
			return p, nil
		}
	}
	return nil, nil
}

func (r *fakeAccessPolicyRepo) CreateAccessPolicy(_ context.Context, policy *AccessPolicy) (*AccessPolicy, error) {
	clone := *policy
	clone.ID = uuid.New().String()
	r.policies[policy.TenantID+"|"+policy.PolicyKey] = &clone
	return &clone, nil
}

func (r *fakeAccessPolicyRepo) UpdateAccessPolicy(_ context.Context, policy *AccessPolicy) (*AccessPolicy, error) {
	r.policies[policy.TenantID+"|"+policy.PolicyKey] = policy
	return policy, nil
}

func (r *fakeAccessPolicyRepo) DeleteAccessPolicy(_ context.Context, tenantID, id string) error {
	for k, p := range r.policies {
		if p.TenantID == tenantID && p.ID == id {
			delete(r.policies, k)
		}
	}
	for k, list := range r.bindings {
		filtered := list[:0]
		for _, b := range list {
			if b.TenantID == tenantID && b.AccessPolicyID == id {
				continue
			}
			filtered = append(filtered, b)
		}
		if len(filtered) == 0 {
			delete(r.bindings, k)
			continue
		}
		r.bindings[k] = filtered
	}
	for k, list := range r.memberBindings {
		filtered := list[:0]
		for _, b := range list {
			if b.TenantID == tenantID && b.AccessPolicyID == id {
				continue
			}
			filtered = append(filtered, b)
		}
		if len(filtered) == 0 {
			delete(r.memberBindings, k)
			continue
		}
		r.memberBindings[k] = filtered
	}
	for k, list := range r.resourcePolicies {
		filtered := list[:0]
		for _, p := range list {
			if p.TenantID == tenantID && p.ID == id {
				continue
			}
			filtered = append(filtered, p)
		}
		if len(filtered) == 0 {
			delete(r.resourcePolicies, k)
			continue
		}
		r.resourcePolicies[k] = filtered
	}
	for k, list := range r.workspacePolicies {
		filtered := list[:0]
		for _, p := range list {
			if p.TenantID == tenantID && p.ID == id {
				continue
			}
			filtered = append(filtered, p)
		}
		if len(filtered) == 0 {
			delete(r.workspacePolicies, k)
			continue
		}
		r.workspacePolicies[k] = filtered
	}
	return nil
}

func (r *fakeAccessPolicyRepo) AccessPolicyNameExists(_ context.Context, tenantID string, resourceType RBACResourceType, name string) (bool, error) {
	for _, p := range r.policies {
		if p.TenantID != tenantID || p.ResourceType != resourceType {
			continue
		}
		if p.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func (r *fakeAccessPolicyRepo) ListAccessPolicyRoleBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyRoleBinding, error) {
	return r.bindings[attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)], nil
}

func (r *fakeAccessPolicyRepo) ReplaceAccessPolicyRoleBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error) {
	r.markResourcePolicyAttached(tenantID, resourceType, resourceID, accessPolicyID)
	key := attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)
	current := r.bindings[key]
	desired := map[string]struct{}{}
	for _, roleID := range roleIDs {
		desired[roleID] = struct{}{}
	}
	next := make([]*AccessPolicyRoleBinding, 0, len(roleIDs))
	for _, b := range current {
		if _, ok := desired[b.RoleID]; ok {
			next = append(next, b)
			delete(desired, b.RoleID)
		}
	}
	for roleID := range desired {
		next = append(next, &AccessPolicyRoleBinding{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			AccessPolicyID: accessPolicyID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			RoleID:         roleID,
		})
	}
	r.bindings[key] = next
	return next, nil
}

func (r *fakeAccessPolicyRepo) ListAccessPoliciesForRolesOnResource(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string, roleIDs []string) ([]*AccessPolicyWithBinding, error) {
	r.roleResourceListCalls++
	roleSet := map[string]struct{}{}
	for _, roleID := range roleIDs {
		roleSet[roleID] = struct{}{}
	}
	var out []*AccessPolicyWithBinding
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.ResourceID != resourceID {
				continue
			}
			if _, ok := roleSet[b.RoleID]; !ok {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, &AccessPolicyWithBinding{Policy: policy, ResourceID: b.ResourceID, RoleID: b.RoleID})
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListAccessPoliciesForRolesOnResources(_ context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string, roleIDs []string) ([]*AccessPolicyWithBinding, error) {
	roleSet := map[string]struct{}{}
	for _, roleID := range roleIDs {
		roleSet[roleID] = struct{}{}
	}
	resourceSet := map[string]struct{}{}
	for _, resourceID := range resourceIDs {
		resourceSet[resourceID] = struct{}{}
	}
	var out []*AccessPolicyWithBinding
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType {
				continue
			}
			if _, ok := resourceSet[b.ResourceID]; !ok {
				continue
			}
			if _, ok := roleSet[b.RoleID]; !ok {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, &AccessPolicyWithBinding{Policy: policy, ResourceID: b.ResourceID, RoleID: b.RoleID})
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyMemberBinding, error) {
	return r.memberBindings[attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)], nil
}

func (r *fakeAccessPolicyRepo) CreateAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	r.markResourcePolicyAttached(tenantID, resourceType, resourceID, accessPolicyID)
	key := attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)
	current := r.memberBindings[key]
	desired := map[string]struct{}{}
	for _, accountID := range accountIDs {
		desired[accountID] = struct{}{}
	}
	for _, binding := range current {
		delete(desired, binding.AccountID)
	}
	for accountID := range desired {
		current = append(current, &AccessPolicyMemberBinding{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			AccessPolicyID: accessPolicyID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			AccountID:      accountID,
		})
	}
	r.memberBindings[key] = current
	return append([]*AccessPolicyMemberBinding(nil), current...), nil
}

func (r *fakeAccessPolicyRepo) ReplaceAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	r.markResourcePolicyAttached(tenantID, resourceType, resourceID, accessPolicyID)
	key := attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)
	current := r.memberBindings[key]
	desired := map[string]struct{}{}
	for _, accountID := range accountIDs {
		desired[accountID] = struct{}{}
	}
	next := make([]*AccessPolicyMemberBinding, 0, len(accountIDs))
	for _, b := range current {
		if _, ok := desired[b.AccountID]; ok {
			next = append(next, b)
			delete(desired, b.AccountID)
		}
	}
	for accountID := range desired {
		next = append(next, &AccessPolicyMemberBinding{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			AccessPolicyID: accessPolicyID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			AccountID:      accountID,
		})
	}
	r.memberBindings[key] = next
	return next, nil
}

func (r *fakeAccessPolicyRepo) DeleteAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) error {
	if len(accountIDs) == 0 {
		return nil
	}
	key := attachmentKey(tenantID, resourceType, resourceID, accessPolicyID)
	desired := map[string]struct{}{}
	for _, accountID := range accountIDs {
		desired[accountID] = struct{}{}
	}
	current := r.memberBindings[key]
	next := make([]*AccessPolicyMemberBinding, 0, len(current))
	for _, binding := range current {
		if _, ok := desired[binding.AccountID]; ok {
			continue
		}
		next = append(next, binding)
	}
	r.memberBindings[key] = next
	return nil
}

func (r *fakeAccessPolicyRepo) markResourcePolicyAttached(tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) {
	policy, _ := r.GetAccessPolicy(context.Background(), tenantID, accessPolicyID)
	if policy == nil {
		return
	}
	key := attachmentKey(tenantID, resourceType, resourceID, "")
	for _, existing := range r.resourcePolicies[key] {
		if existing != nil && existing.ID == policy.ID {
			return
		}
	}
	r.resourcePolicies[key] = append(r.resourcePolicies[key], policy)
}

func (r *fakeAccessPolicyRepo) ReplaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error) {
	roleBindings, err := r.ReplaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, roleIDs)
	if err != nil {
		return nil, err
	}
	memberBindings, err := r.ReplaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, accountIDs)
	if err != nil {
		return nil, err
	}
	policy, _ := r.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	return &AccessPolicyBindings{
		Policy:         policy,
		RoleBindings:   roleBindings,
		MemberBindings: memberBindings,
	}, nil
}

func (r *fakeAccessPolicyRepo) GetAccessPolicyBindingByID(_ context.Context, bindingID string) (*AccessPolicyBindingLookup, error) {
	bindingID = strings.TrimSpace(bindingID)
	if bindingID == "" {
		return nil, errors.ErrorInvalidID
	}
	for _, list := range r.bindings {
		for _, b := range list {
			if b.ID == bindingID {
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					ResourceID:     b.ResourceID,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.ID == bindingID {
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					ResourceID:     b.ResourceID,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.wsBindings {
		for _, b := range list {
			if b.ID == bindingID {
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.wsMemberBindings {
		for _, b := range list {
			if b.ID == bindingID {
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	return nil, errors.ErrorRBACAccessPolicyBindingNotFound
}

func (r *fakeAccessPolicyRepo) SetAccessPolicyBindingLockState(_ context.Context, bindingID string, locked bool) (*AccessPolicyBindingLookup, error) {
	bindingID = strings.TrimSpace(bindingID)
	if bindingID == "" {
		return nil, errors.ErrorInvalidID
	}
	for _, list := range r.bindings {
		for _, b := range list {
			if b.ID == bindingID {
				b.IsLocked = locked
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					ResourceID:     b.ResourceID,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.ID == bindingID {
				b.IsLocked = locked
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					ResourceID:     b.ResourceID,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.wsBindings {
		for _, b := range list {
			if b.ID == bindingID {
				b.IsLocked = locked
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	for _, list := range r.wsMemberBindings {
		for _, b := range list {
			if b.ID == bindingID {
				b.IsLocked = locked
				return &AccessPolicyBindingLookup{
					ID:             b.ID,
					TenantID:       b.TenantID,
					AccessPolicyID: b.AccessPolicyID,
					ResourceType:   b.ResourceType,
					IsLocked:       b.IsLocked,
				}, nil
			}
		}
	}
	return nil, errors.ErrorRBACAccessPolicyBindingNotFound
}

func (r *fakeAccessPolicyRepo) ListAccessPoliciesOnResource(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]*AccessPolicy, error) {
	key := attachmentKey(tenantID, resourceType, resourceID, "")
	if policies, ok := r.resourcePolicies[key]; ok {
		return policies, nil
	}
	var out []*AccessPolicy
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.ResourceID != resourceID {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.ResourceID != resourceID {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListAccessPoliciesForAccountOnResource(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string) ([]*AccessPolicy, error) {
	r.memberResourceListCalls++
	var out []*AccessPolicy
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.ResourceID != resourceID || b.AccountID != accountID {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListResourceAccessPolicyAccountIDs(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string, opt pagination.PageOption) ([]string, *pagination.Pagination, error) {
	opt = pagination.NormalizePageOption(opt, 20)
	seen := map[string]struct{}{}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b == nil || b.TenantID != tenantID || b.ResourceType != resourceType || b.ResourceID != resourceID {
				continue
			}
			seen[b.AccountID] = struct{}{}
		}
	}
	accountIDs := make([]string, 0, len(seen))
	for accountID := range seen {
		accountIDs = append(accountIDs, accountID)
	}
	sort.Strings(accountIDs)
	if opt.Reverse {
		slices.Reverse(accountIDs)
	}
	start, end := pagination.SliceWindow(opt.PageNumber, opt.ResultPerPage, int64(len(accountIDs)))
	return accountIDs[start:end], pagination.BuildPagination(int32(len(accountIDs)), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *fakeAccessPolicyRepo) ListAccessPoliciesForAccountOnResources(_ context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string, accountID string) ([]*AccessPolicyWithBinding, error) {
	resourceSet := map[string]struct{}{}
	for _, resourceID := range resourceIDs {
		resourceSet[resourceID] = struct{}{}
	}
	var out []*AccessPolicyWithBinding
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.AccountID != accountID {
				continue
			}
			if _, ok := resourceSet[b.ResourceID]; !ok {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, &AccessPolicyWithBinding{Policy: policy, ResourceID: b.ResourceID})
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ReplaceAccessPolicyIDsForAccountOnResource(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*AccessPolicy, error) {
	r.singleReplaceCalls++
	desired := make(map[string]struct{}, len(accessPolicyIDs))
	for _, policyID := range accessPolicyIDs {
		desired[policyID] = struct{}{}
	}
	for key, bindings := range r.memberBindings {
		filtered := bindings[:0]
		for _, binding := range bindings {
			if binding.TenantID == tenantID &&
				binding.ResourceType == resourceType &&
				binding.ResourceID == resourceID &&
				binding.AccountID == accountID {
				continue
			}
			filtered = append(filtered, binding)
		}
		r.memberBindings[key] = filtered
	}
	for policyID := range desired {
		key := attachmentKey(tenantID, resourceType, resourceID, policyID)
		r.memberBindings[key] = append(r.memberBindings[key], &AccessPolicyMemberBinding{
			ID:             uuid.NewString(),
			TenantID:       tenantID,
			AccessPolicyID: policyID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			AccountID:      accountID,
		})
	}
	return r.ListAccessPoliciesForAccountOnResource(context.Background(), tenantID, resourceType, resourceID, accountID)
}

func (r *fakeAccessPolicyRepo) ReplaceAccessPolicyIDsForAccountsOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs, accessPolicyIDs []string) ([]*ResourceUserAccessPolicies, error) {
	r.batchReplaceCalls++
	result := make([]*ResourceUserAccessPolicies, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		policies, err := r.replaceAccessPolicyIDsForAccountOnResourceNoCount(ctx, tenantID, resourceType, resourceID, accountID, accessPolicyIDs)
		if err != nil {
			return nil, err
		}
		result = append(result, &ResourceUserAccessPolicies{
			Account:        &RBACAccount{ID: accountID},
			AccessPolicies: policies,
		})
	}
	return result, nil
}

func (r *fakeAccessPolicyRepo) replaceAccessPolicyIDsForAccountOnResourceNoCount(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*AccessPolicy, error) {
	desired := make(map[string]struct{}, len(accessPolicyIDs))
	for _, policyID := range accessPolicyIDs {
		desired[policyID] = struct{}{}
	}
	for key, bindings := range r.memberBindings {
		filtered := bindings[:0]
		for _, binding := range bindings {
			if binding.TenantID == tenantID &&
				binding.ResourceType == resourceType &&
				binding.ResourceID == resourceID &&
				binding.AccountID == accountID {
				continue
			}
			filtered = append(filtered, binding)
		}
		r.memberBindings[key] = filtered
	}
	for policyID := range desired {
		key := attachmentKey(tenantID, resourceType, resourceID, policyID)
		r.memberBindings[key] = append(r.memberBindings[key], &AccessPolicyMemberBinding{
			ID:             uuid.NewString(),
			TenantID:       tenantID,
			AccessPolicyID: policyID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			AccountID:      accountID,
		})
	}
	return r.ListAccessPoliciesForAccountOnResource(context.Background(), tenantID, resourceType, resourceID, accountID)
}

func (r *fakeAccessPolicyRepo) ListResourceWhitelistAccountIDs(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]string, error) {
	return append([]string(nil), r.resourceWhitelist[attachmentKey(tenantID, resourceType, resourceID, "")]...), nil
}

func (r *fakeAccessPolicyRepo) GetResourceWhitelistConfig(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string) (*ResourceWhitelistConfig, error) {
	key := attachmentKey(tenantID, resourceType, resourceID, "")
	return &ResourceWhitelistConfig{
		Scope:                            r.resourceWhitelistScope[key],
		AutomaticIncludeWorkspaceMembers: r.resourceWhitelistScope[key] == "all",
		AccountIDs:                       append([]string(nil), r.resourceWhitelist[key]...),
	}, nil
}

func (r *fakeAccessPolicyRepo) ReplaceResourceWhitelistScope(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, scope string) error {
	key := attachmentKey(tenantID, resourceType, resourceID, "")
	accountIDs := append([]string(nil), r.resourceWhitelist[key]...)
	r.resourceWhitelistScope[key] = scope
	r.resourceWhitelist[key] = []string{}
	for _, accountID := range accountIDs {
		_, _ = r.ReplaceAccessPolicyIDsForAccountOnResource(context.Background(), tenantID, resourceType, resourceID, accountID, nil)
	}
	return nil
}

func (r *fakeAccessPolicyRepo) ReplaceResourceWhitelistConfig(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error {
	scope := "specific"
	if automaticIncludeWorkspaceMembers {
		scope = "all"
	}
	r.resourceWhitelistScope[attachmentKey(tenantID, resourceType, resourceID, "")] = scope
	return nil
}

func (r *fakeAccessPolicyRepo) ReplaceResourceWhitelistMembers(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs []string) error {
	key := attachmentKey(tenantID, resourceType, resourceID, "")
	previous := make(map[string]struct{}, len(r.resourceWhitelist[key]))
	for _, accountID := range r.resourceWhitelist[key] {
		previous[accountID] = struct{}{}
	}
	next := make(map[string]struct{}, len(accountIDs))
	r.resourceWhitelist[key] = []string{}
	for _, accountID := range accountIDs {
		if _, ok := next[accountID]; ok {
			continue
		}
		next[accountID] = struct{}{}
		r.resourceWhitelist[key] = append(r.resourceWhitelist[key], accountID)
	}
	for accountID := range previous {
		if _, keep := next[accountID]; keep {
			continue
		}
		_, _ = r.ReplaceAccessPolicyIDsForAccountOnResource(context.Background(), tenantID, resourceType, resourceID, accountID, nil)
	}
	return nil
}

func (r *fakeAccessPolicyRepo) IsAccountInResourceWhitelist(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string) (bool, error) {
	for _, candidate := range r.resourceWhitelist[attachmentKey(tenantID, resourceType, resourceID, "")] {
		if candidate == accountID {
			return true, nil
		}
	}
	return false, nil
}

func (r *fakeAccessPolicyRepo) ListConfiguredResourceWhitelistIDs(_ context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string) ([]string, error) {
	configured := make([]string, 0)
	for _, resourceID := range resourceIDs {
		if _, ok := r.resourceWhitelistScope[attachmentKey(tenantID, resourceType, resourceID, "")]; ok {
			configured = append(configured, resourceID)
		}
	}
	return configured, nil
}

func (r *fakeAccessPolicyRepo) ListResourceWhitelistResourceIDs(_ context.Context, tenantID string, resourceType RBACResourceType, accountID string) ([]string, error) {
	prefix := tenantID + "|" + string(resourceType) + "|"
	resourceIDs := make([]string, 0)
	for key, accountIDs := range r.resourceWhitelist {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		for _, candidate := range accountIDs {
			if candidate != accountID {
				continue
			}
			parts := strings.Split(key, "|")
			if len(parts) >= 3 {
				resourceIDs = append(resourceIDs, parts[2])
			}
			break
		}
	}
	return deduplicateStrings(resourceIDs), nil
}

func (r *fakeAccessPolicyRepo) DeleteRoleBindingsByRoleID(_ context.Context, tenantID, roleID string) error {
	for k, list := range r.bindings {
		filtered := list[:0]
		for _, b := range list {
			if b.TenantID == tenantID && b.RoleID == roleID {
				continue
			}
			filtered = append(filtered, b)
		}
		if len(filtered) == 0 {
			delete(r.bindings, k)
			continue
		}
		r.bindings[k] = filtered
	}
	return nil
}

func (r *fakeAccessPolicyRepo) ListWorkspaceAccessPolicyRoleBindings(_ context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyRoleBinding, error) {
	return r.wsBindings[wsAttachmentKey(tenantID, resourceType, accessPolicyID)], nil
}

func (r *fakeAccessPolicyRepo) ReplaceWorkspaceAccessPolicyRoleBindings(_ context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error) {
	key := wsAttachmentKey(tenantID, resourceType, accessPolicyID)
	current := r.wsBindings[key]
	desired := map[string]struct{}{}
	for _, roleID := range roleIDs {
		desired[roleID] = struct{}{}
	}
	next := make([]*AccessPolicyRoleBinding, 0, len(roleIDs))
	for _, b := range current {
		if _, ok := desired[b.RoleID]; ok {
			next = append(next, b)
			delete(desired, b.RoleID)
		}
	}
	for roleID := range desired {
		next = append(next, &AccessPolicyRoleBinding{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			AccessPolicyID: accessPolicyID,
			ResourceType:   resourceType,
			RoleID:         roleID,
		})
	}
	r.wsBindings[key] = next
	return next, nil
}

func (r *fakeAccessPolicyRepo) ListWorkspaceAccessPoliciesForRoles(_ context.Context, tenantID string, resourceType RBACResourceType, roleIDs []string) ([]*AccessPolicyWithBinding, error) {
	roleSet := map[string]struct{}{}
	for _, roleID := range roleIDs {
		roleSet[roleID] = struct{}{}
	}
	var out []*AccessPolicyWithBinding
	for _, list := range r.wsBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType {
				continue
			}
			if _, ok := roleSet[b.RoleID]; !ok {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, &AccessPolicyWithBinding{Policy: policy, RoleID: b.RoleID})
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListWorkspaceAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyMemberBinding, error) {
	return r.wsMemberBindings[wsAttachmentKey(tenantID, resourceType, accessPolicyID)], nil
}

func (r *fakeAccessPolicyRepo) ReplaceWorkspaceAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	key := wsAttachmentKey(tenantID, resourceType, accessPolicyID)
	current := r.wsMemberBindings[key]
	desired := map[string]struct{}{}
	for _, accountID := range accountIDs {
		desired[accountID] = struct{}{}
	}
	next := make([]*AccessPolicyMemberBinding, 0, len(accountIDs))
	for _, b := range current {
		if _, ok := desired[b.AccountID]; ok {
			next = append(next, b)
			delete(desired, b.AccountID)
		}
	}
	for accountID := range desired {
		next = append(next, &AccessPolicyMemberBinding{
			ID:             uuid.New().String(),
			TenantID:       tenantID,
			AccessPolicyID: accessPolicyID,
			ResourceType:   resourceType,
			AccountID:      accountID,
		})
	}
	r.wsMemberBindings[key] = next
	return next, nil
}

func (r *fakeAccessPolicyRepo) ReplaceWorkspaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error) {
	roleBindings, err := r.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, accessPolicyID, roleIDs)
	if err != nil {
		return nil, err
	}
	memberBindings, err := r.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, accessPolicyID, accountIDs)
	if err != nil {
		return nil, err
	}
	policy, _ := r.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	return &AccessPolicyBindings{
		Policy:         policy,
		RoleBindings:   roleBindings,
		MemberBindings: memberBindings,
	}, nil
}

func (r *fakeAccessPolicyRepo) ListWorkspaceAccessPolicies(_ context.Context, tenantID string, resourceType RBACResourceType) ([]*AccessPolicy, error) {
	key := wsAttachmentKey(tenantID, resourceType, "")
	if policies, ok := r.workspacePolicies[key]; ok {
		return policies, nil
	}
	var out []*AccessPolicy
	for _, list := range r.wsBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	for _, list := range r.wsMemberBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) ListWorkspaceAccessPoliciesForAccount(_ context.Context, tenantID string, resourceType RBACResourceType, accountID string) ([]*AccessPolicy, error) {
	var out []*AccessPolicy
	for _, list := range r.wsMemberBindings {
		for _, b := range list {
			if b.TenantID != tenantID || b.ResourceType != resourceType || b.AccountID != accountID {
				continue
			}
			policy, _ := r.GetAccessPolicy(context.Background(), tenantID, b.AccessPolicyID)
			if policy == nil {
				continue
			}
			out = append(out, policy)
		}
	}
	return out, nil
}

func (r *fakeAccessPolicyRepo) HasResourceAttachments(_ context.Context, tenantID string, resourceType RBACResourceType, resourceID string) (bool, error) {
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.ResourceType == resourceType && b.ResourceID == resourceID {
				return true, nil
			}
		}
	}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.ResourceType == resourceType && b.ResourceID == resourceID {
				return true, nil
			}
		}
	}
	return false, nil
}

func (r *fakeAccessPolicyRepo) ListResourceIDsWithAttachments(_ context.Context, tenantID string, resourceType RBACResourceType) ([]string, error) {
	seen := map[string]struct{}{}
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.ResourceType == resourceType {
				seen[b.ResourceID] = struct{}{}
			}
		}
	}
	for _, list := range r.memberBindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.ResourceType == resourceType {
				seen[b.ResourceID] = struct{}{}
			}
		}
	}
	return mapKeysSorted(seen), nil
}

func (r *fakeAccessPolicyRepo) DeleteWorkspaceRoleBindingsByRoleID(_ context.Context, tenantID, roleID string) error {
	for k, list := range r.wsBindings {
		filtered := list[:0]
		for _, b := range list {
			if b.TenantID == tenantID && b.RoleID == roleID {
				continue
			}
			filtered = append(filtered, b)
		}
		if len(filtered) == 0 {
			delete(r.wsBindings, k)
			continue
		}
		r.wsBindings[k] = filtered
	}
	return nil
}

func (r *fakeAccessPolicyRepo) SeedWorkspaceAccessPoliciesFromTemplates(_ context.Context, tenantID string) error {
	if r.workspaceSeedCalls == nil {
		r.workspaceSeedCalls = map[string]int{}
	}
	r.workspaceSeedCalls[tenantID]++
	r.workspaceSeedDone[tenantID] = struct{}{}
	return nil
}

func (r *fakeAccessPolicyRepo) CountAttachmentsByAccessPolicyID(_ context.Context, tenantID, accessPolicyID string) (int, error) {
	// The fake has no dedicated attachment table; a unique attachment
	// key in any of the bindings / memberBindings / wsBindings /
	// wsMemberBindings maps stands in for an attachment row.
	keys := map[string]struct{}{}
	visitRole := func(list []*AccessPolicyRoleBinding, key string) {
		for _, b := range list {
			if b.TenantID == tenantID && b.AccessPolicyID == accessPolicyID {
				keys[key] = struct{}{}
				return
			}
		}
	}
	visitMember := func(list []*AccessPolicyMemberBinding, key string) {
		for _, b := range list {
			if b.TenantID == tenantID && b.AccessPolicyID == accessPolicyID {
				keys[key] = struct{}{}
				return
			}
		}
	}
	for k, list := range r.bindings {
		visitRole(list, "r:"+k)
	}
	for k, list := range r.memberBindings {
		visitMember(list, "r:"+k)
	}
	for k, list := range r.wsBindings {
		visitRole(list, "w:"+k)
	}
	for k, list := range r.wsMemberBindings {
		visitMember(list, "w:"+k)
	}
	return len(keys), nil
}

func (r *fakeAccessPolicyRepo) CountRoleBindingsByRoleID(_ context.Context, tenantID, roleID string) (int, error) {
	count := 0
	for _, list := range r.bindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.RoleID == roleID {
				count++
			}
		}
	}
	return count, nil
}

func (r *fakeAccessPolicyRepo) CountWorkspaceRoleBindingsByRoleID(_ context.Context, tenantID, roleID string) (int, error) {
	count := 0
	for _, list := range r.wsBindings {
		for _, b := range list {
			if b.TenantID == tenantID && b.RoleID == roleID {
				count++
			}
		}
	}
	return count, nil
}

// fakeAccessPolicyTemplateRepo is a no-op template repo used by tests that
// don't exercise template-level behaviour. The template seed path is
// covered indirectly by the fakeAccessPolicyRepo.EnsureBuiltin* stub.
type deleteAccessPolicyRepoForTest struct {
	*fakeAccessPolicyRepo
	getErr    error
	deleteErr error
}

func (r *deleteAccessPolicyRepoForTest) GetAccessPolicy(_ context.Context, tenantID, id string) (*AccessPolicy, error) {
	if r.getErr != nil {
		return nil, r.getErr
	}
	return r.fakeAccessPolicyRepo.GetAccessPolicy(context.Background(), tenantID, id)
}

func (r *deleteAccessPolicyRepoForTest) DeleteAccessPolicy(context.Context, string, string) error {
	return r.deleteErr
}

type fakeAccessPolicyTemplateRepo struct{}

func (fakeAccessPolicyTemplateRepo) EnsureBuiltinAccessPolicyTemplates(context.Context) error {
	return nil
}
func (fakeAccessPolicyTemplateRepo) ListAccessPolicyTemplates(context.Context, AccessPolicyTemplateListOption) ([]*AccessPolicyTemplate, *pagination.Pagination, error) {
	return nil, nil, nil
}
func (fakeAccessPolicyTemplateRepo) GetAccessPolicyTemplate(context.Context, string) (*AccessPolicyTemplate, error) {
	return nil, nil
}
func (fakeAccessPolicyTemplateRepo) CreateAccessPolicyTemplate(_ context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error) {
	return tpl, nil
}
func (fakeAccessPolicyTemplateRepo) UpdateAccessPolicyTemplate(_ context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error) {
	return tpl, nil
}
func (fakeAccessPolicyTemplateRepo) DeleteAccessPolicyTemplate(context.Context, string) error {
	return nil
}

type deleteAccessPolicyTemplateRepoForTest struct {
	fakeAccessPolicyTemplateRepo
	tpl       *AccessPolicyTemplate
	getErr    error
	deleteErr error
}

func (r deleteAccessPolicyTemplateRepoForTest) GetAccessPolicyTemplate(context.Context, string) (*AccessPolicyTemplate, error) {
	if r.getErr != nil {
		return nil, r.getErr
	}
	return r.tpl, nil
}

func (r deleteAccessPolicyTemplateRepoForTest) DeleteAccessPolicyTemplate(context.Context, string) error {
	return r.deleteErr
}

func (fakeAccessPolicyTemplateRepo) AccessPolicyTemplateNameExists(context.Context, RBACResourceType, string) (bool, error) {
	return false, nil
}
func (fakeAccessPolicyTemplateRepo) ListAccessPolicyTemplateRoleBindings(context.Context, string) ([]*AccessPolicyTemplateRoleBinding, error) {
	return nil, nil
}
func (fakeAccessPolicyTemplateRepo) ListAccessPolicyTemplateRoleBindingsBulk(context.Context, []string) (map[string][]*AccessPolicyTemplateRoleBinding, error) {
	return map[string][]*AccessPolicyTemplateRoleBinding{}, nil
}
func (fakeAccessPolicyTemplateRepo) ReplaceAccessPolicyTemplateRoleBindings(_ context.Context, _ string, roleTemplateIDs []string) ([]*AccessPolicyTemplateRoleBinding, error) {
	bindings := make([]*AccessPolicyTemplateRoleBinding, 0, len(roleTemplateIDs))
	for _, roleTemplateID := range roleTemplateIDs {
		bindings = append(bindings, &AccessPolicyTemplateRoleBinding{RoleTemplateID: roleTemplateID})
	}
	return bindings, nil
}
func (fakeAccessPolicyTemplateRepo) DeleteTemplateRoleBindingsByRoleTemplateID(context.Context, string) error {
	return nil
}
func (fakeAccessPolicyTemplateRepo) CountTemplateRoleBindingsByRoleTemplateID(context.Context, string) (int, error) {
	return 0, nil
}
func (fakeAccessPolicyTemplateRepo) CountAccessPolicyTemplateRoleBindings(context.Context, string) (int, error) {
	return 0, nil
}

// fakeRBACRepo is a minimal RBACRepo used by AccessPolicyUsecase tests. It
// only needs to implement CountRolesByIDs for the ReplaceBindings path.
type fakeRBACRepo struct {
	roles                []*RBACRole
	bindings             []*RBACBinding
	knownRoleIDs         map[string]struct{}
	updatedRoles         []*RBACRole
	roleTemplates        []*RBACRoleTemplate
	updatedRoleTemplates []*RBACRoleTemplate
}

func fakeRepoPage[T any](items []T, opt RBACListOption) []T {
	if opt.ResultPerPage <= 0 {
		return append([]T(nil), items...)
	}
	offset := pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)
	if offset >= len(items) {
		return nil
	}
	end := offset + int(opt.ResultPerPage)
	if end > len(items) {
		end = len(items)
	}
	return append([]T(nil), items[offset:end]...)
}

func (r *fakeRBACRepo) ListRoles(_ context.Context, _ string, opt RBACListOption) ([]*RBACRole, *pagination.Pagination, error) {
	return fakeRepoPage(r.roles, opt), pagination.BuildPagination(int32(len(r.roles)), opt.ResultPerPage, opt.PageNumber), nil
}
func (r *fakeRBACRepo) GetRole(context.Context, string, string) (*RBACRole, error) { return nil, nil }
func (r *fakeRBACRepo) GetRoleByID(context.Context, string) (*RBACRole, error)     { return nil, nil }
func (r *fakeRBACRepo) GetRolesByTenantAndIDs(_ context.Context, tenantID string, ids []string) ([]*RBACRole, error) {
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	var roles []*RBACRole
	for _, role := range r.roles {
		if role != nil && role.TenantID == tenantID && wanted[role.ID] {
			roles = append(roles, role)
		}
	}
	return roles, nil
}
func (r *fakeRBACRepo) GetRoleSummariesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*RBACRole, error) {
	roles, err := r.GetRolesByTenantAndIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]*RBACRole, 0, len(roles))
	for _, role := range roles {
		cloned := *role
		cloned.PermissionKeys = nil
		out = append(out, &cloned)
	}
	return out, nil
}
func (r *fakeRBACRepo) GetRolesByIDs(_ context.Context, ids []string) ([]*RBACRole, error) {
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	var roles []*RBACRole
	for _, role := range r.roles {
		if role != nil && wanted[role.ID] {
			roles = append(roles, role)
		}
	}
	return roles, nil
}
func (r *fakeRBACRepo) GetRoleSummariesByIDs(ctx context.Context, ids []string) ([]*RBACRole, error) {
	roles, err := r.GetRolesByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]*RBACRole, 0, len(roles))
	for _, role := range roles {
		cloned := *role
		cloned.PermissionKeys = nil
		out = append(out, &cloned)
	}
	return out, nil
}
func (r *fakeRBACRepo) GetAccountByID(context.Context, string) (*RBACAccount, error) {
	return nil, nil
}
func (r *fakeRBACRepo) RoleNameExists(context.Context, string, RBACRoleType, string) (bool, error) {
	return false, nil
}
func (r *fakeRBACRepo) CreateRole(context.Context, *RBACRole) (*RBACRole, error) { return nil, nil }
func (r *fakeRBACRepo) UpdateRole(_ context.Context, role *RBACRole) (*RBACRole, error) {
	r.updatedRoles = append(r.updatedRoles, role)
	for i, existing := range r.roles {
		if existing != nil && existing.ID == role.ID {
			r.roles[i] = role
		}
	}
	return role, nil
}
func (r *fakeRBACRepo) DeleteRole(context.Context, string, string) error { return nil }
func (r *fakeRBACRepo) CountRolesByIDs(_ context.Context, _ string, roleIDs []string) (int, error) {
	n := 0
	for _, k := range roleIDs {
		if _, ok := r.knownRoleIDs[k]; ok {
			n++
		}
	}
	return n, nil
}
func (r *fakeRBACRepo) ListBindingsByAccount(_ context.Context, _ string, accountID string) ([]*RBACBinding, error) {
	out := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding == nil {
			continue
		}
		if binding.AccountID == accountID {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (r *fakeRBACRepo) ListBindingsByRoleID(_ context.Context, _ string, roleID string) ([]*RBACBinding, error) {
	out := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding == nil {
			continue
		}
		if binding.RoleID == roleID {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (r *fakeRBACRepo) ListBindingsByRoleIDPage(_ context.Context, _ string, _ string, opt RBACListOption) ([]*RBACBinding, *pagination.Pagination, error) {
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return nil, pagination.BuildPagination(0, opt.ResultPerPage, opt.PageNumber), nil
}
func (r *fakeRBACRepo) ListBindingsByAccounts(_ context.Context, _ string, accountIDs []string) ([]*RBACBinding, error) {
	desired := map[string]struct{}{}
	for _, accountID := range accountIDs {
		desired[accountID] = struct{}{}
	}
	out := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding == nil {
			continue
		}
		if _, ok := desired[binding.AccountID]; ok {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (r *fakeRBACRepo) ListBindingsByAccountAndTenants(_ context.Context, accountID string, tenantIDs []string) ([]*RBACBinding, error) {
	desired := map[string]struct{}{}
	for _, tenantID := range tenantIDs {
		desired[tenantID] = struct{}{}
	}
	out := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding == nil {
			continue
		}
		if binding.AccountID != accountID {
			continue
		}
		if _, ok := desired[binding.TenantID]; ok {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (r *fakeRBACRepo) CreateBindingsByAccount(_ context.Context, _ string, accountID string, roleIDs []string) ([]*RBACBinding, error) {
	for _, roleID := range roleIDs {
		r.bindings = append(r.bindings, &RBACBinding{AccountID: accountID, RoleID: roleID})
	}
	return append([]*RBACBinding(nil), r.bindings...), nil
}
func (r *fakeRBACRepo) CountBindingsByRoleID(_ context.Context, _ string, roleID string) (int, error) {
	n := 0
	for _, binding := range r.bindings {
		if binding != nil && binding.RoleID == roleID {
			n++
		}
	}
	return n, nil
}
func (r *fakeRBACRepo) ReplaceBindingsByAccount(context.Context, string, string, []string) ([]*RBACBinding, error) {
	return nil, nil
}
func (r *fakeRBACRepo) DeleteBindingsByAccount(_ context.Context, _ string, accountID string) error {
	kept := make([]*RBACBinding, 0, len(r.bindings))
	for _, b := range r.bindings {
		if b != nil && b.AccountID == accountID {
			continue
		}
		kept = append(kept, b)
	}
	r.bindings = kept
	return nil
}
func (r *fakeRBACRepo) ListRoleTemplates(_ context.Context, opt RBACListOption) ([]*RBACRoleTemplate, *pagination.Pagination, error) {
	return fakeRepoPage(r.roleTemplates, opt), pagination.BuildPagination(int32(len(r.roleTemplates)), opt.ResultPerPage, opt.PageNumber), nil
}
func (r *fakeRBACRepo) GetRoleTemplate(context.Context, string) (*RBACRoleTemplate, error) {
	return nil, nil
}
func (r *fakeRBACRepo) RoleTemplateNameExists(context.Context, RBACRoleType, string) (bool, error) {
	return false, nil
}
func (r *fakeRBACRepo) CreateRoleTemplate(context.Context, *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	return nil, nil
}
func (r *fakeRBACRepo) UpdateRoleTemplate(_ context.Context, tpl *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	r.updatedRoleTemplates = append(r.updatedRoleTemplates, tpl)
	for i, existing := range r.roleTemplates {
		if existing != nil && existing.ID == tpl.ID {
			r.roleTemplates[i] = tpl
		}
	}
	return tpl, nil
}
func (r *fakeRBACRepo) DeleteRoleTemplate(context.Context, string) error { return nil }
func (r *fakeRBACRepo) CreateAudit(_ context.Context, a *RBACAudit) (*RBACAudit, error) {
	return a, nil
}

// --- Tests -----------------------------------------------------------------

func TestBuiltinAccessPolicies(t *testing.T) {
	// PRD §3.1.5.2：App 4 个 + Dataset 3 个 + Agent 4 个。
	list := BuiltinAccessPolicies()
	if len(list) != 11 {
		t.Fatalf("expected 11 built-in access policies, got %d", len(list))
	}
	appCount, dsCount, agentCount := 0, 0, 0
	for _, def := range list {
		switch def.ResourceType {
		case RBACResourceTypeApp:
			appCount++
		case RBACResourceTypeDataset:
			dsCount++
		case RBACResourceTypeAgent:
			agentCount++
		default:
			t.Errorf("unexpected built-in access policy resource_type=%q", def.ResourceType)
		}
	}
	if appCount != 4 || dsCount != 3 || agentCount != 4 {
		t.Errorf("expected 4 app + 3 dataset + 4 agent built-in policies, got app=%d dataset=%d agent=%d", appCount, dsCount, agentCount)
	}
}

func TestBuiltinAccessPolicyTemplateRoleBindingsIncludePreviewPolicies(t *testing.T) {
	bindings := BuiltinAccessPolicyTemplateRoleBindings()
	if len(bindings) != 28 {
		t.Fatalf("expected 28 default role bindings, got %d", len(bindings))
	}
	want := map[AccessPolicyKey]bool{
		AccessPolicyAppCanPreview:           false,
		AccessPolicyDatasetCanPreview:       false,
		AccessPolicyAgentCanPreview:         false,
		AccessPolicyAgentCanViewAccessPoint: false,
	}
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		if _, ok := want[binding.PolicyKey]; ok {
			want[binding.PolicyKey] = true
		}
	}
	for key, ok := range want {
		if !ok {
			t.Fatalf("expected %s to bind default roles, got none", key)
		}
	}
	for _, role := range BuiltinRBACRoles() {
		if role.RoleTag == RBACRoleTagWorkspaceNoAccess {
			continue
		}
		rolePolicies := map[AccessPolicyKey]bool{}
		for _, binding := range bindings {
			if binding == nil || binding.RoleTemplateID.String() != role.RoleTemplateID {
				continue
			}
			rolePolicies[binding.PolicyKey] = true
		}
		for _, key := range []AccessPolicyKey{AccessPolicyAgentCanPreview, AccessPolicyAgentCanViewAccessPoint} {
			if !rolePolicies[key] {
				t.Fatalf("expected role %s to bind %s by default, got %+v", role.RoleTag, key, rolePolicies)
			}
		}
	}
}

func TestBuiltinAccessPolicyTemplateRoleBindingsIncludeDatasetOperatorEditPolicy(t *testing.T) {
	bindings := BuiltinAccessPolicyTemplateRoleBindings()
	datasetOperatorTemplateID := BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceDatasetOperator)
	got := map[AccessPolicyKey]bool{}
	for _, binding := range bindings {
		if binding == nil || binding.RoleTemplateID != datasetOperatorTemplateID {
			continue
		}
		got[binding.PolicyKey] = true
	}
	for _, want := range []AccessPolicyKey{
		AccessPolicyDatasetCanEdit,
		AccessPolicyAgentCanPreview,
		AccessPolicyAgentCanViewAccessPoint,
	} {
		if !got[want] {
			t.Fatalf("expected dataset operator to receive %s by default, got %+v", want, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("unexpected dataset operator default policies: %+v", got)
	}
}

func TestValidateAccessPolicyPermissionKeys(t *testing.T) {
	if err := validateAccessPolicyPermissionKeys(RBACResourceTypeApp, []string{RBACPermissionAppACLPreview, RBACPermissionAppACLViewLayout, RBACPermissionAppACLTestAndRun}); err != nil {
		t.Fatalf("valid app keys should pass: %v", err)
	}
	if err := validateAccessPolicyPermissionKeys(RBACResourceTypeApp, []string{RBACPermissionDatasetACLEdit}); err == nil {
		t.Fatal("dataset key should not be valid under app resource_type")
	}
	if err := validateAccessPolicyPermissionKeys(RBACResourceTypeDataset, []string{RBACPermissionDatasetACLPreview, RBACPermissionDatasetACLReadonly, RBACPermissionDatasetAPIKeyManage}); err != nil {
		t.Fatalf("valid dataset key should pass: %v", err)
	}
	if err := validateAccessPolicyPermissionKeys("global", []string{}); err == nil {
		t.Fatal("invalid resource_type should fail validation")
	}
}

func TestAccessControlMatrixFallsBackToWorkspaceBindingsUntilResourceOverride(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	workspaceRoleID := uuid.NewString()
	workspaceAccountID := uuid.NewString()
	workspaceRoleIDForSecondPolicy := uuid.NewString()

	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{
		knownRoleIDs: map[string]struct{}{
			workspaceRoleID:                {},
			workspaceRoleIDForSecondPolicy: {},
		},
	})
	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	policy := findTestAccessPolicyByKey(t, repo, tenantID, "app.full_access")
	secondPolicy := findTestAccessPolicyByKey(t, repo, tenantID, "app.can_view_and_use")

	repo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, policy.ID)] = []*AccessPolicyRoleBinding{{
		ID:             uuid.NewString(),
		TenantID:       tenantID,
		AccessPolicyID: policy.ID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         workspaceRoleID,
	}}
	repo.wsMemberBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, policy.ID)] = []*AccessPolicyMemberBinding{{
		ID:             uuid.NewString(),
		TenantID:       tenantID,
		AccessPolicyID: policy.ID,
		ResourceType:   RBACResourceTypeApp,
		AccountID:      workspaceAccountID,
	}}
	repo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, secondPolicy.ID)] = []*AccessPolicyRoleBinding{{
		ID:             uuid.NewString(),
		TenantID:       tenantID,
		AccessPolicyID: secondPolicy.ID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         workspaceRoleIDForSecondPolicy,
	}}

	matrix, err := uc.ListAccessControlMatrix(ctx, tenantID, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("ListAccessControlMatrix fallback: %v", err)
	}
	item := findMatrixItemByPolicyID(t, matrix, policy.ID)
	if len(item.RoleBindings) != 1 || item.RoleBindings[0].RoleID != workspaceRoleID {
		t.Fatalf("expected workspace role binding before resource override, got %+v", item.RoleBindings)
	}
	if len(item.MemberBindings) != 1 || item.MemberBindings[0].AccountID != workspaceAccountID {
		t.Fatalf("expected workspace member binding before resource override, got %+v", item.MemberBindings)
	}
	if _, seeded := repo.workspaceSeedDone[tenantID]; !seeded {
		t.Fatal("expected workspace defaults to be seeded before fallback read")
	}
	secondItem := findMatrixItemByPolicyID(t, matrix, secondPolicy.ID)
	if len(secondItem.RoleBindings) != 1 || secondItem.RoleBindings[0].RoleID != workspaceRoleIDForSecondPolicy {
		t.Fatalf("expected second policy to inherit workspace role binding, got %+v", secondItem.RoleBindings)
	}

	if _, err := uc.ReplaceAccessPolicyBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, policy.ID, nil, nil); err != nil {
		t.Fatalf("ReplaceAccessPolicyBindings: %v", err)
	}
	matrix, err = uc.ListAccessControlMatrix(ctx, tenantID, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("ListAccessControlMatrix resource override: %v", err)
	}
	item = findMatrixItemByPolicyID(t, matrix, policy.ID)
	if len(item.RoleBindings) != 0 {
		t.Fatalf("expected resource role bindings to be cleared after empty override, got %+v", item.RoleBindings)
	}
	if len(item.MemberBindings) != 0 {
		t.Fatalf("expected resource member bindings after override, got %+v", item.MemberBindings)
	}
	secondItem = findMatrixItemByPolicyID(t, matrix, secondPolicy.ID)
	if len(secondItem.RoleBindings) != 1 || secondItem.RoleBindings[0].RoleID != workspaceRoleIDForSecondPolicy {
		t.Fatalf("expected second policy to keep inheriting workspace binding, got %+v", secondItem.RoleBindings)
	}
}

func findTestAccessPolicyByKey(t *testing.T, repo *fakeAccessPolicyRepo, tenantID, policyKey string) *AccessPolicy {
	t.Helper()
	for _, policy := range repo.policies {
		if policy.TenantID == tenantID && policy.PolicyKey == policyKey {
			return policy
		}
	}
	t.Fatalf("missing policy %q for tenant %s", policyKey, tenantID)
	return nil
}

func findMatrixItemByPolicyID(t *testing.T, matrix []*AccessControlMatrixItem, policyID string) *AccessControlMatrixItem {
	t.Helper()
	for _, item := range matrix {
		if item != nil && item.Policy != nil && item.Policy.ID == policyID {
			return item
		}
	}
	t.Fatalf("missing matrix item for policy %s", policyID)
	return nil
}

func TestValidateAccessPolicyTemplateMessages(t *testing.T) {
	uc := &AccessPolicyUsecase{}
	validAppTemplate := &AccessPolicyTemplate{
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.custom.test",
		Name:           "Test",
		Category:       RBACRoleCategoryGlobalCustom,
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	}
	cases := []struct {
		name    string
		tpl     *AccessPolicyTemplate
		wantSub string
	}{
		{
			name:    "nil template",
			tpl:     nil,
			wantSub: "must not be nil",
		},
		{
			name: "empty name",
			tpl: &AccessPolicyTemplate{
				ResourceType:   RBACResourceTypeApp,
				PolicyKey:      "app.custom.test",
				Category:       RBACRoleCategoryGlobalCustom,
				PermissionKeys: []string{RBACPermissionAppACLViewLayout},
			},
			wantSub: "name must not be empty",
		},
		{
			name: "invalid resource type",
			tpl: &AccessPolicyTemplate{
				ResourceType:   "global",
				PolicyKey:      "app.custom.test",
				Name:           "Test",
				Category:       RBACRoleCategoryGlobalCustom,
				PermissionKeys: []string{RBACPermissionAppACLViewLayout},
			},
			wantSub: "unsupported access policy template resource type",
		},
		{
			name: "invalid category",
			tpl: &AccessPolicyTemplate{
				ResourceType:   RBACResourceTypeApp,
				PolicyKey:      "app.custom.test",
				Name:           "Test",
				Category:       "global_bad",
				PermissionKeys: []string{RBACPermissionAppACLViewLayout},
			},
			wantSub: "unsupported access policy template category",
		},
		{
			name: "empty permission keys",
			tpl: &AccessPolicyTemplate{
				ResourceType: RBACResourceTypeApp,
				PolicyKey:    "app.custom.test",
				Name:         "Test",
				Category:     RBACRoleCategoryGlobalCustom,
			},
			wantSub: "must contain at least one permission key",
		},
		{
			name:    "valid template",
			tpl:     validAppTemplate,
			wantSub: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := uc.validateTemplate(tc.tpl)
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

type accessPolicyTemplateNameExistsRepo struct {
	fakeAccessPolicyTemplateRepo
	exists bool
}

func (r accessPolicyTemplateNameExistsRepo) AccessPolicyTemplateNameExists(context.Context, RBACResourceType, string) (bool, error) {
	return r.exists, nil
}

func TestAccessPolicyUsecase_CreateAccessPolicyTemplate_DuplicateNameReturnsConflict(t *testing.T) {
	ctx := context.Background()
	uc := NewAccessPolicyUsecase(nil, accessPolicyTemplateNameExistsRepo{exists: true}, nil)

	_, err := uc.CreateAccessPolicyTemplate(ctx, &AccessPolicyTemplate{
		ResourceType:   RBACResourceTypeApp,
		Name:           "Duplicate",
		Category:       RBACRoleCategoryGlobalCustom,
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != errors.ErrorRBACAccessPolicyTemplateAlreadyExists {
		t.Fatalf("expected duplicate name conflict, got %v", err)
	}
}

func TestAccessPolicyUsecase_CreateAndList(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	policy, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Custom",
		Description:    "custom policy",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy failed: %v", err)
	}
	if policy.Category != RBACRoleCategoryGlobalCustom || policy.IsBuiltin {
		t.Fatalf("custom policy should be category=global_custom, is_builtin=false; got %+v", policy)
	}
	if !strings.HasPrefix(policy.PolicyKey, "app.custom.") {
		t.Fatalf("expected auto-generated policy key prefix app.custom., got %q", policy.PolicyKey)
	}

	// Listing triggers EnsureBuiltin, so we expect 11 built-ins + our 1 custom.
	list, _, err := uc.ListAccessPolicies(ctx, tenantID, AccessPolicyListOption{})
	if err != nil {
		t.Fatalf("ListAccessPolicies failed: %v", err)
	}
	if len(list) != 12 {
		t.Fatalf("expected 11 built-ins + 1 custom = 12 policies, got %d", len(list))
	}
	list, _, err = uc.ListAccessPolicies(ctx, tenantID, AccessPolicyListOption{})
	if err != nil {
		t.Fatalf("second ListAccessPolicies failed: %v", err)
	}
	if len(list) != 12 {
		t.Fatalf("expected second list not to duplicate built-ins, got %d policies", len(list))
	}
}

func TestAccessPolicyUsecase_EnsureBuiltinAccessPolicies_RestoresMissingSystemOwnedRows(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	repo := newFakeAccessPolicyRepo()

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("first EnsureBuiltinAccessPolicies: %v", err)
	}
	var seeded int
	for _, p := range repo.policies {
		if p.TenantID == tenantID && p.IsBuiltin {
			seeded++
		}
	}
	if seeded == 0 {
		t.Fatal("expected builtins to be seeded on first call")
	}

	for k, p := range repo.policies {
		if p.TenantID == tenantID {
			delete(repo.policies, k)
		}
	}

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("second EnsureBuiltinAccessPolicies: %v", err)
	}
	var restored int
	for _, p := range repo.policies {
		if p.TenantID == tenantID && p.IsBuiltin {
			restored++
		}
	}
	if restored != seeded {
		t.Fatalf("expected %d system-owned policies to be restored, got %d", seeded, restored)
	}
}

func TestSystemOwnedAccessPolicy(t *testing.T) {
	if !SystemOwnedAccessPolicy(true, RBACRoleCategoryGlobalCustom) {
		t.Fatal("builtin policy should be system owned")
	}
	if !SystemOwnedAccessPolicy(false, RBACRoleCategoryGlobalSystemDefault) {
		t.Fatal("system default category should be system owned")
	}
	if SystemOwnedAccessPolicy(false, RBACRoleCategoryGlobalCustom) {
		t.Fatal("custom policy should not be system owned")
	}
	if SystemOwnedAccessPolicy(false, RBACRoleCategory("something_new")) {
		t.Fatal("unknown category should not be system owned")
	}
}

func TestAccessPolicyUsecase_CreateDuplicateNameIsConflict(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	_, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Duplicate",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy first create failed: %v", err)
	}
	_, err = uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Duplicate",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != errors.ErrorRBACAccessPolicyAlreadyExists {
		t.Fatalf("expected duplicate access policy conflict, got %v", err)
	}
}

func TestAccessPolicyUsecase_CreateSameNameAcrossResourceTypesAllowed(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	appPolicy, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Shared Name",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy app failed: %v", err)
	}
	datasetPolicy, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeDataset,
		Name:           "Shared Name",
		PermissionKeys: []string{RBACPermissionDatasetACLReadonly},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy dataset with same name failed: %v", err)
	}
	if appPolicy.ResourceType != RBACResourceTypeApp || datasetPolicy.ResourceType != RBACResourceTypeDataset {
		t.Fatalf("unexpected resource types: app=%q dataset=%q", appPolicy.ResourceType, datasetPolicy.ResourceType)
	}
}

func TestAccessPolicyUsecase_UpdateNameToBuiltinDisplayNameIsConflict(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	policy, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Custom",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy failed: %v", err)
	}

	_, err = uc.UpdateAccessPolicy(ctx, &AccessPolicy{
		ID:             policy.ID,
		TenantID:       tenantID,
		Name:           "完全控制",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != errors.ErrorRBACAccessPolicyAlreadyExists {
		t.Fatalf("expected built-in display name conflict, got %v", err)
	}
}

func TestAccessPolicyUsecase_UpdateBuiltinIsForbidden(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	var builtin *AccessPolicy
	for _, p := range repo.policies {
		if p.TenantID == tenantID && p.IsBuiltin {
			builtin = p
			break
		}
	}
	if builtin == nil {
		t.Fatal("no built-in policy seeded")
	}
	_, err := uc.UpdateAccessPolicy(ctx, &AccessPolicy{
		ID:             builtin.ID,
		TenantID:       tenantID,
		ResourceType:   builtin.ResourceType,
		Name:           builtin.Name,
		PermissionKeys: builtin.PermissionKeys,
	})
	if err != errors.ErrorRBACAccessPolicyBuiltinUpdateForbidden {
		t.Fatalf("expected built-in access policy update forbidden, got %v", err)
	}
}

func TestAccessPolicyUsecase_CopyGeneratesUniqueNames(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}

	// Find the Full access built-in for app.
	var base *AccessPolicy
	for _, p := range repo.policies {
		if p.TenantID == tenantID && p.ResourceType == RBACResourceTypeApp && p.PolicyKey == "app.full_access" {
			base = p
			break
		}
	}
	if base == nil {
		t.Fatal("could not find app.full_access seeded policy")
	}

	first, err := uc.CopyAccessPolicy(ctx, tenantID, base.ID)
	if err != nil {
		t.Fatalf("first CopyAccessPolicy: %v", err)
	}
	if first.Name != base.Name+" copy" {
		t.Fatalf("first copy name: expected %q, got %q", base.Name+" copy", first.Name)
	}

	second, err := uc.CopyAccessPolicy(ctx, tenantID, base.ID)
	if err != nil {
		t.Fatalf("second CopyAccessPolicy: %v", err)
	}
	if second.Name != base.Name+" copy 2" {
		t.Fatalf("second copy name: expected %q, got %q", base.Name+" copy 2", second.Name)
	}

	third, err := uc.CopyAccessPolicy(ctx, tenantID, base.ID)
	if err != nil {
		t.Fatalf("third CopyAccessPolicy: %v", err)
	}
	if third.Name != base.Name+" copy 3" {
		t.Fatalf("third copy name: expected %q, got %q", base.Name+" copy 3", third.Name)
	}
}

func TestAccessPolicyUsecase_DeleteBuiltinIsRejected(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	var builtin *AccessPolicy
	for _, p := range repo.policies {
		if p.IsBuiltin && p.TenantID == tenantID {
			builtin = p
			break
		}
	}
	if builtin == nil {
		t.Fatal("no built-in policy seeded")
	}
	if err := uc.DeleteAccessPolicy(ctx, tenantID, builtin.ID); err != errors.ErrorRBACAccessPolicyBuiltinDeleteForbidden {
		t.Fatalf("expected built-in policy delete to be forbidden, got %v", err)
	}
}

func TestAccessPolicyUsecase_DeleteAccessPolicy_CascadesBindings(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	roleID := uuid.New().String()
	accountID := uuid.New().String()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{knownRoleIDs: map[string]struct{}{roleID: {}}})

	custom, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Only attached",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy: %v", err)
	}

	// Attach the policy to a specific app via a role binding.
	resourceID := uuid.New().String()
	if _, err := uc.ReplaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, custom.ID, []string{roleID}); err != nil {
		t.Fatalf("ReplaceAccessPolicyRoleBindings: %v", err)
	}
	if _, err := uc.ReplaceAccessPolicyMemberBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, custom.ID, []string{accountID}); err != nil {
		t.Fatalf("ReplaceAccessPolicyMemberBindings: %v", err)
	}

	if err := uc.DeleteAccessPolicy(ctx, tenantID, custom.ID); err != nil {
		t.Fatalf("expected DeleteAccessPolicy to succeed with attached bindings: %v", err)
	}
	if len(repo.bindings) != 0 {
		t.Fatalf("expected role bindings to be removed, got %+v", repo.bindings)
	}
	if len(repo.memberBindings) != 0 {
		t.Fatalf("expected member bindings to be removed, got %+v", repo.memberBindings)
	}
	for _, p := range repo.policies {
		if p.ID == custom.ID {
			t.Fatalf("expected access policy to be deleted, still found %+v", p)
		}
	}
}

func TestAccessPolicyUsecase_LockBindingDoesNotBlockUnbind(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	roleID := uuid.New().String()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{knownRoleIDs: map[string]struct{}{roleID: {}}})

	custom, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Lock me",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy: %v", err)
	}
	resourceID := uuid.New().String()
	if _, err := uc.ReplaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, custom.ID, []string{roleID}); err != nil {
		t.Fatalf("ReplaceAccessPolicyRoleBindings: %v", err)
	}
	binding := repo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, custom.ID)][0]
	updated, err := uc.SetAccessPolicyBindingLockState(ctx, binding.ID, true)
	if err != nil {
		t.Fatalf("SetAccessPolicyBindingLockState: %v", err)
	}
	if !updated.IsLocked {
		t.Fatalf("expected binding to be locked, got %+v", updated)
	}
	if _, err := uc.ReplaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, custom.ID, []string{}); err != nil {
		t.Fatalf("expected unbind to succeed while locked, got %v", err)
	}
}

func TestAccessPolicyUsecase_DeleteAccessPolicyMemberBindings_RemovesOnlyTargetedRows(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})

	policy, err := uc.CreateAccessPolicy(ctx, &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		Name:           "Can edit",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
	})
	if err != nil {
		t.Fatalf("CreateAccessPolicy: %v", err)
	}
	resourceID := uuid.New().String()
	otherResourceID := uuid.New().String()
	accountID1 := uuid.New().String()
	accountID2 := uuid.New().String()

	if _, err := uc.ReplaceAccessPolicyMemberBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, policy.ID, []string{accountID1, accountID2}); err != nil {
		t.Fatalf("ReplaceAccessPolicyMemberBindings(resource): %v", err)
	}
	if _, err := uc.ReplaceAccessPolicyMemberBindings(ctx, tenantID, RBACResourceTypeApp, otherResourceID, policy.ID, []string{accountID1}); err != nil {
		t.Fatalf("ReplaceAccessPolicyMemberBindings(other resource): %v", err)
	}

	if err := uc.DeleteAccessPolicyMemberBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, policy.ID, []string{accountID1}); err != nil {
		t.Fatalf("DeleteAccessPolicyMemberBindings: %v", err)
	}

	remaining := repo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policy.ID)]
	if len(remaining) != 1 || remaining[0].AccountID != accountID2 {
		t.Fatalf("unexpected remaining bindings on resource: %+v", remaining)
	}
	otherRemaining := repo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, otherResourceID, policy.ID)]
	if len(otherRemaining) != 1 || otherRemaining[0].AccountID != accountID1 {
		t.Fatalf("unexpected remaining bindings on other resource: %+v", otherRemaining)
	}
}

func TestAccessPolicyUsecase_DeleteMemberAccessPolicyBindings_RejectsEmptyIDs(t *testing.T) {
	uc := NewAccessPolicyUsecase(newFakeAccessPolicyRepo(), fakeAccessPolicyTemplateRepo{}, &fakeRBACRepo{})
	if err := uc.DeleteMemberAccessPolicyBindings(context.Background(), "", uuid.New().String()); err == nil {
		t.Fatal("expected error for empty tenant id")
	}
	if err := uc.DeleteMemberAccessPolicyBindings(context.Background(), uuid.New().String(), ""); err == nil {
		t.Fatal("expected error for empty account id")
	}
}

func TestAccessPolicyUsecase_SyncCreatorAccessPolicyMemberBindings_MergesExistingMembers(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	resourceID := uuid.New().String()
	policyID := uuid.New().String()
	currentAccountID := uuid.New().String()
	existingAccountID := uuid.New().String()

	repo := newFakeAccessPolicyRepo()
	policy := &AccessPolicy{
		ID:           policyID,
		TenantID:     tenantID,
		ResourceType: RBACResourceTypeApp,
		PolicyKey:    "app.full_access",
		Name:         "Can manage",
		Category:     RBACRoleCategoryGlobalSystemDefault,
	}
	repo.policies[tenantID+"|app.full_access"] = policy
	repo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		ID:             uuid.New().String(),
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      existingAccountID,
	}}

	rbacRepo := &fakeRBACRepo{}
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, rbacRepo)

	bindings, err := uc.SyncCreatorAccessPolicyMemberBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, currentAccountID)
	if err != nil {
		t.Fatalf("SyncCreatorAccessPolicyMemberBindings: %v", err)
	}
	if len(bindings) != 2 {
		t.Fatalf("expected 2 bindings, got %+v", bindings)
	}
	seen := map[string]struct{}{}
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		seen[binding.AccountID] = struct{}{}
	}
	if _, ok := seen[existingAccountID]; !ok {
		t.Fatalf("missing existing account binding: %+v", bindings)
	}
	if _, ok := seen[currentAccountID]; !ok {
		t.Fatalf("missing current account binding: %+v", bindings)
	}
	if len(repo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)]) != 2 {
		t.Fatalf("expected merged member bindings to be persisted: %+v", repo.memberBindings)
	}
}

func TestAccessPolicyUsecase_ReplaceRoleBindings_ValidatesRoles(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	repo := newFakeAccessPolicyRepo()
	knownRoleID := uuid.New().String()
	rbacRepo := &fakeRBACRepo{knownRoleIDs: map[string]struct{}{knownRoleID: {}}}
	uc := NewAccessPolicyUsecase(repo, fakeAccessPolicyTemplateRepo{}, rbacRepo)

	if err := repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	var policy *AccessPolicy
	for _, p := range repo.policies {
		if p.TenantID == tenantID && p.PolicyKey == "app.full_access" {
			policy = p
			break
		}
	}
	if policy == nil {
		t.Fatal("no app.full_access policy seeded")
	}

	resourceID := uuid.New().String()
	if _, err := uc.ReplaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, policy.ID, []string{knownRoleID}); err != nil {
		t.Fatalf("valid role binding should succeed: %v", err)
	}

	if _, err := uc.ReplaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, resourceID, policy.ID, []string{uuid.New().String()}); err == nil {
		t.Fatal("unknown role id should be rejected")
	}
}

func TestAccessPolicyUsecase_DeleteAccessPolicy_IdempotentWhenMissing(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()

	repo := &deleteAccessPolicyRepoForTest{
		fakeAccessPolicyRepo: newFakeAccessPolicyRepo(),
		getErr:               errors.ErrorRBACAccessPolicyNotFound,
	}
	uc := &AccessPolicyUsecase{repo: repo}
	if err := uc.DeleteAccessPolicy(ctx, tenantID, uuid.NewString()); err != nil {
		t.Fatalf("DeleteAccessPolicy unexpected error: %v", err)
	}

	base := newFakeAccessPolicyRepo()
	policy := &AccessPolicy{ID: uuid.NewString(), TenantID: tenantID, ResourceType: RBACResourceTypeApp, PolicyKey: "custom", Name: "Custom", Category: RBACRoleCategoryGlobalCustom}
	base.policies[tenantID+"|custom"] = policy
	repo = &deleteAccessPolicyRepoForTest{fakeAccessPolicyRepo: base, deleteErr: errors.ErrorRBACAccessPolicyNotFound}
	uc = &AccessPolicyUsecase{repo: repo}
	if err := uc.DeleteAccessPolicy(ctx, tenantID, policy.ID); err != nil {
		t.Fatalf("DeleteAccessPolicy after concurrent remove unexpected error: %v", err)
	}
}

func TestAccessPolicyUsecase_DeleteAccessPolicyTemplate_IdempotentWhenMissing(t *testing.T) {
	ctx := context.Background()

	templateRepo := deleteAccessPolicyTemplateRepoForTest{getErr: errors.ErrorRBACAccessPolicyNotFound}
	uc := &AccessPolicyUsecase{templateRepo: templateRepo}
	if err := uc.DeleteAccessPolicyTemplate(ctx, uuid.NewString()); err != nil {
		t.Fatalf("DeleteAccessPolicyTemplate unexpected error: %v", err)
	}

	tpl := &AccessPolicyTemplate{ID: uuid.NewString(), ResourceType: RBACResourceTypeApp, PolicyKey: "custom", Name: "Custom", Category: RBACRoleCategoryGlobalCustom}
	templateRepo = deleteAccessPolicyTemplateRepoForTest{tpl: tpl, deleteErr: errors.ErrorRBACAccessPolicyNotFound}
	uc = &AccessPolicyUsecase{templateRepo: templateRepo}
	if err := uc.DeleteAccessPolicyTemplate(ctx, tpl.ID); err != nil {
		t.Fatalf("DeleteAccessPolicyTemplate after concurrent remove unexpected error: %v", err)
	}
}

func TestAccessPolicyUsecase_DeleteAccessPolicyTemplate_BuiltinIsForbidden(t *testing.T) {
	ctx := context.Background()
	tpl := &AccessPolicyTemplate{
		ID:           uuid.NewString(),
		ResourceType: RBACResourceTypeApp,
		PolicyKey:    "builtin",
		Name:         "Builtin",
		Category:     RBACRoleCategoryGlobalSystemDefault,
		IsBuiltin:    true,
	}
	uc := &AccessPolicyUsecase{templateRepo: deleteAccessPolicyTemplateRepoForTest{tpl: tpl}}
	if err := uc.DeleteAccessPolicyTemplate(ctx, tpl.ID); err != errors.ErrorRBACAccessPolicyTemplateBuiltinDeleteForbidden {
		t.Fatalf("expected built-in template delete to be forbidden, got %v", err)
	}
}
