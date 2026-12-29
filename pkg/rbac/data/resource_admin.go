package data

import (
	"context"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

// Resource administrators are derived from current role membership. Do not
// persist synthetic whitelist entries: those would survive a role downgrade.
func (r *accessPolicyRepo) resourceAdminAccountIDs(ctx context.Context, tenantID uuid.UUID) ([]uuid.UUID, error) {
	roles, err := r.data.EnterpriseClient().RBACRole.Query().Where(
		rbacrole.TenantIDEQ(tenantID), rbacrole.TypeEQ(rbacrole.TypeWorkspace),
		rbacrole.IsBuiltinEQ(true), rbacrole.CategoryEQ(rbacrole.CategoryGlobalSystemDefault),
		rbacrole.RoleTemplateIDIn(biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner), biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager)),
	).IDs(ctx)
	if err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return nil, nil
	}
	var accounts []uuid.UUID
	err = r.data.EnterpriseClient().RBACBinding.Query().Where(rbacbinding.TenantIDEQ(tenantID), rbacbinding.RoleIDIn(roles...)).Unique(true).Select(rbacbinding.FieldAccountID).Scan(ctx, &accounts)
	return accounts, err
}

// filterResourceAdminAccounts leaves implicit administrator access unchanged.
func (r *accessPolicyRepo) filterResourceAdminAccounts(ctx context.Context, tenantID uuid.UUID, accounts []uuid.UUID) ([]uuid.UUID, error) {
	admins, err := r.resourceAdminAccountIDs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	protected := make(map[uuid.UUID]struct{}, len(admins))
	for _, id := range admins {
		protected[id] = struct{}{}
	}
	filtered := make([]uuid.UUID, 0, len(accounts))
	for _, id := range accounts {
		if _, ok := protected[id]; !ok {
			filtered = append(filtered, id)
		}
	}
	return filtered, nil
}
