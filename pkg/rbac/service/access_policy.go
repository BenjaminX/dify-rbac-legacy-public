package service

import (
	"context"
	"log/slog"
	"strings"

	commonpb "github.com/langgenius/rbac/pkg/apis/pagination"
	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	rbacerrors "github.com/langgenius/rbac/pkg/rbac/errors"
)

func logAccessPolicyMutation(source, action string, attrs ...any) {
	fields := append([]any{
		"source", source,
		"action", action,
	}, attrs...)
	slog.Default().Info("rbac access policy mutation", fields...)
}

// ---------- Access policy CRUD (tenant-level reusable buckets) ----------

func (s *RBACService) ListAccessPolicies(ctx context.Context, req *v1.ListAccessPoliciesReq) (*v1.ListAccessPoliciesReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanViewAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	policies, page, err := s.accessPolicy.ListAccessPolicies(ctx, workspaceID, biz.AccessPolicyListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    req.PageNumber,
			ResultPerPage: req.ResultsPerPage,
			Reverse:       req.Reverse,
		},
		ResourceType: biz.RBACResourceType(req.ResourceType),
	})
	if err != nil {
		return nil, err
	}
	items := make([]*v1.AccessPolicy, 0, len(policies))
	for _, policy := range policies {
		items = append(items, convertAccessPolicyToReply(ctx, policy))
	}
	return &v1.ListAccessPoliciesReply{
		Data:       items,
		Pagination: toProtoPagination(page),
	}, nil
}

func (s *RBACService) GetAccessPolicy(ctx context.Context, req *v1.GetAccessPolicyReq) (*v1.AccessPolicy, error) {
	policy, err := s.accessPolicy.GetAccessPolicyByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanViewAccessControlInTenant(ctx, policy.TenantID); err != nil {
		return nil, err
	}
	return convertAccessPolicyToReply(ctx, policy), nil
}

func (s *RBACService) CreateAccessPolicy(ctx context.Context, req *v1.CreateAccessPolicyReq) (*v1.AccessPolicy, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	logAccessPolicyMutation(
		"enterprise-rpc",
		"create-request",
		"tenant_id", workspaceID,
		"resource_type", req.ResourceType,
		"name", req.Name,
		"permission_keys_count", len(req.PermissionKeys),
	)
	policy, err := s.accessPolicy.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID:       workspaceID,
		ResourceType:   biz.RBACResourceType(req.ResourceType),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	logAccessPolicyMutation(
		"enterprise-rpc",
		"create-success",
		"tenant_id", policy.TenantID,
		"policy_id", policy.ID,
		"policy_key", policy.PolicyKey,
		"resource_type", policy.ResourceType,
		"name", policy.Name,
	)
	return convertAccessPolicyToReply(ctx, policy), nil
}

func (s *RBACService) UpdateAccessPolicy(ctx context.Context, req *v1.UpdateAccessPolicyReq) (*v1.AccessPolicy, error) {
	existingPolicy, err := s.accessPolicy.GetAccessPolicyByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, existingPolicy.TenantID); err != nil {
		return nil, err
	}
	policy, err := s.accessPolicy.UpdateAccessPolicy(ctx, &biz.AccessPolicy{
		ID:             req.Id,
		TenantID:       existingPolicy.TenantID,
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertAccessPolicyToReply(ctx, policy), nil
}

func (s *RBACService) CopyAccessPolicy(ctx context.Context, req *v1.CopyAccessPolicyReq) (*v1.AccessPolicy, error) {
	existingPolicy, err := s.accessPolicy.GetAccessPolicyByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, existingPolicy.TenantID); err != nil {
		return nil, err
	}
	logAccessPolicyMutation(
		"enterprise-rpc",
		"copy-request",
		"tenant_id", existingPolicy.TenantID,
		"source_policy_id", existingPolicy.ID,
		"source_policy_key", existingPolicy.PolicyKey,
		"resource_type", existingPolicy.ResourceType,
		"name", existingPolicy.Name,
	)
	policy, err := s.accessPolicy.CopyAccessPolicy(ctx, existingPolicy.TenantID, req.Id)
	if err != nil {
		return nil, err
	}
	logAccessPolicyMutation(
		"enterprise-rpc",
		"copy-success",
		"tenant_id", policy.TenantID,
		"source_policy_id", existingPolicy.ID,
		"new_policy_id", policy.ID,
		"new_policy_key", policy.PolicyKey,
		"resource_type", policy.ResourceType,
		"name", policy.Name,
	)
	return convertAccessPolicyToReply(ctx, policy), nil
}

func (s *RBACService) DeleteAccessPolicy(ctx context.Context, req *v1.DeleteAccessPolicyReq) (*v1.DeleteAccessPolicyReply, error) {
	existingPolicy, err := s.accessPolicy.GetAccessPolicyByID(ctx, req.Id)
	if err != nil {
		if err == rbacerrors.ErrorRBACAccessPolicyNotFound {
			return &v1.DeleteAccessPolicyReply{Message: "success"}, nil
		}
		return nil, err
	}
	if existingPolicy == nil {
		return &v1.DeleteAccessPolicyReply{Message: "success"}, nil
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, existingPolicy.TenantID); err != nil {
		return nil, err
	}
	logAccessPolicyMutation(
		"enterprise-rpc",
		"delete-request",
		"tenant_id", existingPolicy.TenantID,
		"policy_id", existingPolicy.ID,
		"policy_key", existingPolicy.PolicyKey,
		"resource_type", existingPolicy.ResourceType,
		"name", existingPolicy.Name,
	)
	if err := s.accessPolicy.DeleteAccessPolicy(ctx, existingPolicy.TenantID, req.Id); err != nil {
		return nil, err
	}
	return &v1.DeleteAccessPolicyReply{Message: "success"}, nil
}

// ---------- Per-resource matrix + bindings ----------
//
// The per-app and per-dataset endpoints share the same underlying usecase;
// the only difference is which resource_type / resource_id is forwarded.
// `handleMatrix` / `handleReplaceRoleBindings` / `handleReplaceMemberBindings`
// factor out the common work so the actual RPC handlers stay tiny.

func (s *RBACService) handleMatrix(ctx context.Context, resourceType biz.RBACResourceType, resourceID string) ([]*v1.AccessPolicyMatrixItem, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	matrix, err := s.accessPolicy.ListAccessControlMatrix(ctx, workspaceID, resourceType, resourceID)
	if err != nil {
		return nil, err
	}
	roleIDs := collectAccessPolicyRoleIDs(matrix)
	accountIDs := collectAccessPolicyAccountIDs(matrix)
	roleNames, err := s.loadRoleNames(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, accountIDs)
	if err != nil {
		return nil, err
	}
	items := make([]*v1.AccessPolicyMatrixItem, 0, len(matrix))
	for _, m := range matrix {
		items = append(items, s.toProtoAccessPolicyMatrixItem(ctx, m.Policy, m.RoleBindings, m.MemberBindings, roleNames, accountNames))
	}
	return items, nil
}

func (s *RBACService) handleListRoleBindings(ctx context.Context, resourceType biz.RBACResourceType, resourceID, policyID string) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ListAccessPolicyRoleBindings(ctx, workspaceID, resourceType, resourceID, policyID)
	if err != nil {
		return nil, err
	}
	roleNames, _ := s.loadRoleNames(ctx, toRoleIDs(bindings))
	items := make([]*v1.AccessPolicyRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyRoleBindingToReply(b, roleNames[b.RoleID]))
	}
	return &v1.ListAccessPolicyRoleBindingsReply{Data: items}, nil
}

func (s *RBACService) handleReplaceRoleBindings(ctx context.Context, resourceType biz.RBACResourceType, resourceID, policyID string, roleIDs []string) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceAccessPolicyRoleBindings(ctx, workspaceID, resourceType, resourceID, policyID, roleIDs)
	if err != nil {
		return nil, err
	}
	roleNames, _ := s.loadRoleNames(ctx, toRoleIDs(bindings))
	items := make([]*v1.AccessPolicyRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyRoleBindingToReply(b, roleNames[b.RoleID]))
	}
	return &v1.ListAccessPolicyRoleBindingsReply{Data: items}, nil
}

func (s *RBACService) handleListMemberBindings(ctx context.Context, resourceType biz.RBACResourceType, resourceID, policyID string) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ListAccessPolicyMemberBindings(ctx, workspaceID, resourceType, resourceID, policyID)
	if err != nil {
		return nil, err
	}
	accountNames, _ := s.loadAccountNames(ctx, toAccountIDs(bindings))
	items := make([]*v1.AccessPolicyMemberBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyMemberBindingToReply(b, accountNames[b.AccountID]))
	}
	return &v1.ListAccessPolicyMemberBindingsReply{Data: items}, nil
}

func (s *RBACService) handleReplaceMemberBindings(ctx context.Context, resourceType biz.RBACResourceType, resourceID, policyID string, accountIDs []string) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceAccessPolicyMemberBindings(ctx, workspaceID, resourceType, resourceID, policyID, accountIDs)
	if err != nil {
		return nil, err
	}
	accountNames, _ := s.loadAccountNames(ctx, toAccountIDs(bindings))
	items := make([]*v1.AccessPolicyMemberBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyMemberBindingToReply(b, accountNames[b.AccountID]))
	}
	return &v1.ListAccessPolicyMemberBindingsReply{Data: items}, nil
}

func (s *RBACService) handleReplaceBindings(ctx context.Context, resourceType biz.RBACResourceType, resourceID, policyID string, roleIDs, accountIDs []string) (*v1.AccessPolicyMatrixItem, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceAccessPolicyBindings(ctx, workspaceID, resourceType, resourceID, policyID, roleIDs, accountIDs)
	if err != nil {
		return nil, err
	}
	resolvedRoleIDs := toRoleIDs(bindings.RoleBindings)
	resolvedAccountIDs := toAccountIDs(bindings.MemberBindings)
	roleNames, err := s.loadRoleNames(ctx, resolvedRoleIDs)
	if err != nil {
		return nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, resolvedAccountIDs)
	if err != nil {
		return nil, err
	}
	return s.toProtoAccessPolicyMatrixItem(ctx, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings, roleNames, accountNames), nil
}

// ---------- per-app ----------

func (s *RBACService) GetAppAccessPolicyMatrix(ctx context.Context, req *v1.GetAppAccessPolicyMatrixReq) (*v1.GetAppAccessPolicyMatrixReply, error) {
	items, err := s.handleMatrix(ctx, biz.RBACResourceTypeApp, req.AppId)
	if err != nil {
		return nil, err
	}
	return &v1.GetAppAccessPolicyMatrixReply{AppId: req.AppId, Items: items}, nil
}

func (s *RBACService) ListAppAccessPolicyRoleBindings(ctx context.Context, req *v1.ListAppAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListRoleBindings(ctx, biz.RBACResourceTypeApp, req.AppId, req.PolicyId)
}

func (s *RBACService) ReplaceAppAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceAppAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceRoleBindings(ctx, biz.RBACResourceTypeApp, req.AppId, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListAppAccessPolicyMemberBindings(ctx context.Context, req *v1.ListAppAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListMemberBindings(ctx, biz.RBACResourceTypeApp, req.AppId, req.PolicyId)
}

func (s *RBACService) ReplaceAppAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceAppAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceMemberBindings(ctx, biz.RBACResourceTypeApp, req.AppId, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceAppAccessPolicyBindings(ctx context.Context, req *v1.ReplaceAppAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	return s.handleReplaceBindings(ctx, biz.RBACResourceTypeApp, req.AppId, req.PolicyId, req.RoleIds, req.AccountIds)
}

// ---------- per-dataset ----------

func (s *RBACService) GetDatasetAccessPolicyMatrix(ctx context.Context, req *v1.GetDatasetAccessPolicyMatrixReq) (*v1.GetDatasetAccessPolicyMatrixReply, error) {
	items, err := s.handleMatrix(ctx, biz.RBACResourceTypeDataset, req.DatasetId)
	if err != nil {
		return nil, err
	}
	return &v1.GetDatasetAccessPolicyMatrixReply{DatasetId: req.DatasetId, Items: items}, nil
}

func (s *RBACService) ListDatasetAccessPolicyRoleBindings(ctx context.Context, req *v1.ListDatasetAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListRoleBindings(ctx, biz.RBACResourceTypeDataset, req.DatasetId, req.PolicyId)
}

func (s *RBACService) ReplaceDatasetAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceDatasetAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceRoleBindings(ctx, biz.RBACResourceTypeDataset, req.DatasetId, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListDatasetAccessPolicyMemberBindings(ctx context.Context, req *v1.ListDatasetAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListMemberBindings(ctx, biz.RBACResourceTypeDataset, req.DatasetId, req.PolicyId)
}

func (s *RBACService) ReplaceDatasetAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceDatasetAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceMemberBindings(ctx, biz.RBACResourceTypeDataset, req.DatasetId, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceDatasetAccessPolicyBindings(ctx context.Context, req *v1.ReplaceDatasetAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	return s.handleReplaceBindings(ctx, biz.RBACResourceTypeDataset, req.DatasetId, req.PolicyId, req.RoleIds, req.AccountIds)
}

// ---------- per-agent ----------

func (s *RBACService) GetAgentAccessPolicyMatrix(ctx context.Context, req *v1.GetAgentAccessPolicyMatrixReq) (*v1.GetAgentAccessPolicyMatrixReply, error) {
	items, err := s.handleMatrix(ctx, biz.RBACResourceTypeAgent, req.AgentId)
	if err != nil {
		return nil, err
	}
	return &v1.GetAgentAccessPolicyMatrixReply{AgentId: req.AgentId, Items: items}, nil
}

func (s *RBACService) ListAgentAccessPolicyRoleBindings(ctx context.Context, req *v1.ListAgentAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListRoleBindings(ctx, biz.RBACResourceTypeAgent, req.AgentId, req.PolicyId)
}

func (s *RBACService) ReplaceAgentAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceAgentAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceRoleBindings(ctx, biz.RBACResourceTypeAgent, req.AgentId, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListAgentAccessPolicyMemberBindings(ctx context.Context, req *v1.ListAgentAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListMemberBindings(ctx, biz.RBACResourceTypeAgent, req.AgentId, req.PolicyId)
}

func (s *RBACService) ReplaceAgentAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceAgentAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceMemberBindings(ctx, biz.RBACResourceTypeAgent, req.AgentId, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceAgentAccessPolicyBindings(ctx context.Context, req *v1.ReplaceAgentAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	return s.handleReplaceBindings(ctx, biz.RBACResourceTypeAgent, req.AgentId, req.PolicyId, req.RoleIds, req.AccountIds)
}

func (s *RBACService) LockAccessPolicyBinding(ctx context.Context, req *v1.LockAccessPolicyBindingReq) (*v1.AccessPolicyBindingStateReply, error) {
	return s.handleToggleAccessPolicyBindingLock(ctx, req.BindingId, true)
}

func (s *RBACService) UnlockAccessPolicyBinding(ctx context.Context, req *v1.UnlockAccessPolicyBindingReq) (*v1.AccessPolicyBindingStateReply, error) {
	return s.handleToggleAccessPolicyBindingLock(ctx, req.BindingId, false)
}

func (s *RBACService) handleToggleAccessPolicyBindingLock(ctx context.Context, bindingID string, locked bool) (*v1.AccessPolicyBindingStateReply, error) {
	binding, err := s.accessPolicy.GetAccessPolicyBindingByID(ctx, bindingID)
	if err != nil {
		return nil, err
	}
	if binding == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyBindingNotFound
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, binding.TenantID); err != nil {
		return nil, err
	}
	updated, err := s.accessPolicy.SetAccessPolicyBindingLockState(ctx, bindingID, locked)
	if err != nil {
		return nil, err
	}
	return &v1.AccessPolicyBindingStateReply{
		BindingId: updated.ID,
		IsLocked:  updated.IsLocked,
	}, nil
}

// ---------- Access-policy template CRUD ----------
//
// Templates remain strictly tenant-agnostic — they describe the system
// default for new tenants. Routes live under `/access-policy-templates`.

func (s *RBACService) ListAccessPolicyTemplates(ctx context.Context, req *v1.ListAccessPolicyTemplatesReq) (*v1.ListAccessPolicyTemplatesReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	templates, page, err := s.accessPolicy.ListAccessPolicyTemplates(ctx, biz.AccessPolicyTemplateListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    req.PageNumber,
			ResultPerPage: req.ResultsPerPage,
			Reverse:       req.Reverse,
		},
		ResourceType: biz.RBACResourceType(req.ResourceType),
	})
	if err != nil {
		return nil, err
	}
	items := make([]*v1.AccessPolicyTemplate, 0, len(templates))
	locale := resolveRBACLocaleFromContext(ctx)
	for _, tpl := range templates {
		items = append(items, convertAccessPolicyTemplateToReply(tpl, locale))
	}
	return &v1.ListAccessPolicyTemplatesReply{
		Data:       items,
		Pagination: toProtoPagination(page),
	}, nil
}

func (s *RBACService) CreateAccessPolicyTemplate(ctx context.Context, req *v1.CreateAccessPolicyTemplateReq) (*v1.AccessPolicyTemplate, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	tpl, err := s.accessPolicy.CreateAccessPolicyTemplate(ctx, &biz.AccessPolicyTemplate{
		ResourceType:   biz.RBACResourceType(req.ResourceType),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertAccessPolicyTemplateToReply(tpl, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) GetAccessPolicyTemplate(ctx context.Context, req *v1.GetAccessPolicyTemplateReq) (*v1.AccessPolicyTemplate, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	tpl, err := s.accessPolicy.GetAccessPolicyTemplate(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return convertAccessPolicyTemplateToReply(tpl, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) UpdateAccessPolicyTemplate(ctx context.Context, req *v1.UpdateAccessPolicyTemplateReq) (*v1.AccessPolicyTemplate, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	tpl, err := s.accessPolicy.UpdateAccessPolicyTemplate(ctx, &biz.AccessPolicyTemplate{
		ID:             req.Id,
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertAccessPolicyTemplateToReply(tpl, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) CopyAccessPolicyTemplate(ctx context.Context, req *v1.CopyAccessPolicyTemplateReq) (*v1.AccessPolicyTemplate, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	tpl, err := s.accessPolicy.CopyAccessPolicyTemplate(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	return convertAccessPolicyTemplateToReply(tpl, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) DeleteAccessPolicyTemplate(ctx context.Context, req *v1.DeleteAccessPolicyTemplateReq) (*v1.DeleteAccessPolicyTemplateReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	if err := s.accessPolicy.DeleteAccessPolicyTemplate(ctx, req.Id); err != nil {
		return nil, err
	}
	return &v1.DeleteAccessPolicyTemplateReply{Message: "success"}, nil
}

func convertAccessPolicyTemplateToReply(tpl *biz.AccessPolicyTemplate, locale biz.Locale) *v1.AccessPolicyTemplate {
	if tpl == nil {
		return nil
	}
	name, description := localizedRBACAccessPolicyDisplay(&biz.AccessPolicy{
		PolicyKey:    tpl.PolicyKey,
		IsBuiltin:    tpl.IsBuiltin,
		Name:         tpl.Name,
		Description:  tpl.Description,
		ResourceType: tpl.ResourceType,
	}, locale)
	return &v1.AccessPolicyTemplate{
		Id:             tpl.ID,
		ResourceType:   string(tpl.ResourceType),
		PolicyKey:      tpl.PolicyKey,
		Name:           name,
		Description:    description,
		PermissionKeys: append([]string(nil), tpl.PermissionKeys...),
		IsBuiltin:      tpl.IsBuiltin,
		Category:       string(tpl.Category),
		CreatedAt:      tpl.CreatedAt.Unix(),
		UpdatedAt:      tpl.UpdatedAt.Unix(),
	}
}

// ---------- Typed permission catalogs ----------
//
// The resource catalogs surface the fine-grained permission keys that
// may be assigned to access policies of the given resource_type. The
// response schema matches the workspace-role catalog so the frontend can
// reuse the same renderer for all three matrices.

func (s *RBACService) GetAppRolePermissionCatalog(ctx context.Context, _ *v1.GetAppRolePermissionCatalogReq) (*v1.GetRolePermissionCatalogReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	return &v1.GetRolePermissionCatalogReply{
		Groups: toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeApp), true, resolveRBACLocaleFromContext(ctx)),
	}, nil
}

func (s *RBACService) GetDatasetRolePermissionCatalog(ctx context.Context, _ *v1.GetDatasetRolePermissionCatalogReq) (*v1.GetRolePermissionCatalogReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	return &v1.GetRolePermissionCatalogReply{
		Groups: toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeDataset), true, resolveRBACLocaleFromContext(ctx)),
	}, nil
}

func (s *RBACService) GetAgentRolePermissionCatalog(ctx context.Context, _ *v1.GetAgentRolePermissionCatalogReq) (*v1.GetRolePermissionCatalogReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	return &v1.GetRolePermissionCatalogReply{
		Groups: toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeAgent), true, resolveRBACLocaleFromContext(ctx)),
	}, nil
}

// ---------- access policy template role bindings (admin console) ----------

func (s *RBACService) ListAccessPolicyTemplateRoleBindings(ctx context.Context, req *v1.ListAccessPolicyTemplateRoleBindingsReq) (*v1.ListAccessPolicyTemplateRoleBindingsReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ListAccessPolicyTemplateRoleBindings(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	roleTemplateNames, err := s.loadRoleTemplateNames(ctx, toRoleTemplateIDs(bindings))
	if err != nil {
		return nil, err
	}
	items := make([]*v1.AccessPolicyTemplateRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyTemplateRoleBindingToReply(b, roleTemplateNames[b.RoleTemplateID]))
	}
	return &v1.ListAccessPolicyTemplateRoleBindingsReply{Data: items}, nil
}

func (s *RBACService) BatchListAccessPolicyTemplateRoleBindings(ctx context.Context, req *v1.BatchListAccessPolicyTemplateRoleBindingsReq) (*v1.BatchListAccessPolicyTemplateRoleBindingsReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	grouped, err := s.accessPolicy.BatchListAccessPolicyTemplateRoleBindings(ctx, req.Ids)
	if err != nil {
		return nil, err
	}
	roleTemplateNames, err := s.loadRoleTemplateNames(ctx, collectTemplateBindingRoleTemplateIDs(grouped))
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(req.Ids))
	items := make([]*v1.AccessPolicyTemplateRoleBindingsGroup, 0, len(req.Ids))
	for _, rawID := range req.Ids {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		bindings := grouped[id]
		groupItems := make([]*v1.AccessPolicyTemplateRoleBinding, 0, len(bindings))
		for _, b := range bindings {
			groupItems = append(groupItems, convertAccessPolicyTemplateRoleBindingToReply(b, roleTemplateNames[b.RoleTemplateID]))
		}
		items = append(items, &v1.AccessPolicyTemplateRoleBindingsGroup{
			AccessPolicyTemplateId: id,
			Data:                   groupItems,
		})
	}
	return &v1.BatchListAccessPolicyTemplateRoleBindingsReply{Items: items}, nil
}

func (s *RBACService) ReplaceAccessPolicyTemplateRoleBindings(ctx context.Context, req *v1.ReplaceAccessPolicyTemplateRoleBindingsReq) (*v1.ListAccessPolicyTemplateRoleBindingsReply, error) {
	if _, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceAccessPolicyTemplateRoleBindings(ctx, req.Id, req.RoleTemplateIds)
	if err != nil {
		return nil, err
	}
	roleTemplateNames, err := s.loadRoleTemplateNames(ctx, toRoleTemplateIDs(bindings))
	if err != nil {
		return nil, err
	}
	items := make([]*v1.AccessPolicyTemplateRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyTemplateRoleBindingToReply(b, roleTemplateNames[b.RoleTemplateID]))
	}
	return &v1.ListAccessPolicyTemplateRoleBindingsReply{Data: items}, nil
}

// ---------- Workspace-level matrix + bindings ----------
//
// Same "template" pattern as the per-resource handlers above: three small
// internal helpers cover the matrix / role-binding / member-binding calls,
// and the per-app / per-dataset RPC handlers just forward the correct
// resource_type.

func (s *RBACService) handleWorkspaceMatrix(ctx context.Context, resourceType biz.RBACResourceType, pageOption bizpagination.PageOption) ([]*v1.AccessPolicyMatrixItem, *commonpb.Pagination, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, nil, err
	}
	matrix, page, err := s.accessPolicy.ListWorkspaceAccessControlMatrix(ctx, workspaceID, resourceType, biz.AccessPolicyListOption{
		PageOption: pageOption,
	})
	if err != nil {
		return nil, nil, err
	}
	roleIDs := collectAccessPolicyRoleIDs(matrix)
	accountIDs := collectAccessPolicyAccountIDs(matrix)
	roleNames, err := s.loadRoleNames(ctx, roleIDs)
	if err != nil {
		return nil, nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, accountIDs)
	if err != nil {
		return nil, nil, err
	}
	items := make([]*v1.AccessPolicyMatrixItem, 0, len(matrix))
	for _, m := range matrix {
		items = append(items, s.toProtoAccessPolicyMatrixItem(ctx, m.Policy, m.RoleBindings, m.MemberBindings, roleNames, accountNames))
	}
	return items, toProtoPagination(page), nil
}

func (s *RBACService) handleListWorkspaceRoleBindings(ctx context.Context, resourceType biz.RBACResourceType, policyID string) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ListWorkspaceAccessPolicyRoleBindings(ctx, workspaceID, resourceType, policyID)
	if err != nil {
		return nil, err
	}
	roleNames, _ := s.loadRoleNames(ctx, toRoleIDs(bindings))
	items := make([]*v1.AccessPolicyRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyRoleBindingToReply(b, roleNames[b.RoleID]))
	}
	return &v1.ListAccessPolicyRoleBindingsReply{Data: items}, nil
}

func (s *RBACService) handleReplaceWorkspaceRoleBindings(ctx context.Context, resourceType biz.RBACResourceType, policyID string, roleIDs []string) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, workspaceID, resourceType, policyID, roleIDs)
	if err != nil {
		return nil, err
	}
	roleNames, _ := s.loadRoleNames(ctx, toRoleIDs(bindings))
	items := make([]*v1.AccessPolicyRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyRoleBindingToReply(b, roleNames[b.RoleID]))
	}
	return &v1.ListAccessPolicyRoleBindingsReply{Data: items}, nil
}

func (s *RBACService) handleListWorkspaceMemberBindings(ctx context.Context, resourceType biz.RBACResourceType, policyID string) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ListWorkspaceAccessPolicyMemberBindings(ctx, workspaceID, resourceType, policyID)
	if err != nil {
		return nil, err
	}
	accountNames, _ := s.loadAccountNames(ctx, toAccountIDs(bindings))
	items := make([]*v1.AccessPolicyMemberBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyMemberBindingToReply(b, accountNames[b.AccountID]))
	}
	return &v1.ListAccessPolicyMemberBindingsReply{Data: items}, nil
}

func (s *RBACService) handleReplaceWorkspaceMemberBindings(ctx context.Context, resourceType biz.RBACResourceType, policyID string, accountIDs []string) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, workspaceID, resourceType, policyID, accountIDs)
	if err != nil {
		return nil, err
	}
	accountNames, _ := s.loadAccountNames(ctx, toAccountIDs(bindings))
	items := make([]*v1.AccessPolicyMemberBinding, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, convertAccessPolicyMemberBindingToReply(b, accountNames[b.AccountID]))
	}
	return &v1.ListAccessPolicyMemberBindingsReply{Data: items}, nil
}

// ---------- workspace-level (app) ----------

func (s *RBACService) GetWorkspaceAppAccessPolicyMatrix(ctx context.Context, req *v1.GetWorkspaceAppAccessPolicyMatrixReq) (*v1.GetWorkspaceAppAccessPolicyMatrixReply, error) {
	items, page, err := s.handleWorkspaceMatrix(ctx, biz.RBACResourceTypeApp, bizpagination.PageOption{
		PageNumber:    req.PageNumber,
		ResultPerPage: req.ResultsPerPage,
		Reverse:       req.Reverse,
	})
	if err != nil {
		return nil, err
	}
	return &v1.GetWorkspaceAppAccessPolicyMatrixReply{Items: items, Pagination: page}, nil
}

func (s *RBACService) ListWorkspaceAppAccessPolicyRoleBindings(ctx context.Context, req *v1.ListWorkspaceAppAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListWorkspaceRoleBindings(ctx, biz.RBACResourceTypeApp, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceAppAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceWorkspaceAppAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceWorkspaceRoleBindings(ctx, biz.RBACResourceTypeApp, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListWorkspaceAppAccessPolicyMemberBindings(ctx context.Context, req *v1.ListWorkspaceAppAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListWorkspaceMemberBindings(ctx, biz.RBACResourceTypeApp, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceAppAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceWorkspaceAppAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceWorkspaceMemberBindings(ctx, biz.RBACResourceTypeApp, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceWorkspaceAppAccessPolicyBindings(ctx context.Context, req *v1.ReplaceWorkspaceAppAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceWorkspaceAccessPolicyBindings(ctx, workspaceID, biz.RBACResourceTypeApp, req.PolicyId, req.RoleIds, req.AccountIds)
	if err != nil {
		return nil, err
	}
	resolvedRoleIDs := toRoleIDs(bindings.RoleBindings)
	resolvedAccountIDs := toAccountIDs(bindings.MemberBindings)
	roleNames, err := s.loadRoleNames(ctx, resolvedRoleIDs)
	if err != nil {
		return nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, resolvedAccountIDs)
	if err != nil {
		return nil, err
	}
	return s.toProtoAccessPolicyMatrixItem(ctx, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings, roleNames, accountNames), nil
}

// ---------- workspace-level (dataset) ----------

func (s *RBACService) GetWorkspaceDatasetAccessPolicyMatrix(ctx context.Context, req *v1.GetWorkspaceDatasetAccessPolicyMatrixReq) (*v1.GetWorkspaceDatasetAccessPolicyMatrixReply, error) {
	items, page, err := s.handleWorkspaceMatrix(ctx, biz.RBACResourceTypeDataset, bizpagination.PageOption{
		PageNumber:    req.PageNumber,
		ResultPerPage: req.ResultsPerPage,
		Reverse:       req.Reverse,
	})
	if err != nil {
		return nil, err
	}
	return &v1.GetWorkspaceDatasetAccessPolicyMatrixReply{Items: items, Pagination: page}, nil
}

func (s *RBACService) ListWorkspaceDatasetAccessPolicyRoleBindings(ctx context.Context, req *v1.ListWorkspaceDatasetAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListWorkspaceRoleBindings(ctx, biz.RBACResourceTypeDataset, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceDatasetAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceWorkspaceDatasetAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceWorkspaceRoleBindings(ctx, biz.RBACResourceTypeDataset, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListWorkspaceDatasetAccessPolicyMemberBindings(ctx context.Context, req *v1.ListWorkspaceDatasetAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListWorkspaceMemberBindings(ctx, biz.RBACResourceTypeDataset, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceDatasetAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceWorkspaceDatasetAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceWorkspaceMemberBindings(ctx, biz.RBACResourceTypeDataset, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceWorkspaceDatasetAccessPolicyBindings(ctx context.Context, req *v1.ReplaceWorkspaceDatasetAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceWorkspaceAccessPolicyBindings(ctx, workspaceID, biz.RBACResourceTypeDataset, req.PolicyId, req.RoleIds, req.AccountIds)
	if err != nil {
		return nil, err
	}
	resolvedRoleIDs := toRoleIDs(bindings.RoleBindings)
	resolvedAccountIDs := toAccountIDs(bindings.MemberBindings)
	roleNames, err := s.loadRoleNames(ctx, resolvedRoleIDs)
	if err != nil {
		return nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, resolvedAccountIDs)
	if err != nil {
		return nil, err
	}
	return s.toProtoAccessPolicyMatrixItem(ctx, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings, roleNames, accountNames), nil
}

// ---------- workspace-level (agent) ----------

func (s *RBACService) GetWorkspaceAgentAccessPolicyMatrix(ctx context.Context, req *v1.GetWorkspaceAgentAccessPolicyMatrixReq) (*v1.GetWorkspaceAgentAccessPolicyMatrixReply, error) {
	items, page, err := s.handleWorkspaceMatrix(ctx, biz.RBACResourceTypeAgent, bizpagination.PageOption{
		PageNumber:    req.PageNumber,
		ResultPerPage: req.ResultsPerPage,
		Reverse:       req.Reverse,
	})
	if err != nil {
		return nil, err
	}
	return &v1.GetWorkspaceAgentAccessPolicyMatrixReply{Items: items, Pagination: page}, nil
}

func (s *RBACService) ListWorkspaceAgentAccessPolicyRoleBindings(ctx context.Context, req *v1.ListWorkspaceAgentAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleListWorkspaceRoleBindings(ctx, biz.RBACResourceTypeAgent, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceAgentAccessPolicyRoleBindings(ctx context.Context, req *v1.ReplaceWorkspaceAgentAccessPolicyRoleBindingsReq) (*v1.ListAccessPolicyRoleBindingsReply, error) {
	return s.handleReplaceWorkspaceRoleBindings(ctx, biz.RBACResourceTypeAgent, req.PolicyId, req.RoleIds)
}

func (s *RBACService) ListWorkspaceAgentAccessPolicyMemberBindings(ctx context.Context, req *v1.ListWorkspaceAgentAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleListWorkspaceMemberBindings(ctx, biz.RBACResourceTypeAgent, req.PolicyId)
}

func (s *RBACService) ReplaceWorkspaceAgentAccessPolicyMemberBindings(ctx context.Context, req *v1.ReplaceWorkspaceAgentAccessPolicyMemberBindingsReq) (*v1.ListAccessPolicyMemberBindingsReply, error) {
	return s.handleReplaceWorkspaceMemberBindings(ctx, biz.RBACResourceTypeAgent, req.PolicyId, req.AccountIds)
}

func (s *RBACService) ReplaceWorkspaceAgentAccessPolicyBindings(ctx context.Context, req *v1.ReplaceWorkspaceAgentAccessPolicyBindingsReq) (*v1.AccessPolicyMatrixItem, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, "")
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	bindings, err := s.accessPolicy.ReplaceWorkspaceAccessPolicyBindings(ctx, workspaceID, biz.RBACResourceTypeAgent, req.PolicyId, req.RoleIds, req.AccountIds)
	if err != nil {
		return nil, err
	}
	resolvedRoleIDs := toRoleIDs(bindings.RoleBindings)
	resolvedAccountIDs := toAccountIDs(bindings.MemberBindings)
	roleNames, err := s.loadRoleNames(ctx, resolvedRoleIDs)
	if err != nil {
		return nil, err
	}
	accountNames, err := s.loadAccountNames(ctx, resolvedAccountIDs)
	if err != nil {
		return nil, err
	}
	return s.toProtoAccessPolicyMatrixItem(ctx, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings, roleNames, accountNames), nil
}

func collectAccessPolicyRoleIDs(items []*biz.AccessControlMatrixItem) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0)
	for _, it := range items {
		if it == nil {
			continue
		}
		for _, binding := range it.RoleBindings {
			if binding == nil {
				continue
			}
			roleID := strings.TrimSpace(binding.RoleID)
			if roleID == "" {
				continue
			}
			if _, ok := seen[roleID]; ok {
				continue
			}
			seen[roleID] = struct{}{}
			out = append(out, roleID)
		}
	}
	return out
}

func collectAccessPolicyAccountIDs(items []*biz.AccessControlMatrixItem) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0)
	for _, it := range items {
		if it == nil {
			continue
		}
		for _, binding := range it.MemberBindings {
			if binding == nil {
				continue
			}
			accountID := strings.TrimSpace(binding.AccountID)
			if accountID == "" {
				continue
			}
			if _, ok := seen[accountID]; ok {
				continue
			}
			seen[accountID] = struct{}{}
			out = append(out, accountID)
		}
	}
	return out
}

func toRoleTemplateIDs(bindings []*biz.AccessPolicyTemplateRoleBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleTemplateID := strings.TrimSpace(binding.RoleTemplateID)
		if roleTemplateID == "" {
			continue
		}
		out = append(out, roleTemplateID)
	}
	return uniqueTrimmedStrings(out)
}

func collectTemplateBindingRoleTemplateIDs(grouped map[string][]*biz.AccessPolicyTemplateRoleBinding) []string {
	out := make([]string, 0)
	for _, bindings := range grouped {
		out = append(out, toRoleTemplateIDs(bindings)...)
	}
	return uniqueTrimmedStrings(out)
}

func uniqueTrimmedStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func (s *RBACService) loadRoleNames(ctx context.Context, roleIDs []string) (map[string]string, error) {
	if len(roleIDs) == 0 {
		return map[string]string{}, nil
	}
	roles, err := s.uc.GetRolesByIDs(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(roles))
	locale := resolveRBACLocaleFromContext(ctx)
	for _, role := range roles {
		if role == nil || strings.TrimSpace(role.ID) == "" {
			continue
		}
		name, _ := localizedRBACRoleDisplay(role, locale)
		names[role.ID] = name
	}
	return names, nil
}

func (s *RBACService) loadRoleTemplateNames(ctx context.Context, roleTemplateIDs []string) (map[string]string, error) {
	roleTemplateIDs = uniqueTrimmedStrings(roleTemplateIDs)
	if len(roleTemplateIDs) == 0 {
		return map[string]string{}, nil
	}
	templates, _, err := s.uc.ListRoleTemplates(ctx, biz.RBACListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return nil, err
	}
	needed := make(map[string]struct{}, len(roleTemplateIDs))
	for _, id := range roleTemplateIDs {
		needed[id] = struct{}{}
	}
	names := make(map[string]string, len(roleTemplateIDs))
	locale := resolveRBACLocaleFromContext(ctx)
	for _, tpl := range templates {
		if tpl == nil || strings.TrimSpace(tpl.ID) == "" {
			continue
		}
		if _, ok := needed[tpl.ID]; !ok {
			continue
		}
		name, _ := localizedRBACRoleTemplateDisplay(tpl, locale)
		names[tpl.ID] = name
	}
	return names, nil
}

func (s *RBACService) loadAccountNames(ctx context.Context, accountIDs []string) (map[string]string, error) {
	if len(accountIDs) == 0 {
		return map[string]string{}, nil
	}
	names := make(map[string]string, len(accountIDs))
	for _, accountID := range accountIDs {
		accountID = strings.TrimSpace(accountID)
		if accountID == "" {
			continue
		}
		names[accountID] = ""
	}
	return names, nil
}

func (s *RBACService) toProtoAccessPolicyMatrixItem(
	ctx context.Context,
	policy *biz.AccessPolicy,
	roleBindings []*biz.AccessPolicyRoleBinding,
	memberBindings []*biz.AccessPolicyMemberBinding,
	roleNames, accountNames map[string]string,
) *v1.AccessPolicyMatrixItem {
	return &v1.AccessPolicyMatrixItem{
		Policy:   convertAccessPolicyToReply(ctx, policy),
		Roles:    toProtoAccessPolicyRoleRefs(roleBindings, roleNames),
		Accounts: toProtoAccessPolicyAccountRefs(memberBindings, accountNames),
	}
}

func toProtoAccessPolicyRoleRefs(bindings []*biz.AccessPolicyRoleBinding, names map[string]string) []*v1.AccessPolicyRoleRef {
	out := make([]*v1.AccessPolicyRoleRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleID := strings.TrimSpace(binding.RoleID)
		if roleID == "" {
			continue
		}
		out = append(out, &v1.AccessPolicyRoleRef{
			RoleId:    roleID,
			RoleName:  names[roleID],
			BindingId: binding.ID,
			IsLocked:  binding.IsLocked,
		})
	}
	return out
}

func toProtoAccessPolicyAccountRefs(bindings []*biz.AccessPolicyMemberBinding, names map[string]string) []*v1.AccessPolicyAccountRef {
	out := make([]*v1.AccessPolicyAccountRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		accountID := strings.TrimSpace(binding.AccountID)
		if accountID == "" {
			continue
		}
		out = append(out, &v1.AccessPolicyAccountRef{
			AccountId:   accountID,
			AccountName: names[accountID],
			BindingId:   binding.ID,
			IsLocked:    binding.IsLocked,
		})
	}
	return out
}

// ---------- converters ----------

func convertAccessPolicyTemplateRoleBindingToReply(binding *biz.AccessPolicyTemplateRoleBinding, roleTemplateName string) *v1.AccessPolicyTemplateRoleBinding {
	if binding == nil {
		return nil
	}
	return &v1.AccessPolicyTemplateRoleBinding{
		Id:                     binding.ID,
		AccessPolicyTemplateId: binding.AccessPolicyTemplateID,
		RoleTemplateId:         binding.RoleTemplateID,
		RoleTemplateName:       roleTemplateName,
		CreatedAt:              binding.CreatedAt.Unix(),
	}
}

func convertAccessPolicyToReply(ctx context.Context, policy *biz.AccessPolicy) *v1.AccessPolicy {
	if policy == nil {
		return nil
	}
	locale := resolveRBACLocaleFromContext(ctx)
	name, description := localizedRBACAccessPolicyDisplay(policy, locale)
	return &v1.AccessPolicy{
		Id:             policy.ID,
		TenantId:       policy.TenantID,
		ResourceType:   string(policy.ResourceType),
		PolicyKey:      policy.PolicyKey,
		Name:           name,
		Description:    description,
		PermissionKeys: append([]string(nil), policy.PermissionKeys...),
		IsBuiltin:      policy.IsBuiltin,
		Category:       string(policy.Category),
		CreatedAt:      policy.CreatedAt.Unix(),
		UpdatedAt:      policy.UpdatedAt.Unix(),
	}
}

func convertAccessPolicyMemberBindingToReply(binding *biz.AccessPolicyMemberBinding, accountName string) *v1.AccessPolicyMemberBinding {
	if binding == nil {
		return nil
	}
	return &v1.AccessPolicyMemberBinding{
		Id:             binding.ID,
		TenantId:       binding.TenantID,
		AccessPolicyId: binding.AccessPolicyID,
		ResourceType:   string(binding.ResourceType),
		ResourceId:     binding.ResourceID,
		AccountId:      binding.AccountID,
		AccountName:    accountName,
		CreatedAt:      binding.CreatedAt.Unix(),
		IsLocked:       binding.IsLocked,
	}
}

func convertAccessPolicyRoleBindingToReply(binding *biz.AccessPolicyRoleBinding, roleName string) *v1.AccessPolicyRoleBinding {
	if binding == nil {
		return nil
	}
	return &v1.AccessPolicyRoleBinding{
		Id:             binding.ID,
		TenantId:       binding.TenantID,
		AccessPolicyId: binding.AccessPolicyID,
		ResourceType:   string(binding.ResourceType),
		ResourceId:     binding.ResourceID,
		RoleId:         binding.RoleID,
		RoleName:       roleName,
		CreatedAt:      binding.CreatedAt.Unix(),
		IsLocked:       binding.IsLocked,
	}
}
