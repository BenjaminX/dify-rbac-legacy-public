package service

import (
	"context"
	"strconv"
	"strings"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	commonpb "github.com/langgenius/rbac/pkg/apis/pagination"
	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	rbacerrors "github.com/langgenius/rbac/pkg/rbac/errors"
	"github.com/langgenius/rbac/pkg/util/ptr"
)

// RBACService hosts every RPC on the enterprise EnterpriseRBAC service —
// workspace roles/role-templates/bindings, permission check/test endpoints,
// access-policy CRUD and the typed permission catalogs.
//
// Access-policy specific handlers live in access_policy.go for readability;
// they are methods on this same struct so that a single gRPC server
// registration covers the whole service.
type RBACService struct {
	v1.UnimplementedEnterpriseRBACServer
	uc           *biz.RBACUsecase
	accessPolicy *biz.AccessPolicyUsecase
}

func NewRBACService(uc *biz.RBACUsecase, accessPolicy *biz.AccessPolicyUsecase) *RBACService {
	return &RBACService{uc: uc, accessPolicy: accessPolicy}
}

// Uc exposes the wrapped RBAC usecase so the HTTP server wiring can reuse
// it for non-proto handlers (e.g. the inner check-access endpoint).
func (s *RBACService) Uc() *biz.RBACUsecase {
	return s.uc
}

// AccessPolicy exposes the wrapped AccessPolicy usecase so the HTTP server
// wiring can reuse it for non-proto handlers (e.g. the inner RBAC routes
// registered by RegisterRBACInnerRoutes).
func (s *RBACService) AccessPolicy() *biz.AccessPolicyUsecase {
	return s.accessPolicy
}

func (s *RBACService) GetRolePermissionCatalog(ctx context.Context, req *v1.GetRolePermissionCatalogReq) (*v1.GetRolePermissionCatalogReply, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	billingEnabled := resolveBillingEnabledFromContext(ctx, req != nil && req.GetBillingEnabled())
	return &v1.GetRolePermissionCatalogReply{
		Groups: toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeGlobal), billingEnabled, resolveRBACLocaleFromContext(ctx)),
	}, nil
}

// toProtoCatalog projects the biz permission catalog into the proto reply
// shape. It is the only place the two representations meet.
func toProtoCatalog(groups []biz.CatalogGroup, billingEnabled bool, locale biz.Locale) []*v1.PermissionCatalogGroup {
	out := make([]*v1.PermissionCatalogGroup, 0, len(groups))
	for _, group := range groups {
		if !billingEnabled && group.Key == string(biz.CatalogGroupBilling) {
			continue
		}
		items := make([]*v1.PermissionCatalogItem, 0, len(group.Permissions))
		for _, permission := range group.Permissions {
			name, description := localizedPermissionDisplay(permission, locale)
			items = append(items, &v1.PermissionCatalogItem{
				Key:         permission.Key,
				Name:        name,
				Description: description,
			})
		}
		out = append(out, &v1.PermissionCatalogGroup{
			GroupKey:    group.Key,
			GroupName:   group.Name,
			Description: group.Description,
			Permissions: items,
		})
	}
	return out
}

func (s *RBACService) ListRoles(ctx context.Context, req *v1.ListRolesReq) (*v1.ListRolesReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	roles, page, err := s.uc.ListRoles(ctx, workspaceID, biz.RBACListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    req.PageNumber,
			ResultPerPage: req.ResultsPerPage,
			Reverse:       req.Reverse,
		},
		IncludeOwner: resolveListRolesIncludeOwner(req),
	})
	if err != nil {
		return nil, err
	}
	locale := resolveRBACLocaleFromContext(ctx)
	items := make([]*v1.RBACRole, 0, len(roles))
	for _, role := range roles {
		items = append(items, convertRBACRoleToReply(role, locale))
	}
	return &v1.ListRolesReply{
		Data:       items,
		Pagination: toProtoPagination(page),
	}, nil
}

func (s *RBACService) resolveWorkspaceID(ctx context.Context, explicitWorkspaceID string) (string, error) {
	if workspaceID := strings.TrimSpace(explicitWorkspaceID); workspaceID != "" {
		return workspaceID, nil
	}
	if req, ok := khttp.RequestFromServerContext(ctx); ok {
		if workspaceID := strings.TrimSpace(req.URL.Query().Get("workspace_id")); workspaceID != "" {
			return workspaceID, nil
		}
	}
	return "", rbacerrors.ErrorMissingRequiredParameter
}

func resolveListRolesIncludeOwner(req *v1.ListRolesReq) *bool {
	includeOwner := true
	if req != nil && req.IncludeOwner != nil {
		includeOwner = req.GetIncludeOwner()
	}
	return ptr.BoolPtr(includeOwner)
}

func (s *RBACService) GetRole(ctx context.Context, req *v1.GetRoleReq) (*v1.GetRoleReply, error) {
	role, err := s.uc.GetRoleByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanViewAccessControlInTenant(ctx, role.TenantID); err != nil {
		return nil, err
	}
	return &v1.GetRoleReply{Role: convertRBACRoleToReply(role, resolveRBACLocaleFromContext(ctx))}, nil
}

func (s *RBACService) CreateRole(ctx context.Context, req *v1.CreateRoleReq) (*v1.RBACRole, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, workspaceID); err != nil {
		return nil, err
	}
	role, err := s.uc.CreateRole(ctx, &biz.RBACRole{
		TenantID:       workspaceID,
		Type:           biz.RBACRoleType(req.Type),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertRBACRoleToReply(role, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) UpdateRole(ctx context.Context, req *v1.UpdateRoleReq) (*v1.RBACRole, error) {
	existingRole, err := s.uc.GetRoleByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, existingRole.TenantID); err != nil {
		return nil, err
	}
	role, err := s.uc.UpdateRole(ctx, &biz.RBACRole{
		ID:             req.Id,
		TenantID:       existingRole.TenantID,
		Type:           biz.RBACRoleType(req.Type),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertRBACRoleToReply(role, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) CopyRole(ctx context.Context, req *v1.CopyRoleReq) (*v1.RBACRole, error) {
	existingRole, err := s.uc.GetRoleByID(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, existingRole.TenantID); err != nil {
		return nil, err
	}
	role, err := s.uc.CopyRole(ctx, existingRole.TenantID, req.Id, true)
	if err != nil {
		return nil, err
	}
	return convertRBACRoleToReply(role, resolveRBACLocaleFromContext(ctx)), nil
}

func (s *RBACService) DeleteRole(ctx context.Context, req *v1.DeleteRoleReq) (*v1.DeleteRoleReply, error) {
	role, err := s.uc.GetRoleByID(ctx, req.Id)
	if err != nil {
		if err == rbacerrors.ErrorRBACRoleNotFound {
			return &v1.DeleteRoleReply{Message: "success"}, nil
		}
		return nil, err
	}
	if role == nil {
		return &v1.DeleteRoleReply{Message: "success"}, nil
	}
	if _, err := s.uc.EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx, role.TenantID); err != nil {
		return nil, err
	}
	if err := s.uc.DeleteRole(ctx, role.TenantID, req.Id); err != nil {
		return nil, err
	}
	return &v1.DeleteRoleReply{Message: "success"}, nil
}

func (s *RBACService) ListRoleTemplates(ctx context.Context, req *v1.ListRoleTemplatesReq) (*v1.ListRoleTemplatesReply, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	roles, page, err := s.uc.ListRoleTemplates(ctx, biz.RBACListOption{
		PageOption: bizpagination.PageOption{
			PageNumber:    req.PageNumber,
			ResultPerPage: req.ResultsPerPage,
			Reverse:       req.Reverse,
		},
	})
	if err != nil {
		return nil, err
	}
	locale := resolveRBACLocaleFromContext(ctx)
	billingEnabled := resolveBillingEnabledFromContext(ctx, req.GetBillingEnabled())
	items := make([]*v1.RBACRole, 0, len(roles))
	for _, role := range roles {
		items = append(items, convertRBACRoleTemplateToReply(role, locale, billingEnabled))
	}
	return &v1.ListRoleTemplatesReply{
		Data:       items,
		Pagination: toProtoPagination(page),
	}, nil
}

func (s *RBACService) GetRoleTemplate(ctx context.Context, req *v1.GetRoleTemplateReq) (*v1.GetRoleTemplateReply, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	role, err := s.uc.GetRoleTemplate(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	billingEnabled := resolveBillingEnabledFromContext(ctx, req.GetBillingEnabled())
	return &v1.GetRoleTemplateReply{Role: convertRBACRoleTemplateToReply(role, resolveRBACLocaleFromContext(ctx), billingEnabled)}, nil
}

func (s *RBACService) CreateRoleTemplate(ctx context.Context, req *v1.CreateRoleTemplateReq) (*v1.RBACRole, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	role, err := s.uc.CreateRoleTemplate(ctx, &biz.RBACRoleTemplate{
		Type:           biz.RBACRoleType(req.Type),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertRBACRoleTemplateToReply(role, resolveRBACLocaleFromContext(ctx), true), nil
}

func (s *RBACService) UpdateRoleTemplate(ctx context.Context, req *v1.UpdateRoleTemplateReq) (*v1.RBACRole, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	role, err := s.uc.UpdateRoleTemplate(ctx, &biz.RBACRoleTemplate{
		ID:             req.Id,
		Type:           biz.RBACRoleType(req.Type),
		Name:           req.Name,
		Description:    req.Description,
		PermissionKeys: req.PermissionKeys,
	})
	if err != nil {
		return nil, err
	}
	return convertRBACRoleTemplateToReply(role, resolveRBACLocaleFromContext(ctx), true), nil
}

func (s *RBACService) DeleteRoleTemplate(ctx context.Context, req *v1.DeleteRoleTemplateReq) (*v1.DeleteRoleReply, error) {
	_, err := s.uc.EnsureCurrentDifyUserCanManageGlobalRBAC(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.uc.DeleteRoleTemplate(ctx, req.Id); err != nil {
		return nil, err
	}
	return &v1.DeleteRoleReply{Message: "success"}, nil
}

func (s *RBACService) TestPermission(ctx context.Context, req *v1.TestPermissionReq) (*v1.TestPermissionReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	result, err := s.uc.TestPermission(
		ctx,
		workspaceID,
		req.AccountId,
		biz.RBACPermissionScope(req.Scope),
		req.PermissionKey,
		biz.RBACResourceType(req.ResourceType),
		req.ResourceId,
	)
	if err != nil {
		return nil, err
	}
	return &v1.TestPermissionReply{
		Allowed:           result.Allowed,
		Scope:             string(result.Scope),
		PermissionKey:     result.PermissionKey,
		ResourceType:      string(result.ResourceType),
		ResourceId:        result.ResourceID,
		AccountRoleIds:    result.AccountRoleIds,
		MatchedRoleIds:    result.MatchedRoleIds,
		MatchedPolicyKeys: result.MatchedPolicies,
		Reason:            result.Reason,
	}, nil
}

func (s *RBACService) CheckAccess(ctx context.Context, req *v1.CheckAccessReq) (*v1.CheckAccessReply, error) {
	workspaceID, err := s.resolveWorkspaceID(ctx, req.WorkspaceId)
	if err != nil {
		return nil, err
	}
	result, err := s.uc.CheckAccess(ctx, workspaceID, "", &biz.RBACCheckAccessRequest{
		Scene:        req.Scene,
		ResourceType: biz.RBACResourceType(req.ResourceType),
		ResourceID:   req.ResourceId,
	})
	if err != nil {
		return nil, err
	}
	return &v1.CheckAccessReply{
		Allowed:        result.Allowed,
		Scene:          req.Scene,
		ResourceType:   string(result.ResourceType),
		ResourceId:     result.ResourceID,
		AccountRoleIds: result.AccountRoleIds,
		MatchedRoleIds: result.MatchedRoleIds,
		Reason:         result.Reason,
	}, nil
}

func convertRBACRoleToReply(role *biz.RBACRole, locale biz.Locale) *v1.RBACRole {
	if role == nil {
		return nil
	}
	name, description := localizedRBACRoleDisplay(role, locale)
	return &v1.RBACRole{
		Id:             role.ID,
		Type:           string(role.Type),
		Name:           name,
		Description:    description,
		IsBuiltin:      role.IsBuiltin,
		Category:       string(role.Category),
		PermissionKeys: biz.EffectiveRolePermissionKeys(role),
		RoleTag:        string(role.RoleTag),
	}
}

func convertRBACRoleTemplateToReply(role *biz.RBACRoleTemplate, locale biz.Locale, billingEnabled bool) *v1.RBACRole {
	if role == nil {
		return nil
	}
	name, description := localizedRBACRoleTemplateDisplay(role, locale)

	roleTag, _ := biz.RBACRoleTagByTemplateID(role.ID)
	permissionKeys := filterBillingPermissionKeys(biz.EffectiveRoleTemplatePermissionKeys(role), billingEnabled)

	return &v1.RBACRole{
		Id:             role.ID,
		Type:           string(role.Type),
		Name:           name,
		Description:    description,
		IsBuiltin:      role.IsBuiltin,
		Category:       string(role.Category),
		PermissionKeys: permissionKeys,
		RoleTag:        string(roleTag),
	}
}

func filterBillingPermissionKeys(permissionKeys []string, billingEnabled bool) []string {
	if billingEnabled {
		return permissionKeys
	}
	out := make([]string, 0, len(permissionKeys))
	for _, key := range permissionKeys {
		if biz.IsBillingPermissionKey(key) {
			continue
		}
		out = append(out, key)
	}
	return out
}

func resolveBillingEnabledFromContext(ctx context.Context, value bool) bool {
	if value {
		return true
	}
	req, ok := khttp.RequestFromServerContext(ctx)
	if !ok || req == nil {
		return false
	}
	raw := strings.TrimSpace(req.URL.Query().Get("billing_enabled"))
	if raw == "" {
		return false
	}
	enabled, err := strconv.ParseBool(raw)
	return err == nil && enabled
}

func toProtoPagination(page *bizpagination.Pagination) *commonpb.Pagination {
	if page == nil {
		return nil
	}
	return &commonpb.Pagination{
		TotalCount:  page.TotalCount,
		PerPage:     page.PerPage,
		CurrentPage: page.CurrentPage,
		TotalPages:  page.TotalPages,
	}
}
