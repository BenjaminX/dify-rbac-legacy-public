package service

import (
	"context"
	"encoding/json"
	goerrors "errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	kbinding "github.com/go-kratos/kratos/v2/transport/http/binding"
	"github.com/google/uuid"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	berrors "github.com/langgenius/rbac/pkg/rbac/errors"
	httpUtils "github.com/langgenius/rbac/pkg/util/http"
	"github.com/langgenius/rbac/pkg/util/log"
	"github.com/langgenius/rbac/pkg/util/ptr"
)

// Inner RBAC API request headers.
//
// The inner RBAC surface is meant to be called by Dify's Python backend on
// behalf of a logged-in Dify user. `Enterprise-Api-Secret-Key` authenticates
// the caller (same as the existing /inner/api/rbac/check-access handler),
// `X-Inner-Tenant-Id` selects the workspace to operate on, and the optional
// `X-Inner-Account-Id` records the actor account for audit logs and for the
// "act as user" permission evaluation.
const (
	HeaderInnerTenantID  = "X-Inner-Tenant-Id"
	HeaderInnerAccountID = "X-Inner-Account-Id"
)

// InnerRBACRouter abstracts the tiny subset of kratos http.Server used by
// RegisterRBACInnerRoutes. Keeping the dependency behind an interface lets
// unit tests register handlers into an http.ServeMux.
type InnerRBACRouter interface {
	Handle(pattern string, handler http.Handler)
}

type resourcePermissionKeyLister interface {
	ListAppPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, appIDs []string) (map[string][]string, error)
	ListDatasetPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, datasetIDs []string) (map[string][]string, error)
	ListAgentPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, agentIDs []string) (map[string][]string, error)
}

type knowledgeFSPermissionKeyLister interface {
	ListKnowledgeFSPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, controlSpaceIDs []string) (map[string][]string, error)
}

type workspaceOwnerBootstrapper interface {
	BootstrapAndBindWorkspaceOwner(ctx context.Context, tenantID, accountID string) error
}

type accessPolicyMemberBindingAppender interface {
	CreateAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*biz.AccessPolicyMemberBinding, error)
}

type legacyAgentRoleMigrator interface {
	MigrateLegacyAgentRoles(ctx context.Context, tenantID string, apply bool) (biz.LegacyAgentMigrationReport, error)
}

type configuredResourceWhitelistLister interface {
	ListConfiguredResourceWhitelistIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceIDs []string) ([]string, error)
}

type resourceWhitelistManager interface {
	ListResourceWhitelistAccountIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) ([]string, error)
	ReplaceResourceWhitelistScope(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, scope string) error
	ReplaceResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error
	ReplaceResourceWhitelistMembers(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, accountIDs []string) error
	ListResourceWhitelistResourceIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) ([]string, error)
	GetResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) (*biz.ResourceWhitelistConfig, error)
	GetResourceWhitelistScope(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) (*biz.ResourceWhitelistScope, error)
}

type resourceUserAccessPolicyManager interface {
	ListResourceUserAccessPolicies(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, opt bizpagination.PageOption) ([]*biz.ResourceUserAccessPolicies, *bizpagination.Pagination, error)
	ReplaceResourceUserAccessPolicyIDs(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*biz.AccessPolicy, error)
	ReplaceResourceUserAccessPolicyIDsForAccounts(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, accountIDs, accessPolicyIDs []string) ([]*biz.ResourceUserAccessPolicies, error)
	GetResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) (*biz.ResourceWhitelistConfig, error)
}

type accountRolesLister interface {
	// ListBoundRoleSummariesByAccountTenants returns a map from canonical lowercase
	// tenant_id (UUID) to the account's sorted RBACRole summaries in that tenant.
	ListBoundRoleSummariesByAccountTenants(ctx context.Context, accountID string, tenantIDs []string) (map[string][]*biz.RBACRole, error)
}

type batchMemberRolesLister interface {
	// ListBoundRolesByAccounts returns a map from account_id (member UUID) to that
	// member's sorted full RBACRoles in tenantID.
	ListBoundRolesByAccounts(ctx context.Context, tenantID string, accountIDs []string) (map[string][]*biz.RBACRole, error)
	// ListBoundRoleSummariesByAccounts returns a map from account_id (member UUID)
	// to that member's sorted RBACRole summaries (without permission_keys) in tenantID.
	ListBoundRoleSummariesByAccounts(ctx context.Context, tenantID string, accountIDs []string) (map[string][]*biz.RBACRole, error)
}

// logRBACMutation emits a structured Info line for an access-control state
// change. It uses log.FromContext so it inherits the tenant_id + account_id the
// InnerIdentityMiddleware attached to the request, giving every mutation log
// line the same correlation fields as the request-log entry it pairs with.
func logRBACMutation(ctx context.Context, action string, attrs ...any) {
	log.FromContext(ctx).Info("rbac "+action, attrs...)
}

// RegisterRBACInnerRoutes wires the full inner RBAC surface onto the given
// router. Route paths are fully-qualified net/http patterns (no path
// parameters); resource ids are carried in query string or JSON body so the
// handlers stay compatible with the raw http.Server style used by the rest
// of the /inner/api/* surface.
func RegisterRBACInnerRoutes(
	r InnerRBACRouter,
	rbacUc *biz.RBACUsecase,
	accessPolicyUc *biz.AccessPolicyUsecase,
	apiSecretKey string,
) {
	// Permission catalogs — static payloads, no usecase call needed.
	r.Handle("/inner/api/rbac/role-permissions/catalog", newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeGlobal))
	r.Handle("/inner/api/rbac/role-permissions/catalog/app", newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/role-permissions/catalog/dataset", newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/role-permissions/catalog/agent", newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeAgent))

	// Roles.
	r.Handle("/inner/api/rbac/roles", newInnerRolesHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/roles/item", newInnerRoleItemHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/roles/copy", newInnerRoleCopyHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/roles/members", newInnerRoleMembersHandler(rbacUc, apiSecretKey))

	r.Handle("/inner/api/rbac/migrations/agent-manage-roles", newInnerMigrateLegacyAgentRolesHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/migrations/agent-access-state", newInnerAgentAccessStateHandler(rbacUc, apiSecretKey))

	// Access policies.
	r.Handle("/inner/api/rbac/access-policies", newInnerAccessPoliciesHandler(accessPolicyUc, apiSecretKey))
	r.Handle("/inner/api/rbac/access-policies/item", newInnerAccessPolicyItemHandler(accessPolicyUc, apiSecretKey))
	r.Handle("/inner/api/rbac/access-policies/copy", newInnerAccessPolicyCopyHandler(accessPolicyUc, apiSecretKey))
	r.Handle("/inner/api/rbac/access-policies/creator-member-bindings", newInnerCreatorMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/whitelist/configs", newInnerBatchResourceWhitelistConfigsHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/apps/whitelist/members/batch", newInnerBatchAppendAppWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey))
	r.Handle("/inner/api/rbac/datasets/whitelist/members/batch", newInnerBatchAppendDatasetWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey))
	r.Handle("/inner/api/rbac/agents/whitelist/members/batch", newInnerBatchAppendAgentWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey))

	// Per-app bindings.
	r.Handle("/inner/api/rbac/apps/access-policy", newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/access-policy/role-bindings", newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/access-policy/member-bindings", newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/access-policy/bindings", newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/whitelist", newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/whitelist/resources", newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/apps/user-access-policies", newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp))

	// Per-dataset bindings.
	r.Handle("/inner/api/rbac/datasets/access-policy", newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/access-policy/role-bindings", newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/access-policy/member-bindings", newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/access-policy/bindings", newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/whitelist", newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/whitelist/resources", newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/datasets/user-access-policies", newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))

	// Per-agent bindings.
	r.Handle("/inner/api/rbac/agents/access-policy", newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/access-policy/role-bindings", newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/access-policy/member-bindings", newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/access-policy/bindings", newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/whitelist", newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/whitelist/resources", newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/agents/user-access-policies", newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))

	// Workspace-level (app) bindings.
	r.Handle("/inner/api/rbac/workspace/apps/access-policy", newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/workspace/apps/access-policy/role-bindings", newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/workspace/apps/access-policy/member-bindings", newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))
	r.Handle("/inner/api/rbac/workspace/apps/access-policy/bindings", newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp))

	// Workspace-level (dataset) bindings.
	r.Handle("/inner/api/rbac/workspace/datasets/access-policy", newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/workspace/datasets/access-policy/role-bindings", newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/workspace/datasets/access-policy/member-bindings", newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))
	r.Handle("/inner/api/rbac/workspace/datasets/access-policy/bindings", newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset))

	// Workspace-level (agent) bindings.
	r.Handle("/inner/api/rbac/workspace/agents/access-policy", newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/workspace/agents/access-policy/role-bindings", newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/workspace/agents/access-policy/member-bindings", newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))
	r.Handle("/inner/api/rbac/workspace/agents/access-policy/bindings", newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent))

	// Member ↔ role bindings.
	r.Handle("/inner/api/rbac/accounts/rbac-roles", newInnerAccountRolesHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/members/rbac-roles", newInnerMemberRolesHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/members/rbac-roles/batch", newInnerBatchMemberRolesHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/members/rbac-bindings", newInnerDeleteMemberRBACBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/workspaces/bootstrap-owner", newInnerBootstrapWorkspaceOwnerHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/access-policy-bindings/lock", newInnerAccessPolicyBindingLockHandler(accessPolicyUc, apiSecretKey, true))
	r.Handle("/inner/api/rbac/access-policy-bindings/unlock", newInnerAccessPolicyBindingLockHandler(accessPolicyUc, apiSecretKey, false))
	r.Handle("/inner/api/rbac/apps/permission-keys/batch", newInnerBatchAppPermissionKeysHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/datasets/permission-keys/batch", newInnerBatchDatasetPermissionKeysHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/knowledge-fs/permission-keys/batch", newInnerBatchKnowledgeFSPermissionKeysHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/agents/permission-keys/batch", newInnerBatchAgentPermissionKeysHandler(rbacUc, apiSecretKey))
	r.Handle("/inner/api/rbac/my-permissions", newInnerMyPermissionsHandler(rbacUc, apiSecretKey))
}

// RegisterRBACInnerRoutesWithLogging wires the same inner RBAC surface onto a
// Kratos router so the server middleware chain, including request logging,
// applies to these routes too.
func RegisterRBACInnerRoutesWithLogging(
	r *khttp.Router,
	rbacUc *biz.RBACUsecase,
	accessPolicyUc *biz.AccessPolicyUsecase,
	apiSecretKey string,
) {
	r.POST("/inner/api/rbac/check-access", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(NewInnerCheckAccessHandler(rbacUc, apiSecretKey)))

	r.GET("/inner/api/rbac/role-permissions/catalog", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeGlobal)))
	r.GET("/inner/api/rbac/role-permissions/catalog/app", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/role-permissions/catalog/dataset", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/role-permissions/catalog/agent", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerCatalogHandler(apiSecretKey, biz.RBACResourceTypeAgent)))

	r.GET("/inner/api/rbac/roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRolesHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRolesHandler(rbacUc, apiSecretKey)))
	r.GET("/inner/api/rbac/roles/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRoleItemHandler(rbacUc, apiSecretKey)))
	r.PUT("/inner/api/rbac/roles/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRoleItemHandler(rbacUc, apiSecretKey)))
	r.DELETE("/inner/api/rbac/roles/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRoleItemHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/roles/copy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRoleCopyHandler(rbacUc, apiSecretKey)))
	r.GET("/inner/api/rbac/roles/members", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerRoleMembersHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/migrations/agent-manage-roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerMigrateLegacyAgentRolesHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/migrations/agent-access-state", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAgentAccessStateHandler(rbacUc, apiSecretKey)))

	r.GET("/inner/api/rbac/access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPoliciesHandler(accessPolicyUc, apiSecretKey)))
	r.POST("/inner/api/rbac/access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPoliciesHandler(accessPolicyUc, apiSecretKey)))
	r.GET("/inner/api/rbac/access-policies/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyItemHandler(accessPolicyUc, apiSecretKey)))
	r.PUT("/inner/api/rbac/access-policies/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyItemHandler(accessPolicyUc, apiSecretKey)))
	r.DELETE("/inner/api/rbac/access-policies/item", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyItemHandler(accessPolicyUc, apiSecretKey)))
	r.POST("/inner/api/rbac/access-policies/copy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyCopyHandler(accessPolicyUc, apiSecretKey)))
	r.PUT("/inner/api/rbac/access-policies/creator-member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerCreatorMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/whitelist/configs", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchResourceWhitelistConfigsHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/apps/whitelist/members/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchAppendAppWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey)))
	r.POST("/inner/api/rbac/datasets/whitelist/members/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchAppendDatasetWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey)))
	r.POST("/inner/api/rbac/agents/whitelist/members/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchAppendAgentWhitelistMembersHandler(rbacUc, accessPolicyUc, apiSecretKey)))

	r.GET("/inner/api/rbac/apps/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/apps/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/apps/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/apps/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/apps/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.DELETE("/inner/api/rbac/apps/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/apps/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/apps/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/apps/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/apps/whitelist/resources", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/apps/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/apps/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))

	r.GET("/inner/api/rbac/datasets/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/datasets/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/datasets/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/datasets/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/datasets/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.DELETE("/inner/api/rbac/datasets/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/datasets/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/datasets/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/datasets/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/datasets/whitelist/resources", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/datasets/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/datasets/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))

	r.GET("/inner/api/rbac/agents/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/agents/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/agents/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/agents/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/agents/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.DELETE("/inner/api/rbac/agents/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/agents/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/agents/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/agents/whitelist", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/agents/whitelist/resources", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceWhitelistResourcesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/agents/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/agents/user-access-policies", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerResourceUserAccessPoliciesHandler(rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))

	r.GET("/inner/api/rbac/workspace/apps/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/workspace/apps/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/workspace/apps/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.GET("/inner/api/rbac/workspace/apps/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/workspace/apps/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))
	r.PUT("/inner/api/rbac/workspace/apps/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeApp)))

	r.GET("/inner/api/rbac/workspace/datasets/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/workspace/datasets/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/workspace/datasets/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.GET("/inner/api/rbac/workspace/datasets/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/workspace/datasets/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))
	r.PUT("/inner/api/rbac/workspace/datasets/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeDataset)))

	r.GET("/inner/api/rbac/workspace/agents/access-policy", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMatrixHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/workspace/agents/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/workspace/agents/access-policy/role-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceRoleBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.GET("/inner/api/rbac/workspace/agents/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/workspace/agents/access-policy/member-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceMemberBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))
	r.PUT("/inner/api/rbac/workspace/agents/access-policy/bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerWorkspaceBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey, biz.RBACResourceTypeAgent)))

	r.POST("/inner/api/rbac/accounts/rbac-roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccountRolesHandler(rbacUc, apiSecretKey)))
	r.GET("/inner/api/rbac/members/rbac-roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerMemberRolesHandler(rbacUc, apiSecretKey)))
	r.PUT("/inner/api/rbac/members/rbac-roles", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerMemberRolesHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/members/rbac-roles/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchMemberRolesHandler(rbacUc, apiSecretKey)))
	r.DELETE("/inner/api/rbac/members/rbac-bindings", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerDeleteMemberRBACBindingsHandler(accessPolicyUc, rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/workspaces/bootstrap-owner", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBootstrapWorkspaceOwnerHandler(rbacUc, apiSecretKey)))
	r.PUT("/inner/api/rbac/access-policy-bindings/lock", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyBindingLockHandler(accessPolicyUc, apiSecretKey, true)))
	r.PUT("/inner/api/rbac/access-policy-bindings/unlock", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerAccessPolicyBindingLockHandler(accessPolicyUc, apiSecretKey, false)))
	r.POST("/inner/api/rbac/apps/permission-keys/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchAppPermissionKeysHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/datasets/permission-keys/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchDatasetPermissionKeysHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/knowledge-fs/permission-keys/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchKnowledgeFSPermissionKeysHandler(rbacUc, apiSecretKey)))
	r.POST("/inner/api/rbac/agents/permission-keys/batch", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerBatchAgentPermissionKeysHandler(rbacUc, apiSecretKey)))
	r.GET("/inner/api/rbac/my-permissions", httpUtils.BuildStdHTTPMiddlewareCompatibleWrapper(newInnerMyPermissionsHandler(rbacUc, apiSecretKey)))
}

// -------------------------------------------------------------------------
// Shared request-processing helpers.
// -------------------------------------------------------------------------

type innerAuthContext struct {
	TenantID  string
	AccountID string
}

// innerErrorResponse is the JSON error payload returned by inner RBAC HTTP handlers.
type innerErrorResponse struct {
	Error string `json:"error"`
}

type innerValidationError struct {
	msg string
}

func (e *innerValidationError) Error() string { return e.msg }

func writeInnerErrorJSON(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, innerErrorResponse{Error: message})
}

// innerUUID is a JSON-deserializable strict standard 36-character non-nil UUID
// that rejects empty, blank, null, non-canonical (e.g. braced/URN/hyphenless),
// all-zero (uuid.Nil), or malformed values during JSON parsing and formats in
// canonical lowercase hyphenated form.
type innerUUID uuid.UUID

func (u *innerUUID) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return &innerValidationError{msg: "invalid UUID: must be a UUID string"}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return &innerValidationError{msg: "invalid UUID: must not be empty"}
	}
	if len(trimmed) != 36 {
		return &innerValidationError{msg: "invalid UUID: must be a standard 36-character UUID"}
	}
	if err := uuid.Validate(trimmed); err != nil {
		return &innerValidationError{msg: "invalid UUID: must be a valid UUID"}
	}
	parsed, err := uuid.Parse(trimmed)
	if err != nil {
		return &innerValidationError{msg: "invalid UUID: must be a valid UUID"}
	}
	if parsed == uuid.Nil {
		return &innerValidationError{msg: "invalid UUID: must not be nil UUID"}
	}
	*u = innerUUID(parsed)
	return nil
}

func (u innerUUID) MarshalJSON() ([]byte, error) {
	return json.Marshal(uuid.UUID(u).String())
}

func (u innerUUID) String() string {
	return uuid.UUID(u).String()
}

func (u innerUUID) IsZero() bool {
	return uuid.UUID(u) == uuid.Nil
}

// innerAuthenticateSecretOnly validates only the Enterprise-Api-Secret-Key
// header (matching NewInnerCheckAccessHandler) without requiring
// X-Inner-Tenant-Id. Use this for cross-tenant inner endpoints such as
// POST /inner/api/rbac/accounts/rbac-roles. The optional X-Inner-Account-Id
// header still identifies the caller/actor for request logging via
// InnerIdentityMiddleware, while the request body carries the target member's
// account_id being queried.
func innerAuthenticateSecretOnly(w http.ResponseWriter, r *http.Request, apiSecretKey string) bool {
	if strings.TrimSpace(apiSecretKey) == "" {
		writeInnerErrorJSON(w, http.StatusInternalServerError, "inner api secret key not configured")
		return false
	}
	if r.Header.Get(HeaderInnerAPIKey) != apiSecretKey {
		writeInnerErrorJSON(w, http.StatusUnauthorized, "invalid inner api key")
		return false
	}
	return true
}

// innerAuthenticate validates the Enterprise-Api-Secret-Key header, requires
// a non-empty tenant id and returns the parsed auth context. On failure it
// writes a JSON error and returns false; callers should return immediately.
func innerAuthenticate(w http.ResponseWriter, r *http.Request, apiSecretKey string) (innerAuthContext, bool) {
	if !innerAuthenticateSecretOnly(w, r, apiSecretKey) {
		return innerAuthContext{}, false
	}
	tenantID := strings.TrimSpace(r.Header.Get(HeaderInnerTenantID))
	if tenantID == "" {
		writeInnerErrorJSON(w, http.StatusBadRequest, "missing "+HeaderInnerTenantID+" header")
		return innerAuthContext{}, false
	}
	return innerAuthContext{
		TenantID:  tenantID,
		AccountID: strings.TrimSpace(r.Header.Get(HeaderInnerAccountID)),
	}, true
}

// methodNotAllowed writes a 405 with the permitted methods in the Allow
// header, following RFC 7231.
func methodNotAllowed(w http.ResponseWriter, allowed ...string) {
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
	}
	writeInnerErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
}

// decodeJSONBody parses the request body into out. Empty body is an error.
func decodeJSONBody(r *http.Request, out any) error {
	if r.Body == nil {
		return goerrors.New("empty request body")
	}
	return json.NewDecoder(r.Body).Decode(out)
}

func writeDecodeJSONBodyError(w http.ResponseWriter, err error) {
	var validationErr *innerValidationError
	if goerrors.As(err, &validationErr) {
		writeInnerErrorJSON(w, http.StatusBadRequest, validationErr.msg)
		return
	}
	writeInnerErrorJSON(w, http.StatusBadRequest, "invalid request body")
}

// bindInnerBatchMemberRolesQuery strictly validates raw query syntax, rejects
// duplicate or non-standard boolean values for include_permissions (accepting
// only "", "true", "false", "1", "0" case-insensitively), and binds into
// innerBatchMemberRolesQuery via Kratos's HTTP query binder.
func bindInnerBatchMemberRolesQuery(r *http.Request, out *innerBatchMemberRolesQuery) error {
	if r == nil || r.URL == nil {
		return nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return &innerValidationError{msg: "invalid query parameters"}
	}
	if rawValues, exists := values["include_permissions"]; exists {
		if len(rawValues) > 1 {
			return &innerValidationError{msg: "invalid include_permissions query parameter: duplicate parameter"}
		}
		normalized := strings.ToLower(strings.TrimSpace(rawValues[0]))
		switch normalized {
		case "", "true", "false", "1", "0":
			values.Set("include_permissions", normalized)
		default:
			return &innerValidationError{msg: "invalid include_permissions query parameter"}
		}
	}
	if err := kbinding.BindQuery(values, out); err != nil {
		return &innerValidationError{msg: "invalid query parameters"}
	}
	return nil
}

// writeInnerError maps biz / kratos errors back to HTTP status codes.
// Callers should return right after invoking this helper.
func writeInnerError(ctx context.Context, w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	status := http.StatusInternalServerError
	switch {
	case goerrors.Is(err, berrors.ErrorInvalidArgument),
		goerrors.Is(err, berrors.ErrorInvalidID),
		goerrors.Is(err, berrors.ErrorInvalidRequestParameter),
		goerrors.Is(err, berrors.ErrorMissingRequiredParameter):
		status = http.StatusBadRequest
	case goerrors.Is(err, berrors.ErrorRBACRoleNotFound),
		goerrors.Is(err, berrors.ErrorRBACRoleTemplateNotFound),
		goerrors.Is(err, berrors.ErrorRBACAccessPolicyNotFound),
		goerrors.Is(err, berrors.ErrorWorkspaceNotFound):
		status = http.StatusNotFound
	case goerrors.Is(err, berrors.ErrorRBACRoleInUse),
		goerrors.Is(err, berrors.ErrorRBACRoleTemplateInUse),
		goerrors.Is(err, berrors.ErrorRBACAccessPolicyInUse),
		goerrors.Is(err, berrors.ErrorRBACAccessPolicyTemplateInUse):
		status = http.StatusConflict
	default:
		// Fall back to kratos' own HTTP status for any other Error.
		if ke := kerrors.FromError(err); ke != nil && ke.Code >= 400 && ke.Code < 600 {
			status = int(ke.Code)
		}
	}
	log.FromContext(ctx).Error("inner request failed", "status", status, "error", err)
	if status >= http.StatusInternalServerError {
		writeInnerErrorJSON(w, status, "internal server error")
		return
	}
	writeInnerErrorJSON(w, status, err.Error())
}

// parseListOption reads the standard pagination knobs from the query string.
// Missing / invalid values default to 0 and get normalised by the usecase.
func parseListOption(r *http.Request) bizpagination.PageOption {
	q := r.URL.Query()
	pageNumber, _ := strconv.ParseInt(strings.TrimSpace(q.Get("page_number")), 10, 32)
	resultsPerPage, _ := strconv.ParseInt(strings.TrimSpace(q.Get("results_per_page")), 10, 32)
	reverse := strings.EqualFold(strings.TrimSpace(q.Get("reverse")), "true")
	return bizpagination.PageOption{
		PageNumber:    int32(pageNumber),
		ResultPerPage: int32(resultsPerPage),
		Reverse:       reverse,
	}
}

func resolveInnerListRolesIncludeOwner(r *http.Request) (*bool, error) {
	if r == nil {
		return ptr.BoolPtr(true), nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get("include_owner"))
	if raw == "" {
		return ptr.BoolPtr(true), nil
	}
	switch strings.ToLower(raw) {
	case "1", "true":
		return ptr.BoolPtr(true), nil
	case "0", "false":
		return ptr.BoolPtr(false), nil
	default:
		return nil, goerrors.New("invalid include_owner query parameter")
	}
}

func resolveDatasetOperatorEnabled(r *http.Request) (*bool, error) {
	if r == nil {
		return ptr.BoolPtr(true), nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get("dataset_operator_enabled"))
	if raw == "" {
		return ptr.BoolPtr(true), nil
	}
	switch strings.ToLower(raw) {
	case "1", "true":
		return ptr.BoolPtr(true), nil
	case "0", "false":
		return ptr.BoolPtr(false), nil
	default:
		return nil, goerrors.New("invalid include_owner query parameter")
	}
}

func resolveInnerBillingEnabled(r *http.Request) (*bool, error) {
	if r == nil {
		return ptr.BoolPtr(false), nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get("billing_enabled"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("billingEnabled"))
	}
	if raw == "" {
		return ptr.BoolPtr(false), nil
	}
	switch strings.ToLower(raw) {
	case "1", "true":
		return ptr.BoolPtr(true), nil
	case "0", "false":
		return ptr.BoolPtr(false), nil
	default:
		return nil, goerrors.New("invalid billing_enabled query parameter")
	}
}

// -------------------------------------------------------------------------
// Shared DTOs. All JSON tags are snake_case.
// -------------------------------------------------------------------------

type innerPagination struct {
	TotalCount  int32 `json:"total_count"`
	PerPage     int32 `json:"per_page"`
	CurrentPage int32 `json:"current_page"`
	TotalPages  int32 `json:"total_pages"`
}

func toInnerPagination(p *bizpagination.Pagination) *innerPagination {
	if p == nil {
		return nil
	}
	return &innerPagination{
		TotalCount:  p.TotalCount,
		PerPage:     p.PerPage,
		CurrentPage: p.CurrentPage,
		TotalPages:  p.TotalPages,
	}
}

type innerPermissionCatalogItem struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type innerPermissionCatalogGroup struct {
	GroupKey    string                       `json:"group_key"`
	GroupName   string                       `json:"group_name"`
	Description string                       `json:"description"`
	Permissions []innerPermissionCatalogItem `json:"permissions"`
}

type innerPermissionCatalogResponse struct {
	Groups []innerPermissionCatalogGroup `json:"groups"`
}

type innerRBACRole struct {
	ID             string   `json:"id"`
	TenantID       string   `json:"tenant_id,omitempty"`
	Type           string   `json:"type"`
	Category       string   `json:"category"`
	RoleTemplateID string   `json:"role_template_id,omitempty"`
	RoleTag        string   `json:"role_tag"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	IsBuiltin      bool     `json:"is_builtin"`
	PermissionKeys []string `json:"permission_keys"`
}

// innerRBACRoleSummary is the lightweight role projection returned by endpoints
// that omit permission_keys (cross-tenant account roles and batch member roles
// when include_permissions=false). Keeping it distinct from innerRBACRole
// preserves the existing `"permission_keys": []` contract on full-role endpoints.
type innerRBACRoleSummary struct {
	ID             string `json:"id"`
	TenantID       string `json:"tenant_id,omitempty"`
	Type           string `json:"type"`
	Category       string `json:"category"`
	RoleTemplateID string `json:"role_template_id,omitempty"`
	RoleTag        string `json:"role_tag"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	IsBuiltin      bool   `json:"is_builtin"`
}

type innerRBACRoleAccount struct {
	AccountID   string `json:"account_id"`
	AccountName string `json:"account_name"`
}

func toInnerRBACRole(role *biz.RBACRole, locale biz.Locale) *innerRBACRole {
	return toInnerRBACRoleWithBilling(role, locale, true)
}

func toInnerRBACRoleWithBilling(role *biz.RBACRole, locale biz.Locale, billingEnabled bool) *innerRBACRole {
	if role == nil {
		return nil
	}
	name, description := localizedRBACRoleDisplay(role, locale)
	return &innerRBACRole{
		ID:             role.ID,
		TenantID:       role.TenantID,
		Type:           string(role.Type),
		Category:       string(role.Category),
		RoleTemplateID: role.RoleTemplateID,
		RoleTag:        string(role.RoleTag),
		Name:           name,
		Description:    description,
		IsBuiltin:      role.IsBuiltin,
		PermissionKeys: nonNilStrings(filterBillingPermissionKeys(biz.EffectiveRolePermissionKeys(role), billingEnabled)),
	}
}

func toInnerRBACRoleSummary(role *biz.RBACRole, locale biz.Locale) *innerRBACRoleSummary {
	if role == nil {
		return nil
	}
	name, description := localizedRBACRoleDisplay(role, locale)
	return &innerRBACRoleSummary{
		ID:             role.ID,
		TenantID:       role.TenantID,
		Type:           string(role.Type),
		Category:       string(role.Category),
		RoleTemplateID: role.RoleTemplateID,
		RoleTag:        string(role.RoleTag),
		Name:           name,
		Description:    description,
		IsBuiltin:      role.IsBuiltin,
	}
}

type innerAccessPolicy struct {
	ID             string   `json:"id"`
	TenantID       string   `json:"tenant_id"`
	ResourceType   string   `json:"resource_type"`
	PolicyKey      string   `json:"policy_key"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	PermissionKeys []string `json:"permission_keys"`
	IsBuiltin      bool     `json:"is_builtin"`
	Category       string   `json:"category"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
}

func toInnerAccessPolicy(ctx context.Context, p *biz.AccessPolicy) *innerAccessPolicy {
	return toInnerAccessPolicyWithLocale(p, resolveRBACLocaleFromContext(ctx))
}

func toInnerAccessPolicyWithLocale(p *biz.AccessPolicy, locale biz.Locale) *innerAccessPolicy {
	if p == nil {
		return nil
	}
	name, description := localizedRBACAccessPolicyDisplay(p, locale)
	return &innerAccessPolicy{
		ID:             p.ID,
		TenantID:       p.TenantID,
		ResourceType:   string(p.ResourceType),
		PolicyKey:      p.PolicyKey,
		Name:           name,
		Description:    description,
		PermissionKeys: append([]string(nil), p.PermissionKeys...),
		IsBuiltin:      p.IsBuiltin,
		Category:       string(p.Category),
		CreatedAt:      p.CreatedAt.Unix(),
		UpdatedAt:      p.UpdatedAt.Unix(),
	}
}

type innerAccessPolicyRoleBinding struct {
	ID             string `json:"id"`
	TenantID       string `json:"tenant_id"`
	AccessPolicyID string `json:"access_policy_id"`
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id,omitempty"`
	RoleID         string `json:"role_id"`
	RoleName       string `json:"role_name"`
	IsLocked       bool   `json:"is_locked"`
	CreatedAt      int64  `json:"created_at"`
}

func toInnerRoleBinding(b *biz.AccessPolicyRoleBinding, roleName string) *innerAccessPolicyRoleBinding {
	if b == nil {
		return nil
	}
	return &innerAccessPolicyRoleBinding{
		ID:             b.ID,
		TenantID:       b.TenantID,
		AccessPolicyID: b.AccessPolicyID,
		ResourceType:   string(b.ResourceType),
		ResourceID:     b.ResourceID,
		RoleID:         b.RoleID,
		RoleName:       roleName,
		IsLocked:       b.IsLocked,
		CreatedAt:      b.CreatedAt.Unix(),
	}
}

type innerAccessPolicyMemberBinding struct {
	ID             string `json:"id"`
	TenantID       string `json:"tenant_id"`
	AccessPolicyID string `json:"access_policy_id"`
	ResourceType   string `json:"resource_type"`
	ResourceID     string `json:"resource_id,omitempty"`
	AccountID      string `json:"account_id"`
	AccountName    string `json:"account_name"`
	IsLocked       bool   `json:"is_locked"`
	CreatedAt      int64  `json:"created_at"`
}

func toInnerMemberBinding(b *biz.AccessPolicyMemberBinding, accountName string) *innerAccessPolicyMemberBinding {
	if b == nil {
		return nil
	}
	return &innerAccessPolicyMemberBinding{
		ID:             b.ID,
		TenantID:       b.TenantID,
		AccessPolicyID: b.AccessPolicyID,
		ResourceType:   string(b.ResourceType),
		ResourceID:     b.ResourceID,
		AccountID:      b.AccountID,
		AccountName:    accountName,
		CreatedAt:      b.CreatedAt.Unix(),
	}
}

type innerAccessMatrixItem struct {
	Policy   *innerAccessPolicy             `json:"policy"`
	Roles    []*innerAccessPolicyRoleRef    `json:"roles"`
	Accounts []*innerAccessPolicyAccountRef `json:"accounts"`
}

type innerAccessPolicyRoleRef struct {
	RoleID    string `json:"role_id"`
	RoleName  string `json:"role_name"`
	BindingID string `json:"binding_id"`
	IsLocked  bool   `json:"is_locked"`
	RoleTag   string `json:"role_tag"`
}

type innerAccessPolicyAccountRef struct {
	AccountID   string `json:"account_id"`
	AccountName string `json:"account_name"`
	BindingID   string `json:"binding_id"`
	IsLocked    bool   `json:"is_locked"`
}

func toInnerMatrix(ctx context.Context, rbacUc *biz.RBACUsecase, items []*biz.AccessControlMatrixItem) []*innerAccessMatrixItem {
	roleNames, accountNames := loadInnerAccessPolicyNames(ctx, rbacUc, items)
	out := make([]*innerAccessMatrixItem, 0, len(items))
	for _, it := range items {
		if it == nil {
			continue
		}
		out = append(out, &innerAccessMatrixItem{
			Policy:   toInnerAccessPolicy(ctx, it.Policy),
			Roles:    toInnerAccessPolicyRoleRefsFromMatrix(it, roleNames),
			Accounts: toInnerAccessPolicyAccountRefsFromMatrix(it, accountNames),
		})
	}
	return out
}

func loadInnerAccessPolicyNames(ctx context.Context, rbacUc *biz.RBACUsecase, items []*biz.AccessControlMatrixItem) (map[string]string, map[string]string) {
	roleIDs := collectInnerAccessPolicyRoleIDs(items)
	accountIDs := collectInnerAccessPolicyAccountIDs(items)
	roleNames := map[string]string{}
	accountNames := map[string]string{}
	if len(roleIDs) > 0 {
		roles, err := rbacUc.GetRolesByIDs(ctx, roleIDs)
		if err == nil {
			locale := resolveRBACLocaleFromContext(ctx)
			for _, role := range roles {
				if role == nil || strings.TrimSpace(role.ID) == "" {
					continue
				}
				name, _ := localizedRBACRoleDisplay(role, locale)
				roleNames[role.ID] = name
			}
		}
	}
	if len(accountIDs) > 0 {
		accounts, err := rbacUc.GetAccountsByIDs(ctx, accountIDs)
		if err == nil {
			for _, account := range accounts {
				if account == nil || strings.TrimSpace(account.ID) == "" {
					continue
				}
				accountNames[account.ID] = account.Name
			}
		}
	}
	return roleNames, accountNames
}

func collectInnerAccessPolicyRoleIDs(items []*biz.AccessControlMatrixItem) []string {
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

func collectInnerAccessPolicyAccountIDs(items []*biz.AccessControlMatrixItem) []string {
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

// -------------------------------------------------------------------------
// Catalog handlers.
// -------------------------------------------------------------------------

func newInnerCatalogHandler(apiSecretKey string, scope biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		if _, ok := innerAuthenticate(w, r, apiSecretKey); !ok {
			return
		}
		billingEnabled, _ := strconv.ParseBool(strings.TrimSpace(r.URL.Query().Get("billing_enabled")))
		writeJSON(w, http.StatusOK, buildInnerCatalog(scope, billingEnabled, resolveRBACLocaleFromRequest(r)))
	})
}

// buildInnerCatalog projects the biz permission catalog into the inner API
// shape. It is the inner-API counterpart of toProtoCatalog; both read the
// same biz.CatalogView, so the two surfaces cannot drift.
func buildInnerCatalog(scope biz.RBACResourceType, billingEnabled bool, locale biz.Locale) innerPermissionCatalogResponse {
	groups := biz.CatalogView(scope)
	out := make([]innerPermissionCatalogGroup, 0, len(groups))
	for _, group := range groups {
		if !billingEnabled && group.Key == string(biz.CatalogGroupBilling) {
			continue
		}
		items := make([]innerPermissionCatalogItem, 0, len(group.Permissions))
		for _, permission := range group.Permissions {
			name, description := localizedPermissionDisplay(permission, locale)
			items = append(items, innerPermissionCatalogItem{
				Key:         permission.Key,
				Name:        name,
				Description: description,
			})
		}
		out = append(out, innerPermissionCatalogGroup{
			GroupKey:    group.Key,
			GroupName:   group.Name,
			Description: group.Description,
			Permissions: items,
		})
	}
	return innerPermissionCatalogResponse{Groups: out}
}

// -------------------------------------------------------------------------
// Role CRUD.
// -------------------------------------------------------------------------

type innerListRolesResponse struct {
	Data       []*innerRBACRole `json:"data"`
	Pagination *innerPagination `json:"pagination,omitempty"`
}

type innerListRoleMembersResponse struct {
	RoleID     string                  `json:"role_id"`
	Data       []*innerRBACRoleAccount `json:"data"`
	Pagination *innerPagination        `json:"pagination,omitempty"`
}

type innerMigrateLegacyAgentRolesRequest struct {
	Apply bool `json:"apply"`
}

type innerLegacyAgentRoleMigration struct {
	RoleID        string   `json:"role_id"`
	RoleName      string   `json:"role_name"`
	AddedKeys     []string `json:"added_keys"`
	RemovedKeys   []string `json:"removed_keys"`
	BoundPolicies []string `json:"bound_policies"`
	Skipped       string   `json:"skipped"`
}

type innerMigrateLegacyAgentRolesResponse struct {
	Roles         []innerLegacyAgentRoleMigration `json:"roles"`
	RoleTemplates []innerLegacyAgentRoleMigration `json:"role_templates"`
}

type innerRoleMutation struct {
	Type           string   `json:"type"`
	RoleID         string   `json:"role_id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	PermissionKeys []string `json:"permission_keys"`
}

func newInnerRolesHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			innerListRoles(w, r, uc, auth)
		case http.MethodPost:
			innerCreateRole(w, r, uc, auth)
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
	})
}

func newInnerRoleItemHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id query parameter"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			innerGetRole(w, r, uc, auth, id)
		case http.MethodPut:
			innerUpdateRole(w, r, uc, auth, id)
		case http.MethodDelete:
			innerDeleteRole(w, r, uc, auth, id)
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	})
}

func newInnerRoleCopyHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id query parameter"})
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var body struct {
			CopyMember bool `json:"copy_member"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		role, err := uc.CopyRole(r.Context(), auth.TenantID, id, body.CopyMember)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, toInnerRBACRole(role, resolveRBACLocaleFromRequest(r)))
	})
}

func newInnerRoleMembersHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		roleID := strings.TrimSpace(r.URL.Query().Get("role_id"))
		if roleID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing role_id query parameter"})
			return
		}
		accounts, page, err := uc.ListBoundAccountsByRoleID(r.Context(), auth.TenantID, roleID, biz.RBACListOption{PageOption: parseListOption(r)})
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerListRoleMembersResponse{
			RoleID:     roleID,
			Data:       toInnerRBACRoleAccounts(accounts),
			Pagination: toInnerPagination(page),
		})
	})
}

func newInnerMigrateLegacyAgentRolesHandler(uc legacyAgentRoleMigrator, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		var req innerMigrateLegacyAgentRolesRequest
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		report, err := uc.MigrateLegacyAgentRoles(r.Context(), auth.TenantID, req.Apply)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		if req.Apply {
			logRBACMutation(r.Context(), "migrate_legacy_agent_roles", "tenant_id", auth.TenantID, "roles", len(report.Roles), "role_templates", len(report.RoleTemplates))
		}
		writeJSON(w, http.StatusOK, toInnerMigrateLegacyAgentRolesResponse(report))
	})
}

type innerAgentAccessStateRequest struct {
	AgentIDs []string `json:"agent_ids"`
}

type innerAgentAccessStateResponse struct {
	ConfiguredAgentIDs []string `json:"configured_agent_ids"`
}

func newInnerAgentAccessStateHandler(uc configuredResourceWhitelistLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		var req innerAgentAccessStateRequest
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		configured, err := uc.ListConfiguredResourceWhitelistIDs(r.Context(), auth.TenantID, biz.RBACResourceTypeAgent, req.AgentIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerAgentAccessStateResponse{ConfiguredAgentIDs: nonNilStrings(configured)})
	})
}

func toInnerMigrateLegacyAgentRolesResponse(report biz.LegacyAgentMigrationReport) innerMigrateLegacyAgentRolesResponse {
	return innerMigrateLegacyAgentRolesResponse{
		Roles:         toInnerLegacyAgentRoleMigrations(report.Roles),
		RoleTemplates: toInnerLegacyAgentRoleMigrations(report.RoleTemplates),
	}
}

func toInnerLegacyAgentRoleMigrations(entries []biz.LegacyAgentRoleMigration) []innerLegacyAgentRoleMigration {
	out := make([]innerLegacyAgentRoleMigration, 0, len(entries))
	for _, entry := range entries {
		out = append(out, innerLegacyAgentRoleMigration{
			RoleID:        entry.RoleID,
			RoleName:      entry.RoleName,
			AddedKeys:     nonNilStrings(entry.AddedKeys),
			RemovedKeys:   nonNilStrings(entry.RemovedKeys),
			BoundPolicies: nonNilStrings(entry.BoundPolicies),
			Skipped:       entry.Skipped,
		})
	}
	return out
}

func innerListRoles(w http.ResponseWriter, r *http.Request, uc *biz.RBACUsecase, auth innerAuthContext) {
	ctx := r.Context()
	includeOwner, err := resolveInnerListRolesIncludeOwner(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	datasetOperatorEnabled, err := resolveDatasetOperatorEnabled(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	billingEnabled, err := resolveInnerBillingEnabled(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	roles, page, err := uc.ListRoles(ctx, auth.TenantID, biz.RBACListOption{
		PageOption:   parseListOption(r),
		IncludeOwner: includeOwner,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	locale := resolveRBACLocaleFromRequest(r)
	items := make([]*innerRBACRole, 0, len(roles))
	for _, role := range roles {
		if !*datasetOperatorEnabled && role.Code == biz.RBACRoleCodeWorkspaceDatasetOperator {
			continue
		}
		items = append(items, toInnerRBACRoleWithBilling(role, locale, *billingEnabled))
	}
	writeJSON(w, http.StatusOK, innerListRolesResponse{Data: items, Pagination: toInnerPagination(page)})
}

func innerGetRole(w http.ResponseWriter, r *http.Request, uc *biz.RBACUsecase, auth innerAuthContext, id string) {
	role, err := uc.GetRole(r.Context(), auth.TenantID, id)
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	if role == nil {
		writeInnerError(r.Context(), w, berrors.ErrorRBACRoleNotFound)
		return
	}
	billingEnabled, err := resolveInnerBillingEnabled(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, toInnerRBACRoleWithBilling(role, resolveRBACLocaleFromRequest(r), *billingEnabled))
}

func innerCreateRole(w http.ResponseWriter, r *http.Request, uc *biz.RBACUsecase, auth innerAuthContext) {
	var payload innerRoleMutation
	if err := decodeJSONBody(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	role, err := uc.CreateRole(r.Context(), &biz.RBACRole{
		TenantID:       auth.TenantID,
		Type:           biz.RBACRoleType(strings.TrimSpace(payload.Type)),
		RoleTemplateID: strings.TrimSpace(payload.RoleID),
		Name:           payload.Name,
		Description:    payload.Description,
		PermissionKeys: payload.PermissionKeys,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	writeJSON(w, http.StatusOK, toInnerRBACRole(role, resolveRBACLocaleFromRequest(r)))
}

func innerUpdateRole(w http.ResponseWriter, r *http.Request, uc *biz.RBACUsecase, auth innerAuthContext, id string) {
	var payload innerRoleMutation
	if err := decodeJSONBody(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	role, err := uc.UpdateRole(r.Context(), &biz.RBACRole{
		ID:             id,
		TenantID:       auth.TenantID,
		Type:           biz.RBACRoleType(strings.TrimSpace(payload.Type)),
		RoleTemplateID: strings.TrimSpace(payload.RoleID),
		Name:           payload.Name,
		Description:    payload.Description,
		PermissionKeys: payload.PermissionKeys,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	writeJSON(w, http.StatusOK, toInnerRBACRole(role, resolveRBACLocaleFromRequest(r)))
}

func innerDeleteRole(w http.ResponseWriter, r *http.Request, uc *biz.RBACUsecase, auth innerAuthContext, id string) {
	if err := uc.DeleteRole(r.Context(), auth.TenantID, id); err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "success"})
}

// -------------------------------------------------------------------------
// Access policy CRUD + copy.
// -------------------------------------------------------------------------

type innerAccessPolicyMutation struct {
	ResourceType   string   `json:"resource_type"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	PermissionKeys []string `json:"permission_keys"`
}

type innerListAccessPoliciesResponse struct {
	Data       []*innerAccessPolicy `json:"data"`
	Pagination *innerPagination     `json:"pagination,omitempty"`
}

func newInnerAccessPoliciesHandler(uc *biz.AccessPolicyUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			innerListAccessPolicies(w, r, uc, auth)
		case http.MethodPost:
			innerCreateAccessPolicy(w, r, uc, auth)
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
	})
}

func newInnerAccessPolicyItemHandler(uc *biz.AccessPolicyUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id query parameter"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			innerGetAccessPolicy(w, r, uc, auth, id)
		case http.MethodPut:
			innerUpdateAccessPolicy(w, r, uc, auth, id)
		case http.MethodDelete:
			innerDeleteAccessPolicy(w, r, uc, auth, id)
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	})
}

func newInnerAccessPolicyCopyHandler(uc *biz.AccessPolicyUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id query parameter"})
			return
		}
		logAccessPolicyMutation(
			"inner-http",
			"copy-request",
			"tenant_id", auth.TenantID,
			"source_policy_id", id,
		)
		policy, err := uc.CopyAccessPolicy(r.Context(), auth.TenantID, id)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		logAccessPolicyMutation(
			"inner-http",
			"copy-success",
			"tenant_id", policy.TenantID,
			"source_policy_id", id,
			"new_policy_id", policy.ID,
			"new_policy_key", policy.PolicyKey,
			"resource_type", policy.ResourceType,
			"name", policy.Name,
		)
		writeJSON(w, http.StatusOK, toInnerAccessPolicy(r.Context(), policy))
	})
}

func innerListAccessPolicies(w http.ResponseWriter, r *http.Request, uc *biz.AccessPolicyUsecase, auth innerAuthContext) {
	resourceType := biz.RBACResourceType(strings.TrimSpace(r.URL.Query().Get("resource_type")))
	policies, page, err := uc.ListAccessPolicies(r.Context(), auth.TenantID, biz.AccessPolicyListOption{
		PageOption:   parseListOption(r),
		ResourceType: resourceType,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	items := make([]*innerAccessPolicy, 0, len(policies))
	for _, p := range policies {
		items = append(items, toInnerAccessPolicy(r.Context(), p))
	}
	writeJSON(w, http.StatusOK, innerListAccessPoliciesResponse{Data: items, Pagination: toInnerPagination(page)})
}

func innerGetAccessPolicy(w http.ResponseWriter, r *http.Request, uc *biz.AccessPolicyUsecase, auth innerAuthContext, id string) {
	policy, err := uc.GetAccessPolicy(r.Context(), auth.TenantID, id)
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	if policy == nil {
		writeInnerError(r.Context(), w, berrors.ErrorRBACAccessPolicyNotFound)
		return
	}
	writeJSON(w, http.StatusOK, toInnerAccessPolicy(r.Context(), policy))
}

func innerCreateAccessPolicy(w http.ResponseWriter, r *http.Request, uc *biz.AccessPolicyUsecase, auth innerAuthContext) {
	var payload innerAccessPolicyMutation
	if err := decodeJSONBody(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	logAccessPolicyMutation(
		"inner-http",
		"create-request",
		"tenant_id", auth.TenantID,
		"resource_type", strings.TrimSpace(payload.ResourceType),
		"name", payload.Name,
		"permission_keys_count", len(payload.PermissionKeys),
	)
	policy, err := uc.CreateAccessPolicy(r.Context(), &biz.AccessPolicy{
		TenantID:       auth.TenantID,
		ResourceType:   biz.RBACResourceType(strings.TrimSpace(payload.ResourceType)),
		Name:           payload.Name,
		Description:    payload.Description,
		PermissionKeys: payload.PermissionKeys,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	logAccessPolicyMutation(
		"inner-http",
		"create-success",
		"tenant_id", policy.TenantID,
		"policy_id", policy.ID,
		"policy_key", policy.PolicyKey,
		"resource_type", policy.ResourceType,
		"name", policy.Name,
	)
	writeJSON(w, http.StatusOK, toInnerAccessPolicy(r.Context(), policy))
}

func innerUpdateAccessPolicy(w http.ResponseWriter, r *http.Request, uc *biz.AccessPolicyUsecase, auth innerAuthContext, id string) {
	var payload innerAccessPolicyMutation
	if err := decodeJSONBody(r, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	policy, err := uc.UpdateAccessPolicy(r.Context(), &biz.AccessPolicy{
		ID:             id,
		TenantID:       auth.TenantID,
		Name:           payload.Name,
		Description:    payload.Description,
		PermissionKeys: payload.PermissionKeys,
	})
	if err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	writeJSON(w, http.StatusOK, toInnerAccessPolicy(r.Context(), policy))
}

func innerDeleteAccessPolicy(w http.ResponseWriter, r *http.Request, uc *biz.AccessPolicyUsecase, auth innerAuthContext, id string) {
	if err := uc.DeleteAccessPolicy(r.Context(), auth.TenantID, id); err != nil {
		writeInnerError(r.Context(), w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "success"})
}

// -------------------------------------------------------------------------
// Per-resource bindings (apps / datasets).
// -------------------------------------------------------------------------

type innerListRoleBindingsResponse struct {
	Data []*innerAccessPolicyRoleBinding `json:"data"`
}

type innerListMemberBindingsResponse struct {
	Data []*innerAccessPolicyMemberBinding `json:"data"`
}

type innerResourceMatrixResponse struct {
	ResourceType string                   `json:"resource_type"`
	ResourceID   string                   `json:"resource_id,omitempty"`
	Items        []*innerAccessMatrixItem `json:"items"`
}

type innerReplaceRoleBindingsRequest struct {
	RoleIds []string `json:"role_ids"`
}

type innerReplaceMemberBindingsRequest struct {
	Scope      string   `json:"scope"`
	AccountIDs []string `json:"account_ids"`
}

type innerDeleteMemberBindingsRequest struct {
	AccountIDs []string `json:"account_ids"`
}

type innerReplaceResourceWhitelistRequest struct {
	Scope                            string    `json:"scope"`
	AutomaticIncludeWorkspaceMembers *bool     `json:"automatic_include_workspace_members"`
	AccountIDs                       *[]string `json:"account_ids"`
}

type innerBatchResourceWhitelistConfigsRequest struct {
	Resources []innerBatchResourceWhitelistConfigsRequestItem `json:"resources"`
}

type innerBatchResourceWhitelistConfigsRequestItem struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
}

type innerBatchAppendAppWhitelistMembersRequest struct {
	Data []innerBatchAppendAppWhitelistMembersRequestItem `json:"data"`
}

type innerBatchAppendAppWhitelistMembersRequestItem struct {
	AppID      string   `json:"app_id"`
	AccountIDs []string `json:"account_ids"`
	PolicyID   string   `json:"policy_id"`
}

type innerBatchAppendDatasetWhitelistMembersRequest struct {
	Data []innerBatchAppendDatasetWhitelistMembersRequestItem `json:"data"`
}

type innerBatchAppendDatasetWhitelistMembersRequestItem struct {
	DatasetID  string   `json:"dataset_id"`
	AccountIDs []string `json:"account_ids"`
	PolicyID   string   `json:"policy_id"`
}

type innerBatchAppendAgentWhitelistMembersRequest struct {
	Data []innerBatchAppendAgentWhitelistMembersRequestItem `json:"data"`
}

type innerBatchAppendAgentWhitelistMembersRequestItem struct {
	AgentID    string   `json:"agent_id"`
	AccountIDs []string `json:"account_ids"`
	PolicyID   string   `json:"policy_id"`
}

type innerReplaceBindingsRequest struct {
	RoleIds    []string `json:"role_ids"`
	AccountIDs []string `json:"account_ids"`
}

type innerResourceWhitelistResponse struct {
	LockedAccountIDs                 []string `json:"locked_account_ids"`
	Scope                            string   `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool     `json:"automatic_include_workspace_members"`
	AccountIDs                       []string `json:"account_ids"`
}

type innerBatchResourceWhitelistConfigsResponse struct {
	Data []innerBatchResourceWhitelistConfigsResponseItem `json:"data"`
}

type innerBatchResourceWhitelistConfigsResponseItem struct {
	LockedAccountIDs                 []string `json:"locked_account_ids"`
	ResourceType                     string   `json:"resource_type"`
	ResourceID                       string   `json:"resource_id"`
	Scope                            string   `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool     `json:"automatic_include_workspace_members"`
	AccountIDs                       []string `json:"account_ids"`
}

type innerBatchAppendAppWhitelistMembersResponse struct {
	Data []innerBatchAppendAppWhitelistMembersResponseItem `json:"data"`
}

type innerBatchAppendAppWhitelistMembersResponseItem struct {
	AppID                            string                            `json:"app_id"`
	PolicyID                         string                            `json:"policy_id,omitempty"`
	Scope                            string                            `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool                              `json:"automatic_include_workspace_members"`
	AccountIDs                       []string                          `json:"account_ids"`
	MemberBindings                   []*innerAccessPolicyMemberBinding `json:"member_bindings,omitempty"`
}

type innerBatchAppendDatasetWhitelistMembersResponse struct {
	Data []innerBatchAppendDatasetWhitelistMembersResponseItem `json:"data"`
}

type innerBatchAppendDatasetWhitelistMembersResponseItem struct {
	DatasetID                        string                            `json:"dataset_id"`
	PolicyID                         string                            `json:"policy_id,omitempty"`
	Scope                            string                            `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool                              `json:"automatic_include_workspace_members"`
	AccountIDs                       []string                          `json:"account_ids"`
	MemberBindings                   []*innerAccessPolicyMemberBinding `json:"member_bindings,omitempty"`
}

type innerBatchAppendAgentWhitelistMembersResponse struct {
	Data []innerBatchAppendAgentWhitelistMembersResponseItem `json:"data"`
}

type innerBatchAppendAgentWhitelistMembersResponseItem struct {
	AgentID                          string                            `json:"agent_id"`
	PolicyID                         string                            `json:"policy_id,omitempty"`
	Scope                            string                            `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool                              `json:"automatic_include_workspace_members"`
	AccountIDs                       []string                          `json:"account_ids"`
	MemberBindings                   []*innerAccessPolicyMemberBinding `json:"member_bindings,omitempty"`
}

type innerResourceWhitelistResourcesResponse struct {
	Unrestricted bool     `json:"unrestricted"`
	ResourceIDs  []string `json:"resource_ids"`
}

type innerReplaceUserAccessPoliciesRequest struct {
	AccountIDs      []string `json:"account_ids"`
	AccessPolicyIDs []string `json:"access_policy_ids"`
}

type innerResourceUserAccessPoliciesItem struct {
	IsLocked       bool                  `json:"is_locked"`
	Account        *innerRBACRoleAccount `json:"account"`
	Roles          []*innerRBACRole      `json:"roles"`
	AccessPolicies []*innerAccessPolicy  `json:"access_policies"`
}

type innerResourceUserAccessPoliciesResponse struct {
	Scope                            string                                 `json:"scope"`
	AutomaticIncludeWorkspaceMembers bool                                   `json:"automatic_include_workspace_members"`
	Data                             []*innerResourceUserAccessPoliciesItem `json:"data"`
	Pagination                       *innerPagination                       `json:"pagination,omitempty"`
}

type innerReplaceUserAccessPoliciesResponse struct {
	AccessPolicies []*innerAccessPolicy                   `json:"access_policies,omitempty"`
	Data           []*innerReplacedUserAccessPoliciesItem `json:"data,omitempty"`
}

type innerReplacedUserAccessPoliciesItem struct {
	AccountID      string               `json:"account_id"`
	AccessPolicies []*innerAccessPolicy `json:"access_policies"`
}

// resourceIDKey maps the RBACResourceType enum to the query-string key used
// by inner handlers ("app_id" or "dataset_id"). Centralising this keeps the
// URL contract in one place.
func resourceIDKey(resourceType biz.RBACResourceType) string {
	if param := resourceType.IDParam(); param != "" {
		return param
	}
	return "resource_id"
}

func newInnerResourceMatrixHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID := strings.TrimSpace(r.URL.Query().Get(resourceIDKey(resourceType)))
		if resourceID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + resourceIDKey(resourceType) + " query parameter"})
			return
		}
		matrix, err := uc.ListAccessControlMatrix(r.Context(), auth.TenantID, resourceType, resourceID)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerResourceMatrixResponse{
			ResourceType: string(resourceType),
			ResourceID:   resourceID,
			Items:        toInnerMatrix(r.Context(), rbacUc, matrix),
		})
	})
}

func newInnerResourceRoleBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID, policyID, ok := readResourceAndPolicyIDs(w, r, resourceType)
		if !ok {
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			bindings, err := uc.ListAccessPolicyRoleBindings(ctx, auth.TenantID, resourceType, resourceID, policyID)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			writeJSON(w, http.StatusOK, innerListRoleBindingsResponse{Data: convertRoleBindingsWithNames(ctx, rbacUc, bindings)})
		case http.MethodPut:
			var payload innerReplaceRoleBindingsRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			bindings, err := uc.ReplaceAccessPolicyRoleBindings(ctx, auth.TenantID, resourceType, resourceID, policyID, payload.RoleIds)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			logRBACMutation(ctx, "replace access policy role bindings",
				"resource_type", resourceType, "resource_id", resourceID, "policy_id", policyID, "role_ids", payload.RoleIds)
			writeJSON(w, http.StatusOK, innerListRoleBindingsResponse{Data: convertRoleBindingsWithNames(ctx, rbacUc, bindings)})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
		}
	})
}

func newInnerResourceMemberBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID, policyID, ok := readResourceAndPolicyIDs(w, r, resourceType)
		if !ok {
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			bindings, err := uc.ListAccessPolicyMemberBindings(ctx, auth.TenantID, resourceType, resourceID, policyID)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			writeJSON(w, http.StatusOK, innerListMemberBindingsResponse{Data: convertMemberBindingsWithNames(ctx, rbacUc, bindings)})
		case http.MethodPut:
			var payload innerReplaceMemberBindingsRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			bindings, err := uc.ReplaceAccessPolicyMemberBindings(ctx, auth.TenantID, resourceType, resourceID, policyID, payload.AccountIDs)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			logRBACMutation(ctx, "replace access policy member bindings",
				"resource_type", resourceType, "resource_id", resourceID, "policy_id", policyID, "account_ids", payload.AccountIDs)
			writeJSON(w, http.StatusOK, innerListMemberBindingsResponse{Data: convertMemberBindingsWithNames(ctx, rbacUc, bindings)})
		case http.MethodDelete:
			var payload innerDeleteMemberBindingsRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			if err := uc.DeleteAccessPolicyMemberBindings(ctx, auth.TenantID, resourceType, resourceID, policyID, payload.AccountIDs); err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			logRBACMutation(ctx, "delete access policy member bindings",
				"resource_type", resourceType, "resource_id", resourceID, "policy_id", policyID, "account_ids", payload.AccountIDs)
			writeJSON(w, http.StatusOK, map[string]string{"message": "success"})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	})
}

func newInnerCreatorMemberBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceType, resourceID, ok := readResourceTypeAndID(w, r)
		if !ok {
			return
		}
		bindings, err := uc.SyncCreatorAccessPolicyMemberBindings(r.Context(), auth.TenantID, resourceType, resourceID, auth.AccountID)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		logRBACMutation(r.Context(), "sync creator access policy member bindings",
			"resource_type", resourceType, "resource_id", resourceID, "account_id", auth.AccountID)
		writeJSON(w, http.StatusOK, innerListMemberBindingsResponse{Data: convertMemberBindingsWithNames(r.Context(), rbacUc, bindings)})
	})
}

// memberAccessPolicyCleaner is the subset of biz.AccessPolicyUsecase used by
// the member-cleanup endpoint. Kept narrow so the handler can be unit-tested
// with a tiny fake (mirrors the workspaceOwnerBootstrapper pattern).
type memberAccessPolicyCleaner interface {
	DeleteMemberAccessPolicyBindings(ctx context.Context, tenantID, accountID string) error
}

// memberRoleBindingCleaner is the subset of biz.RBACUsecase used by the
// member-cleanup endpoint.
type memberRoleBindingCleaner interface {
	DeleteBindingsByAccount(ctx context.Context, tenantID, accountID string) error
}

// newInnerDeleteMemberRBACBindingsHandler wipes a member's RBAC state in the
// tenant: access-policy member bindings (per-resource + workspace-level),
// resource-whitelist entries, and role membership. Dify calls it after
// removing a member from a workspace. The target member is the query-string
// account_id (NOT the actor header), because the actor is the remover and the
// subject is the removed member.
//
// Cleanup is best-effort: each step logs on error but the handler still
// returns 200, so a stale RBAC cleanup never blocks the Dify-side member
// removal (the member is already gone from Dify).
func newInnerDeleteMemberRBACBindingsHandler(uc memberAccessPolicyCleaner, rbacUc memberRoleBindingCleaner, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			methodNotAllowed(w, http.MethodDelete)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
		if accountID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing account_id query parameter"})
			return
		}
		ctx := r.Context()
		if err := uc.DeleteMemberAccessPolicyBindings(ctx, auth.TenantID, accountID); err != nil {
			log.FromContext(ctx).Warn("member rbac cleanup partial failure",
				"step", "access_policy_member_bindings",
				"tenant_id", auth.TenantID, "account_id", accountID, "error", err)
		}
		if err := rbacUc.DeleteBindingsByAccount(ctx, auth.TenantID, accountID); err != nil {
			log.FromContext(ctx).Warn("member rbac cleanup partial failure",
				"step", "role_bindings",
				"tenant_id", auth.TenantID, "account_id", accountID, "error", err)
		}
		logRBACMutation(ctx, "member rbac cleanup", "account_id", accountID)
		writeJSON(w, http.StatusOK, map[string]string{"result": "success"})
	})
}

func newInnerResourceBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID, policyID, ok := readResourceAndPolicyIDs(w, r, resourceType)
		if !ok {
			return
		}
		var payload innerReplaceBindingsRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		bindings, err := uc.ReplaceAccessPolicyBindings(r.Context(), auth.TenantID, resourceType, resourceID, policyID, payload.RoleIds, payload.AccountIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		logRBACMutation(r.Context(), "replace access policy bindings",
			"resource_type", resourceType, "resource_id", resourceID, "policy_id", policyID,
			"role_ids", payload.RoleIds, "account_ids", payload.AccountIDs)
		writeJSON(w, http.StatusOK, toInnerAccessMatrixItem(r.Context(), rbacUc, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings))
	})
}

func newInnerResourceWhitelistHandler(uc resourceWhitelistManager, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID := strings.TrimSpace(r.URL.Query().Get(resourceIDKey(resourceType)))
		if resourceID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + resourceIDKey(resourceType) + " query parameter"})
			return
		}

		var err error
		switch r.Method {
		case http.MethodGet:
			config, cfgErr := uc.GetResourceWhitelistConfig(r.Context(), auth.TenantID, resourceType, resourceID)
			if cfgErr != nil {
				err = cfgErr
				break
			}
			writeJSON(w, http.StatusOK, innerResourceWhitelistResponse{
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				AccountIDs:                       config.AccountIDs,
				LockedAccountIDs:                 nonNilStrings(config.LockedAccountIDs),
			})
			return
		case http.MethodPut:
			var payload innerReplaceResourceWhitelistRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			scope := strings.TrimSpace(payload.Scope)
			if payload.AutomaticIncludeWorkspaceMembers != nil {
				err = uc.ReplaceResourceWhitelistConfig(
					r.Context(),
					auth.TenantID,
					resourceType,
					resourceID,
					*payload.AutomaticIncludeWorkspaceMembers,
				)
			} else if scope != "" {
				err = uc.ReplaceResourceWhitelistScope(
					r.Context(),
					auth.TenantID,
					resourceType,
					resourceID,
					scope,
				)
			}
			if err == nil && payload.AccountIDs != nil {
				err = uc.ReplaceResourceWhitelistMembers(
					r.Context(),
					auth.TenantID,
					resourceType,
					resourceID,
					*payload.AccountIDs,
				)
			}
			if err == nil {
				logRBACMutation(r.Context(), "replace resource whitelist config",
					"resource_type", resourceType, "resource_id", resourceID,
					"scope", scope, "automatic_include_workspace_members", payload.AutomaticIncludeWorkspaceMembers)
			}
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
			return
		}
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		config, err := uc.GetResourceWhitelistConfig(r.Context(), auth.TenantID, resourceType, resourceID)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerResourceWhitelistResponse{
			AccountIDs:                       config.AccountIDs,
			LockedAccountIDs:                 nonNilStrings(config.LockedAccountIDs),
			Scope:                            config.Scope,
			AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
		})
	})
}

func newInnerBatchResourceWhitelistConfigsHandler(uc resourceWhitelistManager, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var payload innerBatchResourceWhitelistConfigsRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		if len(payload.Resources) == 0 {
			writeJSON(w, http.StatusOK, innerBatchResourceWhitelistConfigsResponse{Data: []innerBatchResourceWhitelistConfigsResponseItem{}})
			return
		}

		response := make([]innerBatchResourceWhitelistConfigsResponseItem, 0, len(payload.Resources))
		for _, item := range payload.Resources {
			resourceType := biz.RBACResourceType(strings.TrimSpace(item.ResourceType))
			if !resourceType.IsACLScoped() {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or invalid resource_type"})
				return
			}
			resourceID := strings.TrimSpace(item.ResourceID)
			if resourceID == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing resource_id"})
				return
			}

			config, err := uc.GetResourceWhitelistConfig(r.Context(), auth.TenantID, resourceType, resourceID)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			response = append(response, innerBatchResourceWhitelistConfigsResponseItem{
				ResourceType:                     string(resourceType),
				ResourceID:                       resourceID,
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				AccountIDs:                       config.AccountIDs,
				LockedAccountIDs:                 nonNilStrings(config.LockedAccountIDs),
			})
		}
		writeJSON(w, http.StatusOK, innerBatchResourceWhitelistConfigsResponse{Data: response})
	})
}

func newInnerBatchAppendAppWhitelistMembersHandler(uc resourceWhitelistManager, accessPolicyUc accessPolicyMemberBindingAppender, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var payload innerBatchAppendAppWhitelistMembersRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		if len(payload.Data) == 0 {
			writeJSON(w, http.StatusOK, innerBatchAppendAppWhitelistMembersResponse{Data: []innerBatchAppendAppWhitelistMembersResponseItem{}})
			return
		}

		ctx := r.Context()
		response := make([]innerBatchAppendAppWhitelistMembersResponseItem, 0, len(payload.Data))
		for _, item := range payload.Data {
			appID := strings.TrimSpace(item.AppID)
			if appID == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing app_id"})
				return
			}
			accountIDs := uniqueStrings(item.AccountIDs)
			if len(accountIDs) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account_ids is required"})
				return
			}

			policyID := strings.TrimSpace(item.PolicyID)
			config, memberBindings, ok := appendResourceWhitelistMembersForInnerRequest(
				ctx,
				w,
				uc,
				accessPolicyUc,
				auth.TenantID,
				biz.RBACResourceTypeApp,
				appID,
				accountIDs,
				policyID,
			)
			if !ok {
				return
			}
			response = append(response, innerBatchAppendAppWhitelistMembersResponseItem{
				AppID:                            appID,
				PolicyID:                         policyID,
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				AccountIDs:                       config.AccountIDs,
				MemberBindings:                   memberBindings,
			})
		}

		logRBACMutation(ctx, "batch append app whitelist members", "items", payload.Data)
		writeJSON(w, http.StatusOK, innerBatchAppendAppWhitelistMembersResponse{Data: response})
	})
}

func newInnerBatchAppendDatasetWhitelistMembersHandler(uc resourceWhitelistManager, accessPolicyUc accessPolicyMemberBindingAppender, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var payload innerBatchAppendDatasetWhitelistMembersRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		if len(payload.Data) == 0 {
			writeJSON(w, http.StatusOK, innerBatchAppendDatasetWhitelistMembersResponse{Data: []innerBatchAppendDatasetWhitelistMembersResponseItem{}})
			return
		}

		ctx := r.Context()
		response := make([]innerBatchAppendDatasetWhitelistMembersResponseItem, 0, len(payload.Data))
		for _, item := range payload.Data {
			datasetID := strings.TrimSpace(item.DatasetID)
			if datasetID == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing dataset_id"})
				return
			}
			accountIDs := uniqueStrings(item.AccountIDs)
			if len(accountIDs) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account_ids is required"})
				return
			}

			policyID := strings.TrimSpace(item.PolicyID)
			config, memberBindings, ok := appendResourceWhitelistMembersForInnerRequest(
				ctx,
				w,
				uc,
				accessPolicyUc,
				auth.TenantID,
				biz.RBACResourceTypeDataset,
				datasetID,
				accountIDs,
				policyID,
			)
			if !ok {
				return
			}
			response = append(response, innerBatchAppendDatasetWhitelistMembersResponseItem{
				DatasetID:                        datasetID,
				PolicyID:                         policyID,
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				AccountIDs:                       config.AccountIDs,
				MemberBindings:                   memberBindings,
			})
		}

		logRBACMutation(ctx, "batch append dataset whitelist members", "items", payload.Data)
		writeJSON(w, http.StatusOK, innerBatchAppendDatasetWhitelistMembersResponse{Data: response})
	})
}

func newInnerBatchAppendAgentWhitelistMembersHandler(uc resourceWhitelistManager, accessPolicyUc accessPolicyMemberBindingAppender, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var payload innerBatchAppendAgentWhitelistMembersRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		if len(payload.Data) == 0 {
			writeJSON(w, http.StatusOK, innerBatchAppendAgentWhitelistMembersResponse{Data: []innerBatchAppendAgentWhitelistMembersResponseItem{}})
			return
		}

		ctx := r.Context()
		response := make([]innerBatchAppendAgentWhitelistMembersResponseItem, 0, len(payload.Data))
		for _, item := range payload.Data {
			agentID := strings.TrimSpace(item.AgentID)
			if agentID == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing agent_id"})
				return
			}
			accountIDs := uniqueStrings(item.AccountIDs)
			if len(accountIDs) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account_ids is required"})
				return
			}

			policyID := strings.TrimSpace(item.PolicyID)
			config, memberBindings, ok := appendResourceWhitelistMembersForInnerRequest(
				ctx,
				w,
				uc,
				accessPolicyUc,
				auth.TenantID,
				biz.RBACResourceTypeAgent,
				agentID,
				accountIDs,
				policyID,
			)
			if !ok {
				return
			}
			response = append(response, innerBatchAppendAgentWhitelistMembersResponseItem{
				AgentID:                          agentID,
				PolicyID:                         policyID,
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				AccountIDs:                       config.AccountIDs,
				MemberBindings:                   memberBindings,
			})
		}

		logRBACMutation(ctx, "batch append agent whitelist members", "items", payload.Data)
		writeJSON(w, http.StatusOK, innerBatchAppendAgentWhitelistMembersResponse{Data: response})
	})
}

func appendResourceWhitelistMembersForInnerRequest(
	ctx context.Context,
	w http.ResponseWriter,
	uc resourceWhitelistManager,
	accessPolicyUc accessPolicyMemberBindingAppender,
	tenantID string,
	resourceType biz.RBACResourceType,
	resourceID string,
	accountIDs []string,
	policyID string,
) (*biz.ResourceWhitelistConfig, []*innerAccessPolicyMemberBinding, bool) {
	currentAccountIDs, err := uc.ListResourceWhitelistAccountIDs(ctx, tenantID, resourceType, resourceID)
	if err != nil {
		writeInnerError(ctx, w, err)
		return nil, nil, false
	}
	mergedAccountIDs := uniqueStrings(append(currentAccountIDs, accountIDs...))
	if err := uc.ReplaceResourceWhitelistMembers(ctx, tenantID, resourceType, resourceID, mergedAccountIDs); err != nil {
		writeInnerError(ctx, w, err)
		return nil, nil, false
	}

	var memberBindings []*innerAccessPolicyMemberBinding
	if policyID != "" {
		if accessPolicyUc == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "access policy repo not configured"})
			return nil, nil, false
		}
		bindings, err := accessPolicyUc.CreateAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, policyID, accountIDs)
		if err != nil {
			writeInnerError(ctx, w, err)
			return nil, nil, false
		}
		memberBindings = convertMemberBindingsWithNames(ctx, nil, bindings)
	}

	config, err := uc.GetResourceWhitelistConfig(ctx, tenantID, resourceType, resourceID)
	if err != nil {
		writeInnerError(ctx, w, err)
		return nil, nil, false
	}
	return config, memberBindings, true
}

func newInnerResourceWhitelistResourcesHandler(uc resourceWhitelistManager, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if auth.AccountID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}
		scope, err := uc.GetResourceWhitelistScope(
			r.Context(),
			auth.TenantID,
			resourceType,
			auth.AccountID,
		)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerResourceWhitelistResourcesResponse{
			Unrestricted: scope.Unrestricted,
			ResourceIDs:  scope.ResourceIDs,
		})
	})
}

func newInnerResourceUserAccessPoliciesHandler(uc resourceUserAccessPolicyManager, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		resourceID := strings.TrimSpace(r.URL.Query().Get(resourceIDKey(resourceType)))
		if resourceID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + resourceIDKey(resourceType) + " query parameter"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			locale := resolveRBACLocaleFromRequest(r)
			config, err := uc.GetResourceWhitelistConfig(r.Context(), auth.TenantID, resourceType, resourceID)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}

			items, page, err := uc.ListResourceUserAccessPolicies(r.Context(), auth.TenantID, resourceType, resourceID, parseListOption(r))
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			response := make([]*innerResourceUserAccessPoliciesItem, 0, len(items))
			for _, item := range items {
				if item == nil {
					continue
				}
				roles := make([]*innerRBACRole, 0, len(item.Roles))
				for _, role := range item.Roles {
					roles = append(roles, toInnerRBACRole(role, locale))
				}
				policies := make([]*innerAccessPolicy, 0, len(item.AccessPolicies))
				for _, policy := range item.AccessPolicies {
					policies = append(policies, toInnerAccessPolicyWithLocale(policy, locale))
				}
				response = append(response, &innerResourceUserAccessPoliciesItem{
					IsLocked: item.IsLocked,
					Account: &innerRBACRoleAccount{
						AccountID:   item.Account.ID,
						AccountName: item.Account.Name,
					},
					Roles:          roles,
					AccessPolicies: policies,
				})
			}
			writeJSON(w, http.StatusOK, innerResourceUserAccessPoliciesResponse{
				Scope:                            config.Scope,
				AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
				Data:                             response,
				Pagination:                       toInnerPagination(page),
			})
		case http.MethodPut:
			var payload innerReplaceUserAccessPoliciesRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			accountIDs := innerAccountIDsForUserAccessPolicyReplace(r.URL.Query().Get("account_id"), payload.AccountIDs)
			if len(accountIDs) == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing account_id query parameter or account_ids request body field"})
				return
			}
			locale := resolveRBACLocaleFromRequest(r)
			if len(accountIDs) > 1 {
				items, err := uc.ReplaceResourceUserAccessPolicyIDsForAccounts(
					r.Context(),
					auth.TenantID,
					resourceType,
					resourceID,
					accountIDs,
					payload.AccessPolicyIDs,
				)
				if err != nil {
					writeInnerError(r.Context(), w, err)
					return
				}
				response := make([]*innerReplacedUserAccessPoliciesItem, 0, len(items))
				for _, item := range items {
					if item == nil || item.Account == nil {
						continue
					}
					policies := make([]*innerAccessPolicy, 0, len(item.AccessPolicies))
					for _, policy := range item.AccessPolicies {
						policies = append(policies, toInnerAccessPolicyWithLocale(policy, locale))
					}
					response = append(response, &innerReplacedUserAccessPoliciesItem{
						AccountID:      item.Account.ID,
						AccessPolicies: policies,
					})
				}
				writeJSON(w, http.StatusOK, innerReplaceUserAccessPoliciesResponse{Data: response})
				return
			}
			policies, err := uc.ReplaceResourceUserAccessPolicyIDs(
				r.Context(),
				auth.TenantID,
				resourceType,
				resourceID,
				accountIDs[0],
				payload.AccessPolicyIDs,
			)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			response := make([]*innerAccessPolicy, 0, len(policies))
			for _, policy := range policies {
				response = append(response, toInnerAccessPolicyWithLocale(policy, locale))
			}
			writeJSON(w, http.StatusOK, innerReplaceUserAccessPoliciesResponse{AccessPolicies: response})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
		}
	})
}

func innerAccountIDsForUserAccessPolicyReplace(queryAccountID string, payloadAccountIDs []string) []string {
	seen := make(map[string]struct{}, len(payloadAccountIDs)+1)
	accountIDs := make([]string, 0, len(payloadAccountIDs)+1)
	appendAccountID := func(accountID string) {
		accountID = strings.TrimSpace(accountID)
		if accountID == "" {
			return
		}
		if _, ok := seen[accountID]; ok {
			return
		}
		seen[accountID] = struct{}{}
		accountIDs = append(accountIDs, accountID)
	}
	appendAccountID(queryAccountID)
	for _, accountID := range payloadAccountIDs {
		appendAccountID(accountID)
	}
	return accountIDs
}

// readResourceAndPolicyIDs extracts the resource id (app_id / dataset_id)
// and access policy id from the query string, writing a 400 and returning
// ok=false when either is empty.
func readResourceAndPolicyIDs(w http.ResponseWriter, r *http.Request, resourceType biz.RBACResourceType) (string, string, bool) {
	resourceID := strings.TrimSpace(r.URL.Query().Get(resourceIDKey(resourceType)))
	if resourceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + resourceIDKey(resourceType) + " query parameter"})
		return "", "", false
	}
	policyID := strings.TrimSpace(r.URL.Query().Get("policy_id"))
	if policyID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing policy_id query parameter"})
		return "", "", false
	}
	return resourceID, policyID, true
}

func readResourceTypeAndID(w http.ResponseWriter, r *http.Request) (biz.RBACResourceType, string, bool) {
	resourceType := biz.RBACResourceType(strings.TrimSpace(r.URL.Query().Get("resource_type")))
	if !resourceType.IsACLScoped() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing or invalid resource_type query parameter"})
		return "", "", false
	}
	resourceID := strings.TrimSpace(r.URL.Query().Get(resourceIDKey(resourceType)))
	if resourceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + resourceIDKey(resourceType) + " query parameter"})
		return "", "", false
	}
	return resourceType, resourceID, true
}

func convertRoleBindingsWithNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyRoleBinding) []*innerAccessPolicyRoleBinding {
	roleNames := map[string]string{}
	if rbacUc != nil {
		if names, err := loadInnerAccessPolicyRoleNames(ctx, rbacUc, bindings); err == nil {
			roleNames = names
		}
	}
	out := make([]*innerAccessPolicyRoleBinding, 0, len(bindings))
	for _, b := range bindings {
		if b == nil {
			continue
		}
		out = append(out, toInnerRoleBinding(b, roleNames[b.RoleID]))
	}
	return out
}

func convertMemberBindingsWithNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyMemberBinding) []*innerAccessPolicyMemberBinding {
	accountNames := map[string]string{}
	if rbacUc != nil {
		if names, err := loadInnerAccessPolicyAccountNames(ctx, rbacUc, bindings); err == nil {
			accountNames = names
		}
	}
	out := make([]*innerAccessPolicyMemberBinding, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, toInnerMemberBinding(b, accountNames[b.AccountID]))
	}
	return out
}

func toRoleIDs(bindings []*biz.AccessPolicyRoleBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		if b == nil {
			continue
		}
		out = append(out, b.RoleID)
	}
	return out
}

func toAccountIDs(bindings []*biz.AccessPolicyMemberBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		if b == nil {
			continue
		}
		out = append(out, b.AccountID)
	}
	return out
}

func toInnerAccessMatrixItem(ctx context.Context, rbacUc *biz.RBACUsecase, policy *biz.AccessPolicy, roleBindings []*biz.AccessPolicyRoleBinding, memberBindings []*biz.AccessPolicyMemberBinding) innerAccessMatrixItem {
	return innerAccessMatrixItem{
		Policy:   toInnerAccessPolicy(ctx, policy),
		Roles:    toInnerAccessPolicyRoleRefsWithNames(ctx, rbacUc, roleBindings),
		Accounts: toInnerAccessPolicyAccountRefsWithNames(ctx, rbacUc, memberBindings),
	}
}

func toInnerAccessPolicyRoleRefs(bindings []*biz.AccessPolicyRoleBinding, names map[string]string) []*innerAccessPolicyRoleRef {
	out := make([]*innerAccessPolicyRoleRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleID := strings.TrimSpace(binding.RoleID)
		if roleID == "" {
			continue
		}
		out = append(out, &innerAccessPolicyRoleRef{
			RoleID:    roleID,
			RoleName:  names[roleID],
			BindingID: binding.ID,
			IsLocked:  binding.IsLocked,
		})
	}
	return out
}

func toInnerAccessPolicyAccountRefs(bindings []*biz.AccessPolicyMemberBinding, names map[string]string) []*innerAccessPolicyAccountRef {
	out := make([]*innerAccessPolicyAccountRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		accountID := strings.TrimSpace(binding.AccountID)
		if accountID == "" {
			continue
		}
		out = append(out, &innerAccessPolicyAccountRef{
			AccountID:   accountID,
			AccountName: names[accountID],
			BindingID:   binding.ID,
			IsLocked:    binding.IsLocked,
		})
	}
	return out
}

func toInnerAccessPolicyRoleRefsWithNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyRoleBinding) []*innerAccessPolicyRoleRef {
	names, _ := loadInnerAccessPolicyRoleNames(ctx, rbacUc, bindings)
	return toInnerAccessPolicyRoleRefs(bindings, names)
}

func toInnerAccessPolicyAccountRefsWithNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyMemberBinding) []*innerAccessPolicyAccountRef {
	names, _ := loadInnerAccessPolicyAccountNames(ctx, rbacUc, bindings)
	return toInnerAccessPolicyAccountRefs(bindings, names)
}

func loadInnerAccessPolicyRoleNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyRoleBinding) (map[string]string, error) {
	roleIDs := uniqueStrings(collectInnerAccessPolicyRoleIDsFromBindings(bindings))
	roles, err := rbacUc.GetRolesByIDs(ctx, roleIDs)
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

func loadInnerAccessPolicyAccountNames(ctx context.Context, rbacUc *biz.RBACUsecase, bindings []*biz.AccessPolicyMemberBinding) (map[string]string, error) {
	accountIDs := uniqueStrings(collectInnerAccessPolicyAccountIDsFromBindings(bindings))
	accounts, err := rbacUc.GetAccountsByIDs(ctx, accountIDs)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(accounts))
	for _, account := range accounts {
		if account == nil || strings.TrimSpace(account.ID) == "" {
			continue
		}
		names[account.ID] = account.Name
	}
	return names, nil
}

func collectInnerAccessPolicyRoleIDsFromBindings(bindings []*biz.AccessPolicyRoleBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleID := strings.TrimSpace(binding.RoleID)
		if roleID == "" {
			continue
		}
		out = append(out, roleID)
	}
	return out
}

func collectInnerAccessPolicyAccountIDsFromBindings(bindings []*biz.AccessPolicyMemberBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		accountID := strings.TrimSpace(binding.AccountID)
		if accountID == "" {
			continue
		}
		out = append(out, accountID)
	}
	return out
}

func toInnerAccessPolicyRoleRefsFromMatrix(it *biz.AccessControlMatrixItem, names map[string]string) []*innerAccessPolicyRoleRef {
	if it == nil {
		return nil
	}
	return toInnerAccessPolicyRoleRefsWithIDs(it.RoleBindings, names)
}

func toInnerAccessPolicyAccountRefsFromMatrix(it *biz.AccessControlMatrixItem, names map[string]string) []*innerAccessPolicyAccountRef {
	if it == nil {
		return nil
	}
	return toInnerAccessPolicyAccountRefsWithIDs(it.MemberBindings, names)
}

func toInnerAccessPolicyRoleRefsWithIDs(bindings []*biz.AccessPolicyRoleBinding, names map[string]string) []*innerAccessPolicyRoleRef {
	out := make([]*innerAccessPolicyRoleRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleID := strings.TrimSpace(binding.RoleID)
		if roleID == "" {
			continue
		}
		out = append(out, &innerAccessPolicyRoleRef{
			RoleID:    roleID,
			RoleName:  names[roleID],
			RoleTag:   string(binding.RoleTag),
			BindingID: binding.ID,
			IsLocked:  binding.IsLocked,
		})
	}
	return out
}

func toInnerAccessPolicyAccountRefsWithIDs(bindings []*biz.AccessPolicyMemberBinding, names map[string]string) []*innerAccessPolicyAccountRef {
	out := make([]*innerAccessPolicyAccountRef, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		accountID := strings.TrimSpace(binding.AccountID)
		if accountID == "" {
			continue
		}
		out = append(out, &innerAccessPolicyAccountRef{
			AccountID:   accountID,
			AccountName: names[accountID],
			BindingID:   binding.ID,
			IsLocked:    binding.IsLocked,
		})
	}
	return out
}

// -------------------------------------------------------------------------
// Workspace-level bindings.
// -------------------------------------------------------------------------

type innerWorkspaceMatrixResponse struct {
	ResourceType string                   `json:"resource_type"`
	Items        []*innerAccessMatrixItem `json:"items"`
	Pagination   *innerPagination         `json:"pagination,omitempty"`
}

func newInnerWorkspaceMatrixHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		matrix, page, err := uc.ListWorkspaceAccessControlMatrix(r.Context(), auth.TenantID, resourceType, biz.AccessPolicyListOption{
			PageOption: parseListOption(r),
		})
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerWorkspaceMatrixResponse{
			ResourceType: string(resourceType),
			Items:        toInnerMatrix(r.Context(), rbacUc, matrix),
			Pagination:   toInnerPagination(page),
		})
	})
}

func newInnerWorkspaceRoleBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		policyID := strings.TrimSpace(r.URL.Query().Get("policy_id"))
		if policyID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing policy_id query parameter"})
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			bindings, err := uc.ListWorkspaceAccessPolicyRoleBindings(ctx, auth.TenantID, resourceType, policyID)
			if err != nil {
				writeInnerError(ctx, w, err)
				return
			}
			writeJSON(w, http.StatusOK, innerListRoleBindingsResponse{Data: convertRoleBindingsWithNames(ctx, rbacUc, bindings)})
		case http.MethodPut:
			var payload innerReplaceRoleBindingsRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			bindings, err := uc.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, auth.TenantID, resourceType, policyID, payload.RoleIds)
			if err != nil {
				writeInnerError(ctx, w, err)
				return
			}
			logRBACMutation(ctx, "replace workspace access policy role bindings",
				"resource_type", resourceType, "policy_id", policyID, "role_ids", payload.RoleIds)
			writeJSON(w, http.StatusOK, innerListRoleBindingsResponse{Data: convertRoleBindingsWithNames(ctx, rbacUc, bindings)})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
		}
	})
}

func newInnerWorkspaceMemberBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		policyID := strings.TrimSpace(r.URL.Query().Get("policy_id"))
		if policyID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing policy_id query parameter"})
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			bindings, err := uc.ListWorkspaceAccessPolicyMemberBindings(ctx, auth.TenantID, resourceType, policyID)
			if err != nil {
				writeInnerError(ctx, w, err)
				return
			}
			writeJSON(w, http.StatusOK, innerListMemberBindingsResponse{Data: convertMemberBindingsWithNames(ctx, rbacUc, bindings)})
		case http.MethodPut:
			var payload innerReplaceMemberBindingsRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			bindings, err := uc.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, auth.TenantID, resourceType, policyID, payload.AccountIDs)
			if err != nil {
				writeInnerError(ctx, w, err)
				return
			}
			logRBACMutation(ctx, "replace workspace access policy member bindings",
				"resource_type", resourceType, "policy_id", policyID, "account_ids", payload.AccountIDs)
			writeJSON(w, http.StatusOK, innerListMemberBindingsResponse{Data: convertMemberBindingsWithNames(ctx, rbacUc, bindings)})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
		}
	})
}

func newInnerWorkspaceBindingsHandler(uc *biz.AccessPolicyUsecase, rbacUc *biz.RBACUsecase, apiSecretKey string, resourceType biz.RBACResourceType) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		policyID := strings.TrimSpace(r.URL.Query().Get("policy_id"))
		if policyID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing policy_id query parameter"})
			return
		}
		var payload innerReplaceBindingsRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		bindings, err := uc.ReplaceWorkspaceAccessPolicyBindings(r.Context(), auth.TenantID, resourceType, policyID, payload.RoleIds, payload.AccountIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		logRBACMutation(r.Context(), "replace workspace access policy bindings",
			"resource_type", resourceType, "policy_id", policyID, "role_ids", payload.RoleIds, "account_ids", payload.AccountIDs)
		writeJSON(w, http.StatusOK, toInnerAccessMatrixItem(r.Context(), rbacUc, bindings.Policy, bindings.RoleBindings, bindings.MemberBindings))
	})
}

// -------------------------------------------------------------------------
// Member ↔ role bindings.
// -------------------------------------------------------------------------

type innerMemberRolesResponse struct {
	AccountID string           `json:"account_id"`
	Roles     []*innerRBACRole `json:"roles"`
}

type innerUpdateMemberRolesRequest struct {
	RoleIds []string `json:"role_ids"`
}

const maxInnerAccountRolesTenantIDs = 1000

type innerAccountRolesRequest struct {
	AccountID innerUUID   `json:"account_id"`
	TenantIDs []innerUUID `json:"tenant_ids"`
}

type innerAccountRolesResponse struct {
	AccountID string `json:"account_id"`
	// RolesByTenant maps canonical lowercase tenant_id (UUID) to the account's
	// sorted, localized RBAC role summaries in that tenant (empty slice when unbound).
	RolesByTenant map[string][]*innerRBACRoleSummary `json:"roles_by_tenant"`
}

type innerBatchMemberRolesQuery struct {
	IncludePermissions bool `json:"include_permissions"`
}

type innerBatchMemberRolesRequest struct {
	MemberIDs []string `json:"member_ids"`
}

// innerBatchMemberRolesResponse maps account_id (member UUID) to that member's
// sorted, localized full RBAC roles (including permission_keys) in the requested tenant.
type innerBatchMemberRolesResponse map[string][]*innerRBACRole

// innerBatchMemberRoleSummariesResponse maps account_id (member UUID) to that member's
// sorted, localized RBAC role summaries (without permission_keys) in the requested tenant.
type innerBatchMemberRoleSummariesResponse map[string][]*innerRBACRoleSummary

type innerBatchAppPermissionKeysRequest struct {
	AppIDs []string `json:"app_ids"`
}

type innerBatchDatasetPermissionKeysRequest struct {
	DatasetIDs []string `json:"dataset_ids"`
}

type innerBatchAgentPermissionKeysRequest struct {
	AgentIDs []string `json:"agent_ids"`
}

type innerBatchPermissionKeysResponse struct {
	Permissions map[string][]string `json:"permissions"`
}

type innerToggleAccessPolicyBindingLockRequest struct {
	BindingID string `json:"binding_id"`
}

type innerAccessPolicyBindingStateResponse struct {
	BindingID string `json:"binding_id"`
	IsLocked  bool   `json:"is_locked"`
}

func newInnerAccessPolicyBindingLockHandler(uc *biz.AccessPolicyUsecase, apiSecretKey string, locked bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		var payload innerToggleAccessPolicyBindingLockRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		bindingID := strings.TrimSpace(payload.BindingID)
		if bindingID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing binding_id"})
			return
		}
		ctx := r.Context()
		binding, err := uc.GetAccessPolicyBindingByID(ctx, bindingID)
		if err != nil {
			writeInnerError(ctx, w, err)
			return
		}
		if binding == nil {
			writeInnerError(ctx, w, berrors.ErrorRBACAccessPolicyBindingNotFound)
			return
		}

		updated, err := uc.SetAccessPolicyBindingLockState(ctx, bindingID, locked)
		if err != nil {
			writeInnerError(ctx, w, err)
			return
		}
		lockAction := "unlock access policy binding"
		if locked {
			lockAction = "lock access policy binding"
		}
		logRBACMutation(ctx, lockAction,
			"binding_id", bindingID, "policy_id", binding.AccessPolicyID,
			"resource_type", binding.ResourceType, "resource_id", binding.ResourceID)
		writeJSON(w, http.StatusOK, innerAccessPolicyBindingStateResponse{
			BindingID: updated.ID,
			IsLocked:  updated.IsLocked,
		})
	})
}

type innerResourcePermissionKeys struct {
	ResourceID     string   `json:"resource_id"`
	PermissionKeys []string `json:"permission_keys"`
}

type innerWorkspacePermissionSnapshot struct {
	PermissionKeys []string `json:"permission_keys"`
}

type innerResourcePermissionSnapshot struct {
	DefaultPermissionKeys []string                       `json:"default_permission_keys,omitempty"`
	Overrides             []*innerResourcePermissionKeys `json:"overrides"`
}

type innerMyPermissionsResponse struct {
	Workspace innerWorkspacePermissionSnapshot `json:"workspace"`
	App       innerResourcePermissionSnapshot  `json:"app"`
	Dataset   innerResourcePermissionSnapshot  `json:"dataset"`
	Agent     innerResourcePermissionSnapshot  `json:"agent"`
}

func newInnerMemberRolesHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		targetAccountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
		if targetAccountID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing account_id query parameter"})
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			writeMemberRolesResponse(ctx, w, uc, auth.TenantID, targetAccountID, resolveRBACLocaleFromRequest(r), uc.ListBoundRoles)
		case http.MethodPut:
			var payload innerUpdateMemberRolesRequest
			if err := decodeJSONBody(r, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
				return
			}
			roles, err := uc.ReplaceBindingsByAccount(ctx, auth.TenantID, targetAccountID, payload.RoleIds)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			writeJSON(w, http.StatusOK, innerMemberRolesResponse{AccountID: targetAccountID, Roles: convertRoles(roles, resolveRBACLocaleFromRequest(r))})
		default:
			methodNotAllowed(w, http.MethodGet, http.MethodPut)
		}
	})
}

// newInnerAccountRolesHandler serves POST /inner/api/rbac/accounts/rbac-roles.
// It queries rbac_bindings via the (account_id, tenant_id) index (selecting only
// tenant_id and role_id), loads role summaries without permission_keys, verifies
// role.TenantID == binding.TenantID, sorts per tenant, and returns localized
// innerRBACRoleSummary items grouped by canonical lowercase tenant_id.
func newInnerAccountRolesHandler(uc accountRolesLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if !innerAuthenticateSecretOnly(w, r, apiSecretKey) {
			return
		}
		var payload innerAccountRolesRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeDecodeJSONBodyError(w, err)
			return
		}
		if payload.AccountID.IsZero() {
			writeInnerErrorJSON(w, http.StatusBadRequest, "missing account_id")
			return
		}
		if len(payload.TenantIDs) == 0 {
			writeInnerErrorJSON(w, http.StatusBadRequest, "tenant_ids is required and must contain 1 to 1000 items")
			return
		}
		if len(payload.TenantIDs) > maxInnerAccountRolesTenantIDs {
			writeInnerErrorJSON(w, http.StatusBadRequest, "tenant_ids exceeds maximum limit of 1000")
			return
		}
		accountID := payload.AccountID.String()
		seenTenants := make(map[string]struct{}, len(payload.TenantIDs))
		tenantIDs := make([]string, 0, len(payload.TenantIDs))
		for _, parsedTenantID := range payload.TenantIDs {
			canonical := parsedTenantID.String()
			if _, ok := seenTenants[canonical]; ok {
				continue
			}
			seenTenants[canonical] = struct{}{}
			tenantIDs = append(tenantIDs, canonical)
		}

		rolesByTenant, err := uc.ListBoundRoleSummariesByAccountTenants(r.Context(), accountID, tenantIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		locale := resolveRBACLocaleFromRequest(r)
		response := innerAccountRolesResponse{
			AccountID:     accountID,
			RolesByTenant: make(map[string][]*innerRBACRoleSummary, len(tenantIDs)),
		}
		for _, tenantID := range tenantIDs {
			response.RolesByTenant[tenantID] = convertRoleSummaries(rolesByTenant[tenantID], locale)
		}
		writeJSON(w, http.StatusOK, response)
	})
}

func newInnerBatchMemberRolesHandler(uc batchMemberRolesLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var query innerBatchMemberRolesQuery
		if err := bindInnerBatchMemberRolesQuery(r, &query); err != nil {
			var validationErr *innerValidationError
			if goerrors.As(err, &validationErr) {
				writeInnerErrorJSON(w, http.StatusBadRequest, validationErr.msg)
				return
			}
			writeInnerErrorJSON(w, http.StatusBadRequest, "invalid query parameters")
			return
		}
		var payload innerBatchMemberRolesRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeDecodeJSONBodyError(w, err)
			return
		}
		memberIDs := uniqueStrings(payload.MemberIDs)
		if len(memberIDs) == 0 {
			if !query.IncludePermissions {
				writeJSON(w, http.StatusOK, innerBatchMemberRoleSummariesResponse{})
				return
			}
			writeJSON(w, http.StatusOK, innerBatchMemberRolesResponse{})
			return
		}
		// Deduplicate member IDs by canonical lowercase UUID for downstream
		// lookup while preserving each original input string as a response key.
		canonicalByMember := make(map[string]string, len(memberIDs))
		seenCanonical := make(map[string]struct{}, len(memberIDs))
		queryMemberIDs := make([]string, 0, len(memberIDs))
		for _, memberID := range memberIDs {
			canonical := memberID
			if parsed, err := uuid.Parse(memberID); err == nil {
				canonical = parsed.String()
			}
			canonicalByMember[memberID] = canonical
			if _, ok := seenCanonical[canonical]; ok {
				continue
			}
			seenCanonical[canonical] = struct{}{}
			queryMemberIDs = append(queryMemberIDs, canonical)
		}
		locale := resolveRBACLocaleFromRequest(r)
		if !query.IncludePermissions {
			result, err := uc.ListBoundRoleSummariesByAccounts(r.Context(), auth.TenantID, queryMemberIDs)
			if err != nil {
				writeInnerError(r.Context(), w, err)
				return
			}
			response := make(innerBatchMemberRoleSummariesResponse, len(memberIDs))
			for _, memberID := range memberIDs {
				roles := result[canonicalByMember[memberID]]
				if roles == nil {
					roles = result[memberID]
				}
				response[memberID] = convertRoleSummaries(roles, locale)
			}
			writeJSON(w, http.StatusOK, response)
			return
		}
		result, err := uc.ListBoundRolesByAccounts(r.Context(), auth.TenantID, queryMemberIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		response := make(innerBatchMemberRolesResponse, len(memberIDs))
		for _, memberID := range memberIDs {
			roles := result[canonicalByMember[memberID]]
			if roles == nil {
				roles = result[memberID]
			}
			response[memberID] = convertRoles(roles, locale)
		}
		writeJSON(w, http.StatusOK, response)
	})
}

func newInnerBootstrapWorkspaceOwnerHandler(uc workspaceOwnerBootstrapper, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing X-Inner-Account-Id header"})
			return
		}
		if err := uc.BootstrapAndBindWorkspaceOwner(r.Context(), auth.TenantID, auth.AccountID); err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "success"})
	})
}

func newInnerBatchAppPermissionKeysHandler(uc resourcePermissionKeyLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}
		var payload innerBatchAppPermissionKeysRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		appIDs := uniqueStrings(payload.AppIDs)
		if len(appIDs) == 0 {
			writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: map[string][]string{}})
			return
		}
		permissions, err := uc.ListAppPermissionKeysByIDs(r.Context(), auth.TenantID, auth.AccountID, appIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: permissions})
	})
}

func newInnerBatchDatasetPermissionKeysHandler(uc resourcePermissionKeyLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}
		var payload innerBatchDatasetPermissionKeysRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		datasetIDs := uniqueStrings(payload.DatasetIDs)
		if len(datasetIDs) == 0 {
			writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: map[string][]string{}})
			return
		}
		permissions, err := uc.ListDatasetPermissionKeysByIDs(r.Context(), auth.TenantID, auth.AccountID, datasetIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: permissions})
	})
}

func newInnerBatchKnowledgeFSPermissionKeysHandler(uc knowledgeFSPermissionKeyLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}
		var payload struct {
			ControlSpaceIDs []string `json:"control_space_ids"`
		}
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		controlSpaceIDs := uniqueStrings(payload.ControlSpaceIDs)
		if len(controlSpaceIDs) == 0 {
			writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: map[string][]string{}})
			return
		}
		permissions, err := uc.ListKnowledgeFSPermissionKeysByIDs(r.Context(), auth.TenantID, auth.AccountID, controlSpaceIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: permissions})
	})
}

func newInnerBatchAgentPermissionKeysHandler(uc resourcePermissionKeyLister, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}
		var payload innerBatchAgentPermissionKeysRequest
		if err := decodeJSONBody(r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}
		agentIDs := uniqueStrings(payload.AgentIDs)
		if len(agentIDs) == 0 {
			writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: map[string][]string{}})
			return
		}
		permissions, err := uc.ListAgentPermissionKeysByIDs(r.Context(), auth.TenantID, auth.AccountID, agentIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, innerBatchPermissionKeysResponse{Permissions: permissions})
	})
}

func newInnerMyPermissionsHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}

		auth, ok := innerAuthenticate(w, r, apiSecretKey)
		if !ok {
			return
		}
		if strings.TrimSpace(auth.AccountID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing " + HeaderInnerAccountID + " header"})
			return
		}

		appIDs := optionalSingleID(r.URL.Query().Get("app_id"))
		datasetIDs := optionalSingleID(r.URL.Query().Get("dataset_id"))
		agentIDs := optionalSingleID(r.URL.Query().Get("agent_id"))
		snapshot, err := uc.GetPermissionSnapshot(r.Context(), auth.TenantID, auth.AccountID, appIDs, datasetIDs, agentIDs)
		if err != nil {
			writeInnerError(r.Context(), w, err)
			return
		}
		writeJSON(w, http.StatusOK, toInnerMyPermissionsResponse(snapshot))
	})
}

func writeMemberRolesResponse(
	ctx context.Context,
	w http.ResponseWriter,
	uc *biz.RBACUsecase,
	tenantID, accountID string,
	locale biz.Locale,
	fetch func(ctx context.Context, tenantID, accountID string) ([]*biz.RBACRole, error),
) {
	roles, err := fetch(ctx, tenantID, accountID)
	if err != nil {
		writeInnerError(ctx, w, err)
		return
	}
	writeJSON(w, http.StatusOK, innerMemberRolesResponse{AccountID: accountID, Roles: convertRoles(roles, locale)})
}

func convertRoles(roles []*biz.RBACRole, locale biz.Locale) []*innerRBACRole {
	out := make([]*innerRBACRole, 0, len(roles))
	for _, role := range roles {
		out = append(out, toInnerRBACRole(role, locale))
	}
	return out
}

func convertRoleSummaries(roles []*biz.RBACRole, locale biz.Locale) []*innerRBACRoleSummary {
	out := make([]*innerRBACRoleSummary, 0, len(roles))
	for _, role := range roles {
		if summary := toInnerRBACRoleSummary(role, locale); summary != nil {
			out = append(out, summary)
		}
	}
	return out
}

func toInnerRBACRoleAccounts(accounts []*biz.RBACRoleAccount) []*innerRBACRoleAccount {
	out := make([]*innerRBACRoleAccount, 0, len(accounts))
	for _, account := range accounts {
		if account == nil {
			continue
		}
		out = append(out, &innerRBACRoleAccount{
			AccountID:   account.AccountID,
			AccountName: account.Name,
		})
	}
	return out
}

func uniqueStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func toInnerMyPermissionsResponse(snapshot *biz.PermissionSnapshot) innerMyPermissionsResponse {
	if snapshot == nil {
		return innerMyPermissionsResponse{
			Workspace: innerWorkspacePermissionSnapshot{PermissionKeys: []string{}},
			App:       innerResourcePermissionSnapshot{Overrides: []*innerResourcePermissionKeys{}},
			Dataset:   innerResourcePermissionSnapshot{Overrides: []*innerResourcePermissionKeys{}},
			Agent:     innerResourcePermissionSnapshot{Overrides: []*innerResourcePermissionKeys{}},
		}
	}
	return innerMyPermissionsResponse{
		Workspace: innerWorkspacePermissionSnapshot{
			PermissionKeys: nonNilStrings(snapshot.WorkspacePermissionKeys),
		},
		App: innerResourcePermissionSnapshot{
			DefaultPermissionKeys: nonNilStrings(snapshot.App.DefaultPermissionKeys),
			Overrides:             toInnerResourcePermissionKeys(snapshot.App.Overrides),
		},
		Dataset: innerResourcePermissionSnapshot{
			DefaultPermissionKeys: nonNilStrings(snapshot.Dataset.DefaultPermissionKeys),
			Overrides:             toInnerResourcePermissionKeys(snapshot.Dataset.Overrides),
		},
		Agent: innerResourcePermissionSnapshot{
			DefaultPermissionKeys: nonNilStrings(snapshot.Agent.DefaultPermissionKeys),
			Overrides:             toInnerResourcePermissionKeys(snapshot.Agent.Overrides),
		},
	}
}

func optionalSingleID(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return []string{value}
}

func toInnerResourcePermissionKeys(items []*biz.ResourcePermissionKeys) []*innerResourcePermissionKeys {
	out := make([]*innerResourcePermissionKeys, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		out = append(out, &innerResourcePermissionKeys{
			ResourceID:     item.ResourceID,
			PermissionKeys: nonNilStrings(item.PermissionKeys),
		})
	}
	return out
}

func nonNilStrings(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	return append([]string(nil), items...)
}
