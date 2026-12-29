package biz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/go-kratos/kratos/v2/middleware/auth/jwt"
	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/pagination"
	rbacerrors "github.com/langgenius/rbac/pkg/rbac/errors"
	"golang.org/x/sync/singleflight"
)

// RBACResourceType enumerates the resource types referenced by audit records,
// permission catalogs and access-policy scoping. The legacy 7-level
// permission_level system has been retired in favour of named Access
// Policies (see biz/access_policy.go) that carry fine-grained permission
// keys directly.
type RBACResourceType string

const (
	RBACResourceTypeApp     RBACResourceType = "app"
	RBACResourceTypeDataset RBACResourceType = "dataset"
	RBACResourceTypeAgent   RBACResourceType = "agent"
	// The workspace itself: the root scope, not the absence of one. A
	// permission declared against it applies workspace-wide and can never be
	// carried by an access policy. The stored value stays "global" for
	// compatibility; read it as "workspace".
	RBACResourceTypeGlobal RBACResourceType = "global"
)

// RBACPermissionScope is the scope of an authorization *question* - asking
// workspace-wide ("may they invite members?") versus about one named resource
// ("may they delete app X?"). It is a property of the question, never of a
// permission, which declares what it applies to via ResourceType. Do not
// reintroduce it onto the permission table.
type RBACPermissionScope string

const (
	RBACPermissionScopeFunction RBACPermissionScope = "function"
	RBACPermissionScopeResource RBACPermissionScope = "resource"
)

const (
	RBACPermissionChannelManage = "channel.manage"
	RBACPermissionContactManage = "contact.manage"
	RBACPermissionContactView   = "contact.view"
)

// Workspace-level function permission keys. Only roles of type workspace
// are allowed to carry any of these.
//
// The grouping below mirrors the permission matrix published to the admin
// console ("默认角色权限表"): each group corresponds to one section of the
// template definition and each trailing comment describes the UI capability
// that the key gates. Keep the groups aligned with the matrix when adding
// or renaming keys so the PRD, UI and backend stay in sync.
const (
	// -------- 工作空间设置 (Workspace settings) --------
	RBACPermissionWorkspaceMemberManage = "workspace.member.manage" // 邀请成员 / 成员管理
	RBACPermissionWorkspaceRoleManage   = "workspace.role.manage"   // 管理角色权限与资源访问权限

	RBACPermissionAPIExtensionManage  = "api_extension.manage" // 工作空间设置-配置 API 扩展
	RBACPermissionIPPolicyView        = "ip_policy.view"
	RBACPermissionIPPolicyManage      = "ip_policy.manage"
	RBACPermissionCustomizationManage = "customization.manage" // 工作空间设置-配置定制

	// -------- 模型 / 工具 / 插件配置 (Model, tool and plugin config) --------
	RBACPermissionPluginInstall     = "plugin.install"            // 模型/工具/插件配置-安装插件
	RBACPermissionPluginPreferences = "plugin.plugin_preferences" // 插件偏好设置
	RBACPermissionPluginModelConfig = "plugin.model_config"       // 配置模型参数（负载均衡、启用禁用、更新/切换）
	RBACPermissionPluginDelete      = "plugin.delete"             // 删除插件（供应商/自定义/工具）
	RBACPermissionPluginDebug       = "plugin.debug"              // 插件远程调试

	RBACPermissionCredentialUse    = "credential.use"    // 查看/切换已配置凭据
	RBACPermissionCredentialCreate = "credential.create" // 添加凭据
	RBACPermissionCredentialManage = "credential.manage" // 编辑/删除自定义凭据

	// -------- 应用使用与创建 (App usage & creation) --------
	RBACPermissionAppLibraryAccess = "app_library.access"        // 使用已发布的应用
	RBACPermissionAppCreate        = "app.create_and_management" // 创建/管理应用
	RBACPermissionAppTagManage     = "app.tag.manage"            // 标签管理（应用）

	RBACPermissionSnippetsCreateAndModify = "snippets.create_and_modify" // Snippets 创建和更新
	RBACPermissionSnippetsManagement      = "snippets.management"        // Snippets 管理

	// -------- 知识库创建与标签 (Dataset creation & tags) --------
	RBACPermissionDatasetCreate          = "dataset.create_and_management" // 创建/管理知识库
	RBACPermissionDatasetTagManage       = "dataset.tag.manage"            // 标签管理（知识库）
	RBACPermissionDatasetExternalConnect = "dataset.external.connect"      // 连接外部知识库

	// -------- Billing --------
	RBACPermissionBillingView               = "billing.view"                // 访问账单页
	RBACPermissionBillingSubscriptionManage = "billing.subscription.manage" // 管理套餐
	RBACPermissionBillingManage             = "billing.manage"              // 管理账单与订阅

	// -------- 自定义工具 / Workflow as tool / MCP --------
	RBACPermissionToolManage = "tool.manage" // 自定义工具 / workflow as tool
	RBACPermissionMCPManage  = "mcp.manage"  // MCP 管理

	// -------- Agents --------
	RBACPermissionAgentCreate    = "agent.create"     // 从空白创建 Agent / 复制已有 Agent 为新 Agent
	RBACPermissionAgentTagManage = "agent.tag.manage" // 管理工作空间中的 Agent 标签池

	// -------- Skills --------
	// Skills are workspace-scoped in V1; per-skill ACLs are intentionally not
	// supported. These keys gate operations across the workspace skill library.
	RBACPermissionSkillView    = "skill.view"
	RBACPermissionSkillEdit    = "skill.edit"
	RBACPermissionSkillPublish = "skill.publish"
	RBACPermissionSkillDelete  = "skill.delete"
)

// App ACL permission keys — carried by access policies of resource_type=app.
// The set mirrors PRD §3.6.1: 11 level-2 permissions on a specific app.
//
// NOTE: the former combined "监测与运维" (app.acl.monitor) has been split into
// three distinct permissions so the monitoring dashboard, external Tracing
// configuration, and the logs & annotations page can be granted independently.
const (
	RBACPermissionAppACLPreview           = "app.acl.preview"             // 预览应用
	RBACPermissionAppACLViewLayout        = "app.acl.view_layout"         // 编排页只读
	RBACPermissionAppACLTestAndRun        = "app.acl.test_and_run"        // 测试与使用应用
	RBACPermissionAppACLEdit              = "app.acl.edit"                // 编辑与编排应用
	RBACPermissionAppACLImportExportDSL   = "app.acl.import_export_dsl"   // 导入 DSL / 导出 DSL
	RBACPermissionAppACLDelete            = "app.acl.delete"              // 删除应用
	RBACPermissionAppACLReleaseAndVersion = "app.acl.release_and_version" // 应用发布与版本管理
	RBACPermissionAppACLMonitor           = "app.acl.monitor"             // 查看监测页面
	RBACPermissionAppACLTracingConfig     = "app.acl.tracing_config"      // 配置外部 Tracing
	RBACPermissionAppACLLogAndAnnotation  = "app.acl.log_and_annotation"  // 查看并操作日志&标注
	RBACPermissionAppACLAccessConfig      = "app.acl.access_config"       // 配置该应用访问权限
	RBACPermissionAppACLDeploy            = "app.acl.deploy"
	RBACPermissionAppACLAccessPointView   = "app.acl.access_point_view"   // 查看该应用访问点
	RBACPermissionAppACLAccessPointManage = "app.acl.access_point_manage" // 管理该应用访问点
)

// Knowledge Base ACL permission keys — carried by access policies of
// resource_type=dataset. Mirrors PRD §3.6.2 (13 level-2 permissions).
const (
	RBACPermissionDatasetACLPreview          = "dataset.acl.preview"           // 预览知识库
	RBACPermissionDatasetACLReadonly         = "dataset.acl.readonly"          // 知识库只读
	RBACPermissionDatasetACLEdit             = "dataset.acl.edit"              // 知识库编辑
	RBACPermissionDatasetACLImportExportDSL  = "dataset.acl.import_export_dsl" // 从 DSL 导入 / 导出流水线
	RBACPermissionDatasetACLPipelineTest     = "dataset.acl.pipeline_test"     // 流水线测试
	RBACPermissionDatasetACLDocumentDownload = "dataset.acl.document_download" // 文档下载
	RBACPermissionDatasetACLRetrievalRecall  = "dataset.acl.retrieval_recall"  // 知识库检索召回
	RBACPermissionDatasetACLUse              = "dataset.acl.use"               // 知识库使用（新增文件）
	RBACPermissionDatasetACLDeleteFile       = "dataset.acl.delete_file"       // 删除知识库文件
	RBACPermissionDatasetACLPipelineRelease  = "dataset.acl.pipeline_release"  // 知识库流水线发布与版本管理
	RBACPermissionDatasetACLDelete           = "dataset.acl.delete"            // 删除知识库
	RBACPermissionDatasetACLAccessConfig     = "dataset.acl.access_config"     // 配置该知识库访问权限
	RBACPermissionDatasetAPIKeyManage        = "dataset.api_key.manage"        // 管理知识库 API Key
)

// Agent ACL permission keys — carried by access policies of resource_type=agent.
const (
	RBACPermissionAgentACLPreview           = "agent.acl.preview"             // 查看 Agent 基本信息
	RBACPermissionAgentACLEdit              = "agent.acl.edit"                // 编辑 Agent 信息与配置
	RBACPermissionAgentACLTestAndRun        = "agent.acl.test_and_run"        // 测试与运行 Agent
	RBACPermissionAgentACLReleaseAndVersion = "agent.acl.release_and_version" // 发布与管理 Agent 版本
	RBACPermissionAgentACLAccessPointView   = "agent.acl.access_point_view"   // 查看访问点
	RBACPermissionAgentACLAccessPointManage = "agent.acl.access_point_manage" // 管理访问点
	RBACPermissionAgentACLLogManage         = "agent.acl.log_manage"          // 查看与管理日志
	RBACPermissionAgentACLMonitor           = "agent.acl.monitor"             // 查看监控
	RBACPermissionAgentACLAccessConfig      = "agent.acl.access_config"       // 查看与管理访问权限
	RBACPermissionAgentACLImportExportDSL   = "agent.acl.import_export_dsl"   // 导入与导出 Agent DSL
	RBACPermissionAgentACLDelete            = "agent.acl.delete"              // 删除 Agent
)

// RBACRoleType identifies the scope a role can be bound to.
//
// After the access-policy refactor the only concrete role type that users
// may manage is `workspace` — app/dataset roles were removed because
// fine-grained access on apps/datasets is now expressed by named access
// policies instead.
type RBACRoleType string

const (
	RBACRoleTypeWorkspace RBACRoleType = "workspace"
)

const workspaceOwnerRBACRoleName = "所有者"

func isValidRBACRoleType(roleType RBACRoleType) bool {
	return roleType == RBACRoleTypeWorkspace
}

type RBACRoleCategory string

const (
	RBACRoleCategoryGlobalSystemDefault RBACRoleCategory = "global_system_default"
	RBACRoleCategoryGlobalCustom        RBACRoleCategory = "global_custom"
)

func isValidRBACRoleCategory(category RBACRoleCategory) bool {
	return category == RBACRoleCategoryGlobalSystemDefault || category == RBACRoleCategoryGlobalCustom
}

// RBACRoleCode is a label, not an identity — the identity is the template id
// declared in builtin_role.go — and never appears in API responses; use
// RBACRoleTag externally. Always derived from the template id rather than read
// from storage, so the set is closed.
type RBACRoleCode string

const (
	RBACRoleCodeWorkspaceOwner           RBACRoleCode = "workspace.owner"
	RBACRoleCodeWorkspaceManager         RBACRoleCode = "workspace.manager"
	RBACRoleCodeWorkspaceEditor          RBACRoleCode = "workspace.editor"
	RBACRoleCodeWorkspaceMember          RBACRoleCode = "workspace.member"
	RBACRoleCodeWorkspaceDatasetOperator RBACRoleCode = "workspace.dataset_operator"
	RBACRoleCodeWorkspaceNoAccess        RBACRoleCode = "workspace.no_access"
)

// RBACRoleTag is the client-facing identifier. It matches the legacy
// TenantAccountRole values clients translate against, so it is not derivable
// from RBACRoleCode — manager is "workspace.manager" internally, "admin"
// externally. Like RBACRoleCode, derived from the template id.
type RBACRoleTag string

const (
	RBACRoleTagWorkspaceOwner           RBACRoleTag = "owner"
	RBACRoleTagWorkspaceManager         RBACRoleTag = "admin"
	RBACRoleTagWorkspaceEditor          RBACRoleTag = "editor"
	RBACRoleTagWorkspaceMember          RBACRoleTag = "normal"
	RBACRoleTagWorkspaceDatasetOperator RBACRoleTag = "dataset_operator"
	RBACRoleTagWorkspaceNoAccess        RBACRoleTag = "no_access"
)

// invalidArgument clones the sentinel ErrorInvalidArgument with a specific
// detail message so the caller can tell exactly which field failed.
func invalidArgument(msg string) error {
	e := kerrors.Clone(rbacerrors.ErrorInvalidArgument)
	e.Message = msg
	return e
}

// validateRBACRolePermissionKeys validates permission_keys for a role of the
// given type. After the refactor only workspace-type roles exist, so this is
// effectively a workspace-key whitelist check; the signature accepts the
// role type for symmetry with access-policy validation below.
func validateRBACRolePermissionKeys(roleType RBACRoleType, permissionKeys []string) error {
	if !isValidRBACRoleType(roleType) {
		return invalidArgument(fmt.Sprintf("invalid role type: %q", roleType))
	}
	for _, key := range permissionKeys {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" {
			return invalidArgument("permission key must not be empty")
		}
		if _, ok := workspacePermissionKeySet[trimmed]; !ok {
			return invalidArgument(fmt.Sprintf("unsupported permission key: %q", trimmed))
		}
	}
	return nil
}

// validateAccessPolicyPermissionKeys validates permission_keys of an
// access policy against the whitelist derived from its resource_type.
func validateAccessPolicyPermissionKeys(resourceType RBACResourceType, permissionKeys []string) error {
	whitelist, ok := resourceACLKeySets[resourceType]
	if !ok {
		return invalidArgument(fmt.Sprintf("unsupported resource type for access policy: %q", resourceType))
	}
	for _, key := range permissionKeys {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" {
			return invalidArgument("access policy permission key must not be empty")
		}
		if _, ok := whitelist[trimmed]; !ok {
			return invalidArgument(fmt.Sprintf("unsupported access policy permission key: %q for resource type %q", trimmed, resourceType))
		}
	}
	return nil
}

// ListWorkspacePermissionKeys returns a sorted, defensively-copied list of
// every workspace permission key currently recognised.
func ListWorkspacePermissionKeys() []string {
	return sortedKeys(workspacePermissionKeySet)
}

// ListAccessPolicyPermissionKeys returns the recognised permission keys
// for a given resource type.
func ListAccessPolicyPermissionKeys(resourceType RBACResourceType) []string {
	whitelist, ok := resourceACLKeySets[resourceType]
	if !ok {
		return nil
	}
	return sortedKeys(whitelist)
}

func ListACLScopedResourceTypes() []RBACResourceType {
	out := make([]RBACResourceType, 0, len(resourceTypes))
	for resourceType := range resourceTypes {
		out = append(out, resourceType)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i] < out[j]
	})
	return out
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

type ResourcePermissionKeys struct {
	ResourceID     string
	PermissionKeys []string
}

type ResourcePermissionScope struct {
	DefaultPermissionKeys []string
	Overrides             []*ResourcePermissionKeys
}

type PermissionSnapshot struct {
	WorkspacePermissionKeys []string
	App                     ResourcePermissionScope
	Dataset                 ResourcePermissionScope
	Agent                   ResourcePermissionScope
}

type RBACRole struct {
	ID             string
	TenantID       string
	RoleTemplateID string
	Code           RBACRoleCode
	RoleTag        RBACRoleTag
	Type           RBACRoleType
	Category       RBACRoleCategory
	Name           string
	Description    string
	PermissionKeys []string
	IsBuiltin      bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type RBACAccount struct {
	ID   string
	Name string
}

type ResourceUserAccessPolicies struct {
	IsLocked       bool
	Account        *RBACAccount
	Roles          []*RBACRole
	AccessPolicies []*AccessPolicy
}

type RBACRoleTemplate struct {
	ID             string
	Type           RBACRoleType
	Category       RBACRoleCategory
	Name           string
	Description    string
	PermissionKeys []string
	IsBuiltin      bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type RBACAudit struct {
	ID           string
	TenantID     string
	AccountID    string
	EventType    string
	ResourceType RBACResourceType
	Action       string
	Detail       string
	CreatedAt    time.Time
}

type RBACListOption struct {
	pagination.PageOption
	IncludeOwner *bool
}

type RBACBinding struct {
	ID        string
	TenantID  string
	AccountID string
	RoleID    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type RBACRoleAccount struct {
	AccountID string
	Name      string
}

type RBACPermissionTestResult struct {
	Allowed         bool
	Scope           RBACPermissionScope
	PermissionKey   string
	ResourceType    RBACResourceType
	ResourceID      string
	AccountRoleIds  []string
	MatchedRoleIds  []string
	MatchedPolicies []string
	Reason          string
}

type RBACCheckAccessRequest struct {
	Scene        string
	ResourceType RBACResourceType
	ResourceID   string
}

// RBACRepo encapsulates the persistence operations that the role /
// role-template / binding / audit surfaces still require after the
// access-policy refactor. Access-policy storage is served by
// AccessPolicyRepo instead.
type RBACRepo interface {
	ListRoles(ctx context.Context, tenantID string, opt RBACListOption) ([]*RBACRole, *pagination.Pagination, error)
	GetRole(ctx context.Context, tenantID string, id string) (*RBACRole, error)
	GetRoleByID(ctx context.Context, id string) (*RBACRole, error)
	GetRolesByIDs(ctx context.Context, ids []string) ([]*RBACRole, error)
	GetRoleSummariesByIDs(ctx context.Context, ids []string) ([]*RBACRole, error)
	GetRolesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*RBACRole, error)
	GetRoleSummariesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*RBACRole, error)
	RoleNameExists(ctx context.Context, tenantID string, roleType RBACRoleType, name string) (bool, error)
	CreateRole(ctx context.Context, role *RBACRole) (*RBACRole, error)
	UpdateRole(ctx context.Context, role *RBACRole) (*RBACRole, error)
	DeleteRole(ctx context.Context, tenantID string, id string) error
	CountRolesByIDs(ctx context.Context, tenantID string, roleIDs []string) (int, error)
	ListBindingsByAccount(ctx context.Context, tenantID string, accountID string) ([]*RBACBinding, error)
	ListBindingsByAccounts(ctx context.Context, tenantID string, accountIDs []string) ([]*RBACBinding, error)
	ListBindingsByAccountAndTenants(ctx context.Context, accountID string, tenantIDs []string) ([]*RBACBinding, error)
	ListBindingsByRoleID(ctx context.Context, tenantID string, roleID string) ([]*RBACBinding, error)
	ListBindingsByRoleIDPage(ctx context.Context, tenantID string, roleID string, opt RBACListOption) ([]*RBACBinding, *pagination.Pagination, error)
	// CreateBindingsByAccount appends the given role_ids to one account
	// without replacing the account's existing bindings.
	CreateBindingsByAccount(ctx context.Context, tenantID string, accountID string, roleIDs []string) ([]*RBACBinding, error)
	ReplaceBindingsByAccount(ctx context.Context, tenantID string, accountID string, roleIDs []string) ([]*RBACBinding, error)
	// DeleteBindingsByAccount removes every user ↔ role edge for accountID in
	// the tenant. Called when a member is removed from a workspace so their
	// role membership does not outlive their membership.
	DeleteBindingsByAccount(ctx context.Context, tenantID, accountID string) error
	// CountBindingsByRoleID returns how many user ↔ role edges reference
	// the given role_id in the tenant. Used by DeleteRole to reject
	// deletions that would orphan accounts.
	CountBindingsByRoleID(ctx context.Context, tenantID string, roleID string) (int, error)
	ListRoleTemplates(ctx context.Context, opt RBACListOption) ([]*RBACRoleTemplate, *pagination.Pagination, error)
	GetRoleTemplate(ctx context.Context, id string) (*RBACRoleTemplate, error)
	RoleTemplateNameExists(ctx context.Context, roleType RBACRoleType, name string) (bool, error)
	CreateRoleTemplate(ctx context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error)
	UpdateRoleTemplate(ctx context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error)
	DeleteRoleTemplate(ctx context.Context, id string) error
	CreateAudit(ctx context.Context, audit *RBACAudit) (*RBACAudit, error)
}

func BuiltinRBACRoles() []*RBACRole {
	roles := make([]*RBACRole, 0, len(builtinRBACRoles))
	for _, role := range builtinRBACRoles {
		roles = append(roles, &RBACRole{
			RoleTemplateID: role.TemplateID.String(),
			Code:           role.Code,
			RoleTag:        role.Tag,
			Type:           RBACRoleTypeWorkspace,
			Category:       RBACRoleCategoryGlobalSystemDefault,
			Name:           role.Name,
			Description:    "",
			PermissionKeys: BuiltinRolePermissionKeys(role.Code),
			IsBuiltin:      true,
		})
	}
	return roles
}

func SortRBACRoles(roles []*RBACRole) {
	sort.Slice(roles, func(i, j int) bool {
		left := roles[i]
		right := roles[j]
		leftOrder, leftBuiltin := builtinRBACRoleOrder[left.RoleTemplateID]
		rightOrder, rightBuiltin := builtinRBACRoleOrder[right.RoleTemplateID]
		if leftBuiltin && rightBuiltin {
			return leftOrder < rightOrder
		}
		if leftBuiltin != rightBuiltin {
			return leftBuiltin
		}
		if left.RoleTemplateID != right.RoleTemplateID {
			return left.RoleTemplateID < right.RoleTemplateID
		}
		return left.ID < right.ID
	})
}

func getUserIDFromCtx(ctx context.Context) (string, error) {
	if token, ok := jwt.FromContext(ctx); ok {
		if claim, ok := token.(*jwtv5.MapClaims); ok {
			userID := (*claim)["user_id"]
			if userIDStr, ok := userID.(string); ok {
				return userIDStr, nil
			}
		}
	}
	return "", rbacerrors.ErrorInvalidToken
}

// User is the minimal account projection required by RBAC.
type User struct {
	ID     string
	Name   string
	Email  string
	Status string
}

type RBACUsecase struct {
	repo                      RBACRepo
	accessPolicyRepo          AccessPolicyRepo
	accessPolicyTemplateRepo  AccessPolicyTemplateRepo
	accessPolicySeedMu        sync.Mutex
	accessPolicySeededTenants map[string]struct{}
	accessPolicySeedOrder     []string
	accessPolicySeedGroup     singleflight.Group
}

const maxAccessPolicySeededTenantCacheSize = 4096

func NewRBACUsecase(
	repo RBACRepo,
	accessPolicyRepo AccessPolicyRepo,
	accessPolicyTemplateRepo AccessPolicyTemplateRepo,
) *RBACUsecase {
	return &RBACUsecase{
		repo:                      repo,
		accessPolicyRepo:          accessPolicyRepo,
		accessPolicyTemplateRepo:  accessPolicyTemplateRepo,
		accessPolicySeededTenants: map[string]struct{}{},
	}
}

// AccessPolicyRepoProvider exposes the configured access-policy repository
// so downstream wiring (e.g., the access-policy usecase) can reuse the same
// instance without introducing a second DI binding.
func (uc *RBACUsecase) AccessPolicyRepoProvider() AccessPolicyRepo {
	return uc.accessPolicyRepo
}

func (uc *RBACUsecase) ListResourceWhitelistAccountIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]string, error) {
	if !resourceType.IsACLScoped() {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if strings.TrimSpace(resourceID) == "" {
		return nil, invalidArgument("resource_id is required")
	}
	if uc.accessPolicyRepo == nil {
		return nil, invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ListResourceWhitelistAccountIDs(ctx, tenantID, resourceType, resourceID)
}

func (uc *RBACUsecase) ReplaceResourceWhitelistScope(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, scope string) error {
	if !resourceType.IsACLScoped() {
		return invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if strings.TrimSpace(resourceID) == "" {
		return invalidArgument("resource_id is required")
	}
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = "specific"
	}
	if uc.accessPolicyRepo == nil {
		return invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ReplaceResourceWhitelistScope(ctx, tenantID, resourceType, resourceID, scope)
}

func (uc *RBACUsecase) ReplaceResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error {
	if !resourceType.IsACLScoped() {
		return invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if strings.TrimSpace(resourceID) == "" {
		return invalidArgument("resource_id is required")
	}
	if uc.accessPolicyRepo == nil {
		return invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ReplaceResourceWhitelistConfig(ctx, tenantID, resourceType, resourceID, automaticIncludeWorkspaceMembers)
}

func (uc *RBACUsecase) ReplaceResourceWhitelistMembers(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs []string) error {
	if !resourceType.IsACLScoped() {
		return invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if strings.TrimSpace(resourceID) == "" {
		return invalidArgument("resource_id is required")
	}
	if uc.accessPolicyRepo == nil {
		return invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ReplaceResourceWhitelistMembers(ctx, tenantID, resourceType, resourceID, deduplicateStrings(accountIDs))
}

func (uc *RBACUsecase) GetResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) (*ResourceWhitelistConfig, error) {
	if !resourceType.IsACLScoped() {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if strings.TrimSpace(resourceID) == "" {
		return nil, invalidArgument("resource_id is required")
	}
	if uc.accessPolicyRepo == nil {
		return nil, invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.GetResourceWhitelistConfig(ctx, tenantID, resourceType, resourceID)
}

func (uc *RBACUsecase) ListResourceWhitelistResourceIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, accountID string) ([]string, error) {
	if !resourceType.IsACLScoped() {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return nil, invalidArgument("account_id is required")
	}
	if uc.accessPolicyRepo == nil {
		return nil, invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ListResourceWhitelistResourceIDs(ctx, tenantID, resourceType, accountID)
}

func (uc *RBACUsecase) ListConfiguredResourceWhitelistIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string) ([]string, error) {
	if !resourceType.IsACLScoped() {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if uc.accessPolicyRepo == nil {
		return nil, invalidArgument("resource whitelist repo not configured")
	}
	return uc.accessPolicyRepo.ListConfiguredResourceWhitelistIDs(ctx, tenantID, resourceType, resourceIDs)
}

type ResourceWhitelistScope struct {
	Unrestricted bool
	Scope        string
	ResourceIDs  []string
}

func (uc *RBACUsecase) GetResourceWhitelistScope(ctx context.Context, tenantID string, resourceType RBACResourceType, accountID string) (*ResourceWhitelistScope, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return nil, invalidArgument("account_id is required")
	}
	bindings, err := uc.repo.ListBindingsByAccount(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	accountRoleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding != nil {
			accountRoleIDs = append(accountRoleIDs, binding.RoleID)
		}
	}
	accountRoleIDs = deduplicateStrings(accountRoleIDs)
	roles, _, err := uc.repo.ListRoles(ctx, tenantID, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return nil, err
	}
	roleMap := make(map[string]*RBACRole, len(roles))
	for _, role := range roles {
		if role != nil && strings.TrimSpace(role.ID) != "" {
			roleMap[role.ID] = role
		}
	}
	if _, ok := boundResourceAdministratorRoleID(roleMap, accountRoleIDs); ok {
		return &ResourceWhitelistScope{Unrestricted: true, Scope: "all", ResourceIDs: []string{}}, nil
	}
	resourceIDs, err := uc.ListResourceWhitelistResourceIDs(ctx, tenantID, resourceType, accountID)
	if err != nil {
		return nil, err
	}
	return &ResourceWhitelistScope{Scope: "specific", ResourceIDs: resourceIDs}, nil
}

func (uc *RBACUsecase) ListResourceUserAccessPolicies(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, opt pagination.PageOption) ([]*ResourceUserAccessPolicies, *pagination.Pagination, error) {
	opt = pagination.NormalizePageOption(opt, 20)
	accountIDs, page, err := uc.accessPolicyRepo.ListResourceAccessPolicyAccountIDs(ctx, tenantID, resourceType, resourceID, opt)
	if err != nil {
		return nil, nil, err
	}
	if len(accountIDs) == 0 {
		return []*ResourceUserAccessPolicies{}, page, nil
	}

	accounts, err := uc.GetAccountsByIDs(ctx, accountIDs)
	if err != nil {
		return nil, nil, err
	}
	accountByID := make(map[string]*RBACAccount, len(accounts))
	for _, account := range accounts {
		if account != nil {
			accountByID[account.ID] = account
		}
	}

	rolesByAccountID, err := uc.ListBoundRolesByAccounts(ctx, tenantID, accountIDs)
	if err != nil {
		return nil, nil, err
	}
	result := make([]*ResourceUserAccessPolicies, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		policies, err := uc.accessPolicyRepo.ListAccessPoliciesForAccountOnResource(
			ctx,
			tenantID,
			resourceType,
			resourceID,
			accountID,
		)
		if err != nil {
			return nil, nil, err
		}
		account := accountByID[accountID]
		if account == nil {
			account = &RBACAccount{ID: accountID}
		}
		locked := false
		for _, role := range rolesByAccountID[accountID] {
			if isResourceAccessAdministrator(role) {
				locked = true
				policies = []*AccessPolicy{{ID: "default", TenantID: tenantID, ResourceType: resourceType, PolicyKey: "default", Name: "default", IsDefault: true}}
				break
			}
		}
		result = append(result, &ResourceUserAccessPolicies{
			IsLocked:       locked,
			Account:        account,
			Roles:          rolesByAccountID[accountID],
			AccessPolicies: policies,
		})
	}
	return result, page, nil
}

func (uc *RBACUsecase) ReplaceResourceUserAccessPolicyIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*AccessPolicy, error) {
	return uc.accessPolicyRepo.ReplaceAccessPolicyIDsForAccountOnResource(
		ctx,
		tenantID,
		resourceType,
		resourceID,
		accountID,
		deduplicateStrings(accessPolicyIDs),
	)
}

func (uc *RBACUsecase) ReplaceResourceUserAccessPolicyIDsForAccounts(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs, accessPolicyIDs []string) ([]*ResourceUserAccessPolicies, error) {
	accountIDs = deduplicateStrings(accountIDs)
	if len(accountIDs) == 0 {
		return nil, invalidArgument("account_ids is required")
	}
	accessPolicyIDs = deduplicateStrings(accessPolicyIDs)

	return uc.accessPolicyRepo.ReplaceAccessPolicyIDsForAccountsOnResource(
		ctx,
		tenantID,
		resourceType,
		resourceID,
		accountIDs,
		accessPolicyIDs,
	)
}

// TestPermission evaluates whether the current account satisfies the
// requested permission key. Function permissions come from workspace roles.
// Sharing a dataset that has no ID yet also honors workspace access policies.
// Resource permissions first require a direct member binding to an
// independent resource whitelist. Explicit resource policies replace inherited
// workspace permissions; default policy selections inherit workspace permissions.
func (uc *RBACUsecase) TestPermission(ctx context.Context, tenantID, accountID string, scope RBACPermissionScope, permissionKey string, resourceType RBACResourceType, resourceID string) (*RBACPermissionTestResult, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		userID, err := getUserIDFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		accountID = userID
	}
	permissionKey = strings.TrimSpace(permissionKey)
	if permissionKey == "" {
		return nil, invalidArgument("permission key is required")
	}

	bindings, err := uc.repo.ListBindingsByAccount(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	accountRoleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		accountRoleIDs = append(accountRoleIDs, binding.RoleID)
	}
	accountRoleIDs = deduplicateStrings(accountRoleIDs)
	roles, _, err := uc.repo.ListRoles(ctx, tenantID, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return nil, err
	}
	roleMap := make(map[string]*RBACRole, len(roles))
	for _, role := range roles {
		if role == nil || strings.TrimSpace(role.ID) == "" {
			continue
		}
		roleMap[role.ID] = role
	}

	result := &RBACPermissionTestResult{
		Scope:           scope,
		PermissionKey:   permissionKey,
		ResourceType:    resourceType,
		ResourceID:      strings.TrimSpace(resourceID),
		AccountRoleIds:  append([]string(nil), accountRoleIDs...),
		MatchedRoleIds:  []string{},
		MatchedPolicies: []string{},
	}

	switch scope {
	case RBACPermissionScopeFunction:
		// Sharing a space that has no ID yet is granted by the same workspace
		// grants that apply once the space exists.
		initialDatasetAccess := resourceType == RBACResourceTypeDataset && result.ResourceID == "" && permissionKey == RBACPermissionDatasetACLAccessConfig
		if initialDatasetAccess {
			_, keys, err := uc.listKnowledgeFSWorkspaceGrants(ctx, tenantID, accountID)
			if err != nil {
				return nil, err
			}
			result.Allowed = slices.Contains(keys, permissionKey)
		}
		if len(accountRoleIDs) == 0 && !result.Allowed {
			result.Reason = "account has no bound roles"
			return result, nil
		}
		for _, roleID := range accountRoleIDs {
			role, ok := roleMap[roleID]
			if !ok {
				continue
			}
			keys := role.PermissionKeys
			// Workspace authoring uses the role's app edit grant, which is implicit for Owner.
			if permissionKey == RBACPermissionAppACLEdit {
				keys = EffectiveRolePermissionKeys(role)
			}
			if slices.Contains(keys, permissionKey) || (initialDatasetAccess && isResourceAccessAdministrator(role)) {
				result.Allowed = true
				result.MatchedRoleIds = append(result.MatchedRoleIds, roleID)
			}
		}
		if !result.Allowed {
			result.Reason = "no bound role grants the requested function permission"
		}
		return result, nil
	case RBACPermissionScopeResource:
		if !resourceType.IsACLScoped() {
			return nil, invalidArgument(fmt.Sprintf("unsupported resource type for resource scope: %q", resourceType))
		}
		// resource_id is required for scope=resource because access policy
		// bindings are anchored to a specific (resource, policy) attachment.
		if strings.TrimSpace(resourceID) == "" {
			return nil, invalidArgument("resource_id is required for resource scope")
		}
		if uc.accessPolicyRepo == nil {
			result.Reason = "access policy repo not configured"
			return result, nil
		}
		if ownerRoleID, ok := boundResourceAdministratorRoleID(roleMap, accountRoleIDs); ok {
			if !IsCanonicalWorkspaceOwnerRole(roleMap[ownerRoleID]) && !slices.Contains(ListAccessPolicyPermissionKeys(resourceType), permissionKey) {
				return result, nil
			}
			result.Allowed = true
			result.MatchedRoleIds = []string{ownerRoleID}
			result.Reason = "workspace owner bypasses resource access policies"
			if !IsCanonicalWorkspaceOwnerRole(roleMap[ownerRoleID]) {
				result.Reason = "workspace admin bypasses resource access policies"
			}
			return result, nil
		}

		inWhitelist, err := uc.accessPolicyRepo.IsAccountInResourceWhitelist(
			ctx,
			tenantID,
			resourceType,
			resourceID,
			accountID,
		)
		if err != nil {
			return nil, err
		}
		if !inWhitelist {
			result.Reason = "account is not in the resource whitelist"
			return result, nil
		}

		accountPolicies, err := uc.accessPolicyRepo.ListAccessPoliciesForAccountOnResource(
			ctx,
			tenantID,
			resourceType,
			resourceID,
			accountID,
		)
		if err != nil {
			return nil, err
		}
		rolePolicies, err := uc.accessPolicyRepo.ListAccessPoliciesForRolesOnResource(ctx, tenantID, resourceType, resourceID, accountRoleIDs)
		if err != nil {
			return nil, err
		}
		roleKeys, err := uc.listRoleResourcePermissionKeys(ctx, resourceType, accountRoleIDs)
		if err != nil {
			return nil, err
		}
		defaults, err := uc.listGrantedDefaultResourcePermissionKeys(ctx, tenantID, accountID, resourceType, accountRoleIDs, roleKeys)
		if err != nil {
			return nil, err
		}
		effective := resolveResourcePermissionKeys(rolePolicies, accountPolicies, defaults)
		result.Allowed = slices.Contains(effective, permissionKey)
		policies := resourcePoliciesForResolution(rolePolicies, accountPolicies)
		explicit := hasExplicitResourcePolicy(policies)
		matchedPolicies := map[string]struct{}{}
		if result.Allowed {
			if !explicit {
				for _, id := range accountRoleIDs {
					if role := roleMap[id]; role != nil && slices.Contains(role.PermissionKeys, permissionKey) {
						result.MatchedRoleIds = append(result.MatchedRoleIds, id)
					}
				}
			}
			for _, policy := range policies {
				if (!policy.IsDefault && slices.Contains(policy.PermissionKeys, permissionKey)) || (policy.IsDefault && !explicit) {
					matchedPolicies[policy.PolicyKey] = struct{}{}
				}
			}
		}
		result.MatchedPolicies = mapKeysSorted(matchedPolicies)
		if !result.Allowed {
			result.Reason = "effective resource policy does not grant the requested permission"
		}

		return result, nil
	default:
		return nil, invalidArgument(fmt.Sprintf("unsupported permission scope: %q", scope))
	}
}

func boundResourceAdministratorRoleID(roleMap map[string]*RBACRole, roleIDs []string) (string, bool) {
	for _, id := range roleIDs {
		if isResourceAccessAdministrator(roleMap[id]) {
			return id, true
		}
	}
	return "", false
}

func boundWorkspaceOwnerRoleID(roleMap map[string]*RBACRole, accountRoleIDs []string) (string, bool) {
	for _, roleID := range accountRoleIDs {
		roleID = strings.TrimSpace(roleID)
		if roleID == "" {
			continue
		}
		if IsCanonicalWorkspaceOwnerRole(roleMap[roleID]) {
			return roleID, true
		}
	}
	return "", false
}

func roleBindingMatches(roleMap map[string]*RBACRole, accountRoleIDs []string, boundRoleID string) bool {
	boundRoleID = strings.TrimSpace(boundRoleID)
	if boundRoleID == "" {
		return false
	}
	for _, accountRoleID := range accountRoleIDs {
		accountRoleID = strings.TrimSpace(accountRoleID)
		if accountRoleID == "" {
			continue
		}
		if accountRoleID == boundRoleID {
			return true
		}
		accountRole := roleMap[accountRoleID]
		boundRole := roleMap[boundRoleID]
		if accountRole == nil || boundRole == nil {
			continue
		}
		if permissionKeysSuperset(accountRole.PermissionKeys, boundRole.PermissionKeys) {
			return true
		}
	}
	return false
}

func permissionKeysSuperset(upper, lower []string) bool {
	lowerSet := make(map[string]struct{}, len(lower))
	for _, key := range lower {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" {
			continue
		}
		lowerSet[trimmed] = struct{}{}
	}
	if len(lowerSet) == 0 {
		return false
	}
	upperSet := make(map[string]struct{}, len(upper))
	for _, key := range upper {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" {
			continue
		}
		upperSet[trimmed] = struct{}{}
	}
	for key := range lowerSet {
		if _, ok := upperSet[key]; !ok {
			return false
		}
	}
	return true
}

// CheckAccess wraps TestPermission for the gateway filter, mapping an
// incoming HTTP scene onto a target permission key.
func (uc *RBACUsecase) CheckAccess(ctx context.Context, tenantID, accountID string, req *RBACCheckAccessRequest) (*RBACPermissionTestResult, error) {
	scope, permissionKey, resourceType, resourceID, err := resolveRBACCheckAccessRequest(req)
	if err != nil {
		return nil, err
	}
	return uc.TestPermission(ctx, tenantID, accountID, scope, permissionKey, resourceType, resourceID)
}

// CheckAccessForAccount is the entry point used by the gateway RBAC filter
// for inner service-to-service calls. Unlike CheckAccess it does not require
// a kratos JWT in context.
func (uc *RBACUsecase) CheckAccessForAccount(ctx context.Context, tenantID, accountID string, req *RBACCheckAccessRequest) (*RBACPermissionTestResult, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return nil, invalidArgument("account_id is required")
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, rbacerrors.ErrorWorkspaceNotFound
	}
	return uc.CheckAccess(ctx, tenantID, accountID, req)
}

func (uc *RBACUsecase) ListBoundRoles(ctx context.Context, tenantID, accountID string) ([]*RBACRole, error) {
	bindings, err := uc.repo.ListBindingsByAccount(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return []*RBACRole{}, nil
	}
	roles, _, err := uc.repo.ListRoles(ctx, tenantID, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return nil, err
	}
	roleMap := make(map[string]*RBACRole, len(roles))
	for _, role := range roles {
		roleMap[role.ID] = role
	}
	result := make([]*RBACRole, 0, len(bindings))
	for _, binding := range bindings {
		if role, ok := roleMap[binding.RoleID]; ok {
			result = append(result, role)
		}
	}
	SortRBACRoles(result)
	return result, nil
}

// ListBoundRolesByAccounts returns a map from account_id (member UUID) to that
// account's sorted full RBACRoles (including permission_keys) in tenantID.
// Unbound accounts map to a non-nil empty slice.
func (uc *RBACUsecase) ListBoundRolesByAccounts(ctx context.Context, tenantID string, accountIDs []string) (map[string][]*RBACRole, error) {
	return uc.listBoundRolesByAccounts(ctx, tenantID, accountIDs, true)
}

// ListBoundRoleSummariesByAccounts returns a map from account_id (member UUID)
// to that account's sorted RBACRole summaries (without permission_keys) in
// tenantID. Unbound accounts map to a non-nil empty slice.
func (uc *RBACUsecase) ListBoundRoleSummariesByAccounts(ctx context.Context, tenantID string, accountIDs []string) (map[string][]*RBACRole, error) {
	return uc.listBoundRolesByAccounts(ctx, tenantID, accountIDs, false)
}

func parseStrictNonNilUUID(raw string) (uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 36 {
		return uuid.Nil, rbacerrors.ErrorInvalidID
	}
	if err := uuid.Validate(trimmed); err != nil {
		return uuid.Nil, rbacerrors.ErrorInvalidID
	}
	parsed, err := uuid.Parse(trimmed)
	if err != nil || parsed == uuid.Nil {
		return uuid.Nil, rbacerrors.ErrorInvalidID
	}
	return parsed, nil
}

func (uc *RBACUsecase) listBoundRolesByAccounts(ctx context.Context, tenantID string, accountIDs []string, includePermissions bool) (map[string][]*RBACRole, error) {
	accountIDs = deduplicateStrings(accountIDs)
	if len(accountIDs) == 0 {
		return map[string][]*RBACRole{}, nil
	}
	// Deduplicate by canonical lowercase UUID when querying and aggregating,
	// while retaining original input key -> canonical key so callers indexing
	// the response map with uppercase/mixed-case UUIDs get consistent results.
	canonicalByRaw := make(map[string]string, len(accountIDs))
	seenCanonical := make(map[string]struct{}, len(accountIDs))
	canonicalAccountIDs := make([]string, 0, len(accountIDs))
	for _, rawAccountID := range accountIDs {
		canonical := canonicalAccountID(rawAccountID)
		canonicalByRaw[rawAccountID] = canonical
		if _, ok := seenCanonical[canonical]; ok {
			continue
		}
		seenCanonical[canonical] = struct{}{}
		canonicalAccountIDs = append(canonicalAccountIDs, canonical)
	}
	bindings, err := uc.repo.ListBindingsByAccounts(ctx, tenantID, canonicalAccountIDs)
	if err != nil {
		return nil, err
	}
	bindingsByAccount := make(map[string][]string, len(canonicalAccountIDs))
	roleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		key := canonicalAccountID(binding.AccountID)
		bindingsByAccount[key] = append(bindingsByAccount[key], binding.RoleID)
		roleIDs = append(roleIDs, binding.RoleID)
	}
	var roles []*RBACRole
	if len(roleIDs) > 0 {
		// Read only the bound roles; listing all roles also counts, paginates,
		// and initializes builtin roles, none of which is needed here.
		uniqueRoleIDs := deduplicateStrings(roleIDs)
		if includePermissions {
			roles, err = uc.repo.GetRolesByTenantAndIDs(ctx, tenantID, uniqueRoleIDs)
		} else {
			roles, err = uc.repo.GetRoleSummariesByTenantAndIDs(ctx, tenantID, uniqueRoleIDs)
		}
		if err != nil {
			return nil, err
		}
	}
	roleMap := make(map[string]*RBACRole, len(roles))
	for _, role := range roles {
		if role == nil {
			continue
		}
		roleMap[role.ID] = role
	}
	rolesByCanonical := make(map[string][]*RBACRole, len(canonicalAccountIDs))
	for _, canonicalID := range canonicalAccountIDs {
		boundRoleIDs := deduplicateStrings(bindingsByAccount[canonicalID])
		rolesForAccount := make([]*RBACRole, 0, len(boundRoleIDs))
		for _, roleID := range boundRoleIDs {
			role, ok := roleMap[roleID]
			if !ok || role == nil {
				continue
			}
			rolesForAccount = append(rolesForAccount, role)
		}
		SortRBACRoles(rolesForAccount)
		rolesByCanonical[canonicalID] = rolesForAccount
	}
	result := make(map[string][]*RBACRole, len(accountIDs))
	for _, rawAccountID := range accountIDs {
		rolesForAccount := rolesByCanonical[canonicalByRaw[rawAccountID]]
		if len(rolesForAccount) == 0 {
			result[rawAccountID] = []*RBACRole{}
			continue
		}
		result[rawAccountID] = append([]*RBACRole(nil), rolesForAccount...)
	}
	return result, nil
}

// ListBoundRoleSummariesByAccountTenants returns a map from canonical lowercase
// tenant_id (UUID) to the account's sorted RBACRole summaries (without
// permission_keys) in that tenant. Every canonical tenant ID from tenantIDs is
// present in the returned map (with a non-nil empty slice when the account has
// no bindings in that tenant). Corrupt bindings whose referenced role belongs
// to a different tenant are discarded.
func (uc *RBACUsecase) ListBoundRoleSummariesByAccountTenants(ctx context.Context, accountID string, tenantIDs []string) (map[string][]*RBACRole, error) {
	parsedAccountID, err := parseStrictNonNilUUID(accountID)
	if err != nil {
		return nil, rbacerrors.ErrorInvalidID
	}
	normalizedAccountID := parsedAccountID.String()

	if len(tenantIDs) == 0 {
		return map[string][]*RBACRole{}, nil
	}
	seenTenants := make(map[string]struct{}, len(tenantIDs))
	canonicalTenantIDs := make([]string, 0, len(tenantIDs))
	for _, rawTenantID := range tenantIDs {
		parsedTenantID, err := parseStrictNonNilUUID(rawTenantID)
		if err != nil {
			return nil, rbacerrors.ErrorInvalidID
		}
		canonical := parsedTenantID.String()
		if _, ok := seenTenants[canonical]; ok {
			continue
		}
		seenTenants[canonical] = struct{}{}
		canonicalTenantIDs = append(canonicalTenantIDs, canonical)
	}

	bindings, err := uc.repo.ListBindingsByAccountAndTenants(ctx, normalizedAccountID, canonicalTenantIDs)
	if err != nil {
		return nil, err
	}
	bindingsByTenant := make(map[string][]string, len(canonicalTenantIDs))
	roleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		bindingTenantID := strings.ToLower(strings.TrimSpace(binding.TenantID))
		bindingRoleID := strings.TrimSpace(binding.RoleID)
		if bindingTenantID == "" || bindingRoleID == "" {
			continue
		}
		bindingsByTenant[bindingTenantID] = append(bindingsByTenant[bindingTenantID], bindingRoleID)
		roleIDs = append(roleIDs, bindingRoleID)
	}

	var roles []*RBACRole
	if len(roleIDs) > 0 {
		roles, err = uc.repo.GetRoleSummariesByIDs(ctx, deduplicateStrings(roleIDs))
		if err != nil {
			return nil, err
		}
	}
	roleMap := make(map[string]*RBACRole, len(roles))
	for _, role := range roles {
		if role == nil {
			continue
		}
		roleMap[role.ID] = role
	}

	result := make(map[string][]*RBACRole, len(canonicalTenantIDs))
	for _, tenantID := range canonicalTenantIDs {
		tenantRoleIDs := deduplicateStrings(bindingsByTenant[tenantID])
		rolesForTenant := make([]*RBACRole, 0, len(tenantRoleIDs))
		for _, roleID := range tenantRoleIDs {
			role, ok := roleMap[roleID]
			if !ok || role == nil {
				continue
			}
			// Guard against corrupt cross-tenant bindings leaking another tenant's role.
			if !strings.EqualFold(strings.TrimSpace(role.TenantID), tenantID) {
				continue
			}
			rolesForTenant = append(rolesForTenant, role)
		}
		SortRBACRoles(rolesForTenant)
		result[tenantID] = rolesForTenant
	}
	return result, nil
}

// canonicalAccountID gives an account ID the spelling the store returns, so a
// caller's uppercase UUID still finds its bindings.
func canonicalAccountID(accountID string) string {
	accountID = strings.TrimSpace(accountID)
	if parsed, err := uuid.Parse(accountID); err == nil {
		return parsed.String()
	}
	return accountID
}

func (uc *RBACUsecase) ListBoundAccountsByRoleID(ctx context.Context, tenantID, roleID string, opt RBACListOption) ([]*RBACRoleAccount, *pagination.Pagination, error) {
	if strings.TrimSpace(roleID) == "" {
		return nil, nil, invalidArgument("role_id is required")
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	bindings, page, err := uc.repo.ListBindingsByRoleIDPage(ctx, tenantID, roleID, opt)
	if err != nil {
		return nil, nil, err
	}
	accountIDs := deduplicateStrings(toAccountIDsFromBindings(bindings))
	accounts, err := uc.GetAccountsByIDs(ctx, accountIDs)
	if err != nil {
		return nil, nil, err
	}
	names := make(map[string]string, len(accounts))
	for _, account := range accounts {
		if account == nil || strings.TrimSpace(account.ID) == "" {
			continue
		}
		names[account.ID] = account.Name
	}
	out := make([]*RBACRoleAccount, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		out = append(out, &RBACRoleAccount{
			AccountID: accountID,
			Name:      names[accountID],
		})
	}
	return out, page, nil
}

func (uc *RBACUsecase) GetPermissionSnapshot(ctx context.Context, tenantID, accountID string, appIDs, datasetIDs, agentIDs []string) (*PermissionSnapshot, error) {
	workspacePermissionKeys, err := uc.listGrantedWorkspacePermissionKeys(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	appScope, err := uc.buildResourcePermissionScope(ctx, tenantID, accountID, RBACResourceTypeApp, appIDs)
	if err != nil {
		return nil, err
	}
	datasetScope, err := uc.buildResourcePermissionScope(ctx, tenantID, accountID, RBACResourceTypeDataset, datasetIDs)
	if err != nil {
		return nil, err
	}
	agentScope, err := uc.buildResourcePermissionScope(ctx, tenantID, accountID, RBACResourceTypeAgent, agentIDs)
	if err != nil {
		return nil, err
	}
	return &PermissionSnapshot{
		WorkspacePermissionKeys: workspacePermissionKeys,
		App:                     appScope,
		Dataset:                 datasetScope,
		Agent:                   agentScope,
	}, nil
}

// ListAppPermissionKeysByIDs returns the effective permission keys granted to
// accountID for each requested app_id.
func (uc *RBACUsecase) ListAppPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, appIDs []string) (map[string][]string, error) {
	return uc.listEffectiveResourcePermissionKeysByIDs(ctx, tenantID, accountID, RBACResourceTypeApp, appIDs)
}

// ListDatasetPermissionKeysByIDs returns the effective permission keys granted
// to accountID for each requested dataset_id.
func (uc *RBACUsecase) ListDatasetPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, datasetIDs []string) (map[string][]string, error) {
	return uc.listEffectiveResourcePermissionKeysByIDs(ctx, tenantID, accountID, RBACResourceTypeDataset, datasetIDs)
}

// ListAgentPermissionKeysByIDs returns the effective permission keys granted
// to accountID for each requested agent_id.
func (uc *RBACUsecase) ListAgentPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, agentIDs []string) (map[string][]string, error) {
	return uc.listEffectiveResourcePermissionKeysByIDs(ctx, tenantID, accountID, RBACResourceTypeAgent, agentIDs)
}

func (uc *RBACUsecase) listEffectiveResourcePermissionKeysByIDs(
	ctx context.Context,
	tenantID string,
	accountID string,
	resourceType RBACResourceType,
	resourceIDs []string,
) (map[string][]string, error) {
	resourceIDs = deduplicateStrings(resourceIDs)
	if len(resourceIDs) == 0 {
		return map[string][]string{}, nil
	}
	accountRoleIDs, err := uc.listBoundRoleIDs(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	roleResourcePermissionKeys, err := uc.listRoleResourcePermissionKeys(ctx, resourceType, accountRoleIDs)
	if err != nil {
		return nil, err
	}
	defaultPermissionKeys, err := uc.listGrantedDefaultResourcePermissionKeys(ctx, tenantID, accountID, resourceType, accountRoleIDs, roleResourcePermissionKeys)
	if err != nil {
		return nil, err
	}
	overrides, err := uc.listGrantedResourcePermissionKeys(ctx, tenantID, accountID, resourceType, resourceIDs, accountRoleIDs, defaultPermissionKeys)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]string, len(resourceIDs))
	for _, resourceID := range resourceIDs {
		result[resourceID] = append([]string(nil), defaultPermissionKeys...)
	}
	for _, item := range overrides {
		if item == nil {
			continue
		}
		result[item.ResourceID] = append([]string{}, item.PermissionKeys...)
	}
	return result, nil
}

func (uc *RBACUsecase) listConfiguredResourcePermissionKeysByIDs(
	ctx context.Context,
	tenantID string,
	resourceType RBACResourceType,
	resourceIDs []string,
) (map[string][]string, error) {
	resourceIDs = deduplicateStrings(resourceIDs)
	if len(resourceIDs) == 0 {
		return map[string][]string{}, nil
	}

	result := make(map[string][]string, len(resourceIDs))
	for _, resourceID := range resourceIDs {
		policies, err := uc.accessPolicyRepo.ListAccessPoliciesOnResource(ctx, tenantID, resourceType, resourceID)
		if err != nil {
			return nil, err
		}
		if len(policies) == 0 {
			policies, err = uc.accessPolicyRepo.ListWorkspaceAccessPolicies(ctx, tenantID, resourceType)
			if err != nil {
				return nil, err
			}
		}
		result[resourceID] = aggregatePermissionKeysFromAccessPolicies(policies)
	}
	return result, nil
}

func aggregatePermissionKeysFromAccessPolicies(policies []*AccessPolicy) []string {
	granted := make(map[string]struct{})
	for _, item := range policies {
		if item == nil {
			continue
		}
		for _, permissionKey := range item.PermissionKeys {
			trimmed := strings.TrimSpace(permissionKey)
			if trimmed == "" {
				continue
			}
			granted[trimmed] = struct{}{}
		}
	}
	return mapKeysSorted(granted)
}

func (uc *RBACUsecase) listGrantedWorkspacePermissionKeys(ctx context.Context, tenantID, accountID string) ([]string, error) {
	roles, err := uc.ListBoundRoles(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	granted := make(map[string]struct{})
	for _, role := range roles {
		if role == nil {
			continue
		}
		for _, permissionKey := range role.PermissionKeys {
			trimmed := strings.TrimSpace(permissionKey)
			if trimmed == "" {
				continue
			}
			granted[trimmed] = struct{}{}
		}
	}
	return mapKeysSorted(granted), nil
}

func (uc *RBACUsecase) buildResourcePermissionScope(ctx context.Context, tenantID, accountID string, resourceType RBACResourceType, resourceIDs []string) (ResourcePermissionScope, error) {
	accountRoleIDs, err := uc.listBoundRoleIDs(ctx, tenantID, accountID)
	if err != nil {
		return ResourcePermissionScope{}, err
	}
	roleResourcePermissionKeys, err := uc.listRoleResourcePermissionKeys(ctx, resourceType, accountRoleIDs)
	if err != nil {
		return ResourcePermissionScope{}, err
	}
	defaultPermissionKeys, err := uc.listGrantedDefaultResourcePermissionKeys(ctx, tenantID, accountID, resourceType, accountRoleIDs, roleResourcePermissionKeys)
	if err != nil {
		return ResourcePermissionScope{}, err
	}
	if len(resourceIDs) == 0 {
		resourceIDs, err = uc.accessPolicyRepo.ListResourceIDsWithAttachments(ctx, tenantID, resourceType)
		if err != nil {
			return ResourcePermissionScope{}, err
		}
	} else {
		resourceIDs = deduplicateStrings(resourceIDs)
	}
	overrides, err := uc.listGrantedResourcePermissionKeys(ctx, tenantID, accountID, resourceType, resourceIDs, accountRoleIDs, defaultPermissionKeys)
	if err != nil {
		return ResourcePermissionScope{}, err
	}
	filteredOverrides := make([]*ResourcePermissionKeys, 0, len(overrides))
	for _, item := range overrides {
		if item == nil {
			continue
		}
		if slices.Equal(item.PermissionKeys, defaultPermissionKeys) {
			continue
		}
		filteredOverrides = append(filteredOverrides, item)
	}
	return ResourcePermissionScope{
		DefaultPermissionKeys: defaultPermissionKeys,
		Overrides:             filteredOverrides,
	}, nil
}

func (uc *RBACUsecase) listBoundRoleIDs(ctx context.Context, tenantID, accountID string) ([]string, error) {
	bindings, err := uc.repo.ListBindingsByAccount(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	roleIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		roleIDs = append(roleIDs, binding.RoleID)
	}
	return deduplicateStrings(roleIDs), nil
}

func (uc *RBACUsecase) listGrantedDefaultResourcePermissionKeys(ctx context.Context, tenantID, accountID string, resourceType RBACResourceType, accountRoleIDs []string, defaultPermissionKeys []string) ([]string, error) {
	rolePolicies, err := uc.accessPolicyRepo.ListWorkspaceAccessPoliciesForRoles(ctx, tenantID, resourceType, accountRoleIDs)
	if err != nil {
		return nil, err
	}
	memberPolicies, err := uc.accessPolicyRepo.ListWorkspaceAccessPoliciesForAccount(ctx, tenantID, resourceType, accountID)
	if err != nil {
		return nil, err
	}
	return aggregatePermissionKeysFromPolicies(rolePolicies, memberPolicies, defaultPermissionKeys), nil
}

func (uc *RBACUsecase) listGrantedResourcePermissionKeys(ctx context.Context, tenantID, accountID string, resourceType RBACResourceType, resourceIDs []string, accountRoleIDs []string, defaultPermissionKeys []string) ([]*ResourcePermissionKeys, error) {
	resourceIDs = deduplicateStrings(resourceIDs)
	if len(resourceIDs) == 0 {
		return []*ResourcePermissionKeys{}, nil
	}
	roles, err := uc.repo.GetRolesByIDs(ctx, accountRoleIDs)
	if err != nil {
		return nil, err
	}
	bypass := slices.ContainsFunc(roles, isResourceAccessAdministrator)
	if bypass {
		result := make([]*ResourcePermissionKeys, 0, len(resourceIDs))
		for _, id := range resourceIDs {
			result = append(result, &ResourcePermissionKeys{ResourceID: id, PermissionKeys: ListAccessPolicyPermissionKeys(resourceType)})
		}
		return result, nil
	}
	allowedIDs, err := uc.accessPolicyRepo.ListResourceWhitelistResourceIDs(ctx, tenantID, resourceType, accountID)
	if err != nil {
		return nil, err
	}
	allowedSet := make(map[string]struct{}, len(allowedIDs))
	for _, id := range allowedIDs {
		allowedSet[id] = struct{}{}
	}
	rolePolicies, err := uc.accessPolicyRepo.ListAccessPoliciesForRolesOnResources(ctx, tenantID, resourceType, resourceIDs, accountRoleIDs)
	if err != nil {
		return nil, err
	}
	memberPolicies, err := uc.accessPolicyRepo.ListAccessPoliciesForAccountOnResources(ctx, tenantID, resourceType, resourceIDs, accountID)
	if err != nil {
		return nil, err
	}
	rolePoliciesByResourceID := make(map[string][]*AccessPolicyWithBinding, len(resourceIDs))
	for _, policy := range rolePolicies {
		if policy == nil {
			continue
		}
		rolePoliciesByResourceID[policy.ResourceID] = append(rolePoliciesByResourceID[policy.ResourceID], policy)
	}
	memberPoliciesByResourceID := make(map[string][]*AccessPolicy, len(resourceIDs))
	for _, policy := range memberPolicies {
		if policy == nil || policy.Policy == nil {
			continue
		}
		memberPoliciesByResourceID[policy.ResourceID] = append(memberPoliciesByResourceID[policy.ResourceID], policy.Policy)
	}
	result := make([]*ResourcePermissionKeys, 0, len(resourceIDs))
	for _, resourceID := range resourceIDs {
		rolePolicies := rolePoliciesByResourceID[resourceID]
		memberPolicies := memberPoliciesByResourceID[resourceID]
		_, allowed := allowedSet[resourceID]
		keys := []string{}
		if allowed {
			keys = resolveResourcePermissionKeys(rolePolicies, memberPolicies, defaultPermissionKeys)
		}
		result = append(result, &ResourcePermissionKeys{
			ResourceID:     resourceID,
			PermissionKeys: keys,
		})
	}
	return result, nil
}

func (uc *RBACUsecase) listRoleResourcePermissionKeys(ctx context.Context, resourceType RBACResourceType, roleIDs []string) ([]string, error) {
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) == 0 {
		return []string{}, nil
	}
	roles, err := uc.repo.GetRolesByIDs(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	return roleResourcePermissionKeys(resourceType, roles), nil
}

func roleResourcePermissionKeys(resourceType RBACResourceType, roles []*RBACRole) []string {
	allowedKeys := resourcePermissionKeys(resourceType)
	granted := make(map[string]struct{})
	for _, role := range roles {
		if role == nil {
			continue
		}
		if isResourceAccessAdministrator(role) {
			return ListAccessPolicyPermissionKeys(resourceType)
		}
		for _, permissionKey := range role.PermissionKeys {
			trimmed := strings.TrimSpace(permissionKey)
			if trimmed == "" {
				continue
			}
			if _, ok := allowedKeys[trimmed]; !ok {
				continue
			}
			granted[trimmed] = struct{}{}
		}
	}
	return mapKeysSorted(granted)
}

func resourcePermissionKeys(resourceType RBACResourceType) map[string]struct{} {
	if set, ok := resourceACLKeySets[resourceType]; ok {
		return set
	}
	return map[string]struct{}{}
}

func aggregatePermissionKeysFromPolicies(rolePolicies []*AccessPolicyWithBinding, memberPolicies []*AccessPolicy, defaultPermissionKeys []string) []string {
	granted := make(map[string]struct{})
	addPermissionKeys := func(keys []string) {
		for _, permissionKey := range keys {
			trimmed := strings.TrimSpace(permissionKey)
			if trimmed == "" {
				continue
			}
			granted[trimmed] = struct{}{}
		}
	}
	addPermissionKeys(defaultPermissionKeys)
	for _, item := range rolePolicies {
		if item == nil || item.Policy == nil {
			continue
		}
		if item.Policy.IsDefault {
			continue
		}
		addPermissionKeys(item.Policy.PermissionKeys)
	}
	for _, item := range memberPolicies {
		if item == nil {
			continue
		}
		if item.IsDefault {
			continue
		}
		addPermissionKeys(item.PermissionKeys)
	}
	return mapKeysSorted(granted)
}

func (uc *RBACUsecase) ReplaceBindingsByAccount(ctx context.Context, tenantID, accountID string, roleIDs []string) ([]*RBACRole, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return nil, invalidArgument("account_id is required")
	}
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) > 0 {
		count, err := uc.repo.CountRolesByIDs(ctx, tenantID, roleIDs)
		if err != nil {
			return nil, err
		}
		if count != len(roleIDs) {
			return nil, invalidArgument("one or more role_ids do not exist")
		}
	}
	if err := uc.ensureWorkspaceOwnerBindingAllowed(ctx, tenantID, accountID, roleIDs); err != nil {
		return nil, err
	}
	if _, err := uc.repo.ReplaceBindingsByAccount(ctx, tenantID, accountID, roleIDs); err != nil {
		return nil, err
	}
	if err := uc.ensureBuiltinAccessPoliciesOnce(ctx, tenantID); err != nil {
		return nil, err
	}
	if err := uc.createBindingAudit(ctx, tenantID, getAuditAccountIDFromCtx(ctx), accountID, roleIDs); err != nil {
		return nil, err
	}
	return uc.ListBoundRoles(ctx, tenantID, accountID)
}

func (uc *RBACUsecase) ensureBuiltinAccessPoliciesOnce(ctx context.Context, tenantID string) error {
	if uc.accessPolicyRepo == nil {
		return nil
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return invalidArgument("tenant_id is required")
	}
	if uc.isAccessPolicySeededTenantCached(tenantID) {
		return nil
	}
	_, err, _ := uc.accessPolicySeedGroup.Do(tenantID, func() (any, error) {
		if uc.isAccessPolicySeededTenantCached(tenantID) {
			return nil, nil
		}
		if err := uc.accessPolicyRepo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
			return nil, err
		}
		if err := uc.accessPolicyRepo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID); err != nil {
			return nil, err
		}
		uc.markAccessPolicySeededTenantCached(tenantID)
		return nil, nil
	})
	if err != nil {
		return err
	}
	return nil
}

func (uc *RBACUsecase) isAccessPolicySeededTenantCached(tenantID string) bool {
	uc.accessPolicySeedMu.Lock()
	defer uc.accessPolicySeedMu.Unlock()
	if uc.accessPolicySeededTenants == nil {
		return false
	}
	_, ok := uc.accessPolicySeededTenants[tenantID]
	return ok
}

func (uc *RBACUsecase) markAccessPolicySeededTenantCached(tenantID string) {
	uc.accessPolicySeedMu.Lock()
	defer uc.accessPolicySeedMu.Unlock()
	if uc.accessPolicySeededTenants == nil {
		uc.accessPolicySeededTenants = map[string]struct{}{}
	}
	if _, ok := uc.accessPolicySeededTenants[tenantID]; ok {
		return
	}
	if len(uc.accessPolicySeedOrder) >= maxAccessPolicySeededTenantCacheSize {
		evicted := uc.accessPolicySeedOrder[0]
		delete(uc.accessPolicySeededTenants, evicted)
		copy(uc.accessPolicySeedOrder, uc.accessPolicySeedOrder[1:])
		uc.accessPolicySeedOrder = uc.accessPolicySeedOrder[:len(uc.accessPolicySeedOrder)-1]
	}
	uc.accessPolicySeededTenants[tenantID] = struct{}{}
	uc.accessPolicySeedOrder = append(uc.accessPolicySeedOrder, tenantID)
}

// DeleteBindingsByAccount removes every user ↔ role edge for accountID in the
// tenant. Called from the member-removal flow so a removed member's role
// membership does not outlive their membership.
func (uc *RBACUsecase) DeleteBindingsByAccount(ctx context.Context, tenantID, accountID string) error {
	tenantID = strings.TrimSpace(tenantID)
	accountID = strings.TrimSpace(accountID)
	if tenantID == "" || accountID == "" {
		return rbacerrors.ErrorInvalidID
	}
	return uc.repo.DeleteBindingsByAccount(ctx, tenantID, accountID)
}

func (uc *RBACUsecase) ensureWorkspaceOwnerBindingAllowed(ctx context.Context, tenantID, accountID string, roleIDs []string) error {
	if len(roleIDs) == 0 {
		return nil
	}
	ownerRole, err := uc.getBuiltinWorkspaceRoleByName(ctx, tenantID, workspaceOwnerRBACRoleName)
	if err != nil {
		return err
	}
	if !slices.Contains(roleIDs, ownerRole.ID) {
		return nil
	}
	currentOwnerCount, err := uc.repo.CountBindingsByRoleID(ctx, tenantID, ownerRole.ID)
	if err != nil {
		return err
	}
	if currentOwnerCount == 0 {
		return nil
	}
	currentRoles, err := uc.ListBoundRoles(ctx, tenantID, accountID)
	if err != nil {
		return err
	}
	for _, role := range currentRoles {
		if role != nil && role.ID == ownerRole.ID {
			return nil
		}
	}
	return rbacerrors.ErrorWorkspaceAlreadyHasOwner
}

func (uc *RBACUsecase) ListRoles(ctx context.Context, tenantID string, opt RBACListOption) ([]*RBACRole, *pagination.Pagination, error) {
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	roles, page, err := uc.repo.ListRoles(ctx, tenantID, opt)
	if err != nil {
		return nil, nil, err
	}
	SortRBACRoles(roles)
	return roles, page, nil
}

func (uc *RBACUsecase) GetRole(ctx context.Context, tenantID, id string) (*RBACRole, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetRole(ctx, tenantID, id)
}

func (uc *RBACUsecase) GetRoleByID(ctx context.Context, id string) (*RBACRole, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetRoleByID(ctx, id)
}

func (uc *RBACUsecase) GetRolesByIDs(ctx context.Context, ids []string) ([]*RBACRole, error) {
	if len(ids) == 0 {
		return []*RBACRole{}, nil
	}
	return uc.repo.GetRolesByIDs(ctx, ids)
}

func (uc *RBACUsecase) GetAccountByID(ctx context.Context, id string) (*RBACAccount, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return &RBACAccount{
		ID: id,
	}, nil
}

func (uc *RBACUsecase) GetAccountsByIDs(ctx context.Context, ids []string) ([]*RBACAccount, error) {
	if len(ids) == 0 {
		return []*RBACAccount{}, nil
	}
	out := make([]*RBACAccount, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		out = append(out, &RBACAccount{
			ID: id,
		})
	}
	return out, nil
}

func (uc *RBACUsecase) ListRoleTemplates(ctx context.Context, opt RBACListOption) ([]*RBACRoleTemplate, *pagination.Pagination, error) {
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return uc.repo.ListRoleTemplates(ctx, opt)
}

func (uc *RBACUsecase) GetRoleTemplate(ctx context.Context, id string) (*RBACRoleTemplate, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetRoleTemplate(ctx, id)
}

func (uc *RBACUsecase) CreateRole(ctx context.Context, role *RBACRole) (*RBACRole, error) {
	role.TenantID = strings.TrimSpace(role.TenantID)
	role.Type = RBACRoleType(strings.TrimSpace(string(role.Type)))
	role.Category = RBACRoleCategoryGlobalCustom
	role.Name = strings.TrimSpace(role.Name)
	role.Description = strings.TrimSpace(role.Description)
	role.PermissionKeys = rolePermissionKeysForSave(role.PermissionKeys)
	if err := validateRBACRoleFields(role, false); err != nil {
		return nil, err
	}
	exists, err := uc.repo.RoleNameExists(ctx, role.TenantID, role.Type, role.Name)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, rbacerrors.ErrorRBACRoleAlreadyExists
	}
	saved, err := uc.repo.CreateRole(ctx, role)
	if err != nil {
		return nil, err
	}
	if err := uc.createRoleAudit(ctx, saved.TenantID, getAuditAccountIDFromCtx(ctx), "rbac_role_created", "create", saved); err != nil {
		return nil, err
	}
	return saved, nil
}

func (uc *RBACUsecase) CreateRoleTemplate(ctx context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	role.Type = RBACRoleType(strings.TrimSpace(string(role.Type)))
	role.Category = RBACRoleCategoryGlobalCustom
	role.Name = strings.TrimSpace(role.Name)
	role.Description = strings.TrimSpace(role.Description)
	role.PermissionKeys = rolePermissionKeysForSave(role.PermissionKeys)
	if !isValidRBACRoleType(role.Type) || !isValidRBACRoleCategory(role.Category) || role.Name == "" {
		return nil, invalidArgument("role template type, category and name are required")
	}
	if err := validateRBACRolePermissionKeys(role.Type, role.PermissionKeys); err != nil {
		return nil, err
	}
	exists, err := uc.repo.RoleTemplateNameExists(ctx, role.Type, role.Name)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, rbacerrors.ErrorRBACRoleTemplateAlreadyExists
	}
	saved, err := uc.repo.CreateRoleTemplate(ctx, role)
	if err != nil {
		return nil, err
	}
	if err := uc.createRoleTemplateAudit(ctx, getAuditAccountIDFromCtx(ctx), "rbac_role_template_created", "create", saved); err != nil {
		return nil, err
	}
	return saved, nil
}

// UpdateRole edits a workspace-scoped role. Per PRD §3 说明 and §4.1.1:
// system-default roles inside a workspace are READ-ONLY (name /
// description / permission_keys can't be changed). Only
// category=global_custom roles are editable here.
func (uc *RBACUsecase) UpdateRole(ctx context.Context, role *RBACRole) (*RBACRole, error) {
	role.ID = strings.TrimSpace(role.ID)
	role.TenantID = strings.TrimSpace(role.TenantID)
	role.Type = RBACRoleType(strings.TrimSpace(string(role.Type)))
	role.Name = strings.TrimSpace(role.Name)
	role.Description = strings.TrimSpace(role.Description)
	role.PermissionKeys = rolePermissionKeysForSave(role.PermissionKeys)
	existingRole, err := uc.repo.GetRole(ctx, role.TenantID, role.ID)
	if err != nil {
		return nil, err
	}
	if existingRole != nil && (existingRole.IsBuiltin || existingRole.Category == RBACRoleCategoryGlobalSystemDefault) {
		return nil, rbacerrors.ErrorRBACRoleBuiltinUpdateForbidden
	}
	role.Category = RBACRoleCategoryGlobalCustom
	if err := validateRBACRoleFields(role, true); err != nil {
		return nil, err
	}
	if existingRole != nil && role.Name != existingRole.Name {
		exists, err := uc.repo.RoleNameExists(ctx, role.TenantID, role.Type, role.Name)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, rbacerrors.ErrorRBACRoleAlreadyExists
		}
	}
	saved, err := uc.repo.UpdateRole(ctx, role)
	if err != nil {
		return nil, err
	}
	if err := uc.createRoleAudit(ctx, saved.TenantID, getAuditAccountIDFromCtx(ctx), "rbac_role_updated", "update", saved); err != nil {
		return nil, err
	}
	return saved, nil
}

// CopyRole duplicates an existing workspace role. The copy gets a fresh id,
// a derived unique name ("<original> copy", "<original> copy 2", …), the
// original's template lineage, member bindings and per-resource access-policy
// bindings. The original's workspace access rules become permission keys on
// the copy instead of rule bindings, because the role page only edits keys and
// a copied rule would keep granting what an admin unticks.
func (uc *RBACUsecase) CopyRole(ctx context.Context, tenantID, id string, copyMember bool) (*RBACRole, error) {
	src, err := uc.GetRole(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, rbacerrors.ErrorRBACRoleNotFound
	}
	newName, err := uc.generateRoleCopyName(ctx, tenantID, src.Type, src.Name)
	if err != nil {
		return nil, err
	}
	rules, err := uc.listWorkspaceRulesForRole(ctx, tenantID, src.ID)
	if err != nil {
		return nil, err
	}
	clone := &RBACRole{
		TenantID:       tenantID,
		Type:           src.Type,
		Category:       RBACRoleCategoryGlobalCustom,
		RoleTemplateID: src.RoleTemplateID,
		Name:           newName,
		Description:    src.Description,
		PermissionKeys: deduplicateStrings(append(slices.Clone(src.PermissionKeys), aggregatePermissionKeysFromPolicies(rules, nil, nil)...)),
		IsBuiltin:      false,
	}
	copied, err := uc.CreateRole(ctx, clone)
	if err != nil {
		return nil, err
	}
	if err := uc.copyRoleAssociations(ctx, tenantID, src.ID, copied.ID, copyMember); err != nil {
		if deleteErr := uc.DeleteRole(ctx, tenantID, copied.ID); deleteErr != nil {
			return nil, fmt.Errorf("%w: cleanup failed: %v", err, deleteErr)
		}
		return nil, err
	}
	return copied, nil
}

func (uc *RBACUsecase) copyRoleAssociations(ctx context.Context, tenantID, sourceRoleID, targetRoleID string, copyMember bool) error {
	if uc.repo != nil && copyMember {
		if err := uc.copyRoleMemberBindings(ctx, tenantID, sourceRoleID, targetRoleID); err != nil {
			return err
		}
	}
	if uc.accessPolicyRepo != nil {
		if err := uc.copyRoleAccessPolicyBindings(ctx, tenantID, sourceRoleID, targetRoleID); err != nil {
			return err
		}
	}
	return nil
}

func (uc *RBACUsecase) listWorkspaceRulesForRole(ctx context.Context, tenantID, roleID string) ([]*AccessPolicyWithBinding, error) {
	if uc.accessPolicyRepo == nil {
		return nil, nil
	}
	var rules []*AccessPolicyWithBinding
	for _, resourceType := range ListACLScopedResourceTypes() {
		found, err := uc.accessPolicyRepo.ListWorkspaceAccessPoliciesForRoles(ctx, tenantID, resourceType, []string{roleID})
		if err != nil {
			return nil, err
		}
		rules = append(rules, found...)
	}
	return rules, nil
}

func (uc *RBACUsecase) copyRoleMemberBindings(ctx context.Context, tenantID, sourceRoleID, targetRoleID string) error {
	bindings, err := uc.repo.ListBindingsByRoleID(ctx, tenantID, sourceRoleID)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		return nil
	}
	for _, accountID := range deduplicateStrings(toAccountIDsFromBindings(bindings)) {
		if _, err := uc.repo.CreateBindingsByAccount(ctx, tenantID, accountID, []string{targetRoleID}); err != nil {
			return err
		}
	}
	return nil
}

func (uc *RBACUsecase) copyRoleAccessPolicyBindings(ctx context.Context, tenantID, sourceRoleID, targetRoleID string) error {
	for _, resourceType := range ListACLScopedResourceTypes() {
		resourceIDs, err := uc.accessPolicyRepo.ListResourceIDsWithAttachments(ctx, tenantID, resourceType)
		if err != nil {
			return err
		}
		for _, resourceID := range resourceIDs {
			policies, err := uc.accessPolicyRepo.ListAccessPoliciesForRolesOnResource(ctx, tenantID, resourceType, resourceID, []string{sourceRoleID})
			if err != nil {
				return err
			}
			seenPolicies := make(map[string]struct{}, len(policies))
			for _, policyBinding := range policies {
				if policyBinding == nil || policyBinding.Policy == nil || strings.TrimSpace(policyBinding.Policy.ID) == "" {
					continue
				}
				policyID := policyBinding.Policy.ID
				if _, ok := seenPolicies[policyID]; ok {
					continue
				}
				seenPolicies[policyID] = struct{}{}
				roleBindings, err := uc.accessPolicyRepo.ListAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, policyID)
				if err != nil {
					return err
				}
				roleIDs := make([]string, 0, len(roleBindings)+1)
				for _, binding := range roleBindings {
					if binding == nil || strings.TrimSpace(binding.RoleID) == "" {
						continue
					}
					roleIDs = append(roleIDs, binding.RoleID)
				}
				roleIDs = append(roleIDs, targetRoleID)
				roleIDs = deduplicateStrings(roleIDs)
				if _, err := uc.accessPolicyRepo.ReplaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, policyID, roleIDs); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func toAccountIDsFromBindings(bindings []*RBACBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if binding == nil || strings.TrimSpace(binding.AccountID) == "" {
			continue
		}
		out = append(out, binding.AccountID)
	}
	return out
}

// UpdateRoleTemplate edits a global role template. Per PRD §4.1.1
// system-default templates only expose `description` in the admin
// console — any attempt to change `name` / `permission_keys` / `type`
// is silently reverted to the existing values so the RPC still succeeds
// for idempotent frontends that round-trip the whole payload.
func (uc *RBACUsecase) UpdateRoleTemplate(ctx context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	role.ID = strings.TrimSpace(role.ID)
	role.Type = RBACRoleType(strings.TrimSpace(string(role.Type)))
	role.Name = strings.TrimSpace(role.Name)
	role.Description = strings.TrimSpace(role.Description)
	role.PermissionKeys = rolePermissionKeysForSave(role.PermissionKeys)
	existingRole, err := uc.repo.GetRoleTemplate(ctx, role.ID)
	if err != nil {
		return nil, err
	}
	if existingRole == nil {
		return nil, rbacerrors.ErrorRBACRoleTemplateNotFound
	}
	role.Category = RBACRoleCategoryGlobalCustom
	if existingRole.Category == RBACRoleCategoryGlobalSystemDefault {
		role.Category = RBACRoleCategoryGlobalSystemDefault
		role.IsBuiltin = existingRole.IsBuiltin
	}
	if existingRole.IsBuiltin || existingRole.Category == RBACRoleCategoryGlobalSystemDefault {
		// Only description may change.
		role.Type = existingRole.Type
		role.Name = existingRole.Name
		role.PermissionKeys = append([]string(nil), existingRole.PermissionKeys...)
	}
	switch {
	case role.ID == "":
		return nil, invalidArgument("role template id is required")
	case !isValidRBACRoleType(role.Type):
		return nil, invalidArgument(fmt.Sprintf("invalid role type: %q", role.Type))
	case !isValidRBACRoleCategory(role.Category):
		return nil, invalidArgument(fmt.Sprintf("invalid role category: %q", role.Category))
	case role.Name == "":
		return nil, invalidArgument("role template name is required")
	}
	// Skip permission key validation for built-in/system-default templates:
	// their keys are sourced from the DB, not from user input.
	if !existingRole.IsBuiltin && existingRole.Category != RBACRoleCategoryGlobalSystemDefault {
		if err := validateRBACRolePermissionKeys(role.Type, role.PermissionKeys); err != nil {
			return nil, err
		}
	}
	if existingRole.Category != RBACRoleCategoryGlobalSystemDefault && role.Name != existingRole.Name {
		exists, err := uc.repo.RoleTemplateNameExists(ctx, role.Type, role.Name)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, rbacerrors.ErrorRBACRoleTemplateAlreadyExists
		}
	}
	saved, err := uc.repo.UpdateRoleTemplate(ctx, role)
	if err != nil {
		return nil, err
	}
	if err := uc.createRoleTemplateAudit(ctx, getAuditAccountIDFromCtx(ctx), "rbac_role_template_updated", "update", saved); err != nil {
		return nil, err
	}
	return saved, nil
}

// generateRoleCopyName returns a non-colliding "<base> copy[ N]" name for
// a workspace role copy.
func (uc *RBACUsecase) generateRoleCopyName(ctx context.Context, tenantID string, roleType RBACRoleType, baseName string) (string, error) {
	baseName = strings.TrimSpace(baseName)
	if baseName == "" {
		return "", invalidArgument("role name must not be empty")
	}
	candidate := baseName + " copy"
	for i := 2; i <= 100; i++ {
		exists, err := uc.repo.RoleNameExists(ctx, tenantID, roleType, candidate)
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s copy %d", baseName, i)
	}
	return "", invalidArgument("failed to generate a unique role copy name")
}

// DeleteRole removes a workspace role and cascades all rows that still
// point at its role_id in the tenant. System-default roles cannot be
// deleted.
func (uc *RBACUsecase) DeleteRole(ctx context.Context, tenantID, id string) error {
	if strings.TrimSpace(id) == "" {
		return rbacerrors.ErrorInvalidID
	}
	role, err := uc.repo.GetRole(ctx, tenantID, id)
	if err != nil {
		if errors.Is(err, rbacerrors.ErrorRBACRoleNotFound) {
			return nil
		}
		return err
	}
	if role == nil {
		return nil
	}
	if role.Category == RBACRoleCategoryGlobalSystemDefault {
		return rbacerrors.ErrorRBACRoleBuiltinDeleteForbidden
	}
	if err := uc.repo.DeleteRole(ctx, tenantID, id); err != nil {
		if errors.Is(err, rbacerrors.ErrorRBACRoleNotFound) {
			return nil
		}
		return err
	}
	return uc.createRoleAudit(ctx, tenantID, getAuditAccountIDFromCtx(ctx), "rbac_role_deleted", "delete", role)
}

// DeleteRoleTemplate removes a role template and clears any admin-console
// access-policy template default bindings that still point at it.
func (uc *RBACUsecase) DeleteRoleTemplate(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return rbacerrors.ErrorInvalidID
	}
	role, err := uc.repo.GetRoleTemplate(ctx, id)
	if err != nil {
		if err == rbacerrors.ErrorRBACRoleTemplateNotFound {
			return nil
		}
		return err
	}
	if role == nil {
		return nil
	}
	if role.Category == RBACRoleCategoryGlobalSystemDefault {
		return rbacerrors.ErrorRBACRoleTemplateBuiltinDeleteForbidden
	}
	if uc.accessPolicyTemplateRepo != nil {
		if err := uc.accessPolicyTemplateRepo.DeleteTemplateRoleBindingsByRoleTemplateID(ctx, role.ID); err != nil {
			return err
		}
	}
	if err := uc.repo.DeleteRoleTemplate(ctx, id); err != nil {
		if err == rbacerrors.ErrorRBACRoleTemplateNotFound {
			return nil
		}
		return err
	}
	return uc.createRoleTemplateAudit(ctx, getAuditAccountIDFromCtx(ctx), "rbac_role_template_deleted", "delete", role)
}

// BootstrapGlobalTemplatesToTenant ensures the tenant has:
//  1. every global role template copied into the tenant's rbac_roles table
//  2. the built-in access policies seeded via the access-policy repo
func (uc *RBACUsecase) BootstrapGlobalTemplatesToTenant(ctx context.Context, tenantID string) error {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return invalidArgument("tenant_id is required")
	}
	templateRoles, _, err := uc.repo.ListRoleTemplates(ctx, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return err
	}
	existingRoles, _, err := uc.repo.ListRoles(ctx, tenantID, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return err
	}
	existingRoleTemplateIDs := make(map[string]struct{}, len(existingRoles))
	for _, role := range existingRoles {
		if strings.TrimSpace(role.RoleTemplateID) == "" {
			continue
		}
		existingRoleTemplateIDs[role.RoleTemplateID] = struct{}{}
	}
	for _, role := range templateRoles {
		if _, ok := existingRoleTemplateIDs[role.ID]; ok {
			continue
		}
		if _, err := uc.repo.CreateRole(ctx, &RBACRole{
			TenantID:       tenantID,
			RoleTemplateID: role.ID,
			Type:           role.Type,
			Category:       role.Category,
			Name:           role.Name,
			Description:    role.Description,
			PermissionKeys: deduplicateStrings(role.PermissionKeys),
			IsBuiltin:      role.IsBuiltin,
		}); err != nil {
			return err
		}
	}
	if uc.accessPolicyRepo != nil {
		if err := uc.accessPolicyRepo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
			return err
		}
		// Seed workspace-level Access Rules from the admin-console
		// template role bindings (PRD §3.1.4 / §3.3.3). Every new tenant
		// inherits the current default "policy -> roles" mapping.
		if err := uc.accessPolicyRepo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID); err != nil {
			return err
		}
	}
	return nil
}

// BootstrapAndBindWorkspaceOwner bootstraps tenant roles from the global
// templates and binds the concrete workspace.owner role to the provided
// account. Callers should pass the real tenant/account ids; the usecase does
// not re-validate their existence.
func (uc *RBACUsecase) BootstrapAndBindWorkspaceOwner(ctx context.Context, tenantID, accountID string) error {
	tenantID = strings.TrimSpace(tenantID)
	accountID = strings.TrimSpace(accountID)
	if tenantID == "" || accountID == "" {
		return invalidArgument("tenant_id and account_id are required")
	}
	if err := uc.BootstrapGlobalTemplatesToTenant(ctx, tenantID); err != nil {
		return err
	}
	role, err := uc.getBuiltinWorkspaceRoleByName(ctx, tenantID, workspaceOwnerRBACRoleName)
	if err != nil {
		return err
	}
	_, err = uc.ReplaceBindingsByAccount(ctx, tenantID, accountID, []string{role.ID})
	return err
}

func (uc *RBACUsecase) getBuiltinWorkspaceRoleByName(ctx context.Context, tenantID, name string) (*RBACRole, error) {
	roles, _, err := uc.ListRoles(ctx, tenantID, RBACListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
	})
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	for _, role := range roles {
		if role == nil {
			continue
		}
		if strings.TrimSpace(string(role.Type)) == string(RBACRoleTypeWorkspace) &&
			role.IsBuiltin &&
			role.Category == RBACRoleCategoryGlobalSystemDefault &&
			strings.TrimSpace(role.Name) == name {
			return role, nil
		}
	}
	for _, role := range roles {
		if role == nil {
			continue
		}
		if strings.TrimSpace(string(role.Type)) == string(RBACRoleTypeWorkspace) &&
			role.IsBuiltin &&
			role.Category == RBACRoleCategoryGlobalSystemDefault &&
			strings.TrimSpace(role.Name) == workspaceOwnerRBACRoleName {
			return role, nil
		}
	}
	return nil, rbacerrors.ErrorRBACRoleNotFound
}

func validateRBACRoleFields(role *RBACRole, requireID bool) error {
	if role == nil {
		return invalidArgument("role must not be nil")
	}
	if requireID && strings.TrimSpace(role.ID) == "" {
		return rbacerrors.ErrorInvalidID
	}
	if strings.TrimSpace(role.TenantID) == "" || !isValidRBACRoleType(role.Type) || !isValidRBACRoleCategory(role.Category) || strings.TrimSpace(role.Name) == "" {
		return invalidArgument("tenant_id, type, category and name are required")
	}
	return validateRBACRolePermissionKeys(role.Type, role.PermissionKeys)
}

// currentEnterpriseUser extracts the caller identity from the JWT carried
// in ctx. RBAC trusts the upstream identity provider and does not perform
// additional existence or status checks against Dify/enterprise tables.
func (uc *RBACUsecase) currentEnterpriseUser(ctx context.Context) (*RBACAccount, error) {
	userID, err := getUserIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}
	return &RBACAccount{ID: userID}, nil
}

func (uc *RBACUsecase) EnsureCurrentDifyUserCanViewAccessControlInTenant(ctx context.Context, tenantID string) (*RBACAccount, error) {
	return uc.ensureCurrentDifyUserCanAccessControlInTenant(ctx, tenantID, "workspace_role_manage")
}

func (uc *RBACUsecase) EnsureCurrentDifyUserCanManageAccessControlInTenant(ctx context.Context, tenantID string) (*RBACAccount, error) {
	return uc.ensureCurrentDifyUserCanAccessControlInTenant(ctx, tenantID, "workspace_role_manage")
}

func (uc *RBACUsecase) ensureCurrentDifyUserCanAccessControlInTenant(ctx context.Context, tenantID, scene string) (*RBACAccount, error) {
	currentUser, err := uc.currentEnterpriseUser(ctx)
	if err != nil {
		return nil, err
	}
	result, err := uc.CheckAccessForAccount(ctx, tenantID, currentUser.ID, &RBACCheckAccessRequest{
		Scene: scene,
	})
	if err != nil {
		return nil, err
	}
	if !result.Allowed {
		return nil, rbacerrors.ErrorWorkspaceAccessControlForbidden
	}
	return currentUser, nil
}

func (uc *RBACUsecase) EnsureCurrentDifyUserCanManageGlobalRBAC(ctx context.Context) (*RBACAccount, error) {
	return uc.currentEnterpriseUser(ctx)
}

var datasetResourceScenes = map[string]string{
	"dataset_preview":           RBACPermissionDatasetACLPreview,
	"dataset_readonly":          RBACPermissionDatasetACLReadonly,
	"dataset_edit":              RBACPermissionDatasetACLEdit,
	"dataset_import_export_dsl": RBACPermissionDatasetACLImportExportDSL,
	"dataset_pipeline_test":     RBACPermissionDatasetACLPipelineTest,
	"dataset_document_download": RBACPermissionDatasetACLDocumentDownload,
	"dataset_retrieval_recall":  RBACPermissionDatasetACLRetrievalRecall,
	"dataset_use":               RBACPermissionDatasetACLUse,
	"dataset_delete_file":       RBACPermissionDatasetACLDeleteFile,
	"dataset_pipeline_release":  RBACPermissionDatasetACLPipelineRelease,
	"dataset_delete":            RBACPermissionDatasetACLDelete,
	"dataset_access_config":     RBACPermissionDatasetACLAccessConfig,
}

// resolveRBACCheckAccessRequest maps an HTTP scene to (scope, permission_key,
// resource_type, resource_id). Scene names come from gateway/rbac/filter.go.
func resolveRBACCheckAccessRequest(req *RBACCheckAccessRequest) (RBACPermissionScope, string, RBACResourceType, string, error) {
	if req == nil {
		return "", "", "", "", invalidArgument("request must not be nil")
	}
	scene := strings.TrimSpace(req.Scene)
	resourceType := RBACResourceType(strings.TrimSpace(string(req.ResourceType)))
	resourceID := strings.TrimSpace(req.ResourceID)

	if scene == "" {
		return "", "", "", "", invalidArgument("scene is required")
	}

	switch scene {
	case "workspace_member_manage":
		return RBACPermissionScopeFunction, RBACPermissionWorkspaceMemberManage, "", "", nil
	case "workspace_role_manage":
		return RBACPermissionScopeFunction, RBACPermissionWorkspaceRoleManage, "", "", nil
	case "channel_manage":
		return RBACPermissionScopeFunction, RBACPermissionChannelManage, "", "", nil
	case "contact_manage":
		return RBACPermissionScopeFunction, RBACPermissionContactManage, "", "", nil
	case "contact_view":
		return RBACPermissionScopeFunction, RBACPermissionContactView, "", "", nil
	case "api_extension_manage":
		return RBACPermissionScopeFunction, RBACPermissionAPIExtensionManage, "", "", nil
	case "ip_policy_view":
		return RBACPermissionScopeFunction, RBACPermissionIPPolicyView, "", "", nil
	case "ip_policy_manage":
		return RBACPermissionScopeFunction, RBACPermissionIPPolicyManage, "", "", nil
	case "customization_manage":
		return RBACPermissionScopeFunction, RBACPermissionCustomizationManage, "", "", nil
	case "snippets_create_and_modify":
		return RBACPermissionScopeFunction, RBACPermissionSnippetsCreateAndModify, "", "", nil
	case "snippets_management":
		return RBACPermissionScopeFunction, RBACPermissionSnippetsManagement, "", "", nil
	case "credential_use":
		return RBACPermissionScopeFunction, RBACPermissionCredentialUse, "", "", nil
	case "credential_create":
		return RBACPermissionScopeFunction, RBACPermissionCredentialCreate, "", "", nil
	case "credential_manage":
		return RBACPermissionScopeFunction, RBACPermissionCredentialManage, "", "", nil
	case "plugin_install":
		return RBACPermissionScopeFunction, RBACPermissionPluginInstall, "", "", nil
	case "plugin_preferences":
		return RBACPermissionScopeFunction, RBACPermissionPluginPreferences, "", "", nil
	case "plugin_model_config":
		return RBACPermissionScopeFunction, RBACPermissionPluginModelConfig, "", "", nil
	case "plugin_delete":
		return RBACPermissionScopeFunction, RBACPermissionPluginDelete, "", "", nil
	case "plugin_debug":
		return RBACPermissionScopeFunction, RBACPermissionPluginDebug, "", "", nil
	case "tool_manage":
		return RBACPermissionScopeFunction, RBACPermissionToolManage, "", "", nil
	case "mcp_manage":
		return RBACPermissionScopeFunction, RBACPermissionMCPManage, "", "", nil
	case "agent_create":
		return RBACPermissionScopeFunction, RBACPermissionAgentCreate, "", "", nil
	case "agent_tag_manage":
		return RBACPermissionScopeFunction, RBACPermissionAgentTagManage, "", "", nil
	case "skill_view":
		return RBACPermissionScopeFunction, RBACPermissionSkillView, "", "", nil
	case "skill_edit":
		return RBACPermissionScopeFunction, RBACPermissionSkillEdit, "", "", nil
	case "skill_publish":
		return RBACPermissionScopeFunction, RBACPermissionSkillPublish, "", "", nil
	case "skill_delete":
		return RBACPermissionScopeFunction, RBACPermissionSkillDelete, "", "", nil
	case "app_create_and_management":
		return RBACPermissionScopeFunction, RBACPermissionAppCreate, "", "", nil
	case "app_tag_manage":
		return RBACPermissionScopeFunction, RBACPermissionAppTagManage, "", "", nil
	case "app_library_access":
		return RBACPermissionScopeFunction, RBACPermissionAppLibraryAccess, "", "", nil
	case "dataset_create_and_management":
		return RBACPermissionScopeFunction, RBACPermissionDatasetCreate, "", "", nil
	case "dataset_tag_manage":
		return RBACPermissionScopeFunction, RBACPermissionDatasetTagManage, "", "", nil
	case "dataset_external_connect":
		return RBACPermissionScopeFunction, RBACPermissionDatasetExternalConnect, "", "", nil
	case "dataset_api_key_manage":
		return RBACPermissionScopeFunction, RBACPermissionDatasetAPIKeyManage, "", "", nil
	case "billing_view":
		return RBACPermissionScopeFunction, RBACPermissionBillingView, "", "", nil
	case "billing_subscription_manage":
		return RBACPermissionScopeFunction, RBACPermissionBillingSubscriptionManage, "", "", nil
	case "billing_manage":
		return RBACPermissionScopeFunction, RBACPermissionBillingManage, "", "", nil
	case "app_deploy":
		if resourceType != "" && resourceType != RBACResourceTypeApp {
			return "", "", "", "", invalidArgument(fmt.Sprintf("scene %q requires resource_type=app", scene))
		}
		if resourceID == "" {
			return "", "", "", "", invalidArgument("resource_id is required")
		}
		return RBACPermissionScopeResource, RBACPermissionAppACLDeploy, RBACResourceTypeApp, resourceID, nil
	}

	appScenes := map[string]string{
		"app_preview":             RBACPermissionAppACLPreview,
		"app_view_layout":         RBACPermissionAppACLViewLayout,
		"app_test_and_run":        RBACPermissionAppACLTestAndRun,
		"app_edit":                RBACPermissionAppACLEdit,
		"app_import_export_dsl":   RBACPermissionAppACLImportExportDSL,
		"app_delete":              RBACPermissionAppACLDelete,
		"app_release_and_version": RBACPermissionAppACLReleaseAndVersion,
		"app_monitor":             RBACPermissionAppACLMonitor,
		"app_tracing_config":      RBACPermissionAppACLTracingConfig,
		"app_log_and_annotation":  RBACPermissionAppACLLogAndAnnotation,
		"app_access_config":       RBACPermissionAppACLAccessConfig,
		"access_point_view":       RBACPermissionAppACLAccessPointView,
		"access_point_manage":     RBACPermissionAppACLAccessPointManage,
	}
	if key, ok := appScenes[scene]; ok {
		if resourceType != "" && resourceType != RBACResourceTypeApp {
			return "", "", "", "", invalidArgument(fmt.Sprintf("scene %q requires resource_type=app", scene))
		}
		if resourceID == "" {
			if scene == "app_import_export_dsl" {
				return RBACPermissionScopeFunction, RBACPermissionAppCreate, "", "", nil
			}
			return RBACPermissionScopeFunction, key, "", "", nil
		}
		return RBACPermissionScopeResource, key, RBACResourceTypeApp, resourceID, nil
	}

	if key, ok := datasetResourceScenes[scene]; ok {
		if resourceType != "" && resourceType != RBACResourceTypeDataset {
			return "", "", "", "", invalidArgument(fmt.Sprintf("scene %q requires resource_type=dataset", scene))
		}
		if resourceID == "" {
			if scene == "dataset_import_export_dsl" {
				return RBACPermissionScopeFunction, RBACPermissionDatasetCreate, "", "", nil
			}
			if key == RBACPermissionDatasetACLAccessConfig {
				// Dify supplies the dataset type when checking initial space sharing.
				return RBACPermissionScopeFunction, key, resourceType, "", nil
			}
			return RBACPermissionScopeFunction, key, "", "", nil
		}
		return RBACPermissionScopeResource, key, RBACResourceTypeDataset, resourceID, nil
	}

	agentScenes := map[string]string{
		"agent_preview":             RBACPermissionAgentACLPreview,
		"agent_edit":                RBACPermissionAgentACLEdit,
		"agent_test_and_run":        RBACPermissionAgentACLTestAndRun,
		"agent_release_and_version": RBACPermissionAgentACLReleaseAndVersion,
		"agent_access_point_view":   RBACPermissionAgentACLAccessPointView,
		"agent_access_point_manage": RBACPermissionAgentACLAccessPointManage,
		"agent_log_manage":          RBACPermissionAgentACLLogManage,
		"agent_monitor":             RBACPermissionAgentACLMonitor,
		"agent_access_config":       RBACPermissionAgentACLAccessConfig,
		"agent_import_export_dsl":   RBACPermissionAgentACLImportExportDSL,
		"agent_delete":              RBACPermissionAgentACLDelete,
	}
	if key, ok := agentScenes[scene]; ok {
		if resourceType != "" && resourceType != RBACResourceTypeAgent {
			return "", "", "", "", invalidArgument(fmt.Sprintf("scene %q requires resource_type=agent", scene))
		}
		if resourceID == "" {
			if scene == "agent_import_export_dsl" {
				return RBACPermissionScopeFunction, RBACPermissionAgentCreate, "", "", nil
			}
			return RBACPermissionScopeFunction, key, "", "", nil
		}
		return RBACPermissionScopeResource, key, RBACResourceTypeAgent, resourceID, nil
	}
	return "", "", "", "", invalidArgument(fmt.Sprintf("unsupported scene: %q", scene))
}

func deduplicateStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		normalized := strings.TrimSpace(item)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result
}

func mapKeysSorted(items map[string]struct{}) []string {
	result := make([]string, 0, len(items))
	for item := range items {
		result = append(result, item)
	}
	sort.Strings(result)
	return result
}

const globalRBACAuditTenantID = "00000000-0000-0000-0000-000000000000"

func buildRBACRoleAuditDetail(role *RBACRole) string {
	if role == nil {
		return "{}"
	}
	payload := struct {
		ID             string           `json:"id,omitempty"`
		TenantID       string           `json:"tenant_id,omitempty"`
		Type           RBACRoleType     `json:"type"`
		Category       RBACRoleCategory `json:"category"`
		RoleTemplateID string           `json:"role_template_id"`
		Name           string           `json:"name"`
		Description    string           `json:"description"`
		PermissionKeys []string         `json:"permission_keys"`
		IsBuiltin      bool             `json:"is_builtin"`
	}{
		ID:             role.ID,
		TenantID:       role.TenantID,
		Type:           role.Type,
		Category:       role.Category,
		RoleTemplateID: role.RoleTemplateID,
		Name:           role.Name,
		Description:    role.Description,
		PermissionKeys: append([]string(nil), role.PermissionKeys...),
		IsBuiltin:      role.IsBuiltin,
	}
	return mustMarshalRBACAuditDetail(payload)
}

func buildRBACRoleTemplateAuditDetail(role *RBACRoleTemplate) string {
	if role == nil {
		return "{}"
	}
	payload := struct {
		ID             string           `json:"id,omitempty"`
		Type           RBACRoleType     `json:"type"`
		Category       RBACRoleCategory `json:"category"`
		Name           string           `json:"name"`
		Description    string           `json:"description"`
		PermissionKeys []string         `json:"permission_keys"`
		IsBuiltin      bool             `json:"is_builtin"`
	}{
		ID:             role.ID,
		Type:           role.Type,
		Category:       role.Category,
		Name:           role.Name,
		Description:    role.Description,
		PermissionKeys: append([]string(nil), role.PermissionKeys...),
		IsBuiltin:      role.IsBuiltin,
	}
	return mustMarshalRBACAuditDetail(payload)
}

func buildRBACBindingAuditDetail(targetAccountID string, roleIDs []string) string {
	payload := struct {
		TargetAccountID string   `json:"target_account_id"`
		RoleIDs         []string `json:"role_ids"`
	}{
		TargetAccountID: targetAccountID,
		RoleIDs:         append([]string(nil), roleIDs...),
	}
	return mustMarshalRBACAuditDetail(payload)
}

func mustMarshalRBACAuditDetail(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func getAuditAccountIDFromCtx(ctx context.Context) string {
	accountID, err := getUserIDFromCtx(ctx)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(accountID)
}

func (uc *RBACUsecase) createRoleAudit(ctx context.Context, tenantID, accountID, eventType, action string, role *RBACRole) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(accountID) == "" || role == nil {
		return nil
	}
	_, err := uc.repo.CreateAudit(ctx, &RBACAudit{
		TenantID:     tenantID,
		AccountID:    accountID,
		EventType:    eventType,
		ResourceType: RBACResourceType(role.Type),
		Action:       action,
		Detail:       buildRBACRoleAuditDetail(role),
	})
	return err
}

func (uc *RBACUsecase) createRoleTemplateAudit(ctx context.Context, accountID, eventType, action string, role *RBACRoleTemplate) error {
	if strings.TrimSpace(accountID) == "" || role == nil {
		return nil
	}
	_, err := uc.repo.CreateAudit(ctx, &RBACAudit{
		TenantID:     globalRBACAuditTenantID,
		AccountID:    accountID,
		EventType:    eventType,
		ResourceType: RBACResourceType(role.Type),
		Action:       action,
		Detail:       buildRBACRoleTemplateAuditDetail(role),
	})
	return err
}

func (uc *RBACUsecase) createBindingAudit(ctx context.Context, tenantID, actorAccountID, targetAccountID string, roleIDs []string) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(actorAccountID) == "" {
		return nil
	}
	_, err := uc.repo.CreateAudit(ctx, &RBACAudit{
		TenantID:     tenantID,
		AccountID:    actorAccountID,
		EventType:    "rbac_binding_updated",
		ResourceType: RBACResourceTypeGlobal,
		Action:       "update",
		Detail:       buildRBACBindingAuditDetail(targetAccountID, roleIDs),
	})
	return err
}
