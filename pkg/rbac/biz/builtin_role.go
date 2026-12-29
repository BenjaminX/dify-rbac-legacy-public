package biz

import "github.com/google/uuid"

// builtinRBACRoleDef is the single declaration of a built-in workspace role.
// Adding a role, or changing what one grants, is an edit here and nowhere else.
type builtinRBACRoleDef struct {
	// Identity, and the value every tenant persists. Declared rather than
	// derived: this was once a UUIDv5 of Code, so renaming a label that reads
	// like an internal one re-identified the role in every existing tenant.
	// Treat a change as a data migration; builtin_role_identity_test.go pins it.
	TemplateID uuid.UUID

	// Internal label. Not the identity, so it is safe to rename.
	Code RBACRoleCode

	// Identifier exposed to API clients. Matches the legacy account-role values
	// clients already translate against, so it is not derivable from Code.
	Tag RBACRoleTag

	// Persisted on the tenant's role row at bootstrap; the console shows Text.
	Name string

	// Held workspace-wide - on every resource at once, no resource id involved.
	// An ACL key here is therefore a blanket grant, a different and independent
	// mechanism from the per-resource grants in DefaultAccessPolicies.
	PermissionKeys []string

	// Seeded as per-resource grants, applying only where attached.
	DefaultAccessPolicies []AccessPolicyKey

	Text LocalizedTextSet
}

// builtinRBACRoles lists every system-default workspace role seeded into a
// tenant on bootstrap, in the order the console renders them. The permission
// defaults follow the "默认角色权限表" shipped with the admin console.
var builtinRBACRoles = []builtinRBACRoleDef{
	{
		TemplateID: uuid.MustParse("9943ac4d-e623-52bd-8d8c-07e3afebbff9"),
		Code:       RBACRoleCodeWorkspaceOwner,
		Tag:        RBACRoleTagWorkspaceOwner,
		Name:       "所有者",
		PermissionKeys: []string{
			// 工作空间设置
			RBACPermissionWorkspaceMemberManage,
			RBACPermissionWorkspaceRoleManage,
			RBACPermissionAPIExtensionManage,
			RBACPermissionCustomizationManage,
			RBACPermissionIPPolicyView,
			RBACPermissionIPPolicyManage,
			RBACPermissionChannelManage,
			RBACPermissionContactManage,
			RBACPermissionContactView,
			// 模型 / 工具 / 插件配置
			RBACPermissionPluginInstall,
			RBACPermissionPluginPreferences,
			RBACPermissionPluginModelConfig,
			RBACPermissionPluginDelete,
			RBACPermissionPluginDebug,
			RBACPermissionCredentialUse,
			RBACPermissionCredentialCreate,
			RBACPermissionCredentialManage,
			RBACPermissionBillingView,
			RBACPermissionBillingSubscriptionManage,
			RBACPermissionBillingManage,
			// 应用
			RBACPermissionAppACLPreview,
			RBACPermissionAppLibraryAccess,
			RBACPermissionAppCreate,
			RBACPermissionAppTagManage,
			RBACPermissionSnippetsCreateAndModify,
			RBACPermissionSnippetsManagement,
			RBACPermissionAppACLAccessPointView,
			RBACPermissionAppACLAccessPointManage,
			// 知识库
			RBACPermissionDatasetACLPreview,
			RBACPermissionDatasetCreate,
			RBACPermissionDatasetTagManage,
			RBACPermissionDatasetExternalConnect,
			RBACPermissionDatasetAPIKeyManage,
			// 自定义工具 / MCP
			RBACPermissionToolManage,
			RBACPermissionMCPManage,
			// Agents
			RBACPermissionAgentCreate,
			RBACPermissionAgentTagManage,
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLAccessPointView,
			// Skills
			RBACPermissionSkillView,
			RBACPermissionSkillEdit,
			RBACPermissionSkillPublish,
			RBACPermissionSkillDelete,
		},
		DefaultAccessPolicies: []AccessPolicyKey{
			AccessPolicyAppFullAccess,
			AccessPolicyAppCanPreview,
			AccessPolicyDatasetFullAccess,
			AccessPolicyDatasetCanPreview,
			AccessPolicyAgentFullAccess,
			AccessPolicyAgentCanPreview,
			AccessPolicyAgentCanViewAccessPoint,
		},
		Text: LocalizedTextSet{
			LocaleZH: {Name: "所有者", Description: "拥有工作空间最高权限，可管理所有成员、角色与资源。"},
			LocaleEN: {Name: "Owner", Description: "Full control of the workspace, including members, roles, and resources."},
			LocaleJA: {Name: "オーナー", Description: "ワークスペースの最高権限を持ち、メンバー・ロール・リソースを管理できます。"},
		},
	},
	{
		TemplateID: uuid.MustParse("7869f6a4-b670-5b1d-9ce8-70e55aa79a5f"),
		Code:       RBACRoleCodeWorkspaceManager,
		Tag:        RBACRoleTagWorkspaceManager,
		Name:       "管理者",
		PermissionKeys: []string{
			// 工作空间设置
			RBACPermissionWorkspaceMemberManage,
			RBACPermissionWorkspaceRoleManage,
			RBACPermissionAPIExtensionManage,
			RBACPermissionCustomizationManage,
			RBACPermissionIPPolicyView,
			RBACPermissionIPPolicyManage,
			RBACPermissionChannelManage,
			RBACPermissionContactManage,
			RBACPermissionContactView,
			// 模型 / 工具 / 插件配置
			RBACPermissionPluginInstall,
			RBACPermissionPluginPreferences,
			RBACPermissionPluginModelConfig,
			RBACPermissionPluginDelete,
			RBACPermissionPluginDebug,
			RBACPermissionCredentialUse,
			RBACPermissionCredentialCreate,
			RBACPermissionCredentialManage,
			RBACPermissionBillingView,
			RBACPermissionBillingSubscriptionManage,
			RBACPermissionBillingManage,
			// 应用
			RBACPermissionAppLibraryAccess,
			RBACPermissionAppCreate,
			RBACPermissionAppTagManage,
			RBACPermissionSnippetsCreateAndModify,
			RBACPermissionSnippetsManagement,
			// Role-wide App control, independent of access-policy bindings.
			RBACPermissionAppACLPreview,
			RBACPermissionAppACLViewLayout,
			RBACPermissionAppACLTestAndRun,
			RBACPermissionAppACLEdit,
			RBACPermissionAppACLImportExportDSL,
			RBACPermissionAppACLDelete,
			RBACPermissionAppACLReleaseAndVersion,
			RBACPermissionAppACLMonitor,
			RBACPermissionAppACLTracingConfig,
			RBACPermissionAppACLLogAndAnnotation,
			RBACPermissionAppACLAccessConfig,
			RBACPermissionAppACLDeploy,
			RBACPermissionAppACLAccessPointView,
			RBACPermissionAppACLAccessPointManage,
			// 知识库
			RBACPermissionDatasetCreate,
			RBACPermissionDatasetTagManage,
			RBACPermissionDatasetExternalConnect,
			RBACPermissionDatasetAPIKeyManage,
			// The role matrix defines Admin as full access to every dataset.
			RBACPermissionDatasetACLPreview,
			RBACPermissionDatasetACLReadonly,
			RBACPermissionDatasetACLEdit,
			RBACPermissionDatasetACLImportExportDSL,
			RBACPermissionDatasetACLPipelineTest,
			RBACPermissionDatasetACLDocumentDownload,
			RBACPermissionDatasetACLRetrievalRecall,
			RBACPermissionDatasetACLUse,
			RBACPermissionDatasetACLDeleteFile,
			RBACPermissionDatasetACLPipelineRelease,
			RBACPermissionDatasetACLDelete,
			RBACPermissionDatasetACLAccessConfig,
			// 自定义工具 / MCP
			RBACPermissionToolManage,
			RBACPermissionMCPManage,
			// Agents
			RBACPermissionAgentCreate,
			RBACPermissionAgentTagManage,
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLEdit,
			RBACPermissionAgentACLTestAndRun,
			RBACPermissionAgentACLReleaseAndVersion,
			RBACPermissionAgentACLAccessPointView,
			RBACPermissionAgentACLAccessPointManage,
			RBACPermissionAgentACLLogManage,
			RBACPermissionAgentACLMonitor,
			RBACPermissionAgentACLAccessConfig,
			RBACPermissionAgentACLImportExportDSL,
			RBACPermissionAgentACLDelete,
			// Skills
			RBACPermissionSkillView,
			RBACPermissionSkillEdit,
			RBACPermissionSkillPublish,
			RBACPermissionSkillDelete,
		},
		DefaultAccessPolicies: []AccessPolicyKey{
			AccessPolicyAppFullAccess,
			AccessPolicyAppCanPreview,
			AccessPolicyDatasetFullAccess,
			AccessPolicyDatasetCanPreview,
			AccessPolicyAgentFullAccess,
			AccessPolicyAgentCanPreview,
			AccessPolicyAgentCanViewAccessPoint,
		},
		Text: LocalizedTextSet{
			LocaleZH: {Name: "管理者", Description: "负责工作空间日常管理，可管理大部分成员、角色与资源。"},
			LocaleEN: {Name: "Admin", Description: "Manages most workspace settings, members, roles, and resources."},
			LocaleJA: {Name: "管理者", Description: "ワークスペースの日常管理を担当し、ほとんどのメンバー・ロール・リソースを管理できます。"},
		},
	},
	{
		TemplateID: uuid.MustParse("6c553972-13ec-58ae-85e0-3b8670a742ca"),
		Code:       RBACRoleCodeWorkspaceEditor,
		Tag:        RBACRoleTagWorkspaceEditor,
		Name:       "编辑者",
		PermissionKeys: []string{
			RBACPermissionIPPolicyView,
			RBACPermissionContactView,
			// 模型 / 工具 / 插件配置
			RBACPermissionPluginInstall,
			RBACPermissionPluginPreferences,
			RBACPermissionCredentialUse,
			RBACPermissionCredentialCreate,
			// 应用
			RBACPermissionAppLibraryAccess,
			RBACPermissionAppCreate,
			RBACPermissionAppTagManage,
			RBACPermissionSnippetsCreateAndModify,
			// Role-wide App control, independent of access-policy bindings.
			RBACPermissionAppACLPreview,
			RBACPermissionAppACLViewLayout,
			RBACPermissionAppACLTestAndRun,
			RBACPermissionAppACLEdit,
			RBACPermissionAppACLImportExportDSL,
			RBACPermissionAppACLDelete,
			RBACPermissionAppACLReleaseAndVersion,
			RBACPermissionAppACLMonitor,
			RBACPermissionAppACLTracingConfig,
			RBACPermissionAppACLLogAndAnnotation,
			RBACPermissionAppACLDeploy,
			RBACPermissionAppACLAccessPointView,
			// 知识库
			RBACPermissionDatasetCreate,
			RBACPermissionDatasetTagManage,
			RBACPermissionDatasetExternalConnect,
			RBACPermissionBillingView,
			// Agents
			RBACPermissionAgentCreate,
			RBACPermissionAgentTagManage,
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLAccessPointView,
			// Skills
			RBACPermissionSkillView,
			RBACPermissionSkillEdit,
			RBACPermissionSkillPublish,
		},
		DefaultAccessPolicies: []AccessPolicyKey{
			AccessPolicyAppCanEdit,
			AccessPolicyAppCanPreview,
			AccessPolicyDatasetCanEdit,
			AccessPolicyDatasetCanPreview,
			AccessPolicyAgentCanEdit,
			AccessPolicyAgentCanPreview,
			AccessPolicyAgentCanViewAccessPoint,
		},
		Text: LocalizedTextSet{
			LocaleZH: {Name: "编辑者", Description: "可创建和编辑应用、知识库等内容，但不负责全局管理。"},
			LocaleEN: {Name: "Editor", Description: "Can create and edit apps, knowledge bases, and other content."},
			LocaleJA: {Name: "編集者", Description: "アプリやナレッジなどを作成・編集できますが、全体管理は行えません。"},
		},
	},
	{
		TemplateID: uuid.MustParse("ff674c5f-4ab5-5d33-9bb1-65764fa2d6d1"),
		Code:       RBACRoleCodeWorkspaceMember,
		Tag:        RBACRoleTagWorkspaceMember,
		Name:       "普通用户",
		PermissionKeys: []string{
			// 模型 / 工具 / 插件配置
			RBACPermissionPluginInstall,
			// 应用
			RBACPermissionAppLibraryAccess,
			RBACPermissionAppACLAccessPointView,
			RBACPermissionBillingView,
			// Agents
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLMonitor,
			RBACPermissionAgentACLAccessPointView,
		},
		DefaultAccessPolicies: []AccessPolicyKey{
			AccessPolicyAppCanViewAndUse,
			AccessPolicyAppCanPreview,
			AccessPolicyAgentCanPreview,
			AccessPolicyAgentCanViewAccessPoint,
		},
		Text: LocalizedTextSet{
			LocaleZH: {Name: "普通成员", Description: "可在被授权范围内查看和使用资源，不具备管理权限。"},
			LocaleEN: {Name: "Normal", Description: "Can view and use assigned resources, but cannot manage them."},
			LocaleJA: {Name: "メンバー", Description: "許可された範囲でリソースを閲覧・利用できますが、管理はできません。"},
		},
	},
	{
		TemplateID: uuid.MustParse("8c3c30f7-7605-563e-a16c-1c5893d73691"),
		Code:       RBACRoleCodeWorkspaceDatasetOperator,
		Tag:        RBACRoleTagWorkspaceDatasetOperator,
		Name:       "知识库管理员",
		PermissionKeys: []string{
			// 模型 / 工具 / 插件配置
			RBACPermissionPluginInstall,
			// 应用
			RBACPermissionAppACLAccessPointView,
			// 知识库
			RBACPermissionDatasetCreate,
			RBACPermissionDatasetExternalConnect,
			RBACPermissionDatasetACLDelete,
			// Skills are visible to any member with functional access.
			RBACPermissionSkillView,
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLAccessPointView,
		},
		DefaultAccessPolicies: []AccessPolicyKey{
			AccessPolicyDatasetCanEdit,
			AccessPolicyAgentCanPreview,
			AccessPolicyAgentCanViewAccessPoint,
		},
		Text: LocalizedTextSet{
			LocaleZH: {Name: "知识库管理员", Description: "兼容旧版知识库管理员角色，可创建并编辑知识库内容。"},
			LocaleEN: {Name: "Dataset Operator", Description: "Legacy dataset operator role that can create and edit knowledge bases."},
			LocaleJA: {Name: "ナレッジ管理者", Description: "旧版ナレッジ管理者ロールと互換性があり、ナレッジを作成・編集できます。"},
		},
	},
	{
		TemplateID: uuid.MustParse("b7d2f6f2-cca4-5d05-b829-3ab0cc8f0258"),
		Code:       RBACRoleCodeWorkspaceNoAccess,
		Tag:        RBACRoleTagWorkspaceNoAccess,
		Name:       "无权限成员",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "受限成员", Description: "默认不具备任何功能或资源权限，仅保留成员身份。"},
			LocaleEN: {Name: "Restricted Member", Description: "Has no default access to features or resources."},
			LocaleJA: {Name: "制限付きメンバー", Description: "デフォルトでは機能やリソースへの権限がなく、メンバー身份のみ保持します。"},
		},
	},
}

var (
	builtinRoleByCode = func() map[RBACRoleCode]builtinRBACRoleDef {
		out := make(map[RBACRoleCode]builtinRBACRoleDef, len(builtinRBACRoles))
		for _, role := range builtinRBACRoles {
			out[role.Code] = role
		}
		return out
	}()

	builtinRoleByTemplateID = func() map[string]builtinRBACRoleDef {
		out := make(map[string]builtinRBACRoleDef, len(builtinRBACRoles))
		for _, role := range builtinRBACRoles {
			out[role.TemplateID.String()] = role
		}
		return out
	}()

	builtinRBACRoleOrder = func() map[string]int {
		order := make(map[string]int, len(builtinRBACRoles))
		for i, role := range builtinRBACRoles {
			order[role.TemplateID.String()] = i
		}
		return order
	}()
)

// BuiltinRBACRoleTemplateID returns uuid.Nil for an unknown code, which matches
// no role and so denies rather than grants.
func BuiltinRBACRoleTemplateID(roleCode RBACRoleCode) uuid.UUID {
	return builtinRoleByCode[roleCode].TemplateID
}

// BuiltinRBACRoleCodeByTemplateID maps a persisted template id to a role code.
func BuiltinRBACRoleCodeByTemplateID(templateID string) (RBACRoleCode, bool) {
	role, ok := builtinRoleByTemplateID[templateID]
	return role.Code, ok
}

// RBACRoleTagByTemplateID maps a persisted template id to its client-facing tag.
func RBACRoleTagByTemplateID(templateID string) (RBACRoleTag, bool) {
	role, ok := builtinRoleByTemplateID[templateID]
	return role.Tag, ok
}

// BuiltinRolePermissionKeys returns a defensive copy, so data-layer seeding
// cannot mutate biz state.
func BuiltinRolePermissionKeys(roleCode RBACRoleCode) []string {
	return append([]string(nil), builtinRoleByCode[roleCode].PermissionKeys...)
}

// BuiltinRBACRoleText returns a built-in role's display text for a locale.
func BuiltinRBACRoleText(roleCode RBACRoleCode, locale Locale) (LocalizedText, bool) {
	role, ok := builtinRoleByCode[roleCode]
	if !ok {
		return LocalizedText{}, false
	}
	return role.Text.Resolve(locale)
}
