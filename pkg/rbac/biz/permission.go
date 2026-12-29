package biz

import (
	"slices"
	"sort"
	"strings"
)

// CatalogGroupKey identifies one section of the permission catalog rendered by
// the admin console. Display metadata for each group lives in catalogGroups.
type CatalogGroupKey string

const (
	CatalogGroupWorkspace   CatalogGroupKey = "workspace"
	CatalogGroupBilling     CatalogGroupKey = "billing"
	CatalogGroupApp         CatalogGroupKey = "app"
	CatalogGroupDataset     CatalogGroupKey = "dataset"
	CatalogGroupAgent       CatalogGroupKey = "agent"
	CatalogGroupSkill       CatalogGroupKey = "skill"
	CatalogGroupIntegration CatalogGroupKey = "integration"
	CatalogGroupCredential  CatalogGroupKey = "credential"
)

// Permission is the single declaration of a permission key. Every derived set -
// role whitelists, access-policy whitelists, the three catalogs, the owner
// grant - is computed from the permissions table below.
//
// ResourceType alone decides how a permission may be conferred:
// RBACResourceTypeGlobal means the workspace as a whole, any other type means
// one named resource and makes the key eligible for an access policy. It says
// nothing about how a *check* is phrased - that is RBACPermissionScope, a
// property of the question rather than of the key.
type Permission struct {
	Key          string
	ResourceType RBACResourceType
	Group        CatalogGroupKey
	Name         string
	Description  string
}

// IsResourceACL reports whether the key may be carried by an access policy.
func (p Permission) IsResourceACL() bool {
	return p.ResourceType.IsACLScoped()
}

// Permission keys stay plain strings where RBACRoleCode, RBACRoleTag and
// AccessPolicyKey are named types: those three come from closed sets, but
// PermissionKeys fields are read from storage and accepted from API clients, so
// they can hold a key this build has never heard of. A named type there would
// assert declaredness exactly where it is not guaranteed, so declaredness is
// checked instead - see validateRBACRolePermissionKeys and LookupPermission.

type catalogGroup struct {
	Key         CatalogGroupKey
	Name        string
	Description string
}

// catalogGroups fixes the render order of the workspace permission catalog.
var catalogGroups = []catalogGroup{
	{CatalogGroupWorkspace, "工作空间", "管理工作空间的设置、角色权限配置以及成员"},
	{CatalogGroupBilling, "账单", "管理 SaaS 账单、订阅与套餐相关能力"},
	{CatalogGroupApp, "应用", "管理工作空间中的应用，可进行查看、创建、编排以及配置"},
	{CatalogGroupDataset, "知识库", "管理工作空间中的知识库，可进行查看、创建、编排以及配置"},
	{CatalogGroupAgent, "Agent", "管理工作空间中的 Agent，可进行创建、配置、发布以及访问控制"},
	{CatalogGroupSkill, "Skill", "管理工作空间中的 Skill"},
	{CatalogGroupIntegration, "集成", "管理工作空间中的插件、工具、MCP 与 API 扩展"},
	{CatalogGroupCredential, "凭据", "管理工作空间中的凭据，可进行使用、添加、编辑以及删除"},
}

// permissions is the sole declaration site for every permission key.
// Order within a group is the catalog render order; the grouping mirrors the
// permission matrix published to the admin console ("默认角色权限表").
var permissions = []Permission{
	// -------- 工作空间 --------
	{RBACPermissionWorkspaceMemberManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"管理成员", "控制工作空间内人员的加入、移出与信息维护"},
	{RBACPermissionWorkspaceRoleManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"管理角色权限与资源访问规则", "控制工作空间内功能角色与资源侧访问规则的管理权"},
	{RBACPermissionCustomizationManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"管理定制", "维护工作空间定制项"},
	{RBACPermissionChannelManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"管理渠道", "查看和管理工作空间渠道及同步结果"},
	{RBACPermissionContactManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"管理联系人", "管理工作空间联系人及其 IM 绑定"},
	{RBACPermissionContactView, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"查看联系人", "查看和搜索工作空间联系人目录"},

	{RBACPermissionIPPolicyView, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"查看 IP Policy", "查看工作空间中的 IP Policy"},
	{RBACPermissionIPPolicyManage, RBACResourceTypeGlobal, CatalogGroupWorkspace,
		"新建、编辑与删除 IP Policy", "新建、编辑与删除工作空间中的 IP Policy"},

	// -------- 账单 --------
	{RBACPermissionBillingView, RBACResourceTypeGlobal, CatalogGroupBilling,
		"访问账单页", "账单页只读"},
	{RBACPermissionBillingSubscriptionManage, RBACResourceTypeGlobal, CatalogGroupBilling,
		"管理套餐", "有权限使用升级和获取教育版认证入口；教育版申请本身不受限，但使用教育优惠订阅时仍受 Owner/Admin 限制"},
	{RBACPermissionBillingManage, RBACResourceTypeGlobal, CatalogGroupBilling,
		"管理账单与订阅", "有权限使用管理按钮管理账单"},

	// -------- 应用 --------
	{RBACPermissionAppCreate, RBACResourceTypeGlobal, CatalogGroupApp,
		"创建应用", "创建应用、管理应用、通过模板创建应用"},
	{RBACPermissionAppACLPreview, RBACResourceTypeApp, CatalogGroupApp,
		"预览应用", "仅可在应用列表中预览，不能进入详情页。"},
	{RBACPermissionAppACLViewLayout, RBACResourceTypeApp, CatalogGroupApp,
		"查看应用编排", "仅可查看编排页并添加注释，不能修改应用。"},
	{RBACPermissionAppACLEdit, RBACResourceTypeApp, CatalogGroupApp,
		"编辑应用信息与编排应用", "编辑应用信息、Prompt、节点、变量、工具、MCP 等配置"},
	{RBACPermissionAppACLTestAndRun, RBACResourceTypeApp, CatalogGroupApp,
		"测试与使用应用", "试用 / 调试 / 预览、单节点调试"},
	{RBACPermissionAppACLImportExportDSL, RBACResourceTypeApp, CatalogGroupApp,
		"导入与导出应用 DSL", "导入或导出应用 DSL"},
	{RBACPermissionAppACLReleaseAndVersion, RBACResourceTypeApp, CatalogGroupApp,
		"发布与管理应用版本", "发布更新 / 发布为工具 / Web App 配置 / 版本回滚"},
	{RBACPermissionAppACLMonitor, RBACResourceTypeApp, CatalogGroupApp,
		"查看应用监测", "查看应用监测面板与运行指标。"},
	{RBACPermissionAppACLTracingConfig, RBACResourceTypeApp, CatalogGroupApp,
		"查看与配置应用监测追踪", "配置应用的外部 Tracing 集成与参数。"},
	{RBACPermissionAppACLLogAndAnnotation, RBACResourceTypeApp, CatalogGroupApp,
		"查看与管理日志与标注", "查看并操作应用日志与标注。"},
	{RBACPermissionAppACLAccessConfig, RBACResourceTypeApp, CatalogGroupApp,
		"查看与管理访问权限", "管理当前应用的 ACL 配置"},
	{RBACPermissionAppACLDelete, RBACResourceTypeApp, CatalogGroupApp,
		"删除应用", "删除该应用"},
	{RBACPermissionSnippetsCreateAndModify, RBACResourceTypeGlobal, CatalogGroupApp,
		"创建和修改 Snippets", "创建与更新 Snippets"},
	{RBACPermissionSnippetsManagement, RBACResourceTypeGlobal, CatalogGroupApp,
		"管理 Snippets", "管理 Snippets"},
	{RBACPermissionAppLibraryAccess, RBACResourceTypeGlobal, CatalogGroupApp,
		"查看与使用应用库", "是否可使用「应用库」中的模板与示例应用能力"},
	{RBACPermissionAppTagManage, RBACResourceTypeGlobal, CatalogGroupApp,
		"管理应用标签", "管理应用标签"},
	{RBACPermissionAppACLDeploy, RBACResourceTypeApp, CatalogGroupApp,
		"应用部署", "管理应用的多环境部署与下线"},
	{RBACPermissionAppACLAccessPointView, RBACResourceTypeApp, CatalogGroupApp,
		"查看访问点", "查看访问点页面，启动 WebApp，复制访问地址，并查看 API reference"},
	{RBACPermissionAppACLAccessPointManage, RBACResourceTypeApp, CatalogGroupApp,
		"管理访问点", "管理 WebApp、后端服务 API、MCP 服务、触发器、嵌入、自定义前端、品牌设置和 API Key"},

	// -------- 知识库 --------
	{RBACPermissionDatasetCreate, RBACResourceTypeGlobal, CatalogGroupDataset,
		"创建与管理知识库", "创建知识库、管理知识库、通过知识流水线创建知识库"},
	{RBACPermissionDatasetACLPreview, RBACResourceTypeDataset, CatalogGroupDataset,
		"预览知识库", "仅可在知识库列表中预览，不能进入详情页。"},
	{RBACPermissionDatasetACLReadonly, RBACResourceTypeDataset, CatalogGroupDataset,
		"知识库只读", "仅可查看文件 / 配置 / 编排页，不能修改知识库。"},
	{RBACPermissionDatasetACLEdit, RBACResourceTypeDataset, CatalogGroupDataset,
		"知识库编辑", "编辑知识库基础信息、文件配置、流水线编排、元数据等"},
	{RBACPermissionDatasetACLUse, RBACResourceTypeDataset, CatalogGroupDataset,
		"知识库使用", "向知识库新增文件"},
	{RBACPermissionDatasetACLDocumentDownload, RBACResourceTypeDataset, CatalogGroupDataset,
		"文档下载", "下载知识库原始文档"},
	{RBACPermissionDatasetACLDeleteFile, RBACResourceTypeDataset, CatalogGroupDataset,
		"删除知识库文件", "从知识库删除文件"},
	{RBACPermissionDatasetACLRetrievalRecall, RBACResourceTypeDataset, CatalogGroupDataset,
		"知识库检索召回", "使用 / 测试知识库、召回测试"},
	{RBACPermissionDatasetACLAccessConfig, RBACResourceTypeDataset, CatalogGroupDataset,
		"配置知识库访问权限", "管理当前知识库的 ACL 配置"},
	{RBACPermissionDatasetACLPipelineTest, RBACResourceTypeDataset, CatalogGroupDataset,
		"流水线测试", "对知识流水线进行测试 / 调试"},
	{RBACPermissionDatasetACLImportExportDSL, RBACResourceTypeDataset, CatalogGroupDataset,
		"从 DSL 导入 / 导出知识流水线 DSL", "导入 / 导出知识流水线 DSL"},
	{RBACPermissionDatasetACLPipelineRelease, RBACResourceTypeDataset, CatalogGroupDataset,
		"知识库流水线发布与版本管理", "发布知识流水线、版本回滚"},
	{RBACPermissionDatasetACLDelete, RBACResourceTypeDataset, CatalogGroupDataset,
		"删除知识库", "删除整个知识库"},
	{RBACPermissionDatasetAPIKeyManage, RBACResourceTypeDataset, CatalogGroupDataset,
		"管理 API Key", "管理知识库 API Key"},
	{RBACPermissionDatasetExternalConnect, RBACResourceTypeGlobal, CatalogGroupDataset,
		"连接外部知识库", "添加外部知识库、API 连接外部知识库"},
	{RBACPermissionDatasetTagManage, RBACResourceTypeGlobal, CatalogGroupDataset,
		"管理知识库标签", "管理知识库标签"},

	// -------- Agent --------
	{RBACPermissionAgentCreate, RBACResourceTypeGlobal, CatalogGroupAgent,
		"创建 Agent", "从空白创建 Agent，或复制已有 Agent 为新 Agent"},
	{RBACPermissionAgentTagManage, RBACResourceTypeGlobal, CatalogGroupAgent,
		"管理 Agent 标签", "创建、重命名与删除工作空间中的 Agent 标签"},
	{RBACPermissionAgentACLPreview, RBACResourceTypeAgent, CatalogGroupAgent,
		"查看 Agent 基本信息", "查看当前 Agent 的基本信息"},
	{RBACPermissionAgentACLEdit, RBACResourceTypeAgent, CatalogGroupAgent,
		"编辑 Agent 信息与配置", "编辑 Agent 基础信息与配置"},
	{RBACPermissionAgentACLTestAndRun, RBACResourceTypeAgent, CatalogGroupAgent,
		"测试与运行 Agent", "在控制台测试并运行当前 Agent"},
	{RBACPermissionAgentACLReleaseAndVersion, RBACResourceTypeAgent, CatalogGroupAgent,
		"发布与管理 Agent 版本", "发布 Agent 并管理版本"},
	{RBACPermissionAgentACLAccessPointView, RBACResourceTypeAgent, CatalogGroupAgent,
		"查看访问点", "查看当前 Agent 的访问点"},
	{RBACPermissionAgentACLAccessPointManage, RBACResourceTypeAgent, CatalogGroupAgent,
		"管理访问点", "管理当前 Agent 的访问点"},
	{RBACPermissionAgentACLLogManage, RBACResourceTypeAgent, CatalogGroupAgent,
		"查看与管理日志", "查看并管理当前 Agent 的运行日志"},
	{RBACPermissionAgentACLMonitor, RBACResourceTypeAgent, CatalogGroupAgent,
		"查看监控", "查看当前 Agent 的监控面板与运行指标"},
	{RBACPermissionAgentACLAccessConfig, RBACResourceTypeAgent, CatalogGroupAgent,
		"查看与管理访问权限", "管理当前 Agent 的访问权限配置"},
	{RBACPermissionAgentACLImportExportDSL, RBACResourceTypeAgent, CatalogGroupAgent,
		"导入与导出 Agent DSL", "导入或导出 Agent DSL"},
	{RBACPermissionAgentACLDelete, RBACResourceTypeAgent, CatalogGroupAgent,
		"删除 Agent", "删除当前 Agent"},

	// -------- Skill --------
	{RBACPermissionSkillView, RBACResourceTypeGlobal, CatalogGroupSkill,
		"查看 Skill", "查看 Skill 列表和内容"},
	{RBACPermissionSkillEdit, RBACResourceTypeGlobal, CatalogGroupSkill,
		"编辑 Skill", "创建、编辑 Draft、导入、复制和导出 Skill"},
	{RBACPermissionSkillPublish, RBACResourceTypeGlobal, CatalogGroupSkill,
		"发布 Skill", "发布 Skill 并使所有引用方使用新版本"},
	{RBACPermissionSkillDelete, RBACResourceTypeGlobal, CatalogGroupSkill,
		"删除 Skill", "删除工作空间中的 Skill"},

	// -------- 集成 --------
	{RBACPermissionPluginInstall, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"安装插件", "查看已安装的插件、安装模型与工具插件"},
	{RBACPermissionPluginPreferences, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"配置自动更新", "配置插件自动更新"},
	{RBACPermissionPluginModelConfig, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"配置模型", "配置模型负载均衡、启用/禁用模型、更新/切换工具插件版本、更新/切换模型插件版本及配置数据来源"},
	{RBACPermissionPluginDelete, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"删除插件", "移除模型供应商插件、移除自定义模型、移除工具插件"},
	{RBACPermissionPluginDebug, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"插件调试", "使用插件远程调试能力"},
	{RBACPermissionToolManage, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"管理工具", "查看所有自定义工具、创建自定义工具、编辑自定义工具、删除自定义工具、查看所有工作流 tool、编辑工作流 tool、删除工作流 tool"},
	{RBACPermissionMCPManage, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"管理 MCP", "查看所有 MCP、添加 MCP 服务、修改 MCP、更新 MCP 功能列表、配置 MCP、删除 MCP"},
	{RBACPermissionAPIExtensionManage, RBACResourceTypeGlobal, CatalogGroupIntegration,
		"管理 API 扩展", "管理 API 扩展配置"},

	// -------- 凭据 --------
	{RBACPermissionCredentialUse, RBACResourceTypeGlobal, CatalogGroupCredential,
		"查看和使用凭据", "查看凭据（API key）、切换凭据（API key）"},
	{RBACPermissionCredentialCreate, RBACResourceTypeGlobal, CatalogGroupCredential,
		"添加凭据", "添加凭据（API key）"},
	{RBACPermissionCredentialManage, RBACResourceTypeGlobal, CatalogGroupCredential,
		"编辑/删除凭据", "编辑自定义凭据（API key）、删除自定义凭据（API key）"},
}

// Role and role-template writes persist these prerequisites alongside the selected keys.
var rolePermissionPrerequisites = map[string][]string{
	RBACPermissionContactManage: {RBACPermissionContactView},
}

func rolePermissionKeysForSave(selected []string) []string {
	keys := deduplicateStrings(selected)
	for i := 0; i < len(keys); i++ {
		for _, required := range rolePermissionPrerequisites[keys[i]] {
			if !slices.Contains(keys, required) {
				keys = append(keys, required)
			}
		}
	}
	return keys
}

var permissionTexts = map[string]LocalizedTextSet{
	RBACPermissionChannelManage: {
		LocaleZH: {Name: "管理渠道", Description: "查看和管理工作空间渠道及同步结果。"},
		LocaleEN: {Name: "Manage Channels", Description: "View and manage workspace channels and sync results."},
		LocaleJA: {Name: "チャネルの管理", Description: "ワークスペースのチャネルと同期結果を表示・管理できます。"},
	},
	RBACPermissionContactManage: {
		LocaleZH: {Name: "管理联系人", Description: "管理工作空间联系人及其 IM 绑定。"},
		LocaleEN: {Name: "Manage Contacts", Description: "Manage workspace contacts and their IM bindings."},
		LocaleJA: {Name: "連絡先の管理", Description: "ワークスペースの連絡先と IM の関連付けを管理できます。"},
	},
	RBACPermissionContactView: {
		LocaleZH: {Name: "查看联系人", Description: "查看和搜索工作空间联系人目录。"},
		LocaleEN: {Name: "View Contacts", Description: "View and search the workspace contact directory."},
		LocaleJA: {Name: "連絡先の表示", Description: "ワークスペースの連絡先を表示・検索できます。"},
	},
	RBACPermissionAgentTagManage: {
		LocaleZH: {Name: "管理 Agent 标签", Description: "创建、重命名与删除工作空间中的 Agent 标签。"},
		LocaleEN: {Name: "Manage Agent tags", Description: "Create, rename, and delete Agent tags in the workspace."},
		LocaleJA: {Name: "Agent タグを管理", Description: "ワークスペース内の Agent タグを作成・名前変更・削除できます。"},
	},
	RBACPermissionIPPolicyView: {
		LocaleZH: {Name: "查看 IP Policy", Description: "查看工作空间中的 IP Policy。"},
		LocaleEN: {Name: "View IP Policies", Description: "View IP policies in the workspace."},
		LocaleJA: {Name: "IP Policy の表示", Description: "ワークスペース内の IP Policy を表示できます。"},
	},
	RBACPermissionIPPolicyManage: {
		LocaleZH: {Name: "新建、编辑与删除 IP Policy", Description: "新建、编辑与删除工作空间中的 IP Policy。"},
		LocaleEN: {Name: "Create, Edit and Delete IP Policies", Description: "Create, edit, and delete IP policies in the workspace."},
		LocaleJA: {Name: "IP Policy の作成・編集・削除", Description: "ワークスペース内の IP Policy を作成・編集・削除できます。"},
	},
	RBACPermissionAppACLAccessPointView: {
		LocaleZH: {Name: "查看访问点", Description: "查看访问点页面，启动 WebApp，复制 WebApp URL、API、MCP URL，并查看 API reference。"},
		LocaleEN: {Name: "View Access Points", Description: "View the access point page, start WebApp, copy WebApp URL, API and MCP URL, and view API reference."},
		LocaleJA: {Name: "アクセスポイントの表示", Description: "アクセスポイントページを表示し、WebApp を起動し、WebApp URL、API、MCP URL をコピーし、API reference を確認できます。"},
	},
	RBACPermissionAppACLAccessPointManage: {
		LocaleZH: {Name: "管理访问点", Description: "管理 WebApp、后端服务 API、MCP 服务、触发器、嵌入、自定义前端、品牌设置、API Key 和 MCP 描述。"},
		LocaleEN: {Name: "Manage Access Points", Description: "Manage WebApp, backend service API, MCP service, triggers, embeds, custom frontend, branding, API keys, and MCP description."},
		LocaleJA: {Name: "アクセスポイントの管理", Description: "WebApp、バックエンドサービス API、MCP サービス、トリガー、埋め込み、カスタムフロントエンド、ブランド設定、API Key、MCP 説明を管理できます。"},
	},
	RBACPermissionSkillView: {
		LocaleZH: {Name: "查看 Skill", Description: "查看 Skill 列表和内容。"},
		LocaleEN: {Name: "View Skills", Description: "View the skill list and skill content."},
		LocaleJA: {Name: "Skill の表示", Description: "Skill の一覧と内容を表示できます。"},
	},
	RBACPermissionSkillEdit: {
		LocaleZH: {Name: "编辑 Skill", Description: "创建、编辑 Draft、导入、复制和导出 Skill。"},
		LocaleEN: {Name: "Edit Skills", Description: "Create and edit drafts, import, copy, and export skills."},
		LocaleJA: {Name: "Skill の編集", Description: "Draft の作成と編集、Skill のインポート、コピー、エクスポートができます。"},
	},
	RBACPermissionSkillPublish: {
		LocaleZH: {Name: "发布 Skill", Description: "发布 Skill 并使所有引用方使用新版本。"},
		LocaleEN: {Name: "Publish Skills", Description: "Publish skills and make all references use the new version."},
		LocaleJA: {Name: "Skill の公開", Description: "Skill を公開し、すべての参照元で新しいバージョンを使用できるようにします。"},
	},
	RBACPermissionSkillDelete: {
		LocaleZH: {Name: "删除 Skill", Description: "删除工作空间中的 Skill。"},
		LocaleEN: {Name: "Delete Skills", Description: "Delete skills from the workspace."},
		LocaleJA: {Name: "Skill の削除", Description: "ワークスペース内の Skill を削除できます。"},
	},
}

// resourceTypeInfo replaces switch statements that were spread across the biz
// and service layers. ACL permission keys are deliberately absent: they derive
// from the permissions table, so adding one never touches this map.
type resourceTypeInfo struct {
	IDParam             string
	ACLGroupName        string
	ACLGroupDescription string
}

var resourceTypes = map[RBACResourceType]resourceTypeInfo{
	RBACResourceTypeApp: {
		IDParam:             "app_id",
		ACLGroupName:        "应用访问权限",
		ACLGroupDescription: "定义单个应用内可执行的操作，用于 App 访问策略",
	},
	RBACResourceTypeDataset: {
		IDParam:             "dataset_id",
		ACLGroupName:        "知识库访问权限",
		ACLGroupDescription: "定义单个知识库内可执行的操作，用于知识库访问策略",
	},
	RBACResourceTypeAgent: {
		IDParam:             "agent_id",
		ACLGroupName:        "Agent 访问权限",
		ACLGroupDescription: "定义单个 Agent 内可执行的操作，用于 Agent 访问策略",
	},
}

var (
	permissionByKey = func() map[string]Permission {
		out := make(map[string]Permission, len(permissions))
		for _, p := range permissions {
			out[p.Key] = p
		}
		return out
	}()

	// Every key a workspace role may carry, which is every declared key.
	workspacePermissionKeySet = func() map[string]struct{} {
		out := make(map[string]struct{}, len(permissions))
		for _, p := range permissions {
			out[p.Key] = struct{}{}
		}
		return out
	}()

	// The keys an access policy of a given resource type may carry.
	resourceACLKeySets = func() map[RBACResourceType]map[string]struct{} {
		out := make(map[RBACResourceType]map[string]struct{}, len(resourceTypes))
		for resourceType := range resourceTypes {
			out[resourceType] = map[string]struct{}{}
		}
		for _, p := range permissions {
			if !p.IsResourceACL() {
				continue
			}
			if set, ok := out[p.ResourceType]; ok {
				set[p.Key] = struct{}{}
			}
		}
		return out
	}()

	// Every resource ACL key, across every resource type; the workspace owner
	// holds all of them implicitly. Deriving it covers a new resource type
	// without editing this file.
	ownerGrantedKeys = func() []string {
		out := make([]string, 0, len(permissions))
		for _, p := range permissions {
			if p.IsResourceACL() {
				out = append(out, p.Key)
			}
		}
		sort.Strings(out)
		return out
	}()
)

// AllPermissions exposes a defensive copy of the permission table so tests
// and callers can iterate every declared key.
func AllPermissions() []Permission {
	return append([]Permission(nil), permissions...)
}

// LookupPermission returns the declaration for a key.
func LookupPermission(key string) (Permission, bool) {
	p, ok := permissionByKey[key]
	return p, ok
}

func ResolvePermissionText(key string, locale Locale) (LocalizedText, bool) {
	texts, ok := permissionTexts[key]
	if !ok {
		return LocalizedText{}, false
	}
	return texts.Resolve(locale)
}

// IsBillingPermissionKey reports whether a key belongs to the billing group
// and must be hidden when billing is disabled.
func IsBillingPermissionKey(key string) bool {
	p, ok := permissionByKey[key]
	return ok && p.Group == CatalogGroupBilling
}

// IsACLScoped reports whether the resource type supports access policies.
func (t RBACResourceType) IsACLScoped() bool {
	_, ok := resourceTypes[t]
	return ok
}

// IDParam returns the query-parameter name carrying a resource id of this
// type on the inner API.
func (t RBACResourceType) IDParam() string {
	return resourceTypes[t].IDParam
}

// CatalogGroup is one rendered section of a permission catalog.
type CatalogGroup struct {
	Key         string
	Name        string
	Description string
	Permissions []Permission
}

// CatalogView projects the permission table into the catalog for a scope.
// RBACResourceTypeGlobal yields the workspace catalog (every key, grouped);
// a concrete resource type yields that type's ACL catalog.
func CatalogView(scope RBACResourceType) []CatalogGroup {
	if info, ok := resourceTypes[scope]; ok {
		group := CatalogGroup{
			Key:         string(scope),
			Name:        info.ACLGroupName,
			Description: info.ACLGroupDescription,
		}
		for _, p := range permissions {
			if p.IsResourceACL() && p.ResourceType == scope {
				group.Permissions = append(group.Permissions, p)
			}
		}
		return []CatalogGroup{group}
	}

	out := make([]CatalogGroup, 0, len(catalogGroups))
	for _, meta := range catalogGroups {
		group := CatalogGroup{
			Key:         string(meta.Key),
			Name:        meta.Name,
			Description: meta.Description,
		}
		for _, p := range permissions {
			if p.Group == meta.Key {
				group.Permissions = append(group.Permissions, p)
			}
		}
		out = append(out, group)
	}
	return out
}

// ---------------------------------------------------------------------------
// Implicit grants.
//
// Some roles hold permissions that are never persisted on the role itself.
// The workspace owner is the only such role today: its resource access comes
// from built-in access-policy bindings plus an unconditional bypass in
// CheckAccess, so its stored permission_keys carry function keys only.
//
// Enforcement and presentation MUST agree on who gets the grant, so both ask
// IsCanonicalWorkspaceOwnerRole rather than re-deriving the answer.
// ---------------------------------------------------------------------------

// IsWorkspaceOwnerRoleTemplateID reports whether the template id is the
// built-in workspace owner template.
func IsWorkspaceOwnerRoleTemplateID(templateID string) bool {
	code, ok := BuiltinRBACRoleCodeByTemplateID(strings.TrimSpace(templateID))
	return ok && code == RBACRoleCodeWorkspaceOwner
}

// IsCanonicalWorkspaceOwnerRole reports whether the role is the tenant's real
// workspace owner role.
//
// A role copied from the owner keeps the owner template id (and therefore the
// "owner" role tag) but is neither built-in nor system-default, and receives
// no bypass. Checking the template id alone would grant a copy permissions it
// does not hold.
func IsCanonicalWorkspaceOwnerRole(role *RBACRole) bool {
	return role != nil &&
		role.IsBuiltin &&
		role.Category == RBACRoleCategoryGlobalSystemDefault &&
		IsWorkspaceOwnerRoleTemplateID(role.RoleTemplateID)
}

// EffectiveRolePermissionKeys returns the keys a role actually holds: the
// stored keys plus any granted implicitly by the role's identity. The result is
// always caller-owned - the owner path allocates, so the other path must copy
// too, or callers would have to know which branch produced their slice.
func EffectiveRolePermissionKeys(role *RBACRole) []string {
	if role == nil {
		return nil
	}
	if !IsCanonicalWorkspaceOwnerRole(role) {
		return append([]string(nil), role.PermissionKeys...)
	}
	return withOwnerGrants(role.PermissionKeys)
}

// EffectiveRoleTemplatePermissionKeys is the role-template counterpart of
// EffectiveRolePermissionKeys. Templates have no copies, so identity is the
// template id alone.
func EffectiveRoleTemplatePermissionKeys(template *RBACRoleTemplate) []string {
	if template == nil {
		return nil
	}
	if !IsWorkspaceOwnerRoleTemplateID(template.ID) {
		return append([]string(nil), template.PermissionKeys...)
	}
	return withOwnerGrants(template.PermissionKeys)
}

func withOwnerGrants(stored []string) []string {
	out := make([]string, 0, len(stored)+len(ownerGrantedKeys))
	seen := make(map[string]struct{}, cap(out))
	appendKey := func(key string) {
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	for _, key := range stored {
		appendKey(key)
	}
	for _, key := range ownerGrantedKeys {
		appendKey(key)
	}
	return out
}
