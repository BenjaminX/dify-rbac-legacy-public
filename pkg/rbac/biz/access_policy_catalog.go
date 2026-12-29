package biz

import "strings"

// Locale identifies a display-text language. It lives in biz because
// isReservedBuiltinAccessPolicyDisplayName reads localized policy text, and biz
// must not import service.
type Locale string

const (
	LocaleZH      Locale = "zh"
	LocaleEN      Locale = "en"
	LocaleJA      Locale = "ja"
	LocaleUnknown Locale = ""
)

// LocalizedText is a display name/description pair for one locale.
type LocalizedText struct {
	Name        string
	Description string
}

// A fixed list rather than a map range, so an incompletely translated entity
// renders the same text on every call.
var localeFallbackOrder = []Locale{LocaleEN, LocaleZH, LocaleJA}

// LocalizedTextSet holds an entity's display text keyed by locale.
type LocalizedTextSet map[Locale]LocalizedText

// Resolve falls back to English and then to any declared locale, reporting
// false only when the set is empty. Built-in entities must declare every
// locale (registry_invariants_test.go checks this), so the fallbacks are
// safety rather than routine.
func (s LocalizedTextSet) Resolve(locale Locale) (LocalizedText, bool) {
	if text, ok := s[locale]; ok {
		return text, true
	}
	for _, fallback := range localeFallbackOrder {
		if text, ok := s[fallback]; ok {
			return text, true
		}
	}
	return LocalizedText{}, false
}

// AccessPolicyKey enumerates the stable policy_key strings, so data-layer
// seeding and the service-layer resolver never retype the literal.
type AccessPolicyKey string

const (
	AccessPolicyAppFullAccess           AccessPolicyKey = "app.full_access"
	AccessPolicyAppCanEdit              AccessPolicyKey = "app.can_edit"
	AccessPolicyAppCanViewAndUse        AccessPolicyKey = "app.can_view_and_use"
	AccessPolicyAppCanPreview           AccessPolicyKey = "app.can_preview"
	AccessPolicyDatasetFullAccess       AccessPolicyKey = "dataset.full_access"
	AccessPolicyDatasetCanEdit          AccessPolicyKey = "dataset.can_edit"
	AccessPolicyDatasetCanPreview       AccessPolicyKey = "dataset.can_preview"
	AccessPolicyAgentFullAccess         AccessPolicyKey = "agent.full_access"
	AccessPolicyAgentCanEdit            AccessPolicyKey = "agent.can_edit"
	AccessPolicyAgentCanPreview         AccessPolicyKey = "agent.can_preview"
	AccessPolicyAgentCanViewAccessPoint AccessPolicyKey = "agent.can_view_access_point"
)

// BuiltinAccessPolicy is the single declaration of a built-in access policy.
//
// Which roles receive one by default is declared on the role side, in
// builtinRBACRoles, and deliberately not restated here: the relation has one
// owner, and it is the role.
type BuiltinAccessPolicy struct {
	Key          AccessPolicyKey
	ResourceType RBACResourceType

	// Carries every ACL key declared for its resource type, so a new key on
	// that type joins this policy automatically.
	GrantsEveryResourceKey bool
	PermissionKeys         []string

	// Persisted on the tenant's concrete AccessPolicy row at bootstrap.
	SeedName        string
	SeedDescription string

	Text LocalizedTextSet
}

// Keys expands GrantsEveryResourceKey, so callers need not handle both forms.
func (p BuiltinAccessPolicy) Keys() []string {
	if p.GrantsEveryResourceKey {
		return ListAccessPolicyPermissionKeys(p.ResourceType)
	}
	return append([]string(nil), p.PermissionKeys...)
}

// builtinAccessPolicies is the sole declaration site for every built-in
// access policy. Mirrors PRD §3.1.5.2:
//   - App: 4 policies (可以管理 / 可以编辑 / 可以查看应用监测页 / 可以预览)
//   - Dataset: 3 policies (可以管理 / 可以编辑 / 可以预览)
//   - Agent: 4 policies (可以管理 / 可以编辑 / 可以预览 / 可以查看访问点)
var builtinAccessPolicies = []BuiltinAccessPolicy{
	{
		Key: AccessPolicyAppFullAccess, ResourceType: RBACResourceTypeApp,
		GrantsEveryResourceKey: true,
		SeedName:               "可以管理",
		SeedDescription:        "继承管理员角色的应用资源权限（全量）。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "完全控制", Description: "可管理应用的全部操作，包括访问权限。"},
			LocaleEN: {Name: "Full Control", Description: "Full control of the app, including access settings."},
			LocaleJA: {Name: "完全制御", Description: "アプリの全操作とアクセス設定を管理できます。"},
		},
	},
	{
		Key: AccessPolicyAppCanEdit, ResourceType: RBACResourceTypeApp,
		PermissionKeys: []string{
			RBACPermissionAppACLViewLayout,
			RBACPermissionAppACLTestAndRun,
			RBACPermissionAppACLEdit,
			RBACPermissionAppACLImportExportDSL,
			RBACPermissionAppACLReleaseAndVersion,
			RBACPermissionAppACLMonitor,
			RBACPermissionAppACLAccessPointView,
		},
		SeedName:        "可以编辑",
		SeedDescription: "继承编辑者角色的应用资源权限，不含删除与访问控制配置。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "编辑内容", Description: "可编辑应用内容与配置，但不能管理访问权限。"},
			LocaleEN: {Name: "Edit Content", Description: "Can edit app content and settings, but not access control."},
			LocaleJA: {Name: "コンテンツ編集", Description: "アプリの内容や設定を編集できますが、アクセス権は管理できません。"},
		},
	},
	{
		// PRD §3.1.5.2: "可以查看应用监测页" — 仅应用访问权限集提供，继承“普通”角色的
		// 应用资源权限保留监测页和访问点查看。
		Key: AccessPolicyAppCanViewAndUse, ResourceType: RBACResourceTypeApp,
		PermissionKeys: []string{
			RBACPermissionAppACLMonitor,
			RBACPermissionAppACLAccessPointView,
		},
		SeedName:        "可以查看应用监测页和访问点",
		SeedDescription: "仅查看应用监测页和访问点，不可修改。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "查看监测与访问点", Description: "可查看应用运行、日志、监测信息和访问点。"},
			LocaleEN: {Name: "View Monitoring and Access Points", Description: "Can view app runs, logs, monitoring data, and access points."},
			LocaleJA: {Name: "監視データとアクセスポイント閲覧", Description: "アプリの実行状況、ログ、監視情報、アクセスポイントを閲覧できます。"},
		},
	},
	{
		// PRD §3.1.5.2: “可以预览” — 仅能在列表中看到，无法进入详情页。
		Key: AccessPolicyAppCanPreview, ResourceType: RBACResourceTypeApp,
		PermissionKeys:  []string{RBACPermissionAppACLPreview},
		SeedName:        "可以预览",
		SeedDescription: "仅可以查看应用列表，无法进入应用详情页。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "预览应用", Description: "仅可在列表中查看应用，不能进入详情。"},
			LocaleEN: {Name: "Preview App", Description: "Can only see the app in the list, without opening details."},
			LocaleJA: {Name: "アプリをプレビュー", Description: "アプリを一覧で見ることだけができ、詳細は開けません。"},
		},
	},
	{
		Key: AccessPolicyDatasetFullAccess, ResourceType: RBACResourceTypeDataset,
		GrantsEveryResourceKey: true,
		SeedName:               "可以管理",
		SeedDescription:        "继承管理员角色的知识库资源权限（全量）。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "完全控制", Description: "可管理知识库的全部操作，包括访问权限。"},
			LocaleEN: {Name: "Full Control", Description: "Full control of the knowledge base, including access settings."},
			LocaleJA: {Name: "完全制御", Description: "ナレッジの全操作とアクセス設定を管理できます。"},
		},
	},
	{
		Key: AccessPolicyDatasetCanEdit, ResourceType: RBACResourceTypeDataset,
		PermissionKeys: []string{
			RBACPermissionDatasetACLReadonly,
			RBACPermissionDatasetACLEdit,
			RBACPermissionDatasetACLImportExportDSL,
			RBACPermissionDatasetACLPipelineTest,
			RBACPermissionDatasetACLDocumentDownload,
			RBACPermissionDatasetACLRetrievalRecall,
			RBACPermissionDatasetACLUse,
			RBACPermissionDatasetACLDeleteFile,
			RBACPermissionDatasetACLPipelineRelease,
		},
		SeedName:        "可以编辑",
		SeedDescription: "继承编辑者角色的知识库资源权限，不含删除与访问控制配置。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "编辑内容", Description: "可编辑知识库内容与配置，但不能管理访问权限。"},
			LocaleEN: {Name: "Edit Content", Description: "Can edit knowledge base content and settings, but not access control."},
			LocaleJA: {Name: "コンテンツ編集", Description: "ナレッジの内容や設定を編集できますが、アクセス権は管理できません。"},
		},
	},
	{
		Key: AccessPolicyDatasetCanPreview, ResourceType: RBACResourceTypeDataset,
		PermissionKeys:  []string{RBACPermissionDatasetACLPreview},
		SeedName:        "可以预览",
		SeedDescription: "仅可以查看知识库列表，无法进入知识库详情页。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "预览知识库", Description: "仅可在列表中查看知识库，不能进入详情。"},
			LocaleEN: {Name: "Preview Knowledge Base", Description: "Can only see the knowledge base in the list, without opening details."},
			LocaleJA: {Name: "ナレッジをプレビュー", Description: "ナレッジを一覧で見ることだけができ、詳細は開けません。"},
		},
	},
	{
		Key: AccessPolicyAgentFullAccess, ResourceType: RBACResourceTypeAgent,
		GrantsEveryResourceKey: true,
		SeedName:               "可以管理",
		SeedDescription:        "继承管理员角色的 Agent 资源权限（全量）。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "完全控制", Description: "可管理 Agent 的全部操作，包括访问权限。"},
			LocaleEN: {Name: "Full Control", Description: "Full control of the agent, including access settings."},
			LocaleJA: {Name: "完全制御", Description: "Agent の全操作とアクセス設定を管理できます。"},
		},
	},
	{
		Key: AccessPolicyAgentCanEdit, ResourceType: RBACResourceTypeAgent,
		PermissionKeys: []string{
			RBACPermissionAgentACLPreview,
			RBACPermissionAgentACLEdit,
			RBACPermissionAgentACLTestAndRun,
			RBACPermissionAgentACLReleaseAndVersion,
			RBACPermissionAgentACLAccessPointView,
			RBACPermissionAgentACLLogManage,
			RBACPermissionAgentACLMonitor,
			RBACPermissionAgentACLImportExportDSL,
		},
		SeedName:        "可以编辑",
		SeedDescription: "继承编辑者角色的 Agent 资源权限，不含访问权限与删除。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "编辑内容", Description: "可编辑、测试、发布 Agent，查看访问点，管理日志、监控与 DSL，不含访问权限与删除。"},
			LocaleEN: {Name: "Edit Content", Description: "Can edit, test, and publish the agent, view access points, and manage logs, monitoring, and DSL. Excludes access settings and deletion."},
			LocaleJA: {Name: "コンテンツ編集", Description: "Agent の編集・テスト・公開、アクセスポイントの閲覧、ログ・監視・DSL の管理ができます。アクセス設定と削除は含みません。"},
		},
	},
	{
		Key: AccessPolicyAgentCanPreview, ResourceType: RBACResourceTypeAgent,
		PermissionKeys:  []string{RBACPermissionAgentACLPreview},
		SeedName:        "可以查看 Agent 基本信息",
		SeedDescription: "仅可以查看 Agent 基本信息。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "查看 Agent 基本信息", Description: "可查看 Agent 的基本信息。"},
			LocaleEN: {Name: "View Agent Basic Info", Description: "Can view the agent's basic information."},
			LocaleJA: {Name: "Agent 基本情報閲覧", Description: "Agent の基本情報を閲覧できます。"},
		},
	},
	{
		Key: AccessPolicyAgentCanViewAccessPoint, ResourceType: RBACResourceTypeAgent,
		PermissionKeys:  []string{RBACPermissionAgentACLAccessPointView},
		SeedName:        "可以查看访问点",
		SeedDescription: "仅可以查看 Agent 访问点页面，无法进行任何操作。",
		Text: LocalizedTextSet{
			LocaleZH: {Name: "查看访问点", Description: "可查看 Agent 访问点页面，但不能进行操作。"},
			LocaleEN: {Name: "View Access Points", Description: "Can view the agent access point page, but cannot perform actions."},
			LocaleJA: {Name: "アクセスポイント閲覧", Description: "Agent のアクセスポイントページを表示できますが、操作はできません。"},
		},
	},
}

// creatorPolicyKey returns the policy a person receives on a resource they
// created. "Creator gets full control" and "this policy carries every ACL key"
// are two facts that coincide rather than one, so deriving the second keeps
// the registry their only declaration site; should creators ever receive
// something narrower, this function changes, not a second literal.
//
// registry_invariants_test.go checks exactly one such policy exists per
// resource type, so the first match is unambiguous.
func creatorPolicyKey(resourceType RBACResourceType) (AccessPolicyKey, bool) {
	for _, p := range builtinAccessPolicies {
		if p.ResourceType == resourceType && p.GrantsEveryResourceKey {
			return p.Key, true
		}
	}
	return "", false
}

var builtinAccessPolicyByKey = func() map[AccessPolicyKey]BuiltinAccessPolicy {
	out := make(map[AccessPolicyKey]BuiltinAccessPolicy, len(builtinAccessPolicies))
	for _, p := range builtinAccessPolicies {
		out[p.Key] = p
	}
	return out
}()

// LookupBuiltinAccessPolicy returns the declaration for a built-in policy_key.
func LookupBuiltinAccessPolicy(policyKey string) (BuiltinAccessPolicy, bool) {
	p, ok := builtinAccessPolicyByKey[AccessPolicyKey(policyKey)]
	return p, ok
}

// BuiltinAccessPolicies returns the list of built-in access policy
// templates that must exist in every tenant. The data-layer seed routine
// creates a concrete AccessPolicy per tenant from these definitions.
func BuiltinAccessPolicies() []*BuiltinAccessPolicyDef {
	out := make([]*BuiltinAccessPolicyDef, 0, len(builtinAccessPolicies))
	for _, p := range builtinAccessPolicies {
		out = append(out, &BuiltinAccessPolicyDef{
			ResourceType:   p.ResourceType,
			PolicyKey:      string(p.Key),
			Name:           p.SeedName,
			Description:    p.SeedDescription,
			PermissionKeys: p.Keys(),
		})
	}
	return out
}

// isReservedBuiltinAccessPolicyDisplayName reports whether name collides
// with a built-in policy's seed name or any of its localized display names
// for the given resource type. A custom policy may not reuse these names.
func isReservedBuiltinAccessPolicyDisplayName(resourceType RBACResourceType, name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for _, p := range builtinAccessPolicies {
		if p.ResourceType != resourceType {
			continue
		}
		if strings.EqualFold(name, p.SeedName) {
			return true
		}
		for _, text := range p.Text {
			if strings.EqualFold(name, text.Name) {
				return true
			}
		}
	}
	return false
}
