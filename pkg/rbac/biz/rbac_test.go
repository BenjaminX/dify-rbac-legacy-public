package biz

import (
	"context"
	goerrors "errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/errors"
)

func TestResolveRBACCheckAccessRequest(t *testing.T) {
	cases := []struct {
		name            string
		req             *RBACCheckAccessRequest
		wantScope       RBACPermissionScope
		wantKey         string
		wantResource    RBACResourceType
		wantResourceID  string
		wantErr         bool
		wantErrContains string
	}{
		{name: "manage channels", req: &RBACCheckAccessRequest{Scene: "channel_manage"}, wantScope: RBACPermissionScopeFunction, wantKey: "channel.manage"},
		{name: "manage contacts", req: &RBACCheckAccessRequest{Scene: "contact_manage"}, wantScope: RBACPermissionScopeFunction, wantKey: "contact.manage"},
		{name: "view contacts", req: &RBACCheckAccessRequest{Scene: "contact_view"}, wantScope: RBACPermissionScopeFunction, wantKey: "contact.view"},
		{
			name:      "IP policy view scene",
			req:       &RBACCheckAccessRequest{Scene: "ip_policy_view"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionIPPolicyView,
		},
		{
			name:      "IP policy manage scene",
			req:       &RBACCheckAccessRequest{Scene: "ip_policy_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionIPPolicyManage,
		},
		{
			name:      "workspace function scene",
			req:       &RBACCheckAccessRequest{Scene: "workspace_member_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionWorkspaceMemberManage,
		},
		{
			name:      "api extension manage scene",
			req:       &RBACCheckAccessRequest{Scene: "api_extension_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAPIExtensionManage,
		},
		{
			name:      "customization manage scene",
			req:       &RBACCheckAccessRequest{Scene: "customization_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionCustomizationManage,
		},
		{
			name:      "snippets create and modify scene",
			req:       &RBACCheckAccessRequest{Scene: "snippets_create_and_modify"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSnippetsCreateAndModify,
		},
		{
			name:      "snippets management scene",
			req:       &RBACCheckAccessRequest{Scene: "snippets_management"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSnippetsManagement,
		},
		{
			name:      "credential use scene",
			req:       &RBACCheckAccessRequest{Scene: "credential_use"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionCredentialUse,
		},
		{
			name:      "credential create scene",
			req:       &RBACCheckAccessRequest{Scene: "credential_create"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionCredentialCreate,
		},
		{
			name:      "credential manage scene",
			req:       &RBACCheckAccessRequest{Scene: "credential_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionCredentialManage,
		},
		{
			name:      "plugin install scene",
			req:       &RBACCheckAccessRequest{Scene: "plugin_install"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionPluginInstall,
		},
		{
			name:      "plugin preferences scene",
			req:       &RBACCheckAccessRequest{Scene: "plugin_preferences"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionPluginPreferences,
		},
		{
			name:      "plugin model config scene",
			req:       &RBACCheckAccessRequest{Scene: "plugin_model_config"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionPluginModelConfig,
		},
		{
			name:      "plugin delete scene",
			req:       &RBACCheckAccessRequest{Scene: "plugin_delete"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionPluginDelete,
		},
		{
			name:      "plugin debug scene",
			req:       &RBACCheckAccessRequest{Scene: "plugin_debug"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionPluginDebug,
		},
		{
			name:      "tool manage scene",
			req:       &RBACCheckAccessRequest{Scene: "tool_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionToolManage,
		},
		{
			name:      "mcp manage scene",
			req:       &RBACCheckAccessRequest{Scene: "mcp_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionMCPManage,
		},
		{
			name:           "access point manage app resource scene",
			req:            &RBACCheckAccessRequest{Scene: "access_point_manage", ResourceType: RBACResourceTypeApp, ResourceID: "app-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLAccessPointManage,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-1",
		},
		{
			name:           "access point view app resource scene",
			req:            &RBACCheckAccessRequest{Scene: "access_point_view", ResourceType: RBACResourceTypeApp, ResourceID: "app-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLAccessPointView,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-1",
		},
		{
			name:      "agent create scene",
			req:       &RBACCheckAccessRequest{Scene: "agent_create"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAgentCreate,
		},
		{
			name:      "agent tag management scene without resource id",
			req:       &RBACCheckAccessRequest{Scene: "agent_tag_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAgentTagManage,
		},
		{
			name:           "agent access config resource scene",
			req:            &RBACCheckAccessRequest{Scene: "agent_access_config", ResourceType: RBACResourceTypeAgent, ResourceID: "agent-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAgentACLAccessConfig,
			wantResource:   RBACResourceTypeAgent,
			wantResourceID: "agent-1",
		},
		{
			name:           "agent test and run resource scene",
			req:            &RBACCheckAccessRequest{Scene: "agent_test_and_run", ResourceType: RBACResourceTypeAgent, ResourceID: "agent-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAgentACLTestAndRun,
			wantResource:   RBACResourceTypeAgent,
			wantResourceID: "agent-1",
		},
		{
			name:      "skill view scene",
			req:       &RBACCheckAccessRequest{Scene: "skill_view"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSkillView,
		},
		{
			name:      "skill edit scene",
			req:       &RBACCheckAccessRequest{Scene: "skill_edit"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSkillEdit,
		},
		{
			name:      "skill publish scene",
			req:       &RBACCheckAccessRequest{Scene: "skill_publish"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSkillPublish,
		},
		{
			name:      "skill delete scene",
			req:       &RBACCheckAccessRequest{Scene: "skill_delete"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionSkillDelete,
		},
		{
			name:           "app scene with resource id becomes resource scope",
			req:            &RBACCheckAccessRequest{Scene: "app_test_and_run", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLTestAndRun,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:      "app scene without resource id falls back to function scope",
			req:       &RBACCheckAccessRequest{Scene: "app_view_layout"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAppACLViewLayout,
		},
		{
			name:      "app preview scene without resource id falls back to function scope",
			req:       &RBACCheckAccessRequest{Scene: "app_preview"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAppACLPreview,
		},
		{
			name:      "app import dsl without resource id uses app create permission",
			req:       &RBACCheckAccessRequest{Scene: "app_import_export_dsl"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAppCreate,
		},
		{
			name:           "app edit scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "app_edit", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLEdit,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:           "app tracing config scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "app_tracing_config", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLTracingConfig,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:           "app log and annotation scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "app_log_and_annotation", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLLogAndAnnotation,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:           "app access config scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "app_access_config", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLAccessConfig,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:           "app deploy scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "app_deploy", ResourceID: "app-123"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAppACLDeploy,
			wantResource:   RBACResourceTypeApp,
			wantResourceID: "app-123",
		},
		{
			name:    "app deploy scene rejects non-app resource type",
			req:     &RBACCheckAccessRequest{Scene: "app_deploy", ResourceType: RBACResourceTypeDataset, ResourceID: "app-123"},
			wantErr: true,
		},
		{
			name:    "app deploy scene requires resource id",
			req:     &RBACCheckAccessRequest{Scene: "app_deploy", ResourceType: RBACResourceTypeApp},
			wantErr: true,
		},
		{
			name:      "app tag manage scene",
			req:       &RBACCheckAccessRequest{Scene: "app_tag_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAppTagManage,
		},
		{
			name:      "app library access scene",
			req:       &RBACCheckAccessRequest{Scene: "app_library_access"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionAppLibraryAccess,
		},
		{
			name:      "dataset api key manage scene",
			req:       &RBACCheckAccessRequest{Scene: "dataset_api_key_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionDatasetAPIKeyManage,
		},
		{
			name:      "dataset tag manage scene",
			req:       &RBACCheckAccessRequest{Scene: "dataset_tag_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionDatasetTagManage,
		},
		{
			name:      "dataset external connect scene",
			req:       &RBACCheckAccessRequest{Scene: "dataset_external_connect"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionDatasetExternalConnect,
		},
		{
			name:      "dataset import dsl without resource id uses dataset create permission",
			req:       &RBACCheckAccessRequest{Scene: "dataset_import_export_dsl"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionDatasetCreate,
		},
		{
			name:           "dataset scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_edit", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLEdit,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset preview scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_preview", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLPreview,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset use scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_use", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLUse,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset delete file scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_delete_file", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLDeleteFile,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset pipeline release scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_pipeline_release", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLPipelineRelease,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset delete scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_delete", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLDelete,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:           "dataset access config scene with resource id",
			req:            &RBACCheckAccessRequest{Scene: "dataset_access_config", ResourceID: "ds-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionDatasetACLAccessConfig,
			wantResource:   RBACResourceTypeDataset,
			wantResourceID: "ds-1",
		},
		{
			name:      "billing view scene",
			req:       &RBACCheckAccessRequest{Scene: "billing_view"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionBillingView,
		},
		{
			name:      "billing subscription manage scene",
			req:       &RBACCheckAccessRequest{Scene: "billing_subscription_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionBillingSubscriptionManage,
		},
		{
			name:      "billing manage scene",
			req:       &RBACCheckAccessRequest{Scene: "billing_manage"},
			wantScope: RBACPermissionScopeFunction,
			wantKey:   RBACPermissionBillingManage,
		},
		{
			name:    "unknown scene returns error",
			req:     &RBACCheckAccessRequest{Scene: "definitely-not-a-scene"},
			wantErr: true,
		},
		{
			name:    "empty scene returns error",
			req:     &RBACCheckAccessRequest{Scene: ""},
			wantErr: true,
		},
		{
			name:           "agent test and run scene with resource",
			req:            &RBACCheckAccessRequest{Scene: "agent_test_and_run", ResourceType: RBACResourceTypeAgent, ResourceID: "agent-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAgentACLTestAndRun,
			wantResource:   RBACResourceTypeAgent,
			wantResourceID: "agent-1",
		},
		{
			name:           "agent access point view scene with resource",
			req:            &RBACCheckAccessRequest{Scene: "agent_access_point_view", ResourceType: RBACResourceTypeAgent, ResourceID: "agent-1"},
			wantScope:      RBACPermissionScopeResource,
			wantKey:        RBACPermissionAgentACLAccessPointView,
			wantResource:   RBACResourceTypeAgent,
			wantResourceID: "agent-1",
		},
		{
			name:            "agent test and run scene rejects app resource type",
			req:             &RBACCheckAccessRequest{Scene: "agent_test_and_run", ResourceType: RBACResourceTypeApp, ResourceID: "x"},
			wantErr:         true,
			wantErrContains: "requires resource_type=agent",
		},
		{
			name:            "agent manage scene stays unsupported",
			req:             &RBACCheckAccessRequest{Scene: "agent_manage"},
			wantErr:         true,
			wantErrContains: "unsupported scene",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope, key, resource, resourceID, err := resolveRBACCheckAccessRequest(tc.req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (scope=%s key=%s)", scope, key)
				}
				if tc.wantErrContains != "" && !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Errorf("expected error to contain %q, got %q", tc.wantErrContains, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if scope != tc.wantScope {
				t.Errorf("scope: got %q want %q", scope, tc.wantScope)
			}
			if key != tc.wantKey {
				t.Errorf("permission key: got %q want %q", key, tc.wantKey)
			}
			if resource != tc.wantResource {
				t.Errorf("resource_type: got %q want %q", resource, tc.wantResource)
			}
			if resourceID != tc.wantResourceID {
				t.Errorf("resource_id: got %q want %q", resourceID, tc.wantResourceID)
			}
		})
	}
}

func TestListAccessPolicyPermissionKeysIncludesNewManagedPermissions(t *testing.T) {
	appKeys := ListAccessPolicyPermissionKeys(RBACResourceTypeApp)
	if !slices.Contains(appKeys, RBACPermissionAppACLPreview) {
		t.Fatalf("expected app access policy keys to include %q, got %+v", RBACPermissionAppACLPreview, appKeys)
	}
	if !slices.Contains(appKeys, RBACPermissionAppACLAccessPointManage) {
		t.Fatalf("expected app access policy keys to include %q, got %+v", RBACPermissionAppACLAccessPointManage, appKeys)
	}
	if !slices.Contains(appKeys, RBACPermissionAppACLAccessPointView) {
		t.Fatalf("expected app access policy keys to include %q, got %+v", RBACPermissionAppACLAccessPointView, appKeys)
	}
	if !slices.Contains(appKeys, RBACPermissionAppACLDeploy) {
		t.Fatalf("expected app access policy keys to include %q, got %+v", RBACPermissionAppACLDeploy, appKeys)
	}
	if slices.Contains(builtinAccessPolicyByKey[AccessPolicyAppCanEdit].Keys(), RBACPermissionAppACLDeploy) {
		t.Fatalf("%s must not include %q", AccessPolicyAppCanEdit, RBACPermissionAppACLDeploy)
	}
	keys := ListAccessPolicyPermissionKeys(RBACResourceTypeDataset)
	if !slices.Contains(keys, RBACPermissionDatasetACLPreview) {
		t.Fatalf("expected dataset access policy keys to include %q, got %+v", RBACPermissionDatasetACLPreview, keys)
	}
	if !slices.Contains(keys, RBACPermissionDatasetAPIKeyManage) {
		t.Fatalf("expected dataset access policy keys to include %q, got %+v", RBACPermissionDatasetAPIKeyManage, keys)
	}
}

func TestBuiltinRBACRolesContainsSixSystemDefaults(t *testing.T) {
	if got := len(builtinRBACRoles); got != 6 {
		t.Fatalf("builtinRBACRoles len = %d, want 6", got)
	}
}

func TestBuiltinDatasetOperatorMatchesLegacyPermissions(t *testing.T) {
	keys := BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceDatasetOperator)
	want := []string{
		RBACPermissionPluginInstall,
		RBACPermissionDatasetCreate,
		RBACPermissionDatasetExternalConnect,
		RBACPermissionDatasetACLDelete,
	}
	for _, key := range want {
		if !containsPermissionKey(keys, key) {
			t.Fatalf("expected %s to include %q, got %+v", RBACRoleCodeWorkspaceDatasetOperator, key, keys)
		}
	}
	for _, key := range []string{
		RBACPermissionDatasetTagManage,
		RBACPermissionDatasetAPIKeyManage,
		RBACPermissionDatasetACLAccessConfig,
		RBACPermissionAppLibraryAccess,
		RBACPermissionAppCreate,
	} {
		if containsPermissionKey(keys, key) {
			t.Fatalf("expected %s not to include %q, got %+v", RBACRoleCodeWorkspaceDatasetOperator, key, keys)
		}
	}
}

func TestBuiltinSkillPermissionsMatchPRDDefaults(t *testing.T) {
	all := []string{
		RBACPermissionSkillView,
		RBACPermissionSkillEdit,
		RBACPermissionSkillPublish,
		RBACPermissionSkillDelete,
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		for _, key := range all {
			if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s to include %q", roleKey, key)
			}
		}
	}

	editorKeys := BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceEditor)
	for _, key := range []string{RBACPermissionSkillView, RBACPermissionSkillEdit, RBACPermissionSkillPublish} {
		if !containsPermissionKey(editorKeys, key) {
			t.Fatalf("expected editor to include %q", key)
		}
	}
	for _, key := range []string{RBACPermissionSkillDelete} {
		if containsPermissionKey(editorKeys, key) {
			t.Fatalf("expected editor not to include %q", key)
		}
	}

	if containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceMember), RBACPermissionSkillView) {
		t.Fatal("expected normal member not to include skill.view")
	}
	for _, key := range []string{RBACPermissionSkillEdit, RBACPermissionSkillPublish, RBACPermissionSkillDelete} {
		if containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceMember), key) {
			t.Fatalf("expected normal member not to include %q", key)
		}
	}
	if !containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceDatasetOperator), RBACPermissionSkillView) {
		t.Fatal("expected dataset operator to include skill.view")
	}
	noAccessKeys := BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceNoAccess)
	if len(noAccessKeys) != 0 {
		t.Fatalf("expected no-access role to hold no permission keys, got %+v", noAccessKeys)
	}
}

func TestBuiltinManagerPermissionsMatchRoleMatrix(t *testing.T) {
	keys := BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceManager)
	for _, resourceType := range []RBACResourceType{
		RBACResourceTypeApp,
		RBACResourceTypeDataset,
		RBACResourceTypeAgent,
	} {
		for _, key := range ListAccessPolicyPermissionKeys(resourceType) {
			if !containsPermissionKey(keys, key) {
				t.Errorf("manager is missing %s permission %q", resourceType, key)
			}
		}
	}
}

func TestBuiltinRBACRolePermissionKeysAreWorkspaceScoped(t *testing.T) {
	for _, role := range builtinRBACRoles {
		if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, role.PermissionKeys); err != nil {
			t.Fatalf("%s contains a non-workspace permission key: %v", role.Code, err)
		}
	}
}

func TestAccessPolicyPermissionsAreWorkspaceRolePermissions(t *testing.T) {
	for _, resourceType := range []RBACResourceType{RBACResourceTypeApp, RBACResourceTypeDataset} {
		keys := ListAccessPolicyPermissionKeys(resourceType)
		if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, keys); err != nil {
			t.Fatalf("expected %s access policy permissions to be valid workspace role permissions: %v", resourceType, err)
		}
	}
}

func TestPluginPreferencesPermissionIsWorkspaceManagedPermission(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionPluginPreferences}); err != nil {
		t.Fatalf("expected %q to be a valid workspace permission: %v", RBACPermissionPluginPreferences, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager, RBACRoleCodeWorkspaceEditor} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionPluginPreferences) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionPluginPreferences)
		}
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionPluginPreferences) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionPluginPreferences)
		}
	}
}

func TestDatasetAPIKeyManageIsWorkspaceManagedPermission(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionDatasetAPIKeyManage}); err != nil {
		t.Fatalf("expected %q to be a valid workspace permission: %v", RBACPermissionDatasetAPIKeyManage, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionDatasetAPIKeyManage) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionDatasetAPIKeyManage)
		}
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceEditor, RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionDatasetAPIKeyManage) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionDatasetAPIKeyManage)
		}
	}
}

func TestWorkspaceMemberManageRestrictedToOwnerAndManager(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionWorkspaceMemberManage}); err != nil {
		t.Fatalf("expected %q to be a valid workspace permission: %v", RBACPermissionWorkspaceMemberManage, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionWorkspaceMemberManage) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionWorkspaceMemberManage)
		}
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceEditor, RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionWorkspaceMemberManage) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionWorkspaceMemberManage)
		}
	}
}

func TestAgentCreateGrantedToOwnerManagerEditor(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionAgentCreate}); err != nil {
		t.Fatalf("expected %q to be a valid workspace permission: %v", RBACPermissionAgentCreate, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager, RBACRoleCodeWorkspaceEditor} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionAgentCreate) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionAgentCreate)
		}
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionAgentCreate) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionAgentCreate)
		}
	}
}

func TestAccessPointViewGrantedToDefaultContentRoles(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionAppACLAccessPointView}); err != nil {
		t.Fatalf("expected %q to be a valid workspace role permission: %v", RBACPermissionAppACLAccessPointView, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager, RBACRoleCodeWorkspaceEditor, RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator} {
		keys := BuiltinRolePermissionKeys(roleKey)
		if roleKey == RBACRoleCodeWorkspaceOwner {
			keys = withOwnerGrants(keys)
		}
		if !containsPermissionKey(keys, RBACPermissionAppACLAccessPointView) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionAppACLAccessPointView)
		}
	}
	if containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceNoAccess), RBACPermissionAppACLAccessPointView) {
		t.Fatalf("expected %s not to include %q", RBACRoleCodeWorkspaceNoAccess, RBACPermissionAppACLAccessPointView)
	}
}

func TestAccessPointManageGrantedToOwnerManager(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionAppACLAccessPointManage}); err != nil {
		t.Fatalf("expected %q to be a valid workspace role permission: %v", RBACPermissionAppACLAccessPointManage, err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		keys := BuiltinRolePermissionKeys(roleKey)
		if roleKey == RBACRoleCodeWorkspaceOwner {
			keys = withOwnerGrants(keys)
		}
		if !containsPermissionKey(keys, RBACPermissionAppACLAccessPointManage) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionAppACLAccessPointManage)
		}
	}
	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceEditor, RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionAppACLAccessPointManage) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionAppACLAccessPointManage)
		}
	}
}

func TestCredentialPermissionsAreWorkspaceManagedPermissions(t *testing.T) {
	keys := []string{
		RBACPermissionCredentialUse,
		RBACPermissionCredentialCreate,
		RBACPermissionCredentialManage,
	}
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, keys); err != nil {
		t.Fatalf("expected credential permissions to be valid workspace permissions: %v", err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		for _, key := range keys {
			if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s to include %q", roleKey, key)
			}
		}
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceEditor} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionCredentialUse) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionCredentialUse)
		}
		for _, key := range []string{RBACPermissionCredentialManage} {
			if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s not to include %q", roleKey, key)
			}
		}
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionCredentialCreate) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionCredentialCreate)
		}
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		for _, key := range keys {
			if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s not to include %q", roleKey, key)
			}
		}
	}
}

func TestBillingPermissionsAreWorkspaceManagedPermissions(t *testing.T) {
	keys := []string{
		RBACPermissionBillingView,
		RBACPermissionBillingSubscriptionManage,
		RBACPermissionBillingManage,
	}
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, keys); err != nil {
		t.Fatalf("expected billing permissions to be valid workspace permissions: %v", err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		for _, key := range keys {
			if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s to include %q", roleKey, key)
			}
		}
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceEditor, RBACRoleCodeWorkspaceMember} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionBillingView) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionBillingView)
		}
		for _, key := range []string{RBACPermissionBillingSubscriptionManage, RBACPermissionBillingManage} {
			if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s not to include %q", roleKey, key)
			}
		}
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		for _, key := range keys {
			if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), key) {
				t.Fatalf("expected %s not to include %q", roleKey, key)
			}
		}
	}
}

func TestSnippetsPermissionsAreWorkspaceManagedPermissions(t *testing.T) {
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{
		RBACPermissionSnippetsCreateAndModify,
		RBACPermissionSnippetsManagement,
	}); err != nil {
		t.Fatalf("expected snippets permissions to be valid workspace permissions: %v", err)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager} {
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionSnippetsCreateAndModify) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionSnippetsCreateAndModify)
		}
		if !containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionSnippetsManagement) {
			t.Fatalf("expected %s to include %q", roleKey, RBACPermissionSnippetsManagement)
		}
	}

	if !containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceEditor), RBACPermissionSnippetsCreateAndModify) {
		t.Fatalf("expected workspace.editor to include %q", RBACPermissionSnippetsCreateAndModify)
	}
	if containsPermissionKey(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceEditor), RBACPermissionSnippetsManagement) {
		t.Fatalf("expected workspace.editor not to include %q", RBACPermissionSnippetsManagement)
	}

	for _, roleKey := range []RBACRoleCode{RBACRoleCodeWorkspaceMember, RBACRoleCodeWorkspaceDatasetOperator, RBACRoleCodeWorkspaceNoAccess} {
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionSnippetsCreateAndModify) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionSnippetsCreateAndModify)
		}
		if containsPermissionKey(BuiltinRolePermissionKeys(roleKey), RBACPermissionSnippetsManagement) {
			t.Fatalf("expected %s not to include %q", roleKey, RBACPermissionSnippetsManagement)
		}
	}
}

func containsPermissionKey(keys []string, want string) bool {
	for _, key := range keys {
		if key == want {
			return true
		}
	}
	return false
}

// stubRBACRepoForTest implements just enough of RBACRepo to drive
// RBACUsecase.TestPermission for scope=function.
type stubRBACRepoForTest struct {
	fakeRBACRepo
	roles                  []*RBACRole
	roleTemplates          []*RBACRoleTemplate
	bindings               []*RBACBinding
	roleNameExists         bool
	roleTemplateNameExists bool
}

func (r *stubRBACRepoForTest) ListRoles(context.Context, string, RBACListOption) ([]*RBACRole, *pagination.Pagination, error) {
	return r.roles, nil, nil
}
func (r *stubRBACRepoForTest) GetRole(_ context.Context, _ string, id string) (*RBACRole, error) {
	for _, role := range r.roles {
		if role != nil && role.ID == id {
			return role, nil
		}
	}
	return nil, nil
}
func (r *stubRBACRepoForTest) GetRolesByTenantAndIDs(_ context.Context, tenantID string, ids []string) ([]*RBACRole, error) {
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
func (r *stubRBACRepoForTest) GetRoleSummariesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*RBACRole, error) {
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
func (r *stubRBACRepoForTest) GetRolesByIDs(context.Context, []string) ([]*RBACRole, error) {
	return r.roles, nil
}
func (r *stubRBACRepoForTest) GetRoleSummariesByIDs(_ context.Context, ids []string) ([]*RBACRole, error) {
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	out := make([]*RBACRole, 0, len(r.roles))
	for _, role := range r.roles {
		if role == nil || !wanted[role.ID] {
			continue
		}
		cloned := *role
		cloned.PermissionKeys = nil
		out = append(out, &cloned)
	}
	return out, nil
}
func (r *stubRBACRepoForTest) GetAccountByID(context.Context, string) (*RBACAccount, error) {
	return nil, nil
}
func (r *stubRBACRepoForTest) ListBindingsByAccount(context.Context, string, string) ([]*RBACBinding, error) {
	return r.bindings, nil
}
func (r *stubRBACRepoForTest) DeleteBindingsByAccount(_ context.Context, _ string, accountID string) error {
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

func TestRBACUsecase_DeleteBindingsByAccount_RejectsEmptyIDs(t *testing.T) {
	uc := NewRBACUsecase(&stubRBACRepoForTest{}, nil, nil)
	if err := uc.DeleteBindingsByAccount(context.Background(), "", uuid.New().String()); err == nil {
		t.Fatal("expected error for empty tenant id")
	}
	if err := uc.DeleteBindingsByAccount(context.Background(), uuid.New().String(), ""); err == nil {
		t.Fatal("expected error for empty account id")
	}
}
func (r *stubRBACRepoForTest) ListBindingsByRoleID(_ context.Context, _ string, roleID string) ([]*RBACBinding, error) {
	result := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding != nil && binding.RoleID == roleID {
			result = append(result, binding)
		}
	}
	return result, nil
}
func (r *stubRBACRepoForTest) ListBindingsByRoleIDPage(ctx context.Context, tenantID string, roleID string, opt RBACListOption) ([]*RBACBinding, *pagination.Pagination, error) {
	result, err := r.ListBindingsByRoleID(ctx, tenantID, roleID)
	if err != nil {
		return nil, nil, err
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return result, pagination.BuildPagination(int32(len(result)), opt.ResultPerPage, opt.PageNumber), nil
}
func (r *stubRBACRepoForTest) ListBindingsByAccounts(context.Context, string, []string) ([]*RBACBinding, error) {
	return r.bindings, nil
}
func (r *stubRBACRepoForTest) ListBindingsByAccountAndTenants(_ context.Context, accountID string, tenantIDs []string) ([]*RBACBinding, error) {
	desired := make(map[string]struct{}, len(tenantIDs))
	for _, tenantID := range tenantIDs {
		desired[tenantID] = struct{}{}
	}
	out := make([]*RBACBinding, 0, len(r.bindings))
	for _, binding := range r.bindings {
		if binding == nil || binding.AccountID != accountID {
			continue
		}
		if _, ok := desired[binding.TenantID]; ok {
			out = append(out, binding)
		}
	}
	return out, nil
}
func (r *stubRBACRepoForTest) CreateRole(_ context.Context, role *RBACRole) (*RBACRole, error) {
	if role != nil && role.ID == "" {
		role.ID = uuid.NewString()
	}
	r.roles = append(r.roles, role)
	return role, nil
}
func (r *stubRBACRepoForTest) UpdateRole(ctx context.Context, role *RBACRole) (*RBACRole, error) {
	r.fakeRBACRepo.roles = r.roles
	updated, err := r.fakeRBACRepo.UpdateRole(ctx, role)
	r.roles = r.fakeRBACRepo.roles
	return updated, err
}
func (r *stubRBACRepoForTest) CreateRoleTemplate(_ context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	role.ID = uuid.NewString()
	r.roleTemplates = append(r.roleTemplates, role)
	return role, nil
}
func (r *stubRBACRepoForTest) UpdateRoleTemplate(_ context.Context, role *RBACRoleTemplate) (*RBACRoleTemplate, error) {
	for i, existing := range r.roleTemplates {
		if existing.ID == role.ID {
			r.roleTemplates[i] = role
			break
		}
	}
	return role, nil
}
func (r *stubRBACRepoForTest) CreateBindingsByAccount(_ context.Context, _ string, accountID string, roleIDs []string) ([]*RBACBinding, error) {
	for _, roleID := range roleIDs {
		r.bindings = append(r.bindings, &RBACBinding{
			ID:        uuid.NewString(),
			AccountID: accountID,
			RoleID:    roleID,
		})
	}
	return r.bindings, nil
}
func (r *stubRBACRepoForTest) RoleNameExists(context.Context, string, RBACRoleType, string) (bool, error) {
	return r.roleNameExists, nil
}
func (r *stubRBACRepoForTest) RoleTemplateNameExists(context.Context, RBACRoleType, string) (bool, error) {
	return r.roleTemplateNameExists, nil
}
func (r *stubRBACRepoForTest) GetRoleTemplate(_ context.Context, id string) (*RBACRoleTemplate, error) {
	for _, tpl := range r.roleTemplates {
		if tpl != nil && tpl.ID == id {
			return tpl, nil
		}
	}
	return nil, nil
}

type copyRoleRepoForTest struct {
	fakeRBACRepo
	srcRole       *RBACRole
	existingNames map[string]struct{}
	createdRole   *RBACRole
	roles         []*RBACRole
	bindings      []*RBACBinding
}

func (r *copyRoleRepoForTest) GetRole(context.Context, string, string) (*RBACRole, error) {
	return r.srcRole, nil
}

func (r *copyRoleRepoForTest) RoleNameExists(_ context.Context, _ string, _ RBACRoleType, name string) (bool, error) {
	_, ok := r.existingNames[name]
	return ok, nil
}

func (r *copyRoleRepoForTest) CreateRole(_ context.Context, role *RBACRole) (*RBACRole, error) {
	if role != nil && role.ID == "" {
		role.ID = uuid.NewString()
	}
	r.createdRole = role
	r.roles = append(r.roles, role)
	return role, nil
}

func (r *copyRoleRepoForTest) ListBindingsByRoleID(_ context.Context, _ string, roleID string) ([]*RBACBinding, error) {
	var out []*RBACBinding
	for _, binding := range r.bindings {
		if binding == nil || binding.RoleID != roleID {
			continue
		}
		out = append(out, binding)
	}
	return out, nil
}

func (r *copyRoleRepoForTest) ListBindingsByRoleIDPage(ctx context.Context, tenantID string, roleID string, opt RBACListOption) ([]*RBACBinding, *pagination.Pagination, error) {
	out, err := r.ListBindingsByRoleID(ctx, tenantID, roleID)
	if err != nil {
		return nil, nil, err
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return out, pagination.BuildPagination(int32(len(out)), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *copyRoleRepoForTest) ListBindingsByAccount(_ context.Context, _ string, accountID string) ([]*RBACBinding, error) {
	var out []*RBACBinding
	for _, binding := range r.bindings {
		if binding == nil || binding.AccountID != accountID {
			continue
		}
		out = append(out, binding)
	}
	return out, nil
}

func (r *copyRoleRepoForTest) CreateBindingsByAccount(_ context.Context, _ string, accountID string, roleIDs []string) ([]*RBACBinding, error) {
	for _, roleID := range roleIDs {
		exists := false
		for _, binding := range r.bindings {
			if binding != nil && binding.AccountID == accountID && binding.RoleID == roleID {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		r.bindings = append(r.bindings, &RBACBinding{
			ID:        uuid.NewString(),
			AccountID: accountID,
			RoleID:    roleID,
		})
	}
	return r.bindings, nil
}

func (r *copyRoleRepoForTest) ReplaceBindingsByAccount(_ context.Context, _ string, accountID string, roleIDs []string) ([]*RBACBinding, error) {
	filtered := make([]*RBACBinding, 0, len(r.bindings))
	for _, binding := range r.bindings {
		if binding == nil || binding.AccountID != accountID {
			filtered = append(filtered, binding)
			continue
		}
	}
	for _, roleID := range roleIDs {
		filtered = append(filtered, &RBACBinding{
			ID:        uuid.NewString(),
			AccountID: accountID,
			RoleID:    roleID,
		})
	}
	r.bindings = filtered
	return nil, nil
}

type deleteRoleRepoForTest struct {
	stubRBACRepoForTest
	getRoleErr         error
	deleteRoleErr      error
	getRoleTemplateErr error
	deleteTplErr       error
	accessPolicyRepo   *fakeAccessPolicyRepo
}

func (r *deleteRoleRepoForTest) GetRole(_ context.Context, _ string, id string) (*RBACRole, error) {
	if r.getRoleErr != nil {
		return nil, r.getRoleErr
	}
	return r.stubRBACRepoForTest.GetRole(context.Background(), "", id)
}

func (r *deleteRoleRepoForTest) DeleteRole(_ context.Context, tenantID, id string) error {
	if r.deleteRoleErr != nil {
		return r.deleteRoleErr
	}
	roleID := id
	if len(r.roles) > 0 {
		filteredRoles := r.roles[:0]
		for _, role := range r.roles {
			if role == nil || role.ID == roleID {
				continue
			}
			filteredRoles = append(filteredRoles, role)
		}
		r.roles = filteredRoles
	}
	if len(r.bindings) > 0 {
		filtered := r.bindings[:0]
		for _, b := range r.bindings {
			if b == nil || b.RoleID == roleID {
				continue
			}
			filtered = append(filtered, b)
		}
		r.bindings = filtered
	}
	if r.accessPolicyRepo != nil {
		_ = r.accessPolicyRepo.DeleteRoleBindingsByRoleID(context.Background(), tenantID, roleID)
		_ = r.accessPolicyRepo.DeleteWorkspaceRoleBindingsByRoleID(context.Background(), tenantID, roleID)
	}
	return r.deleteRoleErr
}

func (r *deleteRoleRepoForTest) GetRoleTemplate(_ context.Context, id string) (*RBACRoleTemplate, error) {
	if r.getRoleTemplateErr != nil {
		return nil, r.getRoleTemplateErr
	}
	return r.stubRBACRepoForTest.GetRoleTemplate(context.Background(), id)
}

func (r *deleteRoleRepoForTest) DeleteRoleTemplate(_ context.Context, id string) error {
	if r.deleteTplErr != nil {
		return r.deleteTplErr
	}
	if len(r.roleTemplates) > 0 {
		filtered := r.roleTemplates[:0]
		for _, tpl := range r.roleTemplates {
			if tpl == nil || tpl.ID == id {
				continue
			}
			filtered = append(filtered, tpl)
		}
		r.roleTemplates = filtered
	}
	return r.deleteTplErr
}

type recordingAccessPolicyTemplateRepo struct {
	fakeAccessPolicyTemplateRepo
	deletedRoleTemplateIDs []string
	deleteErr              error
}

func (r *recordingAccessPolicyTemplateRepo) DeleteTemplateRoleBindingsByRoleTemplateID(_ context.Context, roleTemplateID string) error {
	r.deletedRoleTemplateIDs = append(r.deletedRoleTemplateIDs, roleTemplateID)
	return r.deleteErr
}

func TestRBACUsecase_TestPermission_FunctionScope(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{
			{
				ID:             roleID,
				PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
			},
		},
		bindings: []*RBACBinding{
			{RoleID: roleID},
		},
	}
	uc := &RBACUsecase{repo: repo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeFunction, RBACPermissionWorkspaceMemberManage, "", "")
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected allowed=true for bound role, got %+v", got)
	}
	if len(got.MatchedRoleIds) != 1 || got.MatchedRoleIds[0] != roleID {
		t.Errorf("unexpected matched role ids: %v", got.MatchedRoleIds)
	}

	// permission_key the role does not carry should be denied.
	denied, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeFunction, RBACPermissionAppCreate, "", "")
	if err != nil {
		t.Fatalf("TestPermission (denied): %v", err)
	}
	if denied.Allowed {
		t.Fatalf("expected allowed=false for unbound permission, got %+v", denied)
	}
}

func TestRBACUsecase_OwnerAppEditWorkspaceGrant(t *testing.T) {
	owner := canonicalOwnerRoleForTest()
	owner.ID = uuid.NewString()
	uc := &RBACUsecase{repo: &stubRBACRepoForTest{
		roles:    []*RBACRole{owner},
		bindings: []*RBACBinding{{RoleID: owner.ID}},
	}}
	for scene, want := range map[string]bool{
		"app_edit":                true,
		"workspace_member_manage": true,
		"app_test_and_run":        false,
		"dataset_edit":            false,
	} {
		t.Run(scene, func(t *testing.T) {
			result, err := uc.CheckAccessForAccount(context.Background(), uuid.NewString(), uuid.NewString(), &RBACCheckAccessRequest{Scene: scene})
			if err != nil {
				t.Fatal(err)
			}
			if result.Scope != RBACPermissionScopeFunction || result.Allowed != want {
				t.Fatalf("want function permission allowed=%v, got %+v", want, result)
			}
		})
	}
	owner.IsBuiltin = false
	owner.Category = RBACRoleCategoryGlobalCustom
	result, err := uc.CheckAccessForAccount(context.Background(), uuid.NewString(), uuid.NewString(), &RBACCheckAccessRequest{Scene: "app_edit"})
	if err != nil || result.Allowed {
		t.Fatalf("owner copy inherited the implicit app edit grant: %+v, %v", result, err)
	}
}

func TestRBACUsecase_TestPermission_ResourceScope(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	policyID := uuid.New().String()
	roleID := uuid.New().String()

	apRepo := newFakeAccessPolicyRepo()
	policy := &AccessPolicy{
		ID:             policyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.policies[tenantID+"|app.full_access"] = policy
	resourceID := "app-id"
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			TenantID:       tenantID,
			Type:           RBACRoleTypeWorkspace,
			PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLTestAndRun, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected role capability and direct member binding to allow access: %+v", got)
	}
	if len(got.MatchedRoleIds) != 0 {
		t.Errorf("unexpected matched role ids: %v", got.MatchedRoleIds)
	}
	if len(got.MatchedPolicies) != 1 || got.MatchedPolicies[0] != "app.full_access" {
		t.Errorf("unexpected matched policies: %v", got.MatchedPolicies)
	}

	// Once the member is in scope, a permission missing from the role is denied.
	denied, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLDelete, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission denied path: %v", err)
	}
	if denied.Allowed {
		t.Fatalf("expected denied for permission_key not carried by the role, got %+v", denied)
	}
	if denied.Reason != "effective resource policy does not grant the requested permission" {
		t.Fatalf("expected combined denial after access-scope match, got %q", denied.Reason)
	}
}

func TestRBACUsecase_ResourceUserAccessPolicies(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	accountID := uuid.NewString()
	accountID2 := uuid.NewString()
	resourceID := uuid.NewString()
	roleID := uuid.NewString()
	policyID := uuid.NewString()

	apRepo := newFakeAccessPolicyRepo()
	policy := &AccessPolicy{
		ID:           policyID,
		TenantID:     tenantID,
		ResourceType: RBACResourceTypeApp,
		PolicyKey:    "app.can_edit",
		Name:         "Can edit",
	}
	apRepo.policies[tenantID+"|app.can_edit"] = policy
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}
	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:       roleID,
			TenantID: tenantID,
			Type:     RBACRoleTypeWorkspace,
			Name:     "Editor",
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	items, page, err := uc.ListResourceUserAccessPolicies(ctx, tenantID, RBACResourceTypeApp, resourceID, pagination.PageOption{PageNumber: 1, ResultPerPage: 20})
	if err != nil {
		t.Fatalf("ListResourceUserAccessPolicies: %v", err)
	}
	if page == nil || page.TotalCount != 1 {
		t.Fatalf("unexpected pagination: %#v", page)
	}
	if len(items) != 1 || items[0].Account.ID != accountID {
		t.Fatalf("unexpected account aggregation: %#v", items)
	}
	if len(items[0].Roles) != 1 || items[0].Roles[0].ID != roleID {
		t.Fatalf("unexpected role aggregation: %#v", items[0].Roles)
	}
	if len(items[0].AccessPolicies) != 1 || items[0].AccessPolicies[0].ID != policyID {
		t.Fatalf("unexpected access policy aggregation: %#v", items[0].AccessPolicies)
	}

	replaced, err := uc.ReplaceResourceUserAccessPolicyIDs(
		ctx,
		tenantID,
		RBACResourceTypeApp,
		resourceID,
		accountID,
		nil,
	)
	if err != nil {
		t.Fatalf("ReplaceResourceUserAccessPolicyIDs: %v", err)
	}
	if len(replaced) != 0 {
		t.Fatalf("expected user access policies to be cleared, got %#v", replaced)
	}

	batchReplaced, err := uc.ReplaceResourceUserAccessPolicyIDsForAccounts(
		ctx,
		tenantID,
		RBACResourceTypeApp,
		resourceID,
		[]string{accountID, " " + accountID2 + " ", accountID},
		[]string{policyID, policyID},
	)
	if err != nil {
		t.Fatalf("ReplaceResourceUserAccessPolicyIDsForAccounts: %v", err)
	}
	if len(batchReplaced) != 2 ||
		batchReplaced[0].Account.ID != accountID ||
		batchReplaced[1].Account.ID != accountID2 {
		t.Fatalf("unexpected batch replace result: %#v", batchReplaced)
	}
	if apRepo.batchReplaceCalls != 1 {
		t.Fatalf("expected batch replace repo method to be called once, got %d", apRepo.batchReplaceCalls)
	}
	if apRepo.singleReplaceCalls != 1 {
		t.Fatalf("expected batch replace not to call single-account repo method, got %d total single calls", apRepo.singleReplaceCalls)
	}
	for _, id := range []string{accountID, accountID2} {
		policies, err := apRepo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, RBACResourceTypeApp, resourceID, id)
		if err != nil {
			t.Fatalf("ListAccessPoliciesForAccountOnResource(%s): %v", id, err)
		}
		if len(policies) != 1 || policies[0].ID != policyID {
			t.Fatalf("unexpected policies for %s: %#v", id, policies)
		}
	}
}

func TestRBACUsecase_TestPermission_ResourceScope_RequiresAccountPolicyPermission(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	resourceID := "app-hierarchy"

	highPrivilegeRoleID := uuid.NewString()
	apRepo := newFakeAccessPolicyRepo()
	policyID := uuid.NewString()
	policy := &AccessPolicy{
		ID:             policyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.policies[tenantID+"|app.full_access"] = policy
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{
			{
				ID:             highPrivilegeRoleID,
				TenantID:       tenantID,
				Type:           RBACRoleTypeWorkspace,
				Category:       RBACRoleCategoryGlobalCustom,
				Name:           "custom-high",
				PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
			},
		},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: highPrivilegeRoleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLEdit, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if got.Allowed {
		t.Fatalf("expected account policy without edit permission to deny access, got %+v", got)
	}
	if got.Reason != "effective resource policy does not grant the requested permission" {
		t.Fatalf("unexpected access-policy denial reason: %q", got.Reason)
	}

	policy.PermissionKeys = append(policy.PermissionKeys, RBACPermissionAppACLEdit)
	got, err = uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLEdit, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission after policy grant: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected whitelist and account policy permission to allow access, got %+v", got)
	}
	if len(got.MatchedRoleIds) != 0 {
		t.Fatalf("expected no matched role ids for edit, got %+v", got.MatchedRoleIds)
	}
}

func TestRBACUsecase_TestPermission_ResourceScope_AllowsPolicyWithoutRolePermission(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	resourceID := "app-view-layout"
	policyID := uuid.New().String()

	apRepo := newFakeAccessPolicyRepo()
	apRepo.policies[tenantID+"|app.full_access"] = &AccessPolicy{
		ID:             policyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: ListAccessPolicyPermissionKeys(RBACResourceTypeApp),
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}

	roleID := uuid.NewString()
	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:       roleID,
			TenantID: tenantID,
			Type:     RBACRoleTypeWorkspace,
			Name:     "member",
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLViewLayout, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected app.full_access policy to allow app_view_layout even without role permission, got %+v", got)
	}
	if len(got.MatchedPolicies) != 1 || got.MatchedPolicies[0] != "app.full_access" {
		t.Fatalf("unexpected matched policies: %+v", got.MatchedPolicies)
	}
	if len(got.MatchedRoleIds) != 0 {
		t.Fatalf("expected no matched role ids, got %+v", got.MatchedRoleIds)
	}
}

func TestRBACUsecase_TestPermission_ResourceScope_WorkspaceOwnerBypassesResourcePolicy(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	resourceID := "app-owned-by-workspace-owner"

	ownerRoleID := uuid.NewString()
	otherRoleID := uuid.NewString()
	policyID := uuid.NewString()

	apRepo := newFakeAccessPolicyRepo()
	apRepo.policies[tenantID+"|app.full_access"] = &AccessPolicy{
		ID:             policyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLDelete},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		RoleID:         otherRoleID,
	}}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{
			{
				ID:             ownerRoleID,
				TenantID:       tenantID,
				Type:           RBACRoleTypeWorkspace,
				Category:       RBACRoleCategoryGlobalSystemDefault,
				Name:           "所有者",
				RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
				PermissionKeys: BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner),
				IsBuiltin:      true,
			},
			{
				ID:             otherRoleID,
				TenantID:       tenantID,
				Type:           RBACRoleTypeWorkspace,
				Category:       RBACRoleCategoryGlobalCustom,
				Name:           "custom",
				PermissionKeys: []string{RBACPermissionAppACLDelete},
			},
		},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: ownerRoleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLDelete, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected workspace owner to bypass resource access policy, got %+v", got)
	}
	if len(got.MatchedRoleIds) != 1 || got.MatchedRoleIds[0] != ownerRoleID {
		t.Fatalf("unexpected matched role ids: %+v", got.MatchedRoleIds)
	}

	scope, err := uc.GetResourceWhitelistScope(ctx, tenantID, RBACResourceTypeApp, accountID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistScope: %v", err)
	}
	if !scope.Unrestricted || len(scope.ResourceIDs) != 0 {
		t.Fatalf("expected workspace owner to receive an unrestricted whitelist scope, got %+v", scope)
	}
}

func TestRBACUsecase_GetResourceWhitelistScope_ReturnsAccountResources(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	accountID := uuid.NewString()
	roleID := uuid.NewString()
	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, "app-1", "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, "app-2", "")] = []string{uuid.NewString()}
	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:       roleID,
			TenantID: tenantID,
			Type:     RBACRoleTypeWorkspace,
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	scope, err := uc.GetResourceWhitelistScope(ctx, tenantID, RBACResourceTypeApp, accountID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistScope: %v", err)
	}
	if scope.Unrestricted || len(scope.ResourceIDs) != 1 || scope.ResourceIDs[0] != "app-1" {
		t.Fatalf("unexpected resource whitelist scope: %+v", scope)
	}
}

func TestRBACUsecase_ReplaceResourceWhitelistScope_ClearsWhitelistAndAccessPolicyBindings(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	resourceID := uuid.NewString()
	removedAccountID := uuid.NewString()

	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{removedAccountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "default")] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: "default",
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      removedAccountID,
	}}

	uc := &RBACUsecase{accessPolicyRepo: apRepo}
	err := uc.ReplaceResourceWhitelistScope(ctx, tenantID, RBACResourceTypeApp, resourceID, "all")
	if err != nil {
		t.Fatalf("ReplaceResourceWhitelistScope: %v", err)
	}
	config, err := apRepo.GetResourceWhitelistConfig(ctx, tenantID, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("GetResourceWhitelistConfig: %v", err)
	}
	if config.Scope != "all" || len(config.AccountIDs) != 0 {
		t.Fatalf("unexpected whitelist config: %#v", config)
	}

	removedPolicies, err := apRepo.ListAccessPoliciesForAccountOnResource(ctx, tenantID, RBACResourceTypeApp, resourceID, removedAccountID)
	if err != nil {
		t.Fatalf("ListAccessPoliciesForAccountOnResource(removed): %v", err)
	}
	if len(removedPolicies) != 0 {
		t.Fatalf("expected removed account to be cleared, got %#v", removedPolicies)
	}
}

func TestBoundWorkspaceOwnerRoleIDRejectsCopiedOwner(t *testing.T) {
	roleID := uuid.NewString()
	roleMap := map[string]*RBACRole{
		roleID: {
			ID:             roleID,
			Category:       RBACRoleCategoryGlobalCustom,
			RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
			IsBuiltin:      false,
		},
	}

	if matchedRoleID, ok := boundWorkspaceOwnerRoleID(roleMap, []string{roleID}); ok {
		t.Fatalf("copied owner role %q must not trigger owner bypass", matchedRoleID)
	}
}

func TestRBACUsecase_TestPermission_ResourceScope_IgnoresRoleAndWorkspaceBindings(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	policyID := uuid.New().String()
	roleID := uuid.New().String()

	apRepo := newFakeAccessPolicyRepo()
	policy := &AccessPolicy{
		ID:             policyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.policies[tenantID+"|app.full_access"] = policy
	resourceID := "app-with-resource-policy"
	apRepo.resourcePolicies[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []*AccessPolicy{policy}
	apRepo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, policyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         roleID,
	}}
	apRepo.wsMemberBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		AccountID:      accountID,
	}}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		RoleID:         roleID,
	}}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, policyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: policyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			TenantID:       tenantID,
			Type:           RBACRoleTypeWorkspace,
			PermissionKeys: []string{RBACPermissionAppACLTestAndRun},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLTestAndRun, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission: %v", err)
	}
	if got.Allowed {
		t.Fatalf("expected access-policy role/member and workspace bindings to be ignored, got %+v", got)
	}
	if got.Reason != "account is not in the resource whitelist" {
		t.Fatalf("expected access scope to be checked before role capability, got %q", got.Reason)
	}

	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	got, err = uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, RBACPermissionAppACLTestAndRun, RBACResourceTypeApp, resourceID)
	if err != nil {
		t.Fatalf("TestPermission with direct member binding: %v", err)
	}
	if !got.Allowed {
		t.Fatalf("expected direct resource member binding to allow access, got %+v", got)
	}
}

func TestRBACUsecase_CreateRole_DeduplicatesName(t *testing.T) {
	ctx := context.Background()
	uc := &RBACUsecase{repo: &stubRBACRepoForTest{roleNameExists: true}}

	_, err := uc.CreateRole(ctx, &RBACRole{
		TenantID:       uuid.NewString(),
		Type:           RBACRoleTypeWorkspace,
		Name:           "Owner",
		PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
	})
	if err != errors.ErrorRBACRoleAlreadyExists {
		t.Fatalf("expected role already exists error, got %v", err)
	}
}

func TestRBACUsecase_CreateRole_AllowsEmptyPermissionKeys(t *testing.T) {
	ctx := context.Background()
	repo := &stubRBACRepoForTest{}
	uc := &RBACUsecase{repo: repo}

	role, err := uc.CreateRole(ctx, &RBACRole{
		TenantID:       uuid.NewString(),
		Type:           RBACRoleTypeWorkspace,
		Name:           "No Access",
		PermissionKeys: []string{},
	})
	if err != nil {
		t.Fatalf("CreateRole unexpected error: %v", err)
	}
	if role == nil {
		t.Fatal("expected role to be created")
	}
	if len(role.PermissionKeys) != 0 {
		t.Fatalf("expected empty permission keys, got %+v", role.PermissionKeys)
	}
}

func TestRBACUsecase_SavesContactPermissionDependency(t *testing.T) {
	ctx := context.Background()
	repo := &stubRBACRepoForTest{}
	uc := &RBACUsecase{repo: repo}
	tenantID := uuid.NewString()
	check := func(keys []string) {
		t.Helper()
		if len(keys) != 2 || !slices.Contains(keys, "contact.manage") || !slices.Contains(keys, "contact.view") {
			t.Fatalf("expected manage and view exactly once, got %v", keys)
		}
	}
	requireRole := func(role *RBACRole, err error) *RBACRole {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return role
	}
	requireTemplate := func(role *RBACRoleTemplate, err error) *RBACRoleTemplate {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return role
	}
	role := requireRole(uc.CreateRole(ctx, &RBACRole{
		TenantID: tenantID, Type: RBACRoleTypeWorkspace, Name: "Contact manager", PermissionKeys: []string{"contact.manage"},
	}))
	check(repo.roles[0].PermissionKeys)
	updatedRole := *role
	updatedRole.PermissionKeys = []string{"contact.manage", "contact.manage"}
	requireRole(uc.UpdateRole(ctx, &updatedRole))
	check(repo.roles[0].PermissionKeys)

	template := requireTemplate(uc.CreateRoleTemplate(ctx, &RBACRoleTemplate{
		Type: RBACRoleTypeWorkspace, Name: "Contact manager", PermissionKeys: []string{"contact.manage"},
	}))
	check(repo.roleTemplates[0].PermissionKeys)
	updatedTemplate := *template
	updatedTemplate.PermissionKeys = []string{"contact.manage", "contact.view", "contact.view"}
	requireTemplate(uc.UpdateRoleTemplate(ctx, &updatedTemplate))
	check(repo.roleTemplates[0].PermissionKeys)

	updatedRole.PermissionKeys = []string{"contact.view"}
	viewOnly := requireRole(uc.UpdateRole(ctx, &updatedRole))
	if !slices.Equal(viewOnly.PermissionKeys, []string{"contact.view"}) {
		t.Fatalf("view-only role got %v", viewOnly.PermissionKeys)
	}
}

func TestHumanInputWorkspacePermissionDefaults(t *testing.T) {
	keys := []string{"channel.manage", "contact.manage", "contact.view"}
	for _, key := range keys {
		permission, ok := LookupPermission(key)
		if !ok || permission.ResourceType != RBACResourceTypeGlobal || permission.Group != CatalogGroupWorkspace || permission.IsResourceACL() {
			t.Errorf("%s is not a Workspace function permission: %+v", key, permission)
		}
	}
	for _, role := range BuiltinRBACRoles() {
		var want []string
		switch role.Code {
		case RBACRoleCodeWorkspaceOwner, RBACRoleCodeWorkspaceManager:
			want = keys
		case RBACRoleCodeWorkspaceEditor:
			want = keys[2:]
		}
		for _, key := range keys {
			if slices.Contains(role.PermissionKeys, key) != slices.Contains(want, key) {
				t.Errorf("role %s has incorrect default for %s", role.Code, key)
			}
		}
	}
}

func TestRBACUsecase_CheckHumanInputWorkspaceAccess(t *testing.T) {
	tenantID, accountID := uuid.NewString(), uuid.NewString()
	channelRole := &RBACRole{ID: uuid.NewString(), PermissionKeys: []string{"channel.manage"}}
	appEditorRole := &RBACRole{ID: uuid.NewString(), PermissionKeys: []string{RBACPermissionAppACLEdit}}
	uc := &RBACUsecase{repo: &stubRBACRepoForTest{
		roles: []*RBACRole{channelRole, appEditorRole},
		bindings: []*RBACBinding{
			{RoleID: channelRole.ID},
			{RoleID: appEditorRole.ID},
		},
	}}
	for scene, allowed := range map[string]bool{
		"channel_manage": true, "app_edit": true,
		"contact_manage": false, "contact_view": false,
	} {
		t.Run(scene, func(t *testing.T) {
			got, err := uc.CheckAccessForAccount(context.Background(), tenantID, accountID, &RBACCheckAccessRequest{Scene: scene})
			if err != nil {
				t.Fatal(err)
			}
			if got.Allowed != allowed || got.Scope != RBACPermissionScopeFunction {
				t.Fatalf("want allowed=%v for a Workspace function: %+v", allowed, got)
			}
		})
	}
}

func TestRBACUsecase_AgentTagManagementCanBeGrantedAndRevokedIndependently(t *testing.T) {
	ctx := context.Background()
	tenantID, accountID := uuid.NewString(), uuid.NewString()
	repo := &stubRBACRepoForTest{}
	uc := NewRBACUsecase(repo, nil, nil)
	role, err := uc.CreateRole(ctx, &RBACRole{
		TenantID:       tenantID,
		Type:           RBACRoleTypeWorkspace,
		Name:           "Agent tag curator",
		PermissionKeys: []string{RBACPermissionAgentTagManage},
	})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	repo.bindings = []*RBACBinding{{TenantID: tenantID, AccountID: accountID, RoleID: role.ID}}

	for _, tc := range []struct {
		scene   string
		allowed bool
	}{
		{"agent_tag_manage", true},
		{"app_tag_manage", false},
		{"dataset_tag_manage", false},
		{"agent_create", false},
	} {
		result, err := uc.CheckAccessForAccount(ctx, tenantID, accountID, &RBACCheckAccessRequest{Scene: tc.scene})
		if err != nil || result.Allowed != tc.allowed {
			t.Fatalf("%s: result=%+v err=%v, want allowed=%v", tc.scene, result, err, tc.allowed)
		}
	}

	_, err = uc.UpdateRole(ctx, &RBACRole{
		ID:             role.ID,
		TenantID:       tenantID,
		Type:           RBACRoleTypeWorkspace,
		Name:           role.Name,
		PermissionKeys: []string{RBACPermissionAppTagManage, RBACPermissionAgentACLEdit},
	})
	if err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	result, err := uc.CheckAccessForAccount(ctx, tenantID, accountID, &RBACCheckAccessRequest{Scene: "agent_tag_manage"})
	if err != nil || result.Allowed {
		t.Fatalf("app tag management and agent editing must not imply agent tag management: result=%+v err=%v", result, err)
	}
}

func TestRBACUsecase_CreateRoleTemplate_DeduplicatesName(t *testing.T) {
	ctx := context.Background()
	uc := &RBACUsecase{repo: &stubRBACRepoForTest{roleTemplateNameExists: true}}

	_, err := uc.CreateRoleTemplate(ctx, &RBACRoleTemplate{
		Type:           RBACRoleTypeWorkspace,
		Name:           "Owner",
		PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
	})
	if err != errors.ErrorRBACRoleTemplateAlreadyExists {
		t.Fatalf("expected role template already exists error, got %v", err)
	}
}

func TestRBACUsecase_UpdateRole_DeduplicatesName(t *testing.T) {
	ctx := context.Background()
	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             uuid.NewString(),
			TenantID:       uuid.NewString(),
			Type:           RBACRoleTypeWorkspace,
			Category:       RBACRoleCategoryGlobalCustom,
			Name:           "Old",
			PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
		}},
		roleNameExists: true,
	}
	uc := &RBACUsecase{repo: repo}
	existing := repo.roles[0]

	_, err := uc.UpdateRole(ctx, &RBACRole{
		ID:             existing.ID,
		TenantID:       existing.TenantID,
		Type:           existing.Type,
		Name:           "New",
		PermissionKeys: existing.PermissionKeys,
	})
	if err != errors.ErrorRBACRoleAlreadyExists {
		t.Fatalf("expected role already exists error, got %v", err)
	}
}

func TestRBACUsecase_UpdateBuiltinRoleIsForbidden(t *testing.T) {
	ctx := context.Background()
	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             uuid.NewString(),
			TenantID:       uuid.NewString(),
			Type:           RBACRoleTypeWorkspace,
			Category:       RBACRoleCategoryGlobalSystemDefault,
			IsBuiltin:      true,
			Name:           "Owner",
			PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
		}},
	}
	uc := &RBACUsecase{repo: repo}
	existing := repo.roles[0]

	_, err := uc.UpdateRole(ctx, &RBACRole{
		ID:             existing.ID,
		TenantID:       existing.TenantID,
		Type:           existing.Type,
		Name:           "New",
		PermissionKeys: existing.PermissionKeys,
	})
	if err != errors.ErrorRBACRoleBuiltinUpdateForbidden {
		t.Fatalf("expected built-in role update forbidden error, got %v", err)
	}
}

func TestRBACUsecase_UpdateRoleTemplate_DeduplicatesName(t *testing.T) {
	ctx := context.Background()
	existing := &RBACRoleTemplate{
		ID:             uuid.NewString(),
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalCustom,
		Name:           "Old",
		PermissionKeys: []string{RBACPermissionWorkspaceMemberManage},
	}
	repo := &stubRBACRepoForTest{
		roleTemplates:          []*RBACRoleTemplate{existing},
		roleTemplateNameExists: true,
	}
	uc := &RBACUsecase{repo: repo}

	_, err := uc.UpdateRoleTemplate(ctx, &RBACRoleTemplate{
		ID:             existing.ID,
		Type:           existing.Type,
		Name:           "New",
		PermissionKeys: existing.PermissionKeys,
	})
	if err != errors.ErrorRBACRoleTemplateAlreadyExists {
		t.Fatalf("expected role template already exists error, got %v", err)
	}
}

func TestRBACUsecase_CopyRole(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	srcID := uuid.NewString()
	accountID := uuid.NewString()
	sourcePolicyID := uuid.NewString()
	sourceDatasetPolicyID := uuid.NewString()
	sourceWorkspacePolicyID := uuid.NewString()
	sourceResourceID := "app-1"
	sourceDatasetID := "dataset-1"
	targetRoleID := ""
	repo := &copyRoleRepoForTest{
		srcRole: &RBACRole{
			ID:             srcID,
			TenantID:       tenantID,
			Type:           RBACRoleTypeWorkspace,
			Category:       RBACRoleCategoryGlobalSystemDefault,
			Name:           "Owner",
			Description:    "desc",
			RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
			PermissionKeys: BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner),
			IsBuiltin:      true,
		},
		bindings: []*RBACBinding{
			{ID: uuid.NewString(), AccountID: accountID, RoleID: srcID},
		},
		existingNames: map[string]struct{}{
			"Owner copy": {},
		},
	}
	apRepo := newFakeAccessPolicyRepo()
	apRepo.policies[tenantID+"|app.full_access"] = &AccessPolicy{
		ID:             sourcePolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLEdit},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.policies[tenantID+"|app.can_preview"] = &AccessPolicy{
		ID:             sourceWorkspacePolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.can_preview",
		Name:           "Preview",
		PermissionKeys: []string{RBACPermissionAppACLViewLayout},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.policies[tenantID+"|dataset.full_access"] = &AccessPolicy{
		ID:             sourceDatasetPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeDataset,
		PolicyKey:      "dataset.full_access",
		Name:           "Dataset full access",
		PermissionKeys: []string{RBACPermissionDatasetACLReadonly},
		IsBuiltin:      true,
		Category:       RBACRoleCategoryGlobalSystemDefault,
	}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, sourceResourceID, sourcePolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: sourcePolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     sourceResourceID,
		RoleID:         srcID,
	}}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeDataset, sourceDatasetID, sourceDatasetPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: sourceDatasetPolicyID,
		ResourceType:   RBACResourceTypeDataset,
		ResourceID:     sourceDatasetID,
		RoleID:         srcID,
	}}
	apRepo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, sourceWorkspacePolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: sourceWorkspacePolicyID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         srcID,
	}}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	copied, err := uc.CopyRole(ctx, tenantID, srcID, true)
	if err != nil {
		t.Fatalf("CopyRole failed: %v", err)
	}
	if copied == nil {
		t.Fatal("CopyRole returned nil role")
	}
	if copied.ID == srcID {
		t.Fatalf("expected a fresh role id, got same id %q", copied.ID)
	}
	if copied.Name != "Owner copy 2" {
		t.Fatalf("expected copied role name %q, got %q", "Owner copy 2", copied.Name)
	}
	if copied.RoleTemplateID != BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String() {
		t.Fatalf("expected copied role template id to be preserved, got %q", copied.RoleTemplateID)
	}
	if copied.Category != RBACRoleCategoryGlobalCustom {
		t.Fatalf("expected copied role to become custom, got category %q", copied.Category)
	}
	if copied.IsBuiltin {
		t.Fatalf("expected copied role to be non-builtin")
	}
	targetRoleID = copied.ID
	if repo.createdRole == nil {
		t.Fatal("expected CreateRole to be called")
	}
	if repo.createdRole.Category != RBACRoleCategoryGlobalCustom {
		t.Fatalf("expected created role to be custom, got category %q", repo.createdRole.Category)
	}
	if repo.createdRole.IsBuiltin {
		t.Fatalf("expected created role to be non-builtin")
	}
	wantKeys := append(BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner), RBACPermissionAppACLViewLayout)
	if !slices.Equal(repo.createdRole.PermissionKeys, wantKeys) {
		t.Fatalf("copied role must hold the source's ticks plus its workspace rule keys, got %+v", repo.createdRole.PermissionKeys)
	}
	if len(repo.bindings) != 2 {
		t.Fatalf("expected source member binding to be copied, got %+v", repo.bindings)
	}
	if repo.bindings[1].RoleID != targetRoleID {
		t.Fatalf("expected copied member binding to point to new role, got %+v", repo.bindings[1])
	}
	accessBindings, err := apRepo.ListAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, sourceResourceID, sourcePolicyID)
	if err != nil {
		t.Fatalf("ListAccessPolicyRoleBindings: %v", err)
	}
	if len(accessBindings) != 2 {
		t.Fatalf("expected resource policy bindings to be copied, got %+v", accessBindings)
	}
	datasetBindings, err := apRepo.ListAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeDataset, sourceDatasetID, sourceDatasetPolicyID)
	if err != nil {
		t.Fatalf("ListAccessPolicyRoleBindings(dataset): %v", err)
	}
	if len(datasetBindings) != 2 {
		t.Fatalf("expected dataset policy bindings to be copied, got %+v", datasetBindings)
	}
	wsBindings, err := apRepo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, RBACResourceTypeApp, sourceWorkspacePolicyID)
	if err != nil {
		t.Fatalf("ListWorkspaceAccessPolicyRoleBindings: %v", err)
	}
	if len(wsBindings) != 1 || wsBindings[0].RoleID != srcID {
		t.Fatalf("workspace rule must stay on the source only, got %+v", wsBindings)
	}
}

func TestRBACUsecase_GetPermissionSnapshot(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	appID := "app-1"
	datasetID := "ds-1"
	roleID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{
			{
				ID:             roleID,
				PermissionKeys: []string{RBACPermissionWorkspaceMemberManage, RBACPermissionAppCreate},
			},
		},
		bindings: []*RBACBinding{{RoleID: roleID}},
	}

	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeDataset, datasetID, "")] = []string{accountID}

	appPolicyID := uuid.New().String()
	appDefaultPolicyID := uuid.New().String()
	datasetPolicyID := uuid.New().String()
	apRepo.policies[tenantID+"|app.full_access"] = &AccessPolicy{
		ID:             appPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLTestAndRun, RBACPermissionAppACLEdit},
	}
	apRepo.policies[tenantID+"|app.can_preview"] = &AccessPolicy{
		ID:             appDefaultPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.can_preview",
		Name:           "Can preview",
		PermissionKeys: []string{RBACPermissionAppACLPreview},
	}
	apRepo.policies[tenantID+"|dataset.full_access"] = &AccessPolicy{
		ID:             datasetPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeDataset,
		PolicyKey:      "dataset.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionDatasetACLReadonly},
	}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, appID, appPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: appPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     appID,
		RoleID:         roleID,
	}}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeDataset, datasetID, datasetPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: datasetPolicyID,
		ResourceType:   RBACResourceTypeDataset,
		ResourceID:     datasetID,
		RoleID:         roleID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, []string{appID}, []string{datasetID}, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	if len(got.WorkspacePermissionKeys) != 2 {
		t.Fatalf("unexpected workspace permission count: %+v", got.WorkspacePermissionKeys)
	}
	if got.WorkspacePermissionKeys[0] != RBACPermissionAppCreate || got.WorkspacePermissionKeys[1] != RBACPermissionWorkspaceMemberManage {
		t.Fatalf("unexpected workspace permission keys: %+v", got.WorkspacePermissionKeys)
	}
	if len(got.App.DefaultPermissionKeys) != 0 {
		t.Fatalf("unexpected app default permission keys: %+v", got.App.DefaultPermissionKeys)
	}
	if len(got.App.Overrides) != 1 || got.App.Overrides[0].ResourceID != appID {
		t.Fatalf("unexpected app overrides: %+v", got.App.Overrides)
	}
	if len(got.App.Overrides[0].PermissionKeys) != 2 {
		t.Fatalf("unexpected app permission keys: %+v", got.App.Overrides[0].PermissionKeys)
	}
	if len(got.Dataset.DefaultPermissionKeys) != 0 {
		t.Fatalf("unexpected dataset default permission keys: %+v", got.Dataset.DefaultPermissionKeys)
	}
	if len(got.Dataset.Overrides) != 1 || got.Dataset.Overrides[0].ResourceID != datasetID {
		t.Fatalf("unexpected dataset overrides: %+v", got.Dataset.Overrides)
	}
	if len(got.Dataset.Overrides[0].PermissionKeys) != 1 || got.Dataset.Overrides[0].PermissionKeys[0] != RBACPermissionDatasetACLReadonly {
		t.Fatalf("unexpected dataset permission keys: %+v", got.Dataset.Overrides[0].PermissionKeys)
	}
}

func TestRBACUsecase_GetPermissionSnapshot_DefaultPermissionKeysIncludeBoundRoleResourcePermissions(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID: roleID,
			PermissionKeys: []string{
				RBACPermissionAppACLPreview,
				RBACPermissionAppACLTestAndRun,
				RBACPermissionDatasetACLReadonly,
				RBACPermissionWorkspaceMemberManage,
			},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: newFakeAccessPolicyRepo()}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, nil, nil, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	want := []string{RBACPermissionAppACLPreview, RBACPermissionAppACLTestAndRun}
	if !slices.Equal(got.App.DefaultPermissionKeys, want) {
		t.Fatalf("expected default policy to expand app role permissions %v, got %+v", want, got.App.DefaultPermissionKeys)
	}
	if len(got.Dataset.DefaultPermissionKeys) != 1 || got.Dataset.DefaultPermissionKeys[0] != RBACPermissionDatasetACLReadonly {
		t.Fatalf("expected dataset default permissions from bound role, got %+v", got.Dataset.DefaultPermissionKeys)
	}
}

func TestRBACUsecase_GetPermissionSnapshot_ResourceDefaultPolicyExpandsBoundRoleResourcePermissions(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()
	appID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID: roleID,
			PermissionKeys: []string{
				RBACPermissionAppACLPreview,
				RBACPermissionAppACLTestAndRun,
				RBACPermissionWorkspaceMemberManage,
			},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []string{accountID}

	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, appID, "default")] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: "default",
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     appID,
		AccountID:      accountID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, []string{appID}, nil, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	want := []string{RBACPermissionAppACLPreview, RBACPermissionAppACLTestAndRun}
	if !slices.Equal(got.App.DefaultPermissionKeys, want) {
		t.Fatalf("expected app default permissions from bound role %v, got %+v", want, got.App.DefaultPermissionKeys)
	}
	if len(got.App.Overrides) != 0 {
		t.Fatalf("default resource policy should be skipped and match role defaults, got %+v", got.App.Overrides)
	}
}

func TestRBACUsecase_GetPermissionSnapshot_ResourceDefaultPolicyUsesComputedWorkspaceDefaults(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()
	appID := uuid.New().String()
	wsPolicyID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			PermissionKeys: []string{RBACPermissionAppACLPreview},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []string{accountID}

	apRepo.policies[tenantID+"|app.can_preview_and_edit"] = &AccessPolicy{
		ID:             wsPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.can_preview_and_edit",
		Name:           "Workspace preview and edit defaults",
		PermissionKeys: []string{RBACPermissionAppACLEdit, RBACPermissionAppACLDelete},
	}
	apRepo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, wsPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: wsPolicyID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         roleID,
	}}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, appID, "default")] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: "default",
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     appID,
		AccountID:      accountID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, []string{appID}, nil, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	wantDefaults := []string{
		RBACPermissionAppACLDelete,
		RBACPermissionAppACLEdit,
		RBACPermissionAppACLPreview,
	}
	if !slices.Equal(got.App.DefaultPermissionKeys, wantDefaults) {
		t.Fatalf("expected workspace-derived default permissions %v, got %v", wantDefaults, got.App.DefaultPermissionKeys)
	}
	if len(got.App.Overrides) != 0 {
		t.Fatalf("resource default should be skipped when it matches resolved defaults, got %+v", got.App.Overrides)
	}
}

func TestRBACUsecase_GetPermissionSnapshot_EmptyOverrideDeniesAccess(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()
	appID := uuid.New().String()
	emptyPolicyID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			PermissionKeys: []string{RBACPermissionAppACLPreview},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []string{accountID}

	apRepo.policies[tenantID+"|app.empty"] = &AccessPolicy{
		ID:             emptyPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.empty",
		Name:           "Empty",
		PermissionKeys: []string{},
	}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, appID, emptyPolicyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: emptyPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     appID,
		AccountID:      accountID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, []string{appID}, nil, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	if !slices.Equal(got.App.DefaultPermissionKeys, []string{RBACPermissionAppACLPreview}) {
		t.Fatalf("unexpected app defaults: %+v", got.App.DefaultPermissionKeys)
	}
	if len(got.App.Overrides) != 1 || got.App.Overrides[0].ResourceID != appID || len(got.App.Overrides[0].PermissionKeys) != 0 {
		t.Fatalf("empty explicit policy must remain an empty override, got %+v", got.App.Overrides)
	}
}

func TestRBACUsecase_GetPermissionSnapshot_UsesBatchedResourcePolicyLookup(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	roleID := uuid.New().String()
	firstAppID := uuid.New().String()
	secondAppID := uuid.New().String()
	firstPolicyID := uuid.New().String()
	secondPolicyID := uuid.New().String()

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			PermissionKeys: []string{RBACPermissionAppACLPreview},
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, firstAppID, "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, secondAppID, "")] = []string{accountID}

	apRepo.policies[tenantID+"|app.edit"] = &AccessPolicy{
		ID:             firstPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.edit",
		Name:           "Edit",
		PermissionKeys: []string{RBACPermissionAppACLEdit},
	}
	apRepo.policies[tenantID+"|app.delete"] = &AccessPolicy{
		ID:             secondPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.delete",
		Name:           "Delete",
		PermissionKeys: []string{RBACPermissionAppACLDelete},
	}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, firstAppID, firstPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: firstPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     firstAppID,
		RoleID:         roleID,
	}}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, secondAppID, secondPolicyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: secondPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     secondAppID,
		AccountID:      accountID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	got, err := uc.GetPermissionSnapshot(ctx, tenantID, accountID, nil, nil, nil)
	if err != nil {
		t.Fatalf("GetPermissionSnapshot: %v", err)
	}
	if apRepo.roleResourceListCalls != 0 || apRepo.memberResourceListCalls != 0 {
		t.Fatalf("snapshot should use batched resource policy lookup, got role calls=%d member calls=%d", apRepo.roleResourceListCalls, apRepo.memberResourceListCalls)
	}
	if len(got.App.Overrides) != 2 {
		t.Fatalf("expected two app overrides, got %+v", got.App.Overrides)
	}
	permissionsByResource := map[string][]string{}
	for _, item := range got.App.Overrides {
		permissionsByResource[item.ResourceID] = item.PermissionKeys
	}
	if !slices.Equal(permissionsByResource[firstAppID], []string{RBACPermissionAppACLEdit}) {
		t.Fatalf("unexpected first app permissions: %+v", permissionsByResource[firstAppID])
	}
	if !slices.Equal(permissionsByResource[secondAppID], []string{RBACPermissionAppACLDelete}) {
		t.Fatalf("unexpected second app permissions: %+v", permissionsByResource[secondAppID])
	}
}

func TestRBACUsecase_ListResourcePermissionKeysByIDs(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	appID := "app-1"
	datasetID := "ds-1"
	agentID := "agent-1"
	roleID := uuid.New().String()
	repo := &stubRBACRepoForTest{
		roles:    []*RBACRole{{ID: roleID}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}

	apRepo := newFakeAccessPolicyRepo()
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, "app-2", "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeDataset, datasetID, "")] = []string{accountID}
	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeAgent, agentID, "")] = []string{accountID}

	appPolicyID := uuid.New().String()
	appDefaultPolicyID := uuid.New().String()
	datasetPolicyID := uuid.New().String()
	agentPolicyID := uuid.New().String()
	apRepo.policies[tenantID+"|app.full_access"] = &AccessPolicy{
		ID:             appPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAppACLTestAndRun, RBACPermissionAppACLEdit},
	}
	apRepo.policies[tenantID+"|app.can_preview"] = &AccessPolicy{
		ID:             appDefaultPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.can_preview",
		Name:           "Can preview",
		PermissionKeys: []string{RBACPermissionAppACLPreview},
	}
	apRepo.policies[tenantID+"|dataset.full_access"] = &AccessPolicy{
		ID:             datasetPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeDataset,
		PolicyKey:      "dataset.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionDatasetACLReadonly, RBACPermissionDatasetACLEdit},
	}
	apRepo.policies[tenantID+"|agent.full_access"] = &AccessPolicy{
		ID:             agentPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeAgent,
		PolicyKey:      "agent.full_access",
		Name:           "Full access",
		PermissionKeys: []string{RBACPermissionAgentACLEdit, RBACPermissionAgentACLAccessConfig},
	}
	apRepo.resourcePolicies[attachmentKey(tenantID, RBACResourceTypeApp, appID, "")] = []*AccessPolicy{apRepo.policies[tenantID+"|app.full_access"]}
	apRepo.resourcePolicies[attachmentKey(tenantID, RBACResourceTypeDataset, datasetID, "")] = []*AccessPolicy{apRepo.policies[tenantID+"|dataset.full_access"]}
	apRepo.resourcePolicies[attachmentKey(tenantID, RBACResourceTypeAgent, agentID, "")] = []*AccessPolicy{apRepo.policies[tenantID+"|agent.full_access"]}
	apRepo.workspacePolicies[wsAttachmentKey(tenantID, RBACResourceTypeApp, "")] = []*AccessPolicy{apRepo.policies[tenantID+"|app.can_preview"]}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeApp, appID, appPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: appPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     appID,
		RoleID:         roleID,
	}}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeDataset, datasetID, datasetPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: datasetPolicyID,
		ResourceType:   RBACResourceTypeDataset,
		ResourceID:     datasetID,
		RoleID:         roleID,
	}}
	apRepo.bindings[attachmentKey(tenantID, RBACResourceTypeAgent, agentID, agentPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: agentPolicyID,
		ResourceType:   RBACResourceTypeAgent,
		ResourceID:     agentID,
		RoleID:         roleID,
	}}
	apRepo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, appDefaultPolicyID)] = []*AccessPolicyRoleBinding{{
		TenantID:       tenantID,
		AccessPolicyID: appDefaultPolicyID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         roleID,
	}}

	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}
	appPermissions, err := uc.ListAppPermissionKeysByIDs(ctx, tenantID, accountID, []string{appID, "app-2"})
	if err != nil {
		t.Fatalf("ListAppPermissionKeysByIDs: %v", err)
	}
	if len(appPermissions) != 2 {
		t.Fatalf("unexpected app permission count: %+v", appPermissions)
	}
	if got := appPermissions[appID]; len(got) != 2 || got[0] != RBACPermissionAppACLEdit || got[1] != RBACPermissionAppACLTestAndRun {
		t.Fatalf("unexpected app permissions: %+v", appPermissions)
	}
	if got := appPermissions["app-2"]; len(got) != 1 || got[0] != RBACPermissionAppACLPreview {
		t.Fatalf("expected workspace default app permissions for app-2, got %+v", got)
	}

	datasetPermissions, err := uc.ListDatasetPermissionKeysByIDs(ctx, tenantID, accountID, []string{datasetID})
	if err != nil {
		t.Fatalf("ListDatasetPermissionKeysByIDs: %v", err)
	}
	if got := datasetPermissions[datasetID]; len(got) != 2 || got[0] != RBACPermissionDatasetACLEdit || got[1] != RBACPermissionDatasetACLReadonly {
		t.Fatalf("unexpected dataset permissions: %+v", datasetPermissions)
	}

	agentPermissions, err := uc.ListAgentPermissionKeysByIDs(ctx, tenantID, accountID, []string{agentID})
	if err != nil {
		t.Fatalf("ListAgentPermissionKeysByIDs: %v", err)
	}
	if got := agentPermissions[agentID]; len(got) != 2 || got[0] != RBACPermissionAgentACLAccessConfig || got[1] != RBACPermissionAgentACLEdit {
		t.Fatalf("unexpected agent permissions: %+v", agentPermissions)
	}
}

func TestRBACUsecase_DeleteRole_IdempotentWhenMissing(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()

	repo := &deleteRoleRepoForTest{getRoleErr: errors.ErrorRBACRoleNotFound}
	uc := &RBACUsecase{repo: repo}
	if err := uc.DeleteRole(ctx, tenantID, uuid.NewString()); err != nil {
		t.Fatalf("DeleteRole unexpected error: %v", err)
	}

	repo = &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{roles: []*RBACRole{{ID: uuid.NewString(), TenantID: tenantID, Category: RBACRoleCategoryGlobalCustom}}},
		deleteRoleErr:       errors.ErrorRBACRoleNotFound,
	}
	uc = &RBACUsecase{repo: repo}
	if err := uc.DeleteRole(ctx, tenantID, repo.roles[0].ID); err != nil {
		t.Fatalf("DeleteRole after concurrent remove unexpected error: %v", err)
	}
}

func TestRBACUsecase_DeleteBuiltinRoleIsForbidden(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	repo := &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roles: []*RBACRole{{
				ID:        uuid.NewString(),
				TenantID:  tenantID,
				Category:  RBACRoleCategoryGlobalSystemDefault,
				IsBuiltin: true,
			}},
		},
	}
	uc := &RBACUsecase{repo: repo}
	if err := uc.DeleteRole(ctx, tenantID, repo.roles[0].ID); err != errors.ErrorRBACRoleBuiltinDeleteForbidden {
		t.Fatalf("expected built-in role delete forbidden, got %v", err)
	}
}

func TestRBACUsecase_DeleteRoleTemplate_IdempotentWhenMissing(t *testing.T) {
	ctx := context.Background()

	repo := &deleteRoleRepoForTest{getRoleTemplateErr: errors.ErrorRBACRoleTemplateNotFound}
	uc := &RBACUsecase{repo: repo}
	if err := uc.DeleteRoleTemplate(ctx, uuid.NewString()); err != nil {
		t.Fatalf("DeleteRoleTemplate unexpected error: %v", err)
	}

	repo = &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{roleTemplates: []*RBACRoleTemplate{{ID: uuid.NewString(), Category: RBACRoleCategoryGlobalCustom}}},
		deleteTplErr:        errors.ErrorRBACRoleTemplateNotFound,
	}
	uc = &RBACUsecase{repo: repo}
	if err := uc.DeleteRoleTemplate(ctx, repo.roleTemplates[0].ID); err != nil {
		t.Fatalf("DeleteRoleTemplate after concurrent remove unexpected error: %v", err)
	}
}

func TestRBACUsecase_DeleteRoleTemplate_UnbindsAndDeletes(t *testing.T) {
	ctx := context.Background()
	templateID := uuid.NewString()
	repo := &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roleTemplates: []*RBACRoleTemplate{{
				ID:       templateID,
				Category: RBACRoleCategoryGlobalCustom,
			}},
		},
	}
	templateRepo := &recordingAccessPolicyTemplateRepo{}
	uc := &RBACUsecase{
		repo:                     repo,
		accessPolicyTemplateRepo: templateRepo,
	}

	if err := uc.DeleteRoleTemplate(ctx, templateID); err != nil {
		t.Fatalf("DeleteRoleTemplate unexpected error: %v", err)
	}
	if len(templateRepo.deletedRoleTemplateIDs) != 1 || templateRepo.deletedRoleTemplateIDs[0] != templateID {
		t.Fatalf("expected template bindings to be unbound for %q, got %+v", templateID, templateRepo.deletedRoleTemplateIDs)
	}
	if len(repo.roleTemplates) != 0 {
		t.Fatalf("expected role template to be deleted, got %+v", repo.roleTemplates)
	}
}

func TestRBACUsecase_DeleteBuiltinRoleTemplateIsForbidden(t *testing.T) {
	ctx := context.Background()
	repo := &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roleTemplates: []*RBACRoleTemplate{{
				ID:        uuid.NewString(),
				Category:  RBACRoleCategoryGlobalSystemDefault,
				IsBuiltin: true,
			}},
		},
	}
	uc := &RBACUsecase{repo: repo}
	if err := uc.DeleteRoleTemplate(ctx, repo.roleTemplates[0].ID); err != errors.ErrorRBACRoleTemplateBuiltinDeleteForbidden {
		t.Fatalf("expected built-in role template delete forbidden, got %v", err)
	}
}

func TestRBACUsecase_DeleteRole_CascadesBindings(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	roleID := uuid.NewString()
	resourcePolicyID := uuid.NewString()
	workspacePolicyID := uuid.NewString()
	resourceID := uuid.NewString()
	repo := &deleteRoleRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roles: []*RBACRole{{
				ID:       roleID,
				TenantID: tenantID,
				Category: RBACRoleCategoryGlobalCustom,
			}},
			bindings: []*RBACBinding{{
				TenantID: tenantID,
				RoleID:   roleID,
			}},
		},
		accessPolicyRepo: &fakeAccessPolicyRepo{
			bindings: map[string][]*AccessPolicyRoleBinding{
				tenantID + "|app|" + resourceID + "|" + resourcePolicyID: []*AccessPolicyRoleBinding{
					{
						TenantID:       tenantID,
						AccessPolicyID: resourcePolicyID,
						ResourceType:   RBACResourceTypeApp,
						ResourceID:     resourceID,
						RoleID:         roleID,
					},
				},
			},
			wsBindings: map[string][]*AccessPolicyRoleBinding{
				tenantID + "|app|" + workspacePolicyID: []*AccessPolicyRoleBinding{
					{
						TenantID:       tenantID,
						AccessPolicyID: workspacePolicyID,
						ResourceType:   RBACResourceTypeApp,
						RoleID:         roleID,
					},
				},
			},
		},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: repo.accessPolicyRepo}

	if err := uc.DeleteRole(ctx, tenantID, roleID); err != nil {
		t.Fatalf("DeleteRole unexpected error: %v", err)
	}
	if len(repo.roles) != 0 {
		t.Fatalf("expected role to be deleted, got %+v", repo.roles)
	}
	if len(repo.bindings) != 0 {
		t.Fatalf("expected direct bindings to be removed, got %+v", repo.bindings)
	}
	if len(repo.accessPolicyRepo.bindings) != 0 {
		t.Fatalf("expected resource access-policy bindings to be removed, got %+v", repo.accessPolicyRepo.bindings)
	}
	if len(repo.accessPolicyRepo.wsBindings) != 0 {
		t.Fatalf("expected workspace access-policy bindings to be removed, got %+v", repo.accessPolicyRepo.wsBindings)
	}
}

type replaceBindingsOwnerGuardRepoForTest struct {
	stubRBACRepoForTest
	replaced bool
}

func (r *replaceBindingsOwnerGuardRepoForTest) CountRolesByIDs(_ context.Context, _ string, roleIDs []string) (int, error) {
	known := make(map[string]struct{}, len(r.roles))
	for _, role := range r.roles {
		if role == nil {
			continue
		}
		known[role.ID] = struct{}{}
	}
	n := 0
	for _, roleID := range roleIDs {
		if _, ok := known[roleID]; ok {
			n++
		}
	}
	return n, nil
}

func (r *replaceBindingsOwnerGuardRepoForTest) CountBindingsByRoleID(_ context.Context, _ string, roleID string) (int, error) {
	n := 0
	for _, binding := range r.bindings {
		if binding != nil && binding.RoleID == roleID {
			n++
		}
	}
	return n, nil
}

func (r *replaceBindingsOwnerGuardRepoForTest) ListBindingsByAccount(_ context.Context, _ string, accountID string) ([]*RBACBinding, error) {
	result := make([]*RBACBinding, 0)
	for _, binding := range r.bindings {
		if binding != nil && binding.AccountID == accountID {
			result = append(result, binding)
		}
	}
	return result, nil
}

func (r *replaceBindingsOwnerGuardRepoForTest) CreateBindingsByAccount(_ context.Context, _ string, _ string, _ []string) ([]*RBACBinding, error) {
	r.replaced = true
	return nil, nil
}
func (r *replaceBindingsOwnerGuardRepoForTest) ReplaceBindingsByAccount(_ context.Context, _ string, _ string, _ []string) ([]*RBACBinding, error) {
	r.replaced = true
	return nil, nil
}

func TestRBACUsecase_ReplaceBindingsByAccount_RejectsSecondOwner(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	targetAccountID := uuid.NewString()
	otherAccountID := uuid.NewString()
	ownerRoleID := uuid.NewString()
	memberRoleID := uuid.NewString()

	repo := &replaceBindingsOwnerGuardRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roles: []*RBACRole{
				{
					ID:             ownerRoleID,
					TenantID:       tenantID,
					Type:           RBACRoleTypeWorkspace,
					Category:       RBACRoleCategoryGlobalSystemDefault,
					Name:           workspaceOwnerRBACRoleName,
					IsBuiltin:      true,
					RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
				},
				{
					ID:       memberRoleID,
					TenantID: tenantID,
					Type:     RBACRoleTypeWorkspace,
					Category: RBACRoleCategoryGlobalCustom,
					Name:     "普通成员",
				},
			},
			bindings: []*RBACBinding{
				{TenantID: tenantID, AccountID: otherAccountID, RoleID: ownerRoleID},
				{TenantID: tenantID, AccountID: targetAccountID, RoleID: memberRoleID},
			},
		},
	}
	uc := &RBACUsecase{repo: repo}

	if got, err := repo.CountBindingsByRoleID(ctx, tenantID, ownerRoleID); err != nil || got != 1 {
		t.Fatalf("unexpected owner count: got=%d err=%v", got, err)
	}
	if currentRoles, err := uc.ListBoundRoles(ctx, tenantID, targetAccountID); err != nil || len(currentRoles) != 1 || currentRoles[0].ID != memberRoleID {
		t.Fatalf("unexpected current roles: %+v err=%v", currentRoles, err)
	}

	_, err := uc.ReplaceBindingsByAccount(ctx, tenantID, targetAccountID, []string{ownerRoleID})
	if err != errors.ErrorWorkspaceAlreadyHasOwner {
		t.Fatalf("expected workspace already has owner error, got %v", err)
	}
	if repo.replaced {
		t.Fatalf("expected repository replace to be blocked")
	}
}

func TestRBACUsecase_ReplaceBindingsByAccount_AllowsCurrentOwnerIdempotentUpdate(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	accountID := uuid.NewString()
	ownerRoleID := uuid.NewString()

	repo := &replaceBindingsOwnerGuardRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			roles: []*RBACRole{
				{
					ID:             ownerRoleID,
					TenantID:       tenantID,
					Type:           RBACRoleTypeWorkspace,
					Category:       RBACRoleCategoryGlobalSystemDefault,
					Name:           workspaceOwnerRBACRoleName,
					IsBuiltin:      true,
					RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
				},
			},
			bindings: []*RBACBinding{
				{TenantID: tenantID, AccountID: accountID, RoleID: ownerRoleID},
			},
		},
	}
	uc := &RBACUsecase{repo: repo}

	if _, err := uc.ReplaceBindingsByAccount(ctx, tenantID, accountID, []string{ownerRoleID}); err != nil {
		t.Fatalf("expected owner idempotent update to succeed, got %v", err)
	}
	if !repo.replaced {
		t.Fatalf("expected repository replace to be called")
	}
}

func TestRBACUsecase_ReplaceBindingsByAccount_EnsuresAccessPoliciesOncePerTenant(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.NewString()
	otherTenantID := uuid.NewString()
	accountID := uuid.NewString()
	roleID := uuid.NewString()
	otherRoleID := uuid.NewString()
	ownerRoleID := uuid.NewString()
	otherOwnerRoleID := uuid.NewString()

	repo := &replaceBindingsOwnerGuardRepoForTest{
		stubRBACRepoForTest: stubRBACRepoForTest{
			fakeRBACRepo: fakeRBACRepo{
				knownRoleIDs: map[string]struct{}{
					roleID:      {},
					otherRoleID: {},
				},
			},
			roles: []*RBACRole{
				{
					ID:             ownerRoleID,
					TenantID:       tenantID,
					Type:           RBACRoleTypeWorkspace,
					Category:       RBACRoleCategoryGlobalSystemDefault,
					Name:           workspaceOwnerRBACRoleName,
					IsBuiltin:      true,
					RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
				},
				{
					ID:       roleID,
					TenantID: tenantID,
					Type:     RBACRoleTypeWorkspace,
					Category: RBACRoleCategoryGlobalCustom,
					Name:     "member",
				},
				{
					ID:             otherOwnerRoleID,
					TenantID:       otherTenantID,
					Type:           RBACRoleTypeWorkspace,
					Category:       RBACRoleCategoryGlobalSystemDefault,
					Name:           workspaceOwnerRBACRoleName,
					IsBuiltin:      true,
					RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
				},
				{
					ID:       otherRoleID,
					TenantID: otherTenantID,
					Type:     RBACRoleTypeWorkspace,
					Category: RBACRoleCategoryGlobalCustom,
					Name:     "member",
				},
			},
		},
	}
	accessPolicyRepo := newFakeAccessPolicyRepo()
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: accessPolicyRepo}

	if _, err := uc.ReplaceBindingsByAccount(ctx, tenantID, accountID, []string{roleID}); err != nil {
		t.Fatalf("first ReplaceBindingsByAccount: %v", err)
	}
	if _, err := uc.ReplaceBindingsByAccount(ctx, tenantID, accountID, []string{roleID}); err != nil {
		t.Fatalf("second ReplaceBindingsByAccount: %v", err)
	}
	if got := accessPolicyRepo.bootstrapCalls[tenantID]; got != 1 {
		t.Fatalf("expected access policies to be ensured once for tenant, got %d", got)
	}
	if got := accessPolicyRepo.workspaceSeedCalls[tenantID]; got != 1 {
		t.Fatalf("expected workspace access policies to be seeded once for tenant, got %d", got)
	}

	if _, err := uc.ReplaceBindingsByAccount(ctx, otherTenantID, accountID, []string{otherRoleID}); err != nil {
		t.Fatalf("other tenant ReplaceBindingsByAccount: %v", err)
	}
	if got := accessPolicyRepo.bootstrapCalls[otherTenantID]; got != 1 {
		t.Fatalf("expected access policies to be ensured once for other tenant, got %d", got)
	}
	if got := accessPolicyRepo.workspaceSeedCalls[otherTenantID]; got != 1 {
		t.Fatalf("expected workspace access policies to be seeded once for other tenant, got %d", got)
	}
}

func TestRBACUsecase_TestPermission_ResourceScope_DefaultPolicyResolvesRoleDefaults(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New().String()
	accountID := uuid.New().String()
	defaultPolicyID := uuid.New().String()
	viewAndUsePolicyID := uuid.New().String()
	roleID := uuid.New().String()
	resourceID := "app-id"

	apRepo := newFakeAccessPolicyRepo()
	apRepo.policies[tenantID+"|default"] = &AccessPolicy{
		ID:             defaultPolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "default",
		Name:           "default",
		PermissionKeys: []string{},
		IsDefault:      true,
	}
	apRepo.policies[tenantID+"|app.can_view_and_use"] = &AccessPolicy{
		ID:             viewAndUsePolicyID,
		TenantID:       tenantID,
		ResourceType:   RBACResourceTypeApp,
		PolicyKey:      "app.can_view_and_use",
		Name:           "Can view and use",
		PermissionKeys: []string{RBACPermissionAppACLMonitor, RBACPermissionAppACLPreview},
		IsBuiltin:      true,
	}
	apRepo.wsBindings[wsAttachmentKey(tenantID, RBACResourceTypeApp, viewAndUsePolicyID)] = []*AccessPolicyRoleBinding{{
		ID:             uuid.NewString(),
		TenantID:       tenantID,
		AccessPolicyID: viewAndUsePolicyID,
		ResourceType:   RBACResourceTypeApp,
		RoleID:         roleID,
	}}

	apRepo.resourceWhitelist[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, "")] = []string{accountID}
	apRepo.memberBindings[attachmentKey(tenantID, RBACResourceTypeApp, resourceID, defaultPolicyID)] = []*AccessPolicyMemberBinding{{
		TenantID:       tenantID,
		AccessPolicyID: defaultPolicyID,
		ResourceType:   RBACResourceTypeApp,
		ResourceID:     resourceID,
		AccountID:      accountID,
	}}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{{
			ID:             roleID,
			TenantID:       tenantID,
			Code:           RBACRoleCodeWorkspaceMember,
			Type:           RBACRoleTypeWorkspace,
			PermissionKeys: BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceMember),
		}},
		bindings: []*RBACBinding{{AccountID: accountID, RoleID: roleID}},
	}
	uc := &RBACUsecase{repo: repo, accessPolicyRepo: apRepo}

	for _, tc := range []struct {
		name          string
		permissionKey string
		wantAllowed   bool
	}{
		{"granted by the workspace default binding", RBACPermissionAppACLMonitor, true},
		{"granted by the workspace default binding", RBACPermissionAppACLPreview, true},
		{"not granted by any default binding", RBACPermissionAppACLViewLayout, false},
		{"not granted by any default binding", RBACPermissionAppACLEdit, false},
		{"not granted by any default binding", RBACPermissionAppACLDelete, false},
	} {
		t.Run(tc.permissionKey, func(t *testing.T) {
			got, err := uc.TestPermission(ctx, tenantID, accountID, RBACPermissionScopeResource, tc.permissionKey, RBACResourceTypeApp, resourceID)
			if err != nil {
				t.Fatalf("TestPermission(%s): %v", tc.permissionKey, err)
			}
			if got.Allowed != tc.wantAllowed {
				t.Fatalf("%s: allowed = %v, want %v (%s) -- matched policies %v, matched roles %v",
					tc.permissionKey, got.Allowed, tc.wantAllowed, tc.name, got.MatchedPolicies, got.MatchedRoleIds)
			}
		})
	}
}

func TestRBACUsecase_ListBoundRoleSummariesByAccountTenants(t *testing.T) {
	ctx := context.Background()
	accountID := uuid.NewString()
	tenantA := uuid.NewString()
	tenantB := uuid.NewString()
	tenantEmpty := uuid.NewString()
	tenantForeign := uuid.NewString()

	ownerRole := &RBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantA,
		RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
		RoleTag:        RBACRoleTagWorkspaceOwner,
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalSystemDefault,
		Name:           "所有者",
		IsBuiltin:      true,
		PermissionKeys: []string{RBACPermissionWorkspaceRoleManage},
	}
	editorRole := &RBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantA,
		RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceEditor).String(),
		RoleTag:        RBACRoleTagWorkspaceEditor,
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalSystemDefault,
		Name:           "编辑者",
		IsBuiltin:      true,
		PermissionKeys: []string{RBACPermissionAppCreate},
	}
	foreignRole := &RBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantForeign,
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalCustom,
		Name:           "Foreign",
		PermissionKeys: []string{RBACPermissionAppCreate},
	}
	tenantBRole := &RBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantB,
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalCustom,
		Name:           "Tenant B Custom",
		PermissionKeys: []string{RBACPermissionDatasetCreate},
	}

	repo := &stubRBACRepoForTest{
		roles: []*RBACRole{ownerRole, editorRole, foreignRole, tenantBRole},
		bindings: []*RBACBinding{
			{TenantID: tenantA, AccountID: accountID, RoleID: editorRole.ID},
			{TenantID: tenantA, AccountID: accountID, RoleID: ownerRole.ID},
			{TenantID: tenantB, AccountID: accountID, RoleID: tenantBRole.ID},
			// Corrupt cross-tenant binding must be discarded.
			{TenantID: tenantB, AccountID: accountID, RoleID: foreignRole.ID},
		},
	}
	uc := NewRBACUsecase(repo, nil, nil)

	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, "not-a-uuid", []string{tenantA}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for bad account_id, got %v", err)
	}
	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, uuid.Nil.String(), []string{tenantA}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for nil account_id, got %v", err)
	}
	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, "{"+accountID+"}", []string{tenantA}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for braced 38-char account_id, got %v", err)
	}
	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, accountID, []string{tenantA, "bad-tenant"}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for bad tenant_id, got %v", err)
	}
	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, accountID, []string{tenantA, uuid.Nil.String()}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for nil tenant_id, got %v", err)
	}
	if _, err := uc.ListBoundRoleSummariesByAccountTenants(ctx, accountID, []string{"urn:uuid:" + tenantA}); !goerrors.Is(err, errors.ErrorInvalidID) {
		t.Fatalf("expected ErrorInvalidID for URN-prefixed tenant_id, got %v", err)
	}

	got, err := uc.ListBoundRoleSummariesByAccountTenants(
		ctx,
		strings.ToUpper(accountID),
		[]string{strings.ToUpper(tenantA), tenantA, tenantB, tenantEmpty},
	)
	if err != nil {
		t.Fatalf("ListBoundRoleSummariesByAccountTenants: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 tenants, got %d: %+v", len(got), got)
	}
	if len(got[tenantA]) != 2 || got[tenantA][0].ID != ownerRole.ID || got[tenantA][1].ID != editorRole.ID {
		t.Fatalf("expected sorted [owner, editor] in tenantA, got %+v", got[tenantA])
	}
	if len(got[tenantB]) != 1 || got[tenantB][0].ID != tenantBRole.ID {
		t.Fatalf("expected only tenantB's own role (foreign binding filtered), got %+v", got[tenantB])
	}
	if got[tenantEmpty] == nil || len(got[tenantEmpty]) != 0 {
		t.Fatalf("expected non-nil empty slice for unbound tenant, got %#v", got[tenantEmpty])
	}
	for _, roles := range got {
		for _, role := range roles {
			if len(role.PermissionKeys) != 0 {
				t.Fatalf("expected summary role %s to omit PermissionKeys, got %v", role.ID, role.PermissionKeys)
			}
		}
	}
}
