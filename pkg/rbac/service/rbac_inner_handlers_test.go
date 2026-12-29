package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	bizpagination "github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestResolveInnerListRolesIncludeOwner(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		want    bool
		wantErr bool
	}{
		{name: "default includes owner", query: "", want: true},
		{name: "include owner on", query: "include_owner=1", want: true},
		{name: "include owner true", query: "include_owner=true", want: true},
		{name: "exclude owner zero", query: "include_owner=0", want: false},
		{name: "exclude owner false", query: "include_owner=false", want: false},
		{name: "invalid", query: "include_owner=2", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := "/"
			if tc.query != "" {
				url += "?" + tc.query
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			got, err := resolveInnerListRolesIncludeOwner(req)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == nil {
				t.Fatal("expected non-nil bool pointer")
			}
			if *got != tc.want {
				t.Fatalf("got %v, want %v", *got, tc.want)
			}
		})
	}
}

func TestResolveInnerBillingEnabled(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		want    bool
		wantErr bool
	}{
		{name: "default disabled", query: "", want: false},
		{name: "snake true", query: "billing_enabled=true", want: true},
		{name: "camel true", query: "billingEnabled=true", want: true},
		{name: "snake one", query: "billing_enabled=1", want: true},
		{name: "snake false", query: "billing_enabled=false", want: false},
		{name: "invalid", query: "billing_enabled=maybe", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := "/"
			if tc.query != "" {
				url += "?" + tc.query
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			got, err := resolveInnerBillingEnabled(req)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == nil {
				t.Fatal("expected non-nil bool pointer")
			}
			if *got != tc.want {
				t.Fatalf("got %v, want %v", *got, tc.want)
			}
		})
	}
}

func TestToInnerRBACRoleTag(t *testing.T) {
	tests := []struct {
		name string
		role *biz.RBACRole
		want biz.RBACRoleTag
	}{
		{
			name: "owner",
			role: &biz.RBACRole{RoleTag: biz.RBACRoleTagWorkspaceOwner},
			want: biz.RBACRoleTagWorkspaceOwner,
		},
		{
			name: "admin",
			role: &biz.RBACRole{RoleTag: biz.RBACRoleTagWorkspaceManager},
			want: biz.RBACRoleTagWorkspaceManager,
		},
		{
			name: "editor",
			role: &biz.RBACRole{RoleTag: biz.RBACRoleTagWorkspaceEditor},
			want: biz.RBACRoleTagWorkspaceEditor,
		},
		{
			name: "normal",
			role: &biz.RBACRole{RoleTag: biz.RBACRoleTagWorkspaceMember},
			want: biz.RBACRoleTagWorkspaceMember,
		},
		{
			name: "custom role",
			role: &biz.RBACRole{},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := biz.RBACRoleTag(toInnerRBACRole(tt.role, biz.LocaleEN).RoleTag); got != tt.want {
				t.Fatalf("role_tag = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestToInnerRBACRoleWithBillingFiltersPermissionKeys(t *testing.T) {
	role := &biz.RBACRole{
		PermissionKeys: []string{
			biz.RBACPermissionWorkspaceMemberManage,
			biz.RBACPermissionBillingView,
			biz.RBACPermissionBillingSubscriptionManage,
			biz.RBACPermissionBillingManage,
		},
	}

	withoutBilling := toInnerRBACRoleWithBilling(role, biz.LocaleEN, false)
	for _, key := range []string{
		biz.RBACPermissionBillingView,
		biz.RBACPermissionBillingSubscriptionManage,
		biz.RBACPermissionBillingManage,
	} {
		if containsString(withoutBilling.PermissionKeys, key) {
			t.Fatalf("expected billing permission key %q to be filtered, got %+v", key, withoutBilling.PermissionKeys)
		}
	}
	if !containsString(withoutBilling.PermissionKeys, biz.RBACPermissionWorkspaceMemberManage) {
		t.Fatalf("expected non-billing permission key to remain, got %+v", withoutBilling.PermissionKeys)
	}

	withBilling := toInnerRBACRoleWithBilling(role, biz.LocaleEN, true)
	for _, key := range []string{
		biz.RBACPermissionBillingView,
		biz.RBACPermissionBillingSubscriptionManage,
		biz.RBACPermissionBillingManage,
	} {
		if !containsString(withBilling.PermissionKeys, key) {
			t.Fatalf("expected billing permission key %q to remain, got %+v", key, withBilling.PermissionKeys)
		}
	}
}

func TestInnerRBACRoleAlwaysSerializesRoleTag(t *testing.T) {
	payload, err := json.Marshal(toInnerRBACRole(&biz.RBACRole{}, biz.LocaleEN))
	if err != nil {
		t.Fatalf("failed to marshal role: %v", err)
	}
	if !strings.Contains(string(payload), `"role_tag":""`) {
		t.Fatalf("expected empty role_tag in payload, got %s", payload)
	}
}

func TestReadResourceTypeAndIDDoesNotRequirePolicyID(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "/?resource_type=app&app_id=app-1", nil)

	resourceType, resourceID, ok := readResourceTypeAndID(httptest.NewRecorder(), req)
	if !ok {
		t.Fatal("expected helper to accept resource_type + resource id without policy_id")
	}
	if resourceType != biz.RBACResourceTypeApp || resourceID != "app-1" {
		t.Fatalf("unexpected parsed values: %s %s", resourceType, resourceID)
	}
}

// TestInnerAuthenticateMissingSecretKey ensures a misconfigured server (no
// secret key provisioned) fails closed with 500 rather than letting the
// request through.
func TestInnerAuthenticateMissingSecretKey(t *testing.T) {
	handler := newInnerCatalogHandler("", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "whatever")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestInnerAuthenticateWrongSecretKey rejects callers that present the wrong
// secret in the Enterprise-Api-Secret-Key header.
func TestInnerAuthenticateWrongSecretKey(t *testing.T) {
	handler := newInnerCatalogHandler("expected", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "not-expected")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rr.Code, rr.Body.String())
	}
}

// TestInnerAuthenticateMissingTenantID rejects requests that forgot to
// include the X-Inner-Tenant-Id header.
func TestInnerAuthenticateMissingTenantID(t *testing.T) {
	handler := newInnerCatalogHandler("sk", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), HeaderInnerTenantID) {
		t.Fatalf("expected error to mention %s, got %s", HeaderInnerTenantID, rr.Body.String())
	}
}

// TestInnerCatalogMethodNotAllowed — catalog endpoints must only accept GET.
func TestInnerCatalogMethodNotAllowed(t *testing.T) {
	handler := newInnerCatalogHandler("sk", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d: %s", rr.Code, rr.Body.String())
	}
	if allow := rr.Header().Get("Allow"); allow != http.MethodGet {
		t.Fatalf("expected Allow: GET, got %q", allow)
	}
}

// TestInnerCatalogSuccess verifies the catalog payload structure for the
// three scopes. We only assert on a couple of representative keys so the
// test does not become brittle if product-facing copy evolves.
func TestInnerCatalogSuccess(t *testing.T) {
	for scope, expectedGroupKey := range map[biz.RBACResourceType]string{
		biz.RBACResourceTypeGlobal:  "workspace",
		biz.RBACResourceTypeApp:     "app",
		biz.RBACResourceTypeDataset: "dataset",
	} {
		scope := scope
		expectedGroupKey := expectedGroupKey
		t.Run(expectedGroupKey, func(t *testing.T) {
			handler := newInnerCatalogHandler("sk", scope)
			url := "/inner/api/rbac/role-permissions/catalog"
			if scope == biz.RBACResourceTypeGlobal {
				url += "?billing_enabled=true"
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			req.Header.Set(HeaderInnerAPIKey, "sk")
			req.Header.Set(HeaderInnerTenantID, "tenant")

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
			}
			var payload innerPermissionCatalogResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
				t.Fatalf("failed to decode payload: %v", err)
			}
			if len(payload.Groups) == 0 {
				t.Fatalf("expected at least one group in catalog")
			}
			var foundGroup bool
			for _, g := range payload.Groups {
				if g.GroupKey == expectedGroupKey {
					foundGroup = true
					if len(g.Permissions) == 0 {
						t.Fatalf("group %s had no permissions", g.GroupKey)
					}
					break
				}
			}
			if !foundGroup {
				t.Fatalf("expected a group with key %q, got %+v", expectedGroupKey, payload.Groups)
			}
			if expectedGroupKey == "workspace" {
				foundDatasetGroup := false
				foundAPIKeyManage := false
				foundAppPermissions := make(map[string]bool)
				foundDatasetPermissions := make(map[string]bool)
				foundAgentGroup := false
				foundAgentPermissions := make(map[string]bool)
				foundBillingGroup := false
				foundIntegrationGroup := false
				foundIntegrationPermissions := make(map[string]bool)
				for _, g := range payload.Groups {
					if g.GroupKey == "app" {
						for _, p := range g.Permissions {
							foundAppPermissions[p.Key] = true
						}
					}
					if g.GroupKey == "agent" {
						foundAgentGroup = true
						for _, p := range g.Permissions {
							foundAgentPermissions[p.Key] = true
						}
					}
					if g.GroupKey == "plugin" || g.GroupKey == "tool_mcp" {
						t.Fatalf("workspace catalog should merge %q into integration group: %+v", g.GroupKey, payload.Groups)
					}
					if g.GroupKey == "workspace" {
						for _, p := range g.Permissions {
							if p.Key == "api_extension.manage" {
								t.Fatalf("workspace group should not contain api_extension.manage: %+v", g.Permissions)
							}
						}
					}
					if g.GroupKey == "integration" {
						foundIntegrationGroup = true
						if g.GroupName != "集成" {
							t.Fatalf("integration group name = %q, want 集成", g.GroupName)
						}
						for _, p := range g.Permissions {
							foundIntegrationPermissions[p.Key] = true
						}
						continue
					}
					if g.GroupKey != "dataset" {
						if g.GroupKey != "billing" {
							continue
						}
						foundBillingGroup = true
						keys := map[string]bool{}
						for _, p := range g.Permissions {
							keys[p.Key] = true
						}
						for _, wantKey := range []string{"billing.view", "billing.subscription.manage", "billing.manage"} {
							if !keys[wantKey] {
								t.Fatalf("billing group missing %q: %+v", wantKey, g.Permissions)
							}
						}
						continue
					}
					foundDatasetGroup = true
					for _, p := range g.Permissions {
						foundDatasetPermissions[p.Key] = true
						if p.Key == "dataset.api_key.manage" {
							foundAPIKeyManage = true
						}
					}
				}
				if !foundDatasetGroup {
					t.Fatalf("workspace catalog missing dataset group: %+v", payload.Groups)
				}
				if !foundBillingGroup {
					t.Fatalf("workspace catalog missing billing group: %+v", payload.Groups)
				}
				if !foundIntegrationGroup {
					t.Fatalf("workspace catalog missing integration group: %+v", payload.Groups)
				}
				if !foundAgentGroup {
					t.Fatalf("workspace catalog missing agent group: %+v", payload.Groups)
				}
				for _, wantKey := range []string{
					"plugin.install",
					"plugin.plugin_preferences",
					"plugin.debug",
					"plugin.model_config",
					"plugin.delete",
					"tool.manage",
					"mcp.manage",
					"api_extension.manage",
				} {
					if !foundIntegrationPermissions[wantKey] {
						t.Fatalf("integration group missing %q: %+v", wantKey, payload.Groups)
					}
				}
				if !foundAPIKeyManage {
					t.Fatalf("workspace catalog missing dataset.api_key.manage in dataset group: %+v", payload.Groups)
				}
				for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeApp) {
					if !foundAppPermissions[key] {
						t.Fatalf("workspace catalog app group missing %q: %+v", key, payload.Groups)
					}
				}
				for _, key := range []string{"app_library.access", "snippets.create_and_modify", "snippets.management"} {
					if !foundAppPermissions[key] {
						t.Fatalf("workspace catalog app group missing %q: %+v", key, payload.Groups)
					}
				}
				for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeDataset) {
					if !foundDatasetPermissions[key] {
						t.Fatalf("workspace catalog dataset group missing %q: %+v", key, payload.Groups)
					}
				}
				if !foundAgentPermissions[biz.RBACPermissionAgentCreate] {
					t.Fatalf("workspace catalog agent group missing %q: %+v", biz.RBACPermissionAgentCreate, payload.Groups)
				}
				for _, key := range biz.ListAccessPolicyPermissionKeys(biz.RBACResourceTypeAgent) {
					if !foundAgentPermissions[key] {
						t.Fatalf("workspace catalog agent group missing %q: %+v", key, payload.Groups)
					}
				}
				for _, g := range payload.Groups {
					if g.GroupKey == "app" {
						continue
					}
					for _, p := range g.Permissions {
						if p.Key == "snippets.create_and_modify" || p.Key == "snippets.management" {
							t.Fatalf("snippets permissions should only appear in app group, got %q in %q", p.Key, g.GroupKey)
						}
					}
				}
			}
		})
	}
}

func TestInnerWorkspaceCatalogOmitsBillingGroupWhenBillingDisabled(t *testing.T) {
	handler := newInnerCatalogHandler("sk", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var payload innerPermissionCatalogResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	for _, group := range payload.Groups {
		if group.GroupKey == "billing" {
			t.Fatalf("billing group should be omitted by default: %+v", payload.Groups)
		}
		for _, permission := range group.Permissions {
			if strings.HasPrefix(permission.Key, "billing.") {
				t.Fatalf("billing permission should be omitted by default: %+v", group.Permissions)
			}
		}
	}
}

func TestInnerWorkspaceCatalogIncludesSkillPermissions(t *testing.T) {
	handler := newInnerCatalogHandler("sk", biz.RBACResourceTypeGlobal)
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/role-permissions/catalog", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var payload innerPermissionCatalogResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	for _, group := range payload.Groups {
		if group.GroupKey != "skill" {
			continue
		}
		got := make(map[string]bool, len(group.Permissions))
		for _, permission := range group.Permissions {
			got[permission.Key] = true
		}
		for _, key := range []string{
			biz.RBACPermissionSkillView,
			biz.RBACPermissionSkillEdit,
			biz.RBACPermissionSkillPublish,
			biz.RBACPermissionSkillDelete,
		} {
			if !got[key] {
				t.Fatalf("skill group missing %q: %+v", key, group.Permissions)
			}
		}
		return
	}
	t.Fatalf("workspace catalog missing skill group: %+v", payload.Groups)
}

// TestRegisterRBACInnerRoutes sanity-checks that the registration helper
// wires every expected path onto an InnerRBACRouter — this protects against
// accidental removals when the handler set grows.
func TestRegisterRBACInnerRoutes(t *testing.T) {
	recorder := &recordingRouter{}
	RegisterRBACInnerRoutes(recorder, nil, nil, "sk")

	expected := []string{
		"/inner/api/rbac/role-permissions/catalog",
		"/inner/api/rbac/role-permissions/catalog/app",
		"/inner/api/rbac/role-permissions/catalog/dataset",
		"/inner/api/rbac/role-permissions/catalog/agent",
		"/inner/api/rbac/roles",
		"/inner/api/rbac/roles/item",
		"/inner/api/rbac/roles/copy",
		"/inner/api/rbac/roles/members",
		"/inner/api/rbac/migrations/agent-manage-roles",
		"/inner/api/rbac/migrations/agent-access-state",
		"/inner/api/rbac/access-policies",
		"/inner/api/rbac/access-policies/item",
		"/inner/api/rbac/access-policies/copy",
		"/inner/api/rbac/access-policies/creator-member-bindings",
		"/inner/api/rbac/whitelist/configs",
		"/inner/api/rbac/apps/whitelist/members/batch",
		"/inner/api/rbac/apps/access-policy",
		"/inner/api/rbac/apps/access-policy/role-bindings",
		"/inner/api/rbac/apps/access-policy/member-bindings",
		"/inner/api/rbac/apps/access-policy/bindings",
		"/inner/api/rbac/apps/whitelist",
		"/inner/api/rbac/apps/whitelist/resources",
		"/inner/api/rbac/apps/user-access-policies",
		"/inner/api/rbac/datasets/access-policy",
		"/inner/api/rbac/datasets/access-policy/role-bindings",
		"/inner/api/rbac/datasets/access-policy/member-bindings",
		"/inner/api/rbac/datasets/access-policy/bindings",
		"/inner/api/rbac/datasets/whitelist/members/batch",
		"/inner/api/rbac/datasets/whitelist",
		"/inner/api/rbac/datasets/whitelist/resources",
		"/inner/api/rbac/datasets/user-access-policies",
		"/inner/api/rbac/agents/whitelist/members/batch",
		"/inner/api/rbac/agents/access-policy",
		"/inner/api/rbac/agents/access-policy/role-bindings",
		"/inner/api/rbac/agents/access-policy/member-bindings",
		"/inner/api/rbac/agents/access-policy/bindings",
		"/inner/api/rbac/agents/whitelist",
		"/inner/api/rbac/agents/whitelist/resources",
		"/inner/api/rbac/agents/user-access-policies",
		"/inner/api/rbac/workspace/apps/access-policy",
		"/inner/api/rbac/workspace/apps/access-policy/role-bindings",
		"/inner/api/rbac/workspace/apps/access-policy/member-bindings",
		"/inner/api/rbac/workspace/apps/access-policy/bindings",
		"/inner/api/rbac/workspace/datasets/access-policy",
		"/inner/api/rbac/workspace/datasets/access-policy/role-bindings",
		"/inner/api/rbac/workspace/datasets/access-policy/member-bindings",
		"/inner/api/rbac/workspace/datasets/access-policy/bindings",
		"/inner/api/rbac/workspace/agents/access-policy",
		"/inner/api/rbac/workspace/agents/access-policy/role-bindings",
		"/inner/api/rbac/workspace/agents/access-policy/member-bindings",
		"/inner/api/rbac/workspace/agents/access-policy/bindings",
		"/inner/api/rbac/accounts/rbac-roles",
		"/inner/api/rbac/members/rbac-roles",
		"/inner/api/rbac/members/rbac-roles/batch",
		"/inner/api/rbac/members/rbac-bindings",
		"/inner/api/rbac/workspaces/bootstrap-owner",
		"/inner/api/rbac/access-policy-bindings/lock",
		"/inner/api/rbac/access-policy-bindings/unlock",
		"/inner/api/rbac/apps/permission-keys/batch",
		"/inner/api/rbac/datasets/permission-keys/batch",
		"/inner/api/rbac/knowledge-fs/permission-keys/batch",
		"/inner/api/rbac/agents/permission-keys/batch",
		"/inner/api/rbac/my-permissions",
	}
	if got := len(recorder.handlers); got != len(expected) {
		t.Fatalf("expected %d routes, got %d: %v", len(expected), got, recorder.keys())
	}
	for _, path := range expected {
		if _, ok := recorder.handlers[path]; !ok {
			t.Errorf("missing inner route: %s", path)
		}
	}
}

type fakeResourceWhitelistManager struct {
	accountIDs                       []string
	resourceIDs                      []string
	unrestricted                     bool
	scope                            string
	automaticIncludeWorkspaceMembers bool
	configs                          map[string]*biz.ResourceWhitelistConfig
	whitelistAccountIDs              map[string][]string
	requestedConfigs                 []string
	tenantID                         string
	resourceType                     biz.RBACResourceType
	resourceID                       string
	accountID                        string
}

func (f *fakeResourceWhitelistManager) GetResourceWhitelistConfig(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) (*biz.ResourceWhitelistConfig, error) {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.resourceID = resourceID
	key := string(resourceType) + ":" + resourceID
	f.requestedConfigs = append(f.requestedConfigs, key)
	if config, ok := f.configs[key]; ok {
		return &biz.ResourceWhitelistConfig{
			Scope:                            config.Scope,
			AutomaticIncludeWorkspaceMembers: config.AutomaticIncludeWorkspaceMembers,
			AccountIDs:                       append([]string(nil), config.AccountIDs...),
		}, nil
	}
	if accountIDs, ok := f.whitelistAccountIDs[key]; ok {
		scope := f.scope
		if scope == "" {
			scope = "specific"
		}
		return &biz.ResourceWhitelistConfig{
			Scope:                            scope,
			AutomaticIncludeWorkspaceMembers: f.automaticIncludeWorkspaceMembers,
			AccountIDs:                       append([]string(nil), accountIDs...),
		}, nil
	}
	return &biz.ResourceWhitelistConfig{
		Scope:                            f.scope,
		AutomaticIncludeWorkspaceMembers: f.automaticIncludeWorkspaceMembers,
		AccountIDs:                       append([]string(nil), f.accountIDs...),
	}, nil
}

func (f *fakeResourceWhitelistManager) GetResourceWhitelistScope(_ context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) (*biz.ResourceWhitelistScope, error) {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.accountID = accountID
	return &biz.ResourceWhitelistScope{
		Unrestricted: f.unrestricted,
		ResourceIDs:  append([]string(nil), f.resourceIDs...),
	}, nil
}

func (f *fakeResourceWhitelistManager) ListResourceWhitelistResourceIDs(_ context.Context, tenantID string, resourceType biz.RBACResourceType, accountID string) ([]string, error) {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.accountID = accountID
	return append([]string(nil), f.resourceIDs...), nil
}

func (f *fakeResourceWhitelistManager) ListResourceWhitelistAccountIDs(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string) ([]string, error) {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.resourceID = resourceID
	if accountIDs, ok := f.whitelistAccountIDs[string(resourceType)+":"+resourceID]; ok {
		return append([]string(nil), accountIDs...), nil
	}
	return append([]string(nil), f.accountIDs...), nil
}

func (f *fakeResourceWhitelistManager) ReplaceResourceWhitelistScope(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, scope string) error {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.resourceID = resourceID
	f.scope = scope
	f.automaticIncludeWorkspaceMembers = scope == "all"
	f.accountIDs = []string{}
	return nil
}

func (f *fakeResourceWhitelistManager) ReplaceResourceWhitelistConfig(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.resourceID = resourceID
	f.automaticIncludeWorkspaceMembers = automaticIncludeWorkspaceMembers
	if automaticIncludeWorkspaceMembers {
		f.scope = "all"
	} else {
		f.scope = "specific"
	}
	return nil
}

func (f *fakeResourceWhitelistManager) ReplaceResourceWhitelistMembers(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID string, accountIDs []string) error {
	f.tenantID = tenantID
	f.resourceType = resourceType
	f.resourceID = resourceID
	if f.whitelistAccountIDs != nil {
		f.whitelistAccountIDs[string(resourceType)+":"+resourceID] = append([]string(nil), accountIDs...)
	}
	f.accountIDs = append([]string(nil), accountIDs...)
	return nil
}

type fakeAccessPolicyMemberBindingAppender struct {
	calls []fakeAccessPolicyMemberBindingAppenderCall
}

type fakeAccessPolicyMemberBindingAppenderCall struct {
	tenantID       string
	resourceType   biz.RBACResourceType
	resourceID     string
	accessPolicyID string
	accountIDs     []string
}

func (f *fakeAccessPolicyMemberBindingAppender) CreateAccessPolicyMemberBindings(_ context.Context, tenantID string, resourceType biz.RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*biz.AccessPolicyMemberBinding, error) {
	f.calls = append(f.calls, fakeAccessPolicyMemberBindingAppenderCall{
		tenantID:       tenantID,
		resourceType:   resourceType,
		resourceID:     resourceID,
		accessPolicyID: accessPolicyID,
		accountIDs:     append([]string(nil), accountIDs...),
	})
	bindings := make([]*biz.AccessPolicyMemberBinding, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		bindings = append(bindings, &biz.AccessPolicyMemberBinding{
			ID:             resourceID + ":" + accessPolicyID + ":" + accountID,
			TenantID:       tenantID,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			AccessPolicyID: accessPolicyID,
			AccountID:      accountID,
		})
	}
	return bindings, nil
}

func TestInnerResourceWhitelistHandler(t *testing.T) {
	manager := &fakeResourceWhitelistManager{accountIDs: []string{"account-1"}}
	handler := newInnerResourceWhitelistHandler(manager, "sk", biz.RBACResourceTypeApp)

	getReq := httptest.NewRequest(http.MethodGet, "/?app_id=app-1", nil)
	getReq.Header.Set(HeaderInnerAPIKey, "sk")
	getReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	getRecorder := httptest.NewRecorder()
	handler.ServeHTTP(getRecorder, getReq)

	if getRecorder.Code != http.StatusOK {
		t.Fatalf("GET whitelist returned %d: %s", getRecorder.Code, getRecorder.Body.String())
	}
	if manager.tenantID != "tenant-1" || manager.resourceType != biz.RBACResourceTypeApp || manager.resourceID != "app-1" {
		t.Fatalf("unexpected GET arguments: %#v", manager)
	}

	putReq := httptest.NewRequest(http.MethodPut, "/?app_id=app-1", strings.NewReader(`{"automatic_include_workspace_members":true}`))
	putReq.Header.Set(HeaderInnerAPIKey, "sk")
	putReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	putReq.Header.Set("Content-Type", "application/json")
	putRecorder := httptest.NewRecorder()
	handler.ServeHTTP(putRecorder, putReq)

	if putRecorder.Code != http.StatusOK {
		t.Fatalf("PUT whitelist returned %d: %s", putRecorder.Code, putRecorder.Body.String())
	}
	if strings.Contains(putRecorder.Body.String(), "policy") {
		t.Fatalf("whitelist response must not depend on access policies: %s", putRecorder.Body.String())
	}
	if !manager.automaticIncludeWorkspaceMembers {
		t.Fatal("expected automatic workspace member inclusion to be enabled")
	}
	if len(manager.accountIDs) != 1 || manager.accountIDs[0] != "account-1" {
		t.Fatalf("expected omitted account_ids to preserve whitelist members, got %#v", manager.accountIDs)
	}
	if !strings.Contains(putRecorder.Body.String(), `"automatic_include_workspace_members":true`) {
		t.Fatalf("missing automatic include flag in response: %s", putRecorder.Body.String())
	}

	replaceReq := httptest.NewRequest(http.MethodPut, "/?app_id=app-1", strings.NewReader(`{"account_ids":["account-2"]}`))
	replaceReq.Header.Set(HeaderInnerAPIKey, "sk")
	replaceReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	replaceReq.Header.Set("Content-Type", "application/json")
	replaceRecorder := httptest.NewRecorder()
	handler.ServeHTTP(replaceRecorder, replaceReq)
	if replaceRecorder.Code != http.StatusOK {
		t.Fatalf("PUT whitelist account_ids returned %d: %s", replaceRecorder.Code, replaceRecorder.Body.String())
	}
	if len(manager.accountIDs) != 1 || manager.accountIDs[0] != "account-2" {
		t.Fatalf("expected explicit account_ids to replace whitelist members, got %#v", manager.accountIDs)
	}
}

func TestInnerBatchAppendAppWhitelistMembersHandler(t *testing.T) {
	manager := &fakeResourceWhitelistManager{
		whitelistAccountIDs: map[string][]string{
			"app:app-1": {"account-1"},
			"app:app-2": {"account-3"},
		},
	}
	appender := &fakeAccessPolicyMemberBindingAppender{}
	handler := newInnerBatchAppendAppWhitelistMembersHandler(manager, appender, "sk")
	req := httptest.NewRequest(
		http.MethodPost,
		"/",
		strings.NewReader(`{"data":[{"app_id":"app-1","account_ids":["account-2","account-1",""],"policy_id":"policy-1"},{"app_id":"app-2","account_ids":["account-4"],"policy_id":"policy-2"}]}`),
	)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("POST append app whitelist members returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := manager.whitelistAccountIDs["app:app-1"]; len(got) != 2 || got[0] != "account-1" || got[1] != "account-2" {
		t.Fatalf("expected app-1 whitelist to append unique accounts, got %#v", got)
	}
	if got := manager.whitelistAccountIDs["app:app-2"]; len(got) != 2 || got[0] != "account-3" || got[1] != "account-4" {
		t.Fatalf("expected app-2 whitelist to append account, got %#v", got)
	}
	if len(appender.calls) != 2 {
		t.Fatalf("expected 2 policy append calls, got %#v", appender.calls)
	}
	if call := appender.calls[0]; call.tenantID != "tenant-1" ||
		call.resourceType != biz.RBACResourceTypeApp ||
		call.resourceID != "app-1" ||
		call.accessPolicyID != "policy-1" ||
		len(call.accountIDs) != 2 ||
		call.accountIDs[0] != "account-2" ||
		call.accountIDs[1] != "account-1" {
		t.Fatalf("unexpected first policy append call: %#v", call)
	}
	var payload innerBatchAppendAppWhitelistMembersResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if len(payload.Data) != 2 ||
		payload.Data[0].AppID != "app-1" ||
		payload.Data[0].PolicyID != "policy-1" ||
		len(payload.Data[0].AccountIDs) != 2 ||
		len(payload.Data[0].MemberBindings) != 2 {
		t.Fatalf("unexpected append response: %+v", payload)
	}
}

func TestInnerBatchAppendAppWhitelistMembersHandlerRejectsMissingAccountIDs(t *testing.T) {
	handler := newInnerBatchAppendAppWhitelistMembersHandler(&fakeResourceWhitelistManager{}, &fakeAccessPolicyMemberBindingAppender{}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"data":[{"app_id":"app-1","account_ids":[],"policy_id":"policy-1"}]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "account_ids") {
		t.Fatalf("expected account_ids error, got %s", recorder.Body.String())
	}
}

func TestInnerBatchAppendDatasetWhitelistMembersHandler(t *testing.T) {
	manager := &fakeResourceWhitelistManager{
		whitelistAccountIDs: map[string][]string{
			"dataset:dataset-1": {"account-1"},
		},
	}
	appender := &fakeAccessPolicyMemberBindingAppender{}
	handler := newInnerBatchAppendDatasetWhitelistMembersHandler(manager, appender, "sk")
	req := httptest.NewRequest(
		http.MethodPost,
		"/",
		strings.NewReader(`{"data":[{"dataset_id":"dataset-1","account_ids":["account-2","account-1",""],"policy_id":"policy-1"}]}`),
	)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("POST append dataset whitelist members returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if got := manager.whitelistAccountIDs["dataset:dataset-1"]; len(got) != 2 || got[0] != "account-1" || got[1] != "account-2" {
		t.Fatalf("expected dataset whitelist to append unique accounts, got %#v", got)
	}
	if len(appender.calls) != 1 {
		t.Fatalf("expected 1 policy append call, got %#v", appender.calls)
	}
	if call := appender.calls[0]; call.tenantID != "tenant-1" ||
		call.resourceType != biz.RBACResourceTypeDataset ||
		call.resourceID != "dataset-1" ||
		call.accessPolicyID != "policy-1" ||
		len(call.accountIDs) != 2 ||
		call.accountIDs[0] != "account-2" ||
		call.accountIDs[1] != "account-1" {
		t.Fatalf("unexpected policy append call: %#v", call)
	}
	var payload innerBatchAppendDatasetWhitelistMembersResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if len(payload.Data) != 1 ||
		payload.Data[0].DatasetID != "dataset-1" ||
		payload.Data[0].PolicyID != "policy-1" ||
		len(payload.Data[0].AccountIDs) != 2 ||
		len(payload.Data[0].MemberBindings) != 2 {
		t.Fatalf("unexpected append response: %+v", payload)
	}
}

func TestInnerBatchResourceWhitelistConfigsHandler(t *testing.T) {
	manager := &fakeResourceWhitelistManager{
		configs: map[string]*biz.ResourceWhitelistConfig{
			"app:app-1": {
				Scope:                            "all",
				AutomaticIncludeWorkspaceMembers: true,
				AccountIDs:                       []string{"account-1"},
			},
			"dataset:dataset-1": {
				Scope:                            "specific",
				AutomaticIncludeWorkspaceMembers: false,
				AccountIDs:                       []string{"account-2"},
			},
		},
	}
	handler := newInnerBatchResourceWhitelistConfigsHandler(manager, "sk")
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"resources":[{"resource_type":"app","resource_id":"app-1"},{"resource_type":"dataset","resource_id":"dataset-1"}]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("POST whitelist configs returned %d: %s", recorder.Code, recorder.Body.String())
	}
	var payload innerBatchResourceWhitelistConfigsResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if len(payload.Data) != 2 {
		t.Fatalf("expected 2 whitelist configs, got %+v", payload.Data)
	}
	if got := manager.requestedConfigs; len(got) != 2 || got[0] != "app:app-1" || got[1] != "dataset:dataset-1" {
		t.Fatalf("unexpected config lookup order: %+v", got)
	}
	if payload.Data[0].ResourceType != "app" ||
		payload.Data[0].ResourceID != "app-1" ||
		!payload.Data[0].AutomaticIncludeWorkspaceMembers ||
		payload.Data[0].AccountIDs[0] != "account-1" {
		t.Fatalf("unexpected app whitelist config: %+v", payload.Data[0])
	}
	if payload.Data[1].ResourceType != "dataset" ||
		payload.Data[1].ResourceID != "dataset-1" ||
		payload.Data[1].AutomaticIncludeWorkspaceMembers ||
		payload.Data[1].AccountIDs[0] != "account-2" {
		t.Fatalf("unexpected dataset whitelist config: %+v", payload.Data[1])
	}
}

func TestInnerBatchResourceWhitelistConfigsHandlerRejectsInvalidResourceType(t *testing.T) {
	handler := newInnerBatchResourceWhitelistConfigsHandler(&fakeResourceWhitelistManager{}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"resources":[{"resource_type":"tool","resource_id":"tool-1"}]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "resource_type") {
		t.Fatalf("expected resource_type error, got %s", recorder.Body.String())
	}
}

func TestInnerResourceWhitelistResourcesHandler(t *testing.T) {
	manager := &fakeResourceWhitelistManager{resourceIDs: []string{"app-1", "app-2"}, unrestricted: true}
	handler := newInnerResourceWhitelistResourcesHandler(manager, "sk", biz.RBACResourceTypeApp)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	req.Header.Set(HeaderInnerAccountID, "account-1")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("GET whitelist resources returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if manager.accountID != "account-1" ||
		!strings.Contains(recorder.Body.String(), `"app-1"`) ||
		!strings.Contains(recorder.Body.String(), `"unrestricted":true`) {
		t.Fatalf("unexpected whitelist resources response: %s", recorder.Body.String())
	}
}

type fakeResourceUserAccessPolicyManager struct {
	items           []*biz.ResourceUserAccessPolicies
	accessPolicyIDs []string
	accountID       string
	accountIDs      []string
	scope           string
	pageOption      bizpagination.PageOption
}

func (f *fakeResourceUserAccessPolicyManager) ListResourceUserAccessPolicies(_ context.Context, _ string, _ biz.RBACResourceType, _ string, opt bizpagination.PageOption) ([]*biz.ResourceUserAccessPolicies, *bizpagination.Pagination, error) {
	f.pageOption = opt
	opt = bizpagination.NormalizePageOption(opt, 20)
	return f.items, bizpagination.BuildPagination(int32(len(f.items)), opt.ResultPerPage, opt.PageNumber), nil
}

func (f *fakeResourceUserAccessPolicyManager) GetResourceWhitelistConfig(_ context.Context, _ string, _ biz.RBACResourceType, _ string) (*biz.ResourceWhitelistConfig, error) {
	scope := f.scope
	if scope == "" {
		scope = "specific"
	}
	return &biz.ResourceWhitelistConfig{
		Scope:                            scope,
		AutomaticIncludeWorkspaceMembers: scope == "all",
	}, nil
}

func (f *fakeResourceUserAccessPolicyManager) ReplaceResourceUserAccessPolicyIDs(_ context.Context, _ string, _ biz.RBACResourceType, _, accountID string, accessPolicyIDs []string) ([]*biz.AccessPolicy, error) {
	f.accountID = accountID
	f.accessPolicyIDs = append([]string(nil), accessPolicyIDs...)
	return []*biz.AccessPolicy{{
		ID:           "policy-1",
		ResourceType: biz.RBACResourceTypeApp,
		PolicyKey:    "app.can_edit",
		Name:         "编辑内容",
		IsBuiltin:    true,
	}}, nil
}

func (f *fakeResourceUserAccessPolicyManager) ReplaceResourceUserAccessPolicyIDsForAccounts(_ context.Context, _ string, _ biz.RBACResourceType, _ string, accountIDs, accessPolicyIDs []string) ([]*biz.ResourceUserAccessPolicies, error) {
	f.accountIDs = append([]string(nil), accountIDs...)
	f.accessPolicyIDs = append([]string(nil), accessPolicyIDs...)
	items := make([]*biz.ResourceUserAccessPolicies, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		items = append(items, &biz.ResourceUserAccessPolicies{
			Account: &biz.RBACAccount{ID: accountID},
			AccessPolicies: []*biz.AccessPolicy{{
				ID:           "policy-1",
				ResourceType: biz.RBACResourceTypeApp,
				PolicyKey:    "app.can_edit",
				Name:         "编辑内容",
				IsBuiltin:    true,
			}},
		})
	}
	return items, nil
}

func TestInnerResourceUserAccessPoliciesHandler(t *testing.T) {
	manager := &fakeResourceUserAccessPolicyManager{
		items: []*biz.ResourceUserAccessPolicies{{
			Account: &biz.RBACAccount{ID: "account-1", Name: "Alice"},
			Roles:   []*biz.RBACRole{{ID: "role-1", Type: biz.RBACRoleTypeWorkspace, Name: "Editor"}},
			AccessPolicies: []*biz.AccessPolicy{{
				ID:           "policy-1",
				ResourceType: biz.RBACResourceTypeApp,
				PolicyKey:    "app.can_edit",
				Name:         "编辑内容",
				IsBuiltin:    true,
			}},
		}},
	}
	handler := newInnerResourceUserAccessPoliciesHandler(manager, "sk", biz.RBACResourceTypeApp)

	getReq := httptest.NewRequest(http.MethodGet, "/?app_id=app-1&language=en", nil)
	getReq.Header.Set(HeaderInnerAPIKey, "sk")
	getReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	getRecorder := httptest.NewRecorder()
	handler.ServeHTTP(getRecorder, getReq)
	if getRecorder.Code != http.StatusOK {
		t.Fatalf("GET user access policies returned %d: %s", getRecorder.Code, getRecorder.Body.String())
	}
	if !strings.Contains(getRecorder.Body.String(), `"account_name":"Alice"`) ||
		!strings.Contains(getRecorder.Body.String(), `"scope":"specific"`) ||
		!strings.Contains(getRecorder.Body.String(), `"name":"Edit Content"`) ||
		!strings.Contains(getRecorder.Body.String(), `"access_policies"`) {
		t.Fatalf("unexpected aggregation response: %s", getRecorder.Body.String())
	}

	putReq := httptest.NewRequest(
		http.MethodPut,
		"/?app_id=app-1&account_id=account-1&language=en",
		strings.NewReader(`{"access_policy_ids":["policy-1","policy-2"]}`),
	)
	putReq.Header.Set(HeaderInnerAPIKey, "sk")
	putReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	putReq.Header.Set("Content-Type", "application/json")
	putRecorder := httptest.NewRecorder()
	handler.ServeHTTP(putRecorder, putReq)
	if putRecorder.Code != http.StatusOK {
		t.Fatalf("PUT user access policies returned %d: %s", putRecorder.Code, putRecorder.Body.String())
	}
	if manager.accountID != "account-1" || strings.Join(manager.accessPolicyIDs, ",") != "policy-1,policy-2" {
		t.Fatalf("unexpected assignment arguments: %#v", manager)
	}
	if !strings.Contains(putRecorder.Body.String(), `"name":"Edit Content"`) {
		t.Fatalf("unexpected assignment response: %s", putRecorder.Body.String())
	}

	batchReq := httptest.NewRequest(
		http.MethodPut,
		"/?app_id=app-1&language=en",
		strings.NewReader(`{"account_ids":["account-1","account-2","account-1"],"access_policy_ids":["policy-1"]}`),
	)
	batchReq.Header.Set(HeaderInnerAPIKey, "sk")
	batchReq.Header.Set(HeaderInnerTenantID, "tenant-1")
	batchReq.Header.Set("Content-Type", "application/json")
	batchRecorder := httptest.NewRecorder()
	handler.ServeHTTP(batchRecorder, batchReq)
	if batchRecorder.Code != http.StatusOK {
		t.Fatalf("batch PUT user access policies returned %d: %s", batchRecorder.Code, batchRecorder.Body.String())
	}
	if strings.Join(manager.accountIDs, ",") != "account-1,account-2" || strings.Join(manager.accessPolicyIDs, ",") != "policy-1" {
		t.Fatalf("unexpected batch assignment arguments: %#v", manager)
	}
	if !strings.Contains(batchRecorder.Body.String(), `"account_id":"account-2"`) ||
		!strings.Contains(batchRecorder.Body.String(), `"data"`) ||
		!strings.Contains(batchRecorder.Body.String(), `"name":"Edit Content"`) {
		t.Fatalf("unexpected batch assignment response: %s", batchRecorder.Body.String())
	}
}

func TestRegisterRBACInnerRoutesWithLoggingIncludesDeleteAccessPolicyItem(t *testing.T) {
	srv := khttp.NewServer()
	RegisterRBACInnerRoutesWithLogging(srv.Route("/"), nil, nil, "sk")

	req := httptest.NewRequest(http.MethodDelete, "/inner/api/rbac/access-policies/item", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected DELETE route to be registered and reach handler, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "missing id query parameter") {
		t.Fatalf("expected missing id error, got %s", rr.Body.String())
	}
}

func TestRegisterRBACInnerRoutesWithLoggingIncludesDeleteRoleItem(t *testing.T) {
	srv := khttp.NewServer()
	RegisterRBACInnerRoutesWithLogging(srv.Route("/"), nil, nil, "sk")

	req := httptest.NewRequest(http.MethodDelete, "/inner/api/rbac/roles/item", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected DELETE route to be registered and reach handler, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "missing id query parameter") {
		t.Fatalf("expected missing id error, got %s", rr.Body.String())
	}
}

func TestRegisterRBACInnerRoutesWithLoggingIncludesDeleteAccessPolicyMemberBindings(t *testing.T) {
	srv := khttp.NewServer()
	RegisterRBACInnerRoutesWithLogging(srv.Route("/"), nil, nil, "sk")

	req := httptest.NewRequest(http.MethodDelete, "/inner/api/rbac/apps/access-policy/member-bindings", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected DELETE route to be registered and reach handler, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "missing app_id query parameter") {
		t.Fatalf("expected missing app_id error, got %s", rr.Body.String())
	}
}

func TestRegisterRBACInnerRoutesWithLoggingIncludesBootstrapWorkspaceOwner(t *testing.T) {
	handler := newInnerBootstrapWorkspaceOwnerHandler(&fakeWorkspaceOwnerBootstrapper{}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/workspaces/bootstrap-owner", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")
	req.Header.Set(HeaderInnerAccountID, "account")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected bootstrap handler to succeed, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "success") {
		t.Fatalf("expected success payload, got %s", rr.Body.String())
	}
}

func TestInnerMyPermissionsHandlerRequiresAccountHeader(t *testing.T) {
	handler := newInnerMyPermissionsHandler(nil, "sk")
	req := httptest.NewRequest(http.MethodGet, "/inner/api/rbac/my-permissions", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), HeaderInnerAccountID) {
		t.Fatalf("expected error to mention %s, got %s", HeaderInnerAccountID, rr.Body.String())
	}
}

func TestInnerBatchAppPermissionKeysHandler(t *testing.T) {
	handler := newInnerBatchAppPermissionKeysHandler(&fakeResourcePermissionKeyLister{
		appPermissions: map[string][]string{
			"app-1": []string{"app.acl.view_layout", "app.acl.edit"},
			"app-2": []string{},
		},
	}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/apps/permission-keys/batch", strings.NewReader(`{"app_ids":["app-1","app-2"]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")
	req.Header.Set(HeaderInnerAccountID, "acct-1")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var payload innerBatchPermissionKeysResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if got := payload.Permissions["app-1"]; len(got) != 2 || got[0] != "app.acl.view_layout" {
		t.Fatalf("unexpected app permissions: %+v", payload.Permissions)
	}
}

func TestInnerBatchDatasetPermissionKeysHandler(t *testing.T) {
	handler := newInnerBatchDatasetPermissionKeysHandler(&fakeResourcePermissionKeyLister{
		datasetPermissions: map[string][]string{
			"ds-1": []string{"dataset.acl.readonly"},
		},
	}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/datasets/permission-keys/batch", strings.NewReader(`{"dataset_ids":["ds-1"]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")
	req.Header.Set(HeaderInnerAccountID, "acct-1")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var payload innerBatchPermissionKeysResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if got := payload.Permissions["ds-1"]; len(got) != 1 || got[0] != "dataset.acl.readonly" {
		t.Fatalf("unexpected dataset permissions: %+v", payload.Permissions)
	}
}

func TestKnowledgeFSPermissionKeysRoute(t *testing.T) {
	srv := khttp.NewServer()
	RegisterRBACInnerRoutesWithLogging(srv.Route("/"), nil, nil, "sk")

	for _, tc := range []struct {
		name, secret, tenant, account, body string
		status                              int
	}{
		{"empty batch", "sk", "tenant", "member", `{"control_space_ids":[]}`, http.StatusOK},
		{"invalid secret", "wrong", "tenant", "member", `{"control_space_ids":[]}`, http.StatusUnauthorized},
		{"missing tenant", "sk", "", "member", `{"tenant_id":"tenant","control_space_ids":[]}`, http.StatusBadRequest},
		{"missing account", "sk", "tenant", "", `{"account_id":"member","control_space_ids":[]}`, http.StatusBadRequest},
		{"invalid payload", "sk", "tenant", "member", `{"control_space_ids":"space-id"}`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/knowledge-fs/permission-keys/batch", strings.NewReader(tc.body))
			req.Header.Set(HeaderInnerAPIKey, tc.secret)
			req.Header.Set(HeaderInnerTenantID, tc.tenant)
			req.Header.Set(HeaderInnerAccountID, tc.account)
			rr := httptest.NewRecorder()
			srv.ServeHTTP(rr, req)
			if rr.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rr.Code, tc.status, rr.Body.String())
			}
			if tc.status == http.StatusOK {
				var payload innerBatchPermissionKeysResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil || payload.Permissions == nil || len(payload.Permissions) != 0 {
					t.Fatalf("unexpected empty batch response: %s", rr.Body.String())
				}
			}
		})
	}
}

func TestInnerBatchAgentPermissionKeysHandler(t *testing.T) {
	handler := newInnerBatchAgentPermissionKeysHandler(&fakeResourcePermissionKeyLister{
		agentPermissions: map[string][]string{
			"agent-1": []string{"agent.acl.edit"},
		},
	}, "sk")
	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/agents/permission-keys/batch", strings.NewReader(`{"agent_ids":["agent-1"]}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant")
	req.Header.Set(HeaderInnerAccountID, "acct-1")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var payload innerBatchPermissionKeysResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	if got := payload.Permissions["agent-1"]; len(got) != 1 || got[0] != "agent.acl.edit" {
		t.Fatalf("unexpected agent permissions: %+v", payload.Permissions)
	}
}

type recordingRouter struct {
	handlers map[string]http.Handler
}

func (r *recordingRouter) Handle(pattern string, handler http.Handler) {
	if r.handlers == nil {
		r.handlers = make(map[string]http.Handler)
	}
	r.handlers[pattern] = handler
}

func (r *recordingRouter) keys() []string {
	out := make([]string, 0, len(r.handlers))
	for k := range r.handlers {
		out = append(out, k)
	}
	return out
}

type fakeResourcePermissionKeyLister struct {
	appPermissions     map[string][]string
	datasetPermissions map[string][]string
	agentPermissions   map[string][]string
}

type fakeWorkspaceOwnerBootstrapper struct{}

func (fakeWorkspaceOwnerBootstrapper) BootstrapAndBindWorkspaceOwner(context.Context, string, string) error {
	return nil
}

func (f *fakeResourcePermissionKeyLister) ListAppPermissionKeysByIDs(_ context.Context, _, _ string, appIDs []string) (map[string][]string, error) {
	return selectPermissionKeys(f.appPermissions, appIDs), nil
}

func (f *fakeResourcePermissionKeyLister) ListDatasetPermissionKeysByIDs(_ context.Context, _, _ string, datasetIDs []string) (map[string][]string, error) {
	return selectPermissionKeys(f.datasetPermissions, datasetIDs), nil
}

func (f *fakeResourcePermissionKeyLister) ListAgentPermissionKeysByIDs(_ context.Context, _, _ string, agentIDs []string) (map[string][]string, error) {
	return selectPermissionKeys(f.agentPermissions, agentIDs), nil
}

func selectPermissionKeys(source map[string][]string, ids []string) map[string][]string {
	out := make(map[string][]string, len(ids))
	for _, id := range ids {
		out[id] = append([]string(nil), source[id]...)
	}
	return out
}

type fakeMemberAccessPolicyCleaner struct {
	called    bool
	tenantID  string
	accountID string
	err       error
}

func (f *fakeMemberAccessPolicyCleaner) DeleteMemberAccessPolicyBindings(_ context.Context, tenantID, accountID string) error {
	f.called = true
	f.tenantID = tenantID
	f.accountID = accountID
	return f.err
}

type fakeMemberRoleBindingCleaner struct {
	called    bool
	tenantID  string
	accountID string
	err       error
}

func (f *fakeMemberRoleBindingCleaner) DeleteBindingsByAccount(_ context.Context, tenantID, accountID string) error {
	f.called = true
	f.tenantID = tenantID
	f.accountID = accountID
	return f.err
}

func TestInnerDeleteMemberRBACBindingsHandler(t *testing.T) {
	newReq := func(accountID string) *http.Request {
		req := httptest.NewRequest(http.MethodDelete, "/?account_id="+accountID, nil)
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, "tenant-1")
		return req
	}

	t.Run("success invokes both cleanups with the target account and returns 200", func(t *testing.T) {
		ap := &fakeMemberAccessPolicyCleaner{}
		role := &fakeMemberRoleBindingCleaner{}
		handler := newInnerDeleteMemberRBACBindingsHandler(ap, role, "sk")

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, newReq("acct-1"))

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if !ap.called || ap.tenantID != "tenant-1" || ap.accountID != "acct-1" {
			t.Fatalf("access-policy cleanup not invoked correctly: %+v", ap)
		}
		if !role.called || role.accountID != "acct-1" {
			t.Fatalf("role-binding cleanup not invoked correctly: %+v", role)
		}
	})

	t.Run("missing account_id returns 400 and invokes nothing", func(t *testing.T) {
		ap := &fakeMemberAccessPolicyCleaner{}
		handler := newInnerDeleteMemberRBACBindingsHandler(ap, &fakeMemberRoleBindingCleaner{}, "sk")

		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodDelete, "/", nil)
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, "tenant-1")
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
		if ap.called {
			t.Fatal("expected no cleanup when account_id is missing")
		}
	})

	t.Run("wrong api key returns 401", func(t *testing.T) {
		handler := newInnerDeleteMemberRBACBindingsHandler(&fakeMemberAccessPolicyCleaner{}, &fakeMemberRoleBindingCleaner{}, "sk")

		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodDelete, "/?account_id=acct-1", nil)
		req.Header.Set(HeaderInnerAPIKey, "nope")
		req.Header.Set(HeaderInnerTenantID, "tenant-1")
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rr.Code)
		}
	})

	t.Run("best-effort: a cleanup error still returns 200 and runs the second step", func(t *testing.T) {
		ap := &fakeMemberAccessPolicyCleaner{err: errors.New("boom")}
		role := &fakeMemberRoleBindingCleaner{}
		handler := newInnerDeleteMemberRBACBindingsHandler(ap, role, "sk")

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, newReq("acct-1"))

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 (best-effort), got %d: %s", rr.Code, rr.Body.String())
		}
		if !role.called {
			t.Fatal("expected role-binding cleanup to still run after an access-policy error")
		}
	})

	t.Run("non-DELETE returns 405", func(t *testing.T) {
		handler := newInnerDeleteMemberRBACBindingsHandler(&fakeMemberAccessPolicyCleaner{}, &fakeMemberRoleBindingCleaner{}, "sk")

		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/?account_id=acct-1", nil)
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, "tenant-1")
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rr.Code)
		}
	})
}

func TestWorkspaceCatalogsMatch(t *testing.T) {
	type catalogEntry struct {
		groupKey         string
		groupName        string
		groupDescription string
		key              string
		name             string
		description      string
	}

	public := make([]catalogEntry, 0)
	for _, g := range toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeGlobal), true, biz.LocaleEN) {
		for _, p := range g.Permissions {
			public = append(public, catalogEntry{g.GroupKey, g.GroupName, g.Description, p.Key, p.Name, p.Description})
		}
	}

	inner := make([]catalogEntry, 0)
	for _, g := range buildInnerCatalog(biz.RBACResourceTypeGlobal, true, biz.LocaleEN).Groups {
		for _, p := range g.Permissions {
			inner = append(inner, catalogEntry{g.GroupKey, g.GroupName, g.Description, p.Key, p.Name, p.Description})
		}
	}

	if len(public) != len(inner) {
		t.Fatalf("catalog entry count mismatch: public=%d inner=%d", len(public), len(inner))
	}
	for i := range public {
		if public[i] != inner[i] {
			t.Fatalf("catalog entry %d mismatch:\n public: %+v\n  inner: %+v", i, public[i], inner[i])
		}
	}
}

type fakeLegacyAgentRoleMigrator struct {
	tenantID string
	apply    bool
	report   biz.LegacyAgentMigrationReport
	err      error
}

func (f *fakeLegacyAgentRoleMigrator) MigrateLegacyAgentRoles(_ context.Context, tenantID string, apply bool) (biz.LegacyAgentMigrationReport, error) {
	f.tenantID = tenantID
	f.apply = apply
	return f.report, f.err
}

func TestInnerMigrateLegacyAgentRolesHandler(t *testing.T) {
	migrator := &fakeLegacyAgentRoleMigrator{report: biz.LegacyAgentMigrationReport{
		Roles: []biz.LegacyAgentRoleMigration{
			{RoleID: "r1", RoleName: "ops", AddedKeys: []string{"agent.create"}, RemovedKeys: []string{"agent.manage"}, BoundPolicies: []string{"agent.full_access"}},
			{RoleID: "r2", RoleName: "stuck", Skipped: "policy row missing"},
		},
		RoleTemplates: []biz.LegacyAgentRoleMigration{
			{RoleID: "t1", RoleName: "tpl", AddedKeys: []string{"agent.create"}, RemovedKeys: []string{"agent.manage"}},
		},
	}}
	handler := newInnerMigrateLegacyAgentRolesHandler(migrator, "sk")
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"apply":true}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if migrator.tenantID != "tenant-1" || !migrator.apply {
		t.Fatalf("migrator called with tenant=%q apply=%v", migrator.tenantID, migrator.apply)
	}
	var resp innerMigrateLegacyAgentRolesResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Roles) != 2 || resp.Roles[0].RoleID != "r1" || resp.Roles[0].BoundPolicies[0] != "agent.full_access" || resp.Roles[1].Skipped != "policy row missing" {
		t.Fatalf("unexpected response: %s", recorder.Body.String())
	}
	if len(resp.RoleTemplates) != 1 || resp.RoleTemplates[0].RoleID != "t1" || len(resp.RoleTemplates[0].BoundPolicies) != 0 {
		t.Fatalf("unexpected role templates: %s", recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, key := range []string{`"role_id"`, `"role_name"`, `"added_keys"`, `"removed_keys"`, `"bound_policies"`, `"skipped"`, `"role_templates"`} {
		if !strings.Contains(body, key) {
			t.Fatalf("response missing %s: %s", key, body)
		}
	}
}

func TestBindInnerBatchMemberRolesQuery(t *testing.T) {
	cases := []struct {
		name    string
		query   string
		want    bool
		wantErr bool
	}{
		{name: "default false", query: "", want: false},
		{name: "empty value defaults false", query: "include_permissions=", want: false},
		{name: "explicit false", query: "include_permissions=false", want: false},
		{name: "explicit zero", query: "include_permissions=0", want: false},
		{name: "uppercase false", query: "include_permissions=FALSE", want: false},
		{name: "explicit true", query: "include_permissions=true", want: true},
		{name: "explicit one", query: "include_permissions=1", want: true},
		{name: "uppercase true", query: "include_permissions=TRUE", want: true},
		{name: "reject yes", query: "include_permissions=yes", wantErr: true},
		{name: "reject on", query: "include_permissions=on", wantErr: true},
		{name: "reject ok", query: "include_permissions=ok", wantErr: true},
		{name: "reject no", query: "include_permissions=no", wantErr: true},
		{name: "reject off", query: "include_permissions=off", wantErr: true},
		{name: "reject duplicate parameter", query: "include_permissions=true&include_permissions=false", wantErr: true},
		{name: "reject malformed query encoding", query: "include_permissions=%ZZ", wantErr: true},
		{name: "invalid string", query: "include_permissions=bad", wantErr: true},
		{name: "invalid number", query: "include_permissions=2", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.URL.RawQuery = tc.query
			var got innerBatchMemberRolesQuery
			err := bindInnerBatchMemberRolesQuery(req, &got)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.IncludePermissions != tc.want {
				t.Fatalf("got %v, want %v", got.IncludePermissions, tc.want)
			}
		})
	}
}

func TestRegisterRBACInnerRoutesWithLoggingIncludesAccountRoles(t *testing.T) {
	srv := khttp.NewServer()
	RegisterRBACInnerRoutesWithLogging(srv.Route("/"), nil, nil, "sk")

	req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles?language=zh", strings.NewReader(`{}`))
	req.Header.Set(HeaderInnerAPIKey, "sk")

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected POST route to be registered and reach handler with 400 on missing account_id, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "missing account_id") {
		t.Fatalf("expected missing account_id error payload, got %s", rr.Body.String())
	}
}

type fakeAccountRolesLister struct {
	accountID string
	tenantIDs []string
	result    map[string][]*biz.RBACRole
	err       error
}

func (f *fakeAccountRolesLister) ListBoundRoleSummariesByAccountTenants(_ context.Context, accountID string, tenantIDs []string) (map[string][]*biz.RBACRole, error) {
	f.accountID = accountID
	f.tenantIDs = append([]string(nil), tenantIDs...)
	if f.err != nil {
		return nil, f.err
	}
	return f.result, nil
}

func TestInnerAccountRolesHandler(t *testing.T) {
	validAccount := uuid.NewString()
	validTenant1 := uuid.NewString()
	validTenant2 := uuid.NewString()
	validTenantEmpty := uuid.NewString()

	t.Run("method not allowed sets Allow header", func(t *testing.T) {
		handler := newInnerAccountRolesHandler(&fakeAccountRolesLister{}, "sk")
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, "/inner/api/rbac/accounts/rbac-roles", nil)
			req.Header.Set(HeaderInnerAPIKey, "sk")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s: expected 405, got %d: %s", method, rr.Code, rr.Body.String())
			}
			if allow := rr.Header().Get("Allow"); allow != http.MethodPost {
				t.Fatalf("%s: expected Allow: POST, got %q", method, allow)
			}
		}
	})

	t.Run("unconfigured secret returns 500", func(t *testing.T) {
		handler := newInnerAccountRolesHandler(&fakeAccountRolesLister{}, "   ")
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles", strings.NewReader(`{}`))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("missing or wrong secret returns 401", func(t *testing.T) {
		handler := newInnerAccountRolesHandler(&fakeAccountRolesLister{}, "sk")
		for _, key := range []string{"", "wrong"} {
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles", strings.NewReader(`{}`))
			if key != "" {
				req.Header.Set(HeaderInnerAPIKey, key)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("key=%q: expected 401, got %d: %s", key, rr.Code, rr.Body.String())
			}
		}
	})

	badCases := []struct {
		name string
		body string
	}{
		{name: "invalid json", body: `{`},
		{name: "empty object", body: `{}`},
		{name: "missing account_id", body: `{"tenant_ids":["` + validTenant1 + `"]}`},
		{name: "null account_id", body: `{"account_id":null,"tenant_ids":["` + validTenant1 + `"]}`},
		{name: "blank account_id", body: `{"account_id":"   ","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "nil uuid account_id", body: `{"account_id":"` + uuid.Nil.String() + `","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "braced 38-char account_id", body: `{"account_id":"{` + validAccount + `}","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "urn prefixed account_id", body: `{"account_id":"urn:uuid:` + validAccount + `","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "hyphenless 32-char account_id", body: `{"account_id":"` + strings.ReplaceAll(validAccount, "-", "") + `","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "invalid account_id uuid", body: `{"account_id":"not-a-uuid","tenant_ids":["` + validTenant1 + `"]}`},
		{name: "missing tenant_ids", body: `{"account_id":"` + validAccount + `"}`},
		{name: "null tenant_ids", body: `{"account_id":"` + validAccount + `","tenant_ids":null}`},
		{name: "empty tenant_ids", body: `{"account_id":"` + validAccount + `","tenant_ids":[]}`},
		{name: "tenant_ids contains empty string without silent drop", body: `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `",""]}`},
		{name: "tenant_ids contains whitespace element without silent drop", body: `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `","   "]}`},
		{name: "tenant_ids contains null element", body: `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `",null]}`},
		{name: "tenant_ids contains nil uuid", body: `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `","` + uuid.Nil.String() + `"]}`},
		{name: "tenant_ids contains braced 38-char uuid", body: `{"account_id":"` + validAccount + `","tenant_ids":["{` + validTenant1 + `}"]}`},
		{name: "tenant_ids contains invalid uuid", body: `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `","bad-uuid"]}`},
		{
			name: "tenant_ids exceeds 1000 raw items even with duplicates",
			body: func() string {
				items := make([]string, maxInnerAccountRolesTenantIDs+1)
				for i := range items {
					items[i] = validTenant1
				}
				raw, _ := json.Marshal(map[string]any{"account_id": validAccount, "tenant_ids": items})
				return string(raw)
			}(),
		},
	}

	validationHandler := newInnerAccountRolesHandler(&fakeAccountRolesLister{}, "sk")
	for _, tc := range badCases {
		t.Run("400 "+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles", strings.NewReader(tc.body))
			req.Header.Set(HeaderInnerAPIKey, "sk")
			rr := httptest.NewRecorder()
			validationHandler.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rr.Code, rr.Body.String())
			}
			var errResp innerErrorResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Error == "" {
				t.Fatalf("expected structured innerErrorResponse, got %s (err=%v)", rr.Body.String(), err)
			}
		})
	}

	t.Run("200 normalizes UUIDs, omits X-Inner-Tenant-Id, localizes en/zh/ja and Accept-Language", func(t *testing.T) {
		ownerRoleID := uuid.NewString()
		editorRoleID := uuid.NewString()
		customRoleID := uuid.NewString()
		lister := &fakeAccountRolesLister{
			result: map[string][]*biz.RBACRole{
				validTenant1: {
					{
						ID:             ownerRoleID,
						TenantID:       validTenant1,
						RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
						RoleTag:        biz.RBACRoleTagWorkspaceOwner,
						Type:           biz.RBACRoleTypeWorkspace,
						Category:       biz.RBACRoleCategoryGlobalSystemDefault,
						Name:           "所有者",
						IsBuiltin:      true,
					},
					{
						ID:          customRoleID,
						TenantID:    validTenant1,
						Type:        biz.RBACRoleTypeWorkspace,
						Category:    biz.RBACRoleCategoryGlobalCustom,
						Name:        "Analyst",
						Description: "Custom analyst",
						IsBuiltin:   false,
					},
				},
				validTenant2: {
					{
						ID:             editorRoleID,
						TenantID:       validTenant2,
						RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor).String(),
						RoleTag:        biz.RBACRoleTagWorkspaceEditor,
						Type:           biz.RBACRoleTypeWorkspace,
						Category:       biz.RBACRoleCategoryGlobalSystemDefault,
						Name:           "编辑者",
						IsBuiltin:      true,
					},
				},
				validTenantEmpty: {},
			},
		}
		handler := newInnerAccountRolesHandler(lister, "sk")

		localeCases := []struct {
			name           string
			query          string
			acceptLanguage string
			wantOwnerName  string
			wantEditorName string
		}{
			{name: "default en", query: "", acceptLanguage: "", wantOwnerName: "Owner", wantEditorName: "Editor"},
			{name: "query en", query: "?language=en", acceptLanguage: "zh-CN", wantOwnerName: "Owner", wantEditorName: "Editor"},
			{name: "query zh", query: "?language=zh", acceptLanguage: "en-US", wantOwnerName: "所有者", wantEditorName: "编辑者"},
			{name: "query ja", query: "?language=ja", acceptLanguage: "en-US", wantOwnerName: "オーナー", wantEditorName: "編集者"},
			{name: "fallback Accept-Language ja-JP", query: "", acceptLanguage: "ja-JP,ja;q=0.9", wantOwnerName: "オーナー", wantEditorName: "編集者"},
			{name: "fallback Accept-Language zh-CN", query: "", acceptLanguage: "zh-CN,zh;q=0.9", wantOwnerName: "所有者", wantEditorName: "编辑者"},
		}

		for _, tc := range localeCases {
			t.Run(tc.name, func(t *testing.T) {
				body, _ := json.Marshal(map[string]any{
					"account_id": strings.ToUpper(validAccount),
					"tenant_ids": []string{strings.ToUpper(validTenant1), validTenant1, validTenant2, validTenantEmpty},
				})
				req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles"+tc.query, strings.NewReader(string(body)))
				req.Header.Set(HeaderInnerAPIKey, "sk")
				req.Header.Set(HeaderInnerAccountID, uuid.NewString())
				if tc.acceptLanguage != "" {
					req.Header.Set("Accept-Language", tc.acceptLanguage)
				}
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				if rr.Code != http.StatusOK {
					t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
				}
				if lister.accountID != validAccount {
					t.Fatalf("lister accountID = %q, want canonical %q", lister.accountID, validAccount)
				}
				if len(lister.tenantIDs) != 3 || lister.tenantIDs[0] != validTenant1 || lister.tenantIDs[1] != validTenant2 || lister.tenantIDs[2] != validTenantEmpty {
					t.Fatalf("lister tenantIDs = %v, want canonical deduped [%s %s %s]", lister.tenantIDs, validTenant1, validTenant2, validTenantEmpty)
				}
				raw := rr.Body.String()
				if strings.Contains(raw, `"permission_keys"`) {
					t.Fatalf("response must omit permission_keys: %s", raw)
				}
				if !strings.Contains(raw, `"`+validTenantEmpty+`":[]`) {
					t.Fatalf("expected empty array [] for unbound tenant, got %s", raw)
				}
				var resp innerAccountRolesResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if resp.AccountID != validAccount {
					t.Fatalf("resp.AccountID = %q, want %q", resp.AccountID, validAccount)
				}
				if len(resp.RolesByTenant[validTenant1]) != 2 || resp.RolesByTenant[validTenant1][0].Name != tc.wantOwnerName || resp.RolesByTenant[validTenant1][1].Name != "Analyst" {
					t.Fatalf("unexpected tenant1 roles: %+v", resp.RolesByTenant[validTenant1])
				}
				if len(resp.RolesByTenant[validTenant2]) != 1 || resp.RolesByTenant[validTenant2][0].Name != tc.wantEditorName {
					t.Fatalf("unexpected tenant2 roles: %+v", resp.RolesByTenant[validTenant2])
				}
			})
		}
	})

	t.Run("200 valid request with exactly 1000 tenant_ids", func(t *testing.T) {
		items := make([]string, maxInnerAccountRolesTenantIDs)
		for i := range items {
			items[i] = uuid.NewString()
		}
		lister := &fakeAccountRolesLister{result: map[string][]*biz.RBACRole{}}
		handler := newInnerAccountRolesHandler(lister, "sk")
		body, _ := json.Marshal(map[string]any{
			"account_id": validAccount,
			"tenant_ids": items,
		})
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles", strings.NewReader(string(body)))
		req.Header.Set(HeaderInnerAPIKey, "sk")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for 1000 tenant_ids, got %d: %s", rr.Code, rr.Body.String())
		}
		if len(lister.tenantIDs) != maxInnerAccountRolesTenantIDs {
			t.Fatalf("expected %d tenant_ids passed to usecase, got %d", maxInnerAccountRolesTenantIDs, len(lister.tenantIDs))
		}
	})

	t.Run("500 internal error is sanitized", func(t *testing.T) {
		lister := &fakeAccountRolesLister{err: errors.New("pq: relation rbac_bindings password=secret")}
		handler := newInnerAccountRolesHandler(lister, "sk")
		body := `{"account_id":"` + validAccount + `","tenant_ids":["` + validTenant1 + `"]}`
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/accounts/rbac-roles", strings.NewReader(body))
		req.Header.Set(HeaderInnerAPIKey, "sk")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d: %s", rr.Code, rr.Body.String())
		}
		var errResp innerErrorResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Error != "internal server error" {
			t.Fatalf("expected sanitized 500 error, got %s (err=%v)", rr.Body.String(), err)
		}
		if strings.Contains(rr.Body.String(), "secret") || strings.Contains(rr.Body.String(), "pq:") {
			t.Fatalf("500 response leaked internal error details: %s", rr.Body.String())
		}
	})
}

func TestInnerAccountRolesResponseJSONContract(t *testing.T) {
	accountID := uuid.NewString()
	tenantWithRoles := uuid.NewString()
	tenantEmpty := uuid.NewString()
	role := &biz.RBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantWithRoles,
		RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceEditor).String(),
		RoleTag:        biz.RBACRoleTagWorkspaceEditor,
		Type:           biz.RBACRoleTypeWorkspace,
		Category:       biz.RBACRoleCategoryGlobalSystemDefault,
		Name:           "编辑者",
		Description:    "desc",
		IsBuiltin:      true,
		PermissionKeys: []string{biz.RBACPermissionAppCreate},
	}

	resp := innerAccountRolesResponse{
		AccountID: accountID,
		RolesByTenant: map[string][]*innerRBACRoleSummary{
			tenantWithRoles: convertRoleSummaries([]*biz.RBACRole{role}, biz.LocaleEN),
			tenantEmpty:     convertRoleSummaries(nil, biz.LocaleEN),
		},
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	payload := string(raw)
	if strings.Contains(payload, `"permission_keys"`) {
		t.Fatalf("summary response must omit permission_keys: %s", payload)
	}
	for _, key := range []string{`"account_id"`, `"roles_by_tenant"`, `"id"`, `"tenant_id"`, `"type"`, `"category"`, `"role_template_id"`, `"role_tag"`, `"name"`, `"description"`, `"is_builtin"`} {
		if !strings.Contains(payload, key) {
			t.Fatalf("summary response missing %s: %s", key, payload)
		}
	}
	if !strings.Contains(payload, `"`+tenantEmpty+`":[]`) {
		t.Fatalf("expected empty slice [] for unbound tenant, got %s", payload)
	}

	// Ensure shared innerRBACRole has no omitempty on permission_keys and
	// preserves `"permission_keys":[]` for an empty slice.
	fullEmptyRole := &innerRBACRole{
		ID:             uuid.NewString(),
		TenantID:       tenantWithRoles,
		Type:           string(biz.RBACRoleTypeWorkspace),
		Category:       string(biz.RBACRoleCategoryGlobalCustom),
		Name:           "custom-empty",
		PermissionKeys: []string{},
	}
	fullRaw, err := json.Marshal(fullEmptyRole)
	if err != nil {
		t.Fatalf("marshal full role: %v", err)
	}
	if !strings.Contains(string(fullRaw), `"permission_keys":[]`) {
		t.Fatalf("expected innerRBACRole with zero permissions to preserve \"permission_keys\":[], got %s", string(fullRaw))
	}
}

type fakeBatchMemberRolesLister struct {
	tenantID     string
	accountIDs   []string
	result       map[string][]*biz.RBACRole
	err          error
	fullCalls    int
	summaryCalls int
}

func (f *fakeBatchMemberRolesLister) ListBoundRolesByAccounts(_ context.Context, tenantID string, accountIDs []string) (map[string][]*biz.RBACRole, error) {
	f.fullCalls++
	f.tenantID = tenantID
	f.accountIDs = append([]string(nil), accountIDs...)
	if f.err != nil {
		return nil, f.err
	}
	return f.result, nil
}

func (f *fakeBatchMemberRolesLister) ListBoundRoleSummariesByAccounts(_ context.Context, tenantID string, accountIDs []string) (map[string][]*biz.RBACRole, error) {
	f.summaryCalls++
	f.tenantID = tenantID
	f.accountIDs = append([]string(nil), accountIDs...)
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[string][]*biz.RBACRole, len(f.result))
	for k, roles := range f.result {
		summaries := make([]*biz.RBACRole, 0, len(roles))
		for _, role := range roles {
			cloned := *role
			cloned.PermissionKeys = nil
			summaries = append(summaries, &cloned)
		}
		out[k] = summaries
	}
	return out, nil
}

func TestInnerBatchMemberRolesHandlerIncludePermissions(t *testing.T) {
	tenantID := uuid.NewString()
	memberWithRole := uuid.NewString()
	memberEmpty := uuid.NewString()
	roleID := uuid.NewString()
	zeroPermRoleID := uuid.NewString()

	lister := &fakeBatchMemberRolesLister{
		result: map[string][]*biz.RBACRole{
			memberWithRole: {
				{
					ID:             roleID,
					TenantID:       tenantID,
					RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager).String(),
					RoleTag:        biz.RBACRoleTagWorkspaceManager,
					Type:           biz.RBACRoleTypeWorkspace,
					Category:       biz.RBACRoleCategoryGlobalSystemDefault,
					Name:           "管理员",
					Description:    "workspace manager",
					IsBuiltin:      true,
					PermissionKeys: []string{biz.RBACPermissionWorkspaceMemberManage},
				},
				{
					ID:             zeroPermRoleID,
					TenantID:       tenantID,
					Type:           biz.RBACRoleTypeWorkspace,
					Category:       biz.RBACRoleCategoryGlobalCustom,
					Name:           "Custom Empty",
					Description:    "no permissions",
					IsBuiltin:      false,
					PermissionKeys: []string{},
				},
			},
			memberEmpty: {},
		},
	}
	handler := newInnerBatchMemberRolesHandler(lister, "sk")
	reqBody := `{"member_ids":["` + memberWithRole + `","` + memberEmpty + `"]}`

	t.Run("default omits permission_keys and calls summary query", func(t *testing.T) {
		lister.fullCalls, lister.summaryCalls = 0, 0
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/members/rbac-roles/batch?language=en", strings.NewReader(reqBody))
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, tenantID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if lister.summaryCalls != 1 || lister.fullCalls != 0 {
			t.Fatalf("expected summaryCalls=1 fullCalls=0, got summaryCalls=%d fullCalls=%d", lister.summaryCalls, lister.fullCalls)
		}
		if strings.Contains(rr.Body.String(), `"permission_keys"`) {
			t.Fatalf("default batch response must omit permission_keys: %s", rr.Body.String())
		}
		var parsed map[string][]map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("decode: %v", err)
		}
		roles := parsed[memberWithRole]
		if len(roles) != 2 {
			t.Fatalf("expected 2 roles, got %d: %+v", len(roles), roles)
		}
		if roles[0]["id"] != roleID || roles[0]["type"] != "workspace" || roles[0]["name"] != "Admin" || roles[0]["role_tag"] != "admin" {
			t.Fatalf("unexpected first summary role: %+v", roles[0])
		}
		if _, exists := roles[0]["permission_keys"]; exists {
			t.Fatalf("permission_keys must be absent on summary role: %+v", roles[0])
		}
		if emptyRoles, ok := parsed[memberEmpty]; !ok || len(emptyRoles) != 0 {
			t.Fatalf("expected empty role list for unbound member, got %+v", parsed[memberEmpty])
		}
	})

	t.Run("include_permissions=false omits permission_keys and calls summary query", func(t *testing.T) {
		lister.fullCalls, lister.summaryCalls = 0, 0
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/members/rbac-roles/batch?include_permissions=false", strings.NewReader(reqBody))
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, tenantID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if lister.summaryCalls != 1 || lister.fullCalls != 0 {
			t.Fatalf("expected summaryCalls=1 fullCalls=0, got summaryCalls=%d fullCalls=%d", lister.summaryCalls, lister.fullCalls)
		}
		if strings.Contains(rr.Body.String(), `"permission_keys"`) {
			t.Fatalf("include_permissions=false must omit permission_keys: %s", rr.Body.String())
		}
	})

	t.Run("include_permissions=true returns full roles with permission_keys including empty array", func(t *testing.T) {
		lister.fullCalls, lister.summaryCalls = 0, 0
		req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/members/rbac-roles/batch?include_permissions=true", strings.NewReader(reqBody))
		req.Header.Set(HeaderInnerAPIKey, "sk")
		req.Header.Set(HeaderInnerTenantID, tenantID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if lister.fullCalls != 1 || lister.summaryCalls != 0 {
			t.Fatalf("expected fullCalls=1 summaryCalls=0, got fullCalls=%d summaryCalls=%d", lister.fullCalls, lister.summaryCalls)
		}
		var parsed innerBatchMemberRolesResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("decode: %v", err)
		}
		roles := parsed[memberWithRole]
		if len(roles) != 2 {
			t.Fatalf("expected 2 roles, got %d", len(roles))
		}
		if len(roles[0].PermissionKeys) == 0 {
			t.Fatalf("expected non-empty permission_keys for builtin admin role, got %+v", roles[0])
		}
		if !strings.Contains(rr.Body.String(), `"permission_keys":[]`) {
			t.Fatalf("expected zero-permission role to return \"permission_keys\":[], got %s", rr.Body.String())
		}
	})

	t.Run("mixed-case member UUIDs return consistent roles in summary and full modes", func(t *testing.T) {
		upperMember := strings.ToUpper(memberWithRole)
		mixedBody := `{"member_ids":["` + upperMember + `","` + memberWithRole + `"]}`

		for _, tc := range []struct {
			name        string
			query       string
			expectPerms bool
		}{
			{name: "summary mode", query: "", expectPerms: false},
			{name: "full mode", query: "?include_permissions=true", expectPerms: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lister.fullCalls, lister.summaryCalls = 0, 0
				req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/members/rbac-roles/batch"+tc.query, strings.NewReader(mixedBody))
				req.Header.Set(HeaderInnerAPIKey, "sk")
				req.Header.Set(HeaderInnerTenantID, tenantID)
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
				}
				if len(lister.accountIDs) != 1 || lister.accountIDs[0] != memberWithRole {
					t.Fatalf("expected 1 canonical deduped member ID passed downstream, got %v", lister.accountIDs)
				}
				var parsed map[string][]map[string]any
				if err := json.Unmarshal(rr.Body.Bytes(), &parsed); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if len(parsed[upperMember]) != 2 || len(parsed[memberWithRole]) != 2 {
					t.Fatalf("expected consistent 2 roles for both uppercase and lowercase keys, got %+v", parsed)
				}
				_, hasPerms := parsed[upperMember][0]["permission_keys"]
				if hasPerms != tc.expectPerms {
					t.Fatalf("hasPerms = %v, want %v", hasPerms, tc.expectPerms)
				}
			})
		}
	})

	t.Run("invalid include_permissions variants return sanitized 400", func(t *testing.T) {
		badQueries := []string{
			"include_permissions=bad",
			"include_permissions=yes",
			"include_permissions=on",
			"include_permissions=ok",
			"include_permissions=true&include_permissions=false",
			"include_permissions=%ZZ",
		}
		for _, rawQuery := range badQueries {
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/members/rbac-roles/batch", strings.NewReader(reqBody))
			req.URL.RawQuery = rawQuery
			req.Header.Set(HeaderInnerAPIKey, "sk")
			req.Header.Set(HeaderInnerTenantID, tenantID)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusBadRequest {
				t.Fatalf("query=%q: expected 400, got %d: %s", rawQuery, rr.Code, rr.Body.String())
			}
			var errResp innerErrorResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Error == "" {
				t.Fatalf("query=%q: unexpected error payload: %s (err=%v)", rawQuery, rr.Body.String(), err)
			}
			if strings.Contains(errResp.Error, "CODEC") {
				t.Fatalf("query=%q: error leaked Kratos CODEC detail: %s", rawQuery, errResp.Error)
			}
		}
	})
}
