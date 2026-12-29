package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/pkg/rbac/service"
)

func TestKnowledgeFSPermissionKeysBatch(t *testing.T) {
	f := NewTestFixture(t)
	ctx := f.AuthContext(t.Context())
	uc, policies := f.Service.Uc(), f.Service.AccessPolicy()
	member := uuid.NewString()
	spaceID, otherSpaceID := uuid.NewString(), uuid.NewString()

	role, err := uc.CreateRole(ctx, &biz.RBACRole{
		TenantID: f.TenantID, Type: biz.RBACRoleTypeWorkspace, Name: "Knowledge reader",
		PermissionKeys: []string{biz.RBACPermissionDatasetACLReadonly, biz.RBACPermissionDatasetCreate, biz.RBACPermissionDatasetACLPipelineTest},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uc.ReplaceBindingsByAccount(ctx, f.TenantID, member, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	newPolicy := func(name, key string) string {
		t.Helper()
		policy, err := policies.CreateAccessPolicy(ctx, &biz.AccessPolicy{
			TenantID: f.TenantID, ResourceType: biz.RBACResourceTypeDataset, Name: name, PermissionKeys: []string{key},
		})
		if err != nil {
			t.Fatal(err)
		}
		return policy.ID
	}
	recall := newPolicy("Workspace recall", biz.RBACPermissionDatasetACLRetrievalRecall)
	if _, err := policies.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, f.TenantID, biz.RBACResourceTypeDataset, recall, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	// File deletion is granted separately from edit.
	fileDeleter := uuid.NewString()
	deleteFile := newPolicy("Member can delete files", biz.RBACPermissionDatasetACLDeleteFile)
	if _, err := policies.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, f.TenantID, biz.RBACResourceTypeDataset, deleteFile, []string{fileDeleter}); err != nil {
		t.Fatal(err)
	}
	edit := newPolicy("Member can edit", biz.RBACPermissionDatasetACLEdit)
	if _, err := policies.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, f.TenantID, biz.RBACResourceTypeDataset, edit, []string{member}); err != nil {
		t.Fatal(err)
	}

	// Give the same member a different, explicit ACL on a Classic dataset with the same ID.
	classicDelete := newPolicy("Classic dataset delete", biz.RBACPermissionDatasetACLDelete)
	if err := uc.ReplaceResourceWhitelistMembers(ctx, f.TenantID, biz.RBACResourceTypeDataset, spaceID, []string{member}); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.ReplaceResourceUserAccessPolicyIDs(ctx, f.TenantID, biz.RBACResourceTypeDataset, spaceID, member, []string{classicDelete}); err != nil {
		t.Fatal(err)
	}
	classic, err := uc.ListDatasetPermissionKeysByIDs(ctx, f.TenantID, member, []string{spaceID})
	if err != nil || !slices.Equal(classic[spaceID], []string{biz.RBACPermissionDatasetACLDelete}) {
		t.Fatalf("classic dataset ACL: got %v, err %v", classic, err)
	}

	router := http.NewServeMux()
	service.RegisterRBACInnerRoutes(router, uc, policies, "sk")
	body, err := json.Marshal(map[string][]string{"control_space_ids": {spaceID, "", otherSpaceID, spaceID}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tenant, account string
		want                  []string
	}{
		{"owner", f.TenantID, f.UserID, []string{"dataset_access_config", "dataset_create_and_management", "dataset_delete", "dataset_delete_file", "dataset_edit", "dataset_readonly", "dataset_retrieval_recall"}},
		{"role and workspace policies", f.TenantID, member, []string{"dataset_create_and_management", "dataset_edit", "dataset_readonly", "dataset_retrieval_recall"}},
		{"uppercase account id", f.TenantID, strings.ToUpper(member), []string{"dataset_create_and_management", "dataset_edit", "dataset_readonly", "dataset_retrieval_recall"}},
		{"file deletion without edit", f.TenantID, fileDeleter, []string{"dataset_delete_file"}},
		{"unbound account", f.TenantID, uuid.NewString(), []string{}},
		{"same account in other tenant", uuid.NewString(), member, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/knowledge-fs/permission-keys/batch", bytes.NewReader(body))
			req.Header.Set(service.HeaderInnerAPIKey, "sk")
			req.Header.Set(service.HeaderInnerTenantID, tc.tenant)
			req.Header.Set(service.HeaderInnerAccountID, tc.account)
			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
			}
			var reply struct {
				Permissions map[string][]string `json:"permissions"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			if len(reply.Permissions) != 2 {
				t.Fatalf("expected two control spaces, got %v", reply.Permissions)
			}
			for _, id := range []string{spaceID, otherSpaceID} {
				got := reply.Permissions[id]
				slices.Sort(got)
				if got == nil || !slices.Equal(got, tc.want) {
					t.Errorf("space %s: got %v, want %v", id, got, tc.want)
				}
			}
		})
	}
}

func TestSharedKnowledgeFSSpaceAccessConfig(t *testing.T) {
	f := NewTestFixture(t)
	uc := f.Service.Uc()
	ctx := f.AuthContext(t.Context())

	bind := func(roleID string) string {
		t.Helper()
		account := uuid.NewString()
		if _, err := uc.ReplaceBindingsByAccount(ctx, f.TenantID, account, []string{roleID}); err != nil {
			t.Fatal(err)
		}
		return account
	}
	bindCustomRole := func(name, key string) string {
		t.Helper()
		role, err := uc.CreateRole(ctx, &biz.RBACRole{
			TenantID: f.TenantID, Type: biz.RBACRoleTypeWorkspace, Name: name, PermissionKeys: []string{key},
		})
		if err != nil {
			t.Fatal(err)
		}
		return bind(role.ID)
	}
	reader := bindCustomRole("Knowledge read only", biz.RBACPermissionDatasetACLReadonly)
	shareManager := bindCustomRole("Knowledge sharing", biz.RBACPermissionDatasetACLAccessConfig)
	roles, err := uc.ListBoundRolesByAccounts(ctx, f.TenantID, []string{f.UserID})
	if err != nil {
		t.Fatal(err)
	}
	ownerRoles := roles[f.UserID]
	if len(ownerRoles) != 1 || !biz.IsCanonicalWorkspaceOwnerRole(ownerRoles[0]) {
		t.Fatalf("expected the fixture owner to have the built-in owner role: %+v", ownerRoles)
	}
	copied, err := uc.CopyRole(ctx, f.TenantID, ownerRoles[0].ID, false)
	if err != nil {
		t.Fatal(err)
	}
	// Copying materialises the owner's workspace rules as permission keys, so
	// the copy holds the sharing key explicitly, like any custom role.
	if !slices.Contains(copied.PermissionKeys, biz.RBACPermissionDatasetACLAccessConfig) {
		t.Fatalf("expected the copied owner to hold the sharing key explicitly: %v", copied.PermissionKeys)
	}
	copiedOwner := bind(copied.ID)
	// Without that key the copy must be denied: the implicit grant belongs to
	// the built-in owner role, not to its template lineage.
	stripped, err := uc.CopyRole(ctx, f.TenantID, ownerRoles[0].ID, false)
	if err != nil {
		t.Fatal(err)
	}
	stripped.PermissionKeys = slices.DeleteFunc(slices.Clone(stripped.PermissionKeys), func(key string) bool {
		return key == biz.RBACPermissionDatasetACLAccessConfig
	})
	if stripped, err = uc.UpdateRole(ctx, stripped); err != nil {
		t.Fatal(err)
	}
	strippedOwner := bind(stripped.ID)

	// Sharing granted by a workspace policy, to a role or directly to a member,
	// counts before the space exists just as it does afterwards.
	policies := f.Service.AccessPolicy()
	sharing, err := policies.CreateAccessPolicy(ctx, &biz.AccessPolicy{
		TenantID: f.TenantID, ResourceType: biz.RBACResourceTypeDataset, Name: "Workspace sharing",
		PermissionKeys: []string{biz.RBACPermissionDatasetACLAccessConfig},
	})
	if err != nil {
		t.Fatal(err)
	}
	policyRole, err := uc.CreateRole(ctx, &biz.RBACRole{
		TenantID: f.TenantID, Type: biz.RBACRoleTypeWorkspace, Name: "Shares by policy",
		PermissionKeys: []string{biz.RBACPermissionDatasetACLReadonly},
	})
	if err != nil {
		t.Fatal(err)
	}
	rolePolicyMember := bind(policyRole.ID)
	if _, err := policies.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, f.TenantID, biz.RBACResourceTypeDataset, sharing.ID, []string{policyRole.ID}); err != nil {
		t.Fatal(err)
	}
	memberPolicyMember := uuid.NewString()
	if _, err := policies.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, f.TenantID, biz.RBACResourceTypeDataset, sharing.ID, []string{memberPolicyMember}); err != nil {
		t.Fatal(err)
	}
	// A copy turns the role's workspace rule into a key; its member must get the same answer.
	policyRoleCopy, err := uc.CopyRole(ctx, f.TenantID, policyRole.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	copiedPolicyMember := bind(policyRoleCopy.ID)

	const scene = "dataset_access_config"
	datasetID := uuid.NewString()
	handler := service.NewInnerCheckAccessHandler(uc, "sk")
	for _, tc := range []struct {
		name, tenant, account, scene, resourceType, resourceID string
		allowed                                                bool
	}{
		{"owner can initially share", f.TenantID, f.UserID, scene, "dataset", "", true},
		{"reader cannot initially share", f.TenantID, reader, scene, "dataset", "", false},
		{"copied owner shares through its explicit key", f.TenantID, copiedOwner, scene, "dataset", "", true},
		{"copied owner without the key cannot initially share", f.TenantID, strippedOwner, scene, "dataset", "", false},
		{"workspace role policy can initially share", f.TenantID, rolePolicyMember, scene, "dataset", "", true},
		{"copy of that role can initially share", f.TenantID, copiedPolicyMember, scene, "dataset", "", true},
		{"workspace member policy can initially share", f.TenantID, memberPolicyMember, scene, "dataset", "", true},
		{"uppercase account id can initially share", f.TenantID, strings.ToUpper(shareManager), scene, "dataset", "", true},
		{"workspace policy does not share other resource types", f.TenantID, rolePolicyMember, scene, "", "", false},
		{"owner binding is tenant scoped", uuid.NewString(), f.UserID, scene, "dataset", "", false},
		{"explicit role grant still works", f.TenantID, shareManager, scene, "dataset", "", true},
		{"owner still requires an explicit dataset type", f.TenantID, f.UserID, scene, "", "", false},
		{"other workspace scenes keep their role requirements", f.TenantID, f.UserID, "dataset_edit", "dataset", "", false},
		{"owner can configure an existing classic dataset", f.TenantID, f.UserID, scene, "dataset", datasetID, true},
		{"classic dataset whitelist still applies to direct grants", f.TenantID, shareManager, scene, "dataset", datasetID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(service.InnerCheckAccessRequest{
				TenantID: tc.tenant, AccountID: tc.account, Scene: tc.scene, ResourceType: tc.resourceType, ResourceID: tc.resourceID,
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/inner/api/rbac/check-access", bytes.NewReader(body))
			req.Header.Set(service.HeaderInnerAPIKey, "sk")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
			}
			var response service.InnerCheckAccessResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Allowed != tc.allowed {
				t.Errorf("allowed=%t, want %t (%s)", response.Allowed, tc.allowed, response.Reason)
			}
		})
	}
}
