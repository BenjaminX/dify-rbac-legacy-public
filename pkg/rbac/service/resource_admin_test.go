package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestResourceAdminACLResponseIsLocked(t *testing.T) {
	manager := &fakeResourceUserAccessPolicyManager{items: []*biz.ResourceUserAccessPolicies{{Account: &biz.RBACAccount{ID: "admin"}, IsLocked: true, AccessPolicies: []*biz.AccessPolicy{{ID: "default", IsDefault: true}}}}}
	handler := newInnerResourceUserAccessPoliciesHandler(manager, "sk", biz.RBACResourceTypeApp)
	req := httptest.NewRequest(http.MethodGet, "/?app_id=app-1", nil)
	req.Header.Set(HeaderInnerAPIKey, "sk")
	req.Header.Set(HeaderInnerTenantID, "tenant-1")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("%d: %s", recorder.Code, recorder.Body.String())
	}
	var response innerResourceUserAccessPoliciesResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data) != 1 || !response.Data[0].IsLocked {
		t.Fatalf("missing locked admin: %s", recorder.Body.String())
	}
}
