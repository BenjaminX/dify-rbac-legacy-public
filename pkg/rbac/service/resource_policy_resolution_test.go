package service

import (
	"encoding/json"
	"testing"

	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestPermissionSnapshotSerializesEmptyOverride(t *testing.T) {
	reply := toInnerMyPermissionsResponse(&biz.PermissionSnapshot{App: biz.ResourcePermissionScope{
		DefaultPermissionKeys: []string{biz.RBACPermissionAppACLEdit},
		Overrides:             []*biz.ResourcePermissionKeys{{ResourceID: "restricted", PermissionKeys: []string{}}},
	}})
	payload, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		App struct {
			Overrides []struct {
				ResourceID     string          `json:"resource_id"`
				PermissionKeys json.RawMessage `json:"permission_keys"`
			} `json:"overrides"`
		} `json:"app"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.App.Overrides) != 1 || decoded.App.Overrides[0].ResourceID != "restricted" || string(decoded.App.Overrides[0].PermissionKeys) != "[]" {
		t.Fatalf("empty denial must remain []: %s", payload)
	}
}
