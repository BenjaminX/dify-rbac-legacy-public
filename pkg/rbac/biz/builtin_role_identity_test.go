package biz

import "testing"

// Every tenant persists these ids, so re-identifying a role orphans every
// existing tenant's roles. Nothing else in the suite pins them: other tests
// call BuiltinRBACRoleTemplateID and so agree with the code by construction.
// These literals are the contract, not an output — changing one is a data
// migration, never a refactor.
var wantBuiltinRoleTemplateIDs = map[RBACRoleCode]string{
	RBACRoleCodeWorkspaceOwner:           "9943ac4d-e623-52bd-8d8c-07e3afebbff9",
	RBACRoleCodeWorkspaceManager:         "7869f6a4-b670-5b1d-9ce8-70e55aa79a5f",
	RBACRoleCodeWorkspaceEditor:          "6c553972-13ec-58ae-85e0-3b8670a742ca",
	RBACRoleCodeWorkspaceMember:          "ff674c5f-4ab5-5d33-9bb1-65764fa2d6d1",
	RBACRoleCodeWorkspaceDatasetOperator: "8c3c30f7-7605-563e-a16c-1c5893d73691",
	RBACRoleCodeWorkspaceNoAccess:        "b7d2f6f2-cca4-5d05-b829-3ab0cc8f0258",
}

func TestBuiltinRoleTemplateIDsArePinned(t *testing.T) {
	for _, role := range builtinRBACRoles {
		want, ok := wantBuiltinRoleTemplateIDs[role.Code]
		if !ok {
			t.Errorf("built-in role %q has no pinned template id; add one and treat it as permanent", role.Code)
			continue
		}
		if got := role.TemplateID.String(); got != want {
			t.Errorf("built-in role %q template id = %s, want %s — this re-identifies the role in every existing tenant", role.Code, got, want)
		}
	}
	if len(wantBuiltinRoleTemplateIDs) != len(builtinRBACRoles) {
		t.Errorf("pinned %d template ids but %d built-in roles are declared", len(wantBuiltinRoleTemplateIDs), len(builtinRBACRoles))
	}
}

// The template id is the identity; the code is a label that is allowed to
// read like a harmless internal string. Distinct roles must never collide.
func TestBuiltinRoleTemplateIDsAreDistinct(t *testing.T) {
	seen := make(map[string]RBACRoleCode, len(builtinRBACRoles))
	for _, role := range builtinRBACRoles {
		id := role.TemplateID.String()
		if prev, dup := seen[id]; dup {
			t.Errorf("built-in roles %q and %q share template id %s", prev, role.Code, id)
		}
		seen[id] = role.Code
	}
}
