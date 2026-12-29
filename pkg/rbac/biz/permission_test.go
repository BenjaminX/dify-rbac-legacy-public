package biz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestAdminAndEditorAppResourcePermissions(t *testing.T) {
	for _, code := range []RBACRoleCode{RBACRoleCodeWorkspaceManager, RBACRoleCodeWorkspaceEditor} {
		t.Run(string(code), func(t *testing.T) {
			keys := BuiltinRolePermissionKeys(code)
			for _, key := range ListAccessPolicyPermissionKeys(RBACResourceTypeApp) {
				if code == RBACRoleCodeWorkspaceEditor && (key == RBACPermissionAppACLAccessConfig || key == RBACPermissionAppACLAccessPointManage) {
					if slices.Contains(keys, key) {
						t.Errorf("editor must not grant %q", key)
					}
					continue
				}
				if !slices.Contains(keys, key) {
					t.Errorf("role must grant app resource permission %q without a policy binding", key)
				}
			}
			if code == RBACRoleCodeWorkspaceEditor && slices.Contains(keys, RBACPermissionSnippetsManagement) {
				t.Error("app resource control must not grant editor snippet management")
			}
		})
	}
}

// The tests below iterate the permission table rather than naming keys, so a
// key added to the registry is covered automatically and a key added outside
// it fails.

func TestPermissionTableHasNoDuplicateKeys(t *testing.T) {
	seen := make(map[string]struct{}, len(permissions))
	for _, p := range AllPermissions() {
		if p.Key == "" {
			t.Fatalf("permission with empty key: %+v", p)
		}
		if _, dup := seen[p.Key]; dup {
			t.Fatalf("duplicate permission key %q", p.Key)
		}
		seen[p.Key] = struct{}{}
	}
}

// The RBACPermission* constants remain the compile-time handles used across
// the codebase, which makes the const block a second place a key can be
// introduced. This test keeps it subordinate to the table: a constant with no
// table row is a key the validators reject and no catalog renders, so it must
// not be possible to add one silently.
func TestEveryPermissionConstantHasATableRow(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}

	found := 0
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				genDecl, ok := decl.(*ast.GenDecl)
				if !ok || genDecl.Tok != token.CONST {
					continue
				}
				for _, spec := range genDecl.Specs {
					valueSpec, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range valueSpec.Names {
						if !strings.HasPrefix(name.Name, "RBACPermission") ||
							strings.HasPrefix(name.Name, "RBACPermissionScope") {
							continue
						}
						if i >= len(valueSpec.Values) {
							continue
						}
						lit, ok := valueSpec.Values[i].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						key, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatalf("unquote %s: %v", name.Name, err)
						}
						found++
						if _, ok := LookupPermission(key); !ok {
							t.Errorf("constant %s = %q has no row in the permissions table", name.Name, key)
						}
					}
				}
			}
		}
	}

	if found != len(permissions) {
		t.Errorf("found %d permission constants but %d table rows; every row must have exactly one constant", found, len(permissions))
	}
}

// ResourceType is the only field deciding whether a key may be carried by an
// access policy, so an unrecognised value does not fail loudly - it silently
// drops the key from every whitelist and catalog. Reject it here instead.
func TestEveryPermissionDeclaresKnownGroupAndResourceType(t *testing.T) {
	groups := make(map[CatalogGroupKey]struct{}, len(catalogGroups))
	for _, g := range catalogGroups {
		groups[g.Key] = struct{}{}
	}
	for _, p := range AllPermissions() {
		if _, ok := groups[p.Group]; !ok {
			t.Errorf("permission %q declares undeclared catalog group %q", p.Key, p.Group)
		}
		if p.ResourceType != RBACResourceTypeGlobal && !p.ResourceType.IsACLScoped() {
			t.Errorf("permission %q declares resource type %q, which is neither the workspace nor an ACL-scoped type", p.Key, p.ResourceType)
		}
	}
}

func TestEveryPermissionAppearsExactlyOnceInWorkspaceCatalog(t *testing.T) {
	count := map[string]int{}
	for _, group := range CatalogView(RBACResourceTypeGlobal) {
		for _, p := range group.Permissions {
			count[p.Key]++
		}
	}
	for _, p := range AllPermissions() {
		if count[p.Key] != 1 {
			t.Errorf("permission %q appears %d times in the workspace catalog, want 1", p.Key, count[p.Key])
		}
	}
	if len(count) != len(permissions) {
		t.Errorf("workspace catalog exposes %d keys, table declares %d", len(count), len(permissions))
	}
}

// Guards the class of bug where a key is declared and validated but never
// surfaced in the catalog the console renders.
func TestEveryResourceACLPermissionAppearsInItsResourceCatalog(t *testing.T) {
	for resourceType := range resourceTypes {
		listed := map[string]struct{}{}
		for _, group := range CatalogView(resourceType) {
			for _, p := range group.Permissions {
				listed[p.Key] = struct{}{}
			}
		}
		for _, p := range AllPermissions() {
			if !p.IsResourceACL() || p.ResourceType != resourceType {
				continue
			}
			if _, ok := listed[p.Key]; !ok {
				t.Errorf("%s catalog is missing resource permission %q", resourceType, p.Key)
			}
		}
		for key := range listed {
			if p, ok := LookupPermission(key); !ok || !p.IsResourceACL() || p.ResourceType != resourceType {
				t.Errorf("%s catalog exposes %q which is not one of its resource permissions", resourceType, key)
			}
		}
	}
}

func TestValidatorsAcceptEveryDeclaredPermission(t *testing.T) {
	for _, p := range AllPermissions() {
		if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{p.Key}); err != nil {
			t.Errorf("workspace role rejected declared key %q: %v", p.Key, err)
		}
		if !p.IsResourceACL() {
			continue
		}
		if err := validateAccessPolicyPermissionKeys(p.ResourceType, []string{p.Key}); err != nil {
			t.Errorf("%s access policy rejected declared key %q: %v", p.ResourceType, p.Key, err)
		}
	}
}

func TestEveryACLScopedResourceTypeIsFullyDescribed(t *testing.T) {
	for resourceType, info := range resourceTypes {
		if info.IDParam == "" || info.ACLGroupName == "" || info.ACLGroupDescription == "" {
			t.Errorf("resource type %q has an incomplete descriptor: %+v", resourceType, info)
		}
		if len(ListAccessPolicyPermissionKeys(resourceType)) == 0 {
			t.Errorf("resource type %q declares no ACL permission keys", resourceType)
		}
	}
}

func canonicalOwnerRoleForTest() *RBACRole {
	return &RBACRole{
		ID:             "owner-role",
		RoleTemplateID: BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
		RoleTag:        RBACRoleTagWorkspaceOwner,
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalSystemDefault,
		IsBuiltin:      true,
		PermissionKeys: BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner),
	}
}

// The owner bypass in CheckAccess is unconditional, so the presented
// permission set must be equally total. Iterating the table means a new
// resource type is covered without editing this test.
func TestOwnerEffectiveKeysCoverEveryResourceACLPermission(t *testing.T) {
	effective := EffectiveRolePermissionKeys(canonicalOwnerRoleForTest())
	for _, p := range AllPermissions() {
		if !p.IsResourceACL() {
			continue
		}
		if !slices.Contains(effective, p.Key) {
			t.Errorf("owner effective keys missing resource permission %q", p.Key)
		}
	}
	seen := map[string]struct{}{}
	for _, key := range effective {
		if _, dup := seen[key]; dup {
			t.Errorf("owner effective keys contain duplicate %q", key)
		}
		seen[key] = struct{}{}
	}
	for _, key := range BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner) {
		if !slices.Contains(effective, key) {
			t.Errorf("owner effective keys dropped stored key %q", key)
		}
	}
}

func TestOwnerTemplateEffectiveKeysCoverEveryResourceACLPermission(t *testing.T) {
	template := &RBACRoleTemplate{
		ID:             BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner).String(),
		Type:           RBACRoleTypeWorkspace,
		Category:       RBACRoleCategoryGlobalSystemDefault,
		IsBuiltin:      true,
		PermissionKeys: BuiltinRolePermissionKeys(RBACRoleCodeWorkspaceOwner),
	}
	effective := EffectiveRoleTemplatePermissionKeys(template)
	for _, p := range AllPermissions() {
		if p.IsResourceACL() && !slices.Contains(effective, p.Key) {
			t.Errorf("owner template effective keys missing %q", p.Key)
		}
	}
}

// A role copied from the owner keeps the owner template id and role tag but
// receives no bypass, so it must receive no grant either.
func TestCopiedOwnerRoleReceivesNoGrant(t *testing.T) {
	copied := canonicalOwnerRoleForTest()
	copied.ID = "copied-owner-role"
	copied.IsBuiltin = false
	copied.Category = RBACRoleCategoryGlobalCustom

	if IsCanonicalWorkspaceOwnerRole(copied) {
		t.Fatal("copied owner role must not be treated as the canonical owner")
	}
	effective := EffectiveRolePermissionKeys(copied)
	if !slices.Equal(effective, copied.PermissionKeys) {
		t.Fatalf("copied owner role must keep stored keys only, got %+v", effective)
	}
	if _, ok := boundWorkspaceOwnerRoleID(map[string]*RBACRole{copied.ID: copied}, []string{copied.ID}); ok {
		t.Fatal("copied owner role must not trigger the owner bypass")
	}
}

// The predicate that grants display keys and the predicate that grants the
// enforcement bypass must be the same one.
func TestOwnerGrantAndBypassAgree(t *testing.T) {
	cases := []struct {
		name string
		role *RBACRole
		want bool
	}{
		{"canonical owner", canonicalOwnerRoleForTest(), true},
		{"not builtin", func() *RBACRole { r := canonicalOwnerRoleForTest(); r.IsBuiltin = false; return r }(), false},
		{"custom category", func() *RBACRole {
			r := canonicalOwnerRoleForTest()
			r.Category = RBACRoleCategoryGlobalCustom
			return r
		}(), false},
		{"other template", func() *RBACRole {
			r := canonicalOwnerRoleForTest()
			r.RoleTemplateID = BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceManager).String()
			return r
		}(), false},
		{"nil role", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsCanonicalWorkspaceOwnerRole(tc.role); got != tc.want {
				t.Fatalf("IsCanonicalWorkspaceOwnerRole = %v, want %v", got, tc.want)
			}
			if tc.role == nil {
				return
			}
			_, bypassed := boundWorkspaceOwnerRoleID(map[string]*RBACRole{tc.role.ID: tc.role}, []string{tc.role.ID})
			if bypassed != tc.want {
				t.Fatalf("owner bypass = %v, want %v (must match the grant predicate)", bypassed, tc.want)
			}
		})
	}
}

func TestNonOwnerRolesKeepStoredKeys(t *testing.T) {
	for _, code := range []RBACRoleCode{
		RBACRoleCodeWorkspaceManager,
		RBACRoleCodeWorkspaceEditor,
		RBACRoleCodeWorkspaceMember,
		RBACRoleCodeWorkspaceDatasetOperator,
		RBACRoleCodeWorkspaceNoAccess,
	} {
		role := &RBACRole{
			ID:             string(code),
			RoleTemplateID: BuiltinRBACRoleTemplateID(code).String(),
			Type:           RBACRoleTypeWorkspace,
			Category:       RBACRoleCategoryGlobalSystemDefault,
			IsBuiltin:      true,
			PermissionKeys: BuiltinRolePermissionKeys(code),
		}
		if got := EffectiveRolePermissionKeys(role); !slices.Equal(got, role.PermissionKeys) {
			t.Errorf("%s: effective keys must equal stored keys, got %+v", code, got)
		}
	}
}

func TestBillingPermissionKeysAreDerivedFromTheBillingGroup(t *testing.T) {
	for _, p := range AllPermissions() {
		want := p.Group == CatalogGroupBilling
		if got := IsBillingPermissionKey(p.Key); got != want {
			t.Errorf("IsBillingPermissionKey(%q) = %v, want %v", p.Key, got, want)
		}
	}
	if IsBillingPermissionKey("not.a.permission") {
		t.Error("unknown key must not be reported as billing")
	}
}

// Include default policies: removing a direct grant must not leave an
// equivalent grant through an inherited resource policy.
func TestEditorAndNormalDefaultPermissionMatrix(t *testing.T) {
	for _, tc := range []struct {
		role    RBACRoleCode
		allowed []string
		denied  []string
	}{
		{
			role:    RBACRoleCodeWorkspaceEditor,
			allowed: []string{RBACPermissionSkillPublish, RBACPermissionPluginPreferences, RBACPermissionAppACLDelete, RBACPermissionAppACLDeploy, RBACPermissionAppACLTracingConfig, RBACPermissionAppACLLogAndAnnotation, RBACPermissionAgentACLMonitor},
			denied:  []string{RBACPermissionAppACLAccessConfig, RBACPermissionAppACLAccessPointManage, RBACPermissionAgentACLAccessPointManage, RBACPermissionSkillDelete, RBACPermissionToolManage, RBACPermissionAPIExtensionManage},
		},
		{
			role:    RBACRoleCodeWorkspaceMember,
			allowed: []string{RBACPermissionAppLibraryAccess, RBACPermissionAppACLPreview, RBACPermissionAppACLMonitor, RBACPermissionAppACLAccessPointView, RBACPermissionAgentACLPreview, RBACPermissionAgentACLAccessPointView, RBACPermissionAgentACLMonitor, RBACPermissionPluginInstall},
			denied:  []string{RBACPermissionDatasetACLPreview, RBACPermissionSkillView, RBACPermissionAPIExtensionManage, RBACPermissionCredentialUse},
		},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			role := builtinRoleByCode[tc.role]
			keys := BuiltinRolePermissionKeys(tc.role)
			for _, policy := range role.DefaultAccessPolicies {
				keys = append(keys, builtinAccessPolicyByKey[policy].Keys()...)
			}
			for _, key := range tc.allowed {
				if !slices.Contains(keys, key) {
					t.Errorf("missing %q", key)
				}
			}
			for _, key := range tc.denied {
				if slices.Contains(keys, key) {
					t.Errorf("unexpected direct or inherited grant %q", key)
				}
			}
			if tc.role == RBACRoleCodeWorkspaceMember {
				for _, key := range keys {
					if key != RBACPermissionBillingView && !slices.Contains(tc.allowed, key) {
						t.Errorf("normal grants permission outside matrix: %q", key)
					}
				}
			}
		})
	}
}

func TestIPPolicyWorkspacePermissions(t *testing.T) {
	for _, key := range []string{RBACPermissionIPPolicyView, RBACPermissionIPPolicyManage} {
		permission, ok := LookupPermission(key)
		if !ok || permission.ResourceType != RBACResourceTypeGlobal || permission.Group != CatalogGroupWorkspace || permission.IsResourceACL() {
			t.Fatalf("%s must be a workspace permission: %+v", key, permission)
		}
		for resourceType := range resourceTypes {
			if err := validateAccessPolicyPermissionKeys(resourceType, []string{key}); err == nil {
				t.Errorf("%s resource policy must reject %s", resourceType, key)
			}
		}
	}
	for _, tc := range []struct {
		role         RBACRoleCode
		view, manage bool
	}{
		{RBACRoleCodeWorkspaceOwner, true, true},
		{RBACRoleCodeWorkspaceManager, true, true},
		{RBACRoleCodeWorkspaceEditor, true, false},
		{RBACRoleCodeWorkspaceMember, false, false},
		{RBACRoleCodeWorkspaceDatasetOperator, false, false},
		{RBACRoleCodeWorkspaceNoAccess, false, false},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			keys := BuiltinRolePermissionKeys(tc.role)
			for key, want := range map[string]bool{RBACPermissionIPPolicyView: tc.view, RBACPermissionIPPolicyManage: tc.manage} {
				if got := slices.Contains(keys, key); got != want {
					t.Errorf("%s granted = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestAgentTagManagementIsAnIndependentWorkspacePermission(t *testing.T) {
	permission, ok := LookupPermission(RBACPermissionAgentTagManage)
	if !ok || permission.ResourceType != RBACResourceTypeGlobal || permission.Group != CatalogGroupAgent || permission.IsResourceACL() {
		t.Fatalf("agent tags must be managed workspace-wide: %+v", permission)
	}
	if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, []string{RBACPermissionAgentTagManage}); err != nil {
		t.Fatalf("custom workspace roles must accept agent tag management independently: %v", err)
	}
	for resourceType := range resourceTypes {
		if err := validateAccessPolicyPermissionKeys(resourceType, []string{RBACPermissionAgentTagManage}); err == nil {
			t.Errorf("%s resource policy must reject workspace tag management", resourceType)
		}
	}
	for _, locale := range []Locale{LocaleZH, LocaleEN, LocaleJA} {
		text, ok := ResolvePermissionText(RBACPermissionAgentTagManage, locale)
		if !ok || text.Name == "" || text.Description == "" {
			t.Errorf("agent tag management needs display text for %s", locale)
		}
	}
}

func TestAgentTagManagementGrantedToOwnerManagerEditor(t *testing.T) {
	for _, tc := range []struct {
		role    RBACRoleCode
		allowed bool
	}{
		{RBACRoleCodeWorkspaceOwner, true},
		{RBACRoleCodeWorkspaceManager, true},
		{RBACRoleCodeWorkspaceEditor, true},
		{RBACRoleCodeWorkspaceMember, false},
		{RBACRoleCodeWorkspaceDatasetOperator, false},
		{RBACRoleCodeWorkspaceNoAccess, false},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			if got := slices.Contains(BuiltinRolePermissionKeys(tc.role), RBACPermissionAgentTagManage); got != tc.allowed {
				t.Errorf("agent tag management granted = %v, want %v", got, tc.allowed)
			}
		})
	}
}
