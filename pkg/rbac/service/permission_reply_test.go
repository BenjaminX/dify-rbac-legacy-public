package service

import (
	"slices"
	"testing"

	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func ownerRoleForReplyTest() *biz.RBACRole {
	return &biz.RBACRole{
		ID:             "owner-role",
		RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
		RoleTag:        biz.RBACRoleTagWorkspaceOwner,
		Type:           biz.RBACRoleTypeWorkspace,
		Category:       biz.RBACRoleCategoryGlobalSystemDefault,
		IsBuiltin:      true,
		PermissionKeys: biz.BuiltinRolePermissionKeys(biz.RBACRoleCodeWorkspaceOwner),
	}
}

// Every reply surface that carries permission_keys must present the owner's
// full set. The public and inner converters previously disagreed, which is
// what made the console render the owner as holding 6 of 16 app permissions.
func TestOwnerRoleRepliesExposeEveryResourcePermission(t *testing.T) {
	surfaces := map[string][]string{
		"public": convertRBACRoleToReply(ownerRoleForReplyTest(), biz.LocaleEN).GetPermissionKeys(),
		"inner":  toInnerRBACRole(ownerRoleForReplyTest(), biz.LocaleEN).PermissionKeys,
	}
	for name, keys := range surfaces {
		for _, p := range biz.AllPermissions() {
			if p.IsResourceACL() && !slices.Contains(keys, p.Key) {
				t.Errorf("%s owner reply missing resource permission %q", name, p.Key)
			}
		}
	}
}

// The console renders one checkbox per catalog entry, so an owner must appear
// fully checked in every catalog group.
func TestOwnerRoleReplyCoversEveryCatalogEntry(t *testing.T) {
	keys := convertRBACRoleToReply(ownerRoleForReplyTest(), biz.LocaleEN).GetPermissionKeys()
	for _, group := range biz.CatalogView(biz.RBACResourceTypeGlobal) {
		for _, p := range group.Permissions {
			if !slices.Contains(keys, p.Key) {
				t.Errorf("owner reply missing catalog entry %q in group %q", p.Key, group.Key)
			}
		}
	}
}

// EffectiveRolePermissionKeys allocates on the owner path but not on the other,
// so a reply could hand out the biz role's own slice depending on which role it
// described. Both surfaces must own what they return.
func TestRoleRepliesDoNotAliasBizState(t *testing.T) {
	for name, reply := range map[string]func(*biz.RBACRole) []string{
		"public": func(r *biz.RBACRole) []string {
			return convertRBACRoleToReply(r, biz.LocaleEN).GetPermissionKeys()
		},
		"inner": func(r *biz.RBACRole) []string {
			return toInnerRBACRole(r, biz.LocaleEN).PermissionKeys
		},
	} {
		for _, isOwner := range []bool{true, false} {
			role := ownerRoleForReplyTest()
			if !isOwner {
				role.IsBuiltin = false
				role.Category = biz.RBACRoleCategoryGlobalCustom
			}
			before := role.PermissionKeys[0]
			got := reply(role)
			got[0] = "mutated.by.caller"
			if role.PermissionKeys[0] != before {
				t.Errorf("%s reply (owner=%v) aliases biz state: role key became %q", name, isOwner, role.PermissionKeys[0])
			}
		}
	}
}

func TestCopiedOwnerRoleReplyKeepsStoredKeys(t *testing.T) {
	copied := ownerRoleForReplyTest()
	copied.ID = "copied-owner-role"
	copied.IsBuiltin = false
	copied.Category = biz.RBACRoleCategoryGlobalCustom

	got := convertRBACRoleToReply(copied, biz.LocaleEN).GetPermissionKeys()
	if !slices.Equal(got, copied.PermissionKeys) {
		t.Fatalf("copied owner reply must expose stored keys only, got %+v", got)
	}
	if slices.Contains(got, biz.RBACPermissionAppACLEdit) {
		t.Fatal("copied owner reply must not gain the owner grant")
	}
}

// Both catalog surfaces are projections of the same view, so every scope must
// agree entry for entry - not just the workspace scope.
func TestCatalogProjectionsAgreeForEveryScope(t *testing.T) {
	for _, scope := range []biz.RBACResourceType{
		biz.RBACResourceTypeGlobal,
		biz.RBACResourceTypeApp,
		biz.RBACResourceTypeDataset,
	} {
		proto := toProtoCatalog(biz.CatalogView(scope), true, biz.LocaleEN)
		inner := buildInnerCatalog(scope, true, biz.LocaleEN).Groups
		if len(proto) != len(inner) {
			t.Fatalf("%s: group count mismatch proto=%d inner=%d", scope, len(proto), len(inner))
		}
		for i := range proto {
			if proto[i].GroupKey != inner[i].GroupKey ||
				proto[i].GroupName != inner[i].GroupName ||
				proto[i].Description != inner[i].Description {
				t.Fatalf("%s: group %d metadata mismatch proto=%+v inner=%+v", scope, i, proto[i], inner[i])
			}
			if len(proto[i].Permissions) != len(inner[i].Permissions) {
				t.Fatalf("%s: group %q permission count mismatch", scope, proto[i].GroupKey)
			}
			for j := range proto[i].Permissions {
				p, in := proto[i].Permissions[j], inner[i].Permissions[j]
				if p.Key != in.Key || p.Name != in.Name || p.Description != in.Description {
					t.Fatalf("%s: entry %d/%d mismatch proto=%+v inner=%+v", scope, i, j, p, in)
				}
			}
		}
	}
}

func TestPermissionCatalogLocalizesAccessPointPermissions(t *testing.T) {
	cases := []struct {
		locale   biz.Locale
		key      string
		wantName string
	}{
		{locale: biz.LocaleEN, key: biz.RBACPermissionAppACLAccessPointView, wantName: "View Access Points"},
		{locale: biz.LocaleZH, key: biz.RBACPermissionAppACLAccessPointView, wantName: "查看访问点"},
		{locale: biz.LocaleJA, key: biz.RBACPermissionAppACLAccessPointView, wantName: "アクセスポイントの表示"},
		{locale: biz.LocaleEN, key: biz.RBACPermissionAppACLAccessPointManage, wantName: "Manage Access Points"},
		{locale: biz.LocaleZH, key: biz.RBACPermissionAppACLAccessPointManage, wantName: "管理访问点"},
		{locale: biz.LocaleJA, key: biz.RBACPermissionAppACLAccessPointManage, wantName: "アクセスポイントの管理"},
	}

	for _, tc := range cases {
		t.Run(string(tc.locale)+"/"+tc.key, func(t *testing.T) {
			catalog := toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeApp), true, tc.locale)
			for _, group := range catalog {
				for _, permission := range group.Permissions {
					if permission.Key != tc.key {
						continue
					}
					if permission.Name != tc.wantName {
						t.Fatalf("name = %q, want %q", permission.Name, tc.wantName)
					}
					return
				}
			}
			t.Fatalf("catalog missing %q", tc.key)
		})
	}
}

func TestPermissionCatalogLocalizesSkillPermissions(t *testing.T) {
	cases := []struct {
		locale   biz.Locale
		key      string
		wantName string
	}{
		{locale: biz.LocaleEN, key: biz.RBACPermissionSkillView, wantName: "View Skills"},
		{locale: biz.LocaleZH, key: biz.RBACPermissionSkillEdit, wantName: "编辑 Skill"},
		{locale: biz.LocaleJA, key: biz.RBACPermissionSkillPublish, wantName: "Skill の公開"},
		{locale: biz.LocaleEN, key: biz.RBACPermissionSkillDelete, wantName: "Delete Skills"},
	}

	for _, tc := range cases {
		t.Run(string(tc.locale)+"/"+tc.key, func(t *testing.T) {
			proto := toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeGlobal), true, tc.locale)
			inner := buildInnerCatalog(biz.RBACResourceTypeGlobal, true, tc.locale).Groups
			if got, ok := findProtoCatalogPermissionName(proto, tc.key); !ok || got != tc.wantName {
				t.Fatalf("proto catalog name = %q, ok=%v; want %q", got, ok, tc.wantName)
			}
			if got, ok := findInnerCatalogPermissionName(inner, tc.key); !ok || got != tc.wantName {
				t.Fatalf("inner catalog name = %q, ok=%v; want %q", got, ok, tc.wantName)
			}
		})
	}
}

func TestBillingFilteringIsConsistentAcrossCatalogSurfaces(t *testing.T) {
	for _, billingEnabled := range []bool{true, false} {
		proto := toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeGlobal), billingEnabled, biz.LocaleEN)
		inner := buildInnerCatalog(biz.RBACResourceTypeGlobal, billingEnabled, biz.LocaleEN).Groups
		protoHasBilling, innerHasBilling := false, false
		for _, g := range proto {
			if g.GroupKey == string(biz.CatalogGroupBilling) {
				protoHasBilling = true
			}
		}
		for _, g := range inner {
			if g.GroupKey == string(biz.CatalogGroupBilling) {
				innerHasBilling = true
			}
		}
		if protoHasBilling != billingEnabled || innerHasBilling != billingEnabled {
			t.Fatalf("billingEnabled=%v: proto=%v inner=%v", billingEnabled, protoHasBilling, innerHasBilling)
		}
	}
}

func findProtoCatalogPermissionName(groups []*v1.PermissionCatalogGroup, key string) (string, bool) {
	for _, group := range groups {
		for _, permission := range group.Permissions {
			if permission.Key == key {
				return permission.Name, true
			}
		}
	}
	return "", false
}

func findInnerCatalogPermissionName(groups []innerPermissionCatalogGroup, key string) (string, bool) {
	for _, group := range groups {
		for _, permission := range group.Permissions {
			if permission.Key == key {
				return permission.Name, true
			}
		}
	}
	return "", false
}

func TestPermissionCatalogLocalizesIPPolicyPermissions(t *testing.T) {
	cases := []struct {
		locale   biz.Locale
		key      string
		wantName string
	}{
		{locale: biz.LocaleZH, key: biz.RBACPermissionIPPolicyView, wantName: "查看 IP Policy"},
		{locale: biz.LocaleEN, key: biz.RBACPermissionIPPolicyView, wantName: "View IP Policies"},
		{locale: biz.LocaleJA, key: biz.RBACPermissionIPPolicyView, wantName: "IP Policy の表示"},
		{locale: biz.LocaleZH, key: biz.RBACPermissionIPPolicyManage, wantName: "新建、编辑与删除 IP Policy"},
		{locale: biz.LocaleEN, key: biz.RBACPermissionIPPolicyManage, wantName: "Create, Edit and Delete IP Policies"},
		{locale: biz.LocaleJA, key: biz.RBACPermissionIPPolicyManage, wantName: "IP Policy の作成・編集・削除"},
	}

	for _, tc := range cases {
		t.Run(string(tc.locale)+"/"+tc.key, func(t *testing.T) {
			proto := toProtoCatalog(biz.CatalogView(biz.RBACResourceTypeGlobal), true, tc.locale)
			inner := buildInnerCatalog(biz.RBACResourceTypeGlobal, true, tc.locale).Groups
			if got, ok := findProtoCatalogPermissionName(proto, tc.key); !ok || got != tc.wantName {
				t.Fatalf("proto catalog name = %q, ok=%v; want %q", got, ok, tc.wantName)
			}
			if got, ok := findInnerCatalogPermissionName(inner, tc.key); !ok || got != tc.wantName {
				t.Fatalf("inner catalog name = %q, ok=%v; want %q", got, ok, tc.wantName)
			}
		})
	}
}
