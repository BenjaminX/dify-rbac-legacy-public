package data

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	"github.com/langgenius/rbac/test/testdb"
)

func TestResourceAdminsAreImplicitWhitelistMembers(t *testing.T) {
	ctx := context.Background()
	ec, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	client := (*enterprise_ent.Client)(ec)
	defer client.Close()
	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil).(*accessPolicyRepo)
	tenant, resource, admin, owner, copyAccount, otherTenantAccount := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	var adminBindingID uuid.UUID
	for _, item := range []struct {
		account, tenant uuid.UUID
		code            biz.RBACRoleCode
		builtin         bool
	}{
		{admin, tenant, biz.RBACRoleCodeWorkspaceManager, true}, {owner, tenant, biz.RBACRoleCodeWorkspaceOwner, true},
		{copyAccount, tenant, biz.RBACRoleCodeWorkspaceManager, false}, {otherTenantAccount, uuid.New(), biz.RBACRoleCodeWorkspaceManager, true},
	} {
		category := rbacrole.CategoryGlobalSystemDefault
		if !item.builtin {
			category = rbacrole.CategoryGlobalCustom
		}
		role, err := client.RBACRole.Create().SetTenantID(item.tenant).SetType(rbacrole.TypeWorkspace).SetName("role").SetRoleTemplateID(biz.BuiltinRBACRoleTemplateID(item.code)).SetIsBuiltin(item.builtin).SetCategory(category).Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		binding, err := client.RBACBinding.Create().SetTenantID(item.tenant).SetAccountID(item.account).SetRoleID(role.ID).Save(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if item.account == admin {
			adminBindingID = binding.ID
		}
	}
	for _, typ := range biz.ListACLScopedResourceTypes() {
		config, err := repo.GetResourceWhitelistConfig(ctx, tenant.String(), typ, resource.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range []uuid.UUID{admin, owner} {
			if !slices.Contains(config.AccountIDs, a.String()) {
				t.Fatalf("%s missing privileged member %s", typ, a)
			}
		}
		if !slices.Contains(config.LockedAccountIDs, admin.String()) || !slices.Contains(config.LockedAccountIDs, owner.String()) {
			t.Fatal("missing locked account metadata")
		}
		if slices.Contains(config.AccountIDs, copyAccount.String()) || slices.Contains(config.AccountIDs, otherTenantAccount.String()) {
			t.Fatal("copy or other tenant gained access")
		}
		if err := repo.ReplaceResourceWhitelistMembers(ctx, tenant.String(), typ, resource.String(), config.AccountIDs); err != nil {
			t.Fatal(err)
		}
		// Round-tripping the implicit members must not persist grants after demotion.
		if n, err := client.RBACResourceWhitelistMember.Query().Count(ctx); err != nil || n != 0 {
			t.Fatalf("implicit members persisted: %d %v", n, err)
		}
		if err := repo.ReplaceResourceWhitelistMembers(ctx, tenant.String(), typ, resource.String(), nil); err != nil {
			t.Fatal(err)
		}
		accounts, page, err := repo.ListResourceAccessPolicyAccountIDs(ctx, tenant.String(), typ, resource.String(), pagination.PageOption{PageNumber: 1, ResultPerPage: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(accounts) != 1 || page == nil {
			t.Fatalf("implicit ACL pagination: %v %+v", accounts, page)
		}
		allowed, err := repo.IsAccountInResourceWhitelist(ctx, tenant.String(), typ, resource.String(), admin.String())
		if err != nil || !allowed {
			t.Fatalf("admin whitelist: %v %v", allowed, err)
		}
		for _, privileged := range []uuid.UUID{admin, owner} {
			if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(ctx, tenant.String(), typ, resource.String(), privileged.String(), nil); err != nil {
				t.Fatalf("administrator update should be skipped: %v", err)
			}
		}
		got, err := repo.ReplaceAccessPolicyIDsForAccountsOnResource(ctx, tenant.String(), typ, resource.String(), []string{admin.String(), owner.String()}, []string{"default"})
		if err != nil || len(got) != 0 {
			t.Fatalf("administrator-only batch should be skipped: %v %v", got, err)
		}
		if n, err := client.RBACResourceWhitelistMember.Query().Count(ctx); err != nil || n != 0 {
			t.Fatalf("skipped administrators persisted: %d %v", n, err)
		}
		// Copied admin roles and roles in another tenant must still be processed.
		got, err = repo.ReplaceAccessPolicyIDsForAccountsOnResource(ctx, tenant.String(), typ, resource.String(), []string{admin.String(), copyAccount.String(), owner.String(), otherTenantAccount.String()}, []string{"default"})
		if err != nil || len(got) != 2 {
			t.Fatalf("mixed batch failed: %v %v", got, err)
		}
		for _, item := range got {
			if item.Account.ID != copyAccount.String() && item.Account.ID != otherTenantAccount.String() {
				t.Fatalf("administrator was processed: %s", item.Account.ID)
			}
			allowed, err := repo.IsAccountInResourceWhitelist(ctx, tenant.String(), typ, resource.String(), item.Account.ID)
			if err != nil || !allowed {
				t.Fatalf("ordinary member not granted access: %v %v", allowed, err)
			}
		}
		if _, err := repo.ReplaceAccessPolicyIDsForAccountsOnResource(ctx, tenant.String(), typ, resource.String(), []string{admin.String(), copyAccount.String(), owner.String(), otherTenantAccount.String()}, nil); err != nil {
			t.Fatalf("mixed removal failed: %v", err)
		}
		if n, err := client.RBACResourceWhitelistMember.Query().Count(ctx); err != nil || n != 0 {
			t.Fatalf("unexpected persisted members: %d %v", n, err)
		}
	}
	explicitResource := uuid.New()
	if err := client.RBACResourceWhitelistMember.Create().SetTenantID(tenant).SetResourceType("app").SetResourceID(explicitResource).SetAccountID(admin).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceResourceWhitelistMembers(ctx, tenant.String(), biz.RBACResourceTypeApp, explicitResource.String(), nil); err != nil {
		t.Fatal(err)
	}
	if err := client.RBACBinding.DeleteOneID(adminBindingID).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	config, err := repo.GetResourceWhitelistConfig(ctx, tenant.String(), biz.RBACResourceTypeApp, resource.String())
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := repo.IsAccountInResourceWhitelist(ctx, tenant.String(), biz.RBACResourceTypeApp, resource.String(), admin.String())
	if err != nil || allowed {
		t.Fatalf("demotion retained access: %v %v", allowed, err)
	}
	if slices.Contains(config.AccountIDs, admin.String()) {
		t.Fatal("demoted admin retained implicit access")
	}
	allowed, err = repo.IsAccountInResourceWhitelist(ctx, tenant.String(), biz.RBACResourceTypeApp, explicitResource.String(), admin.String())
	if err != nil || !allowed {
		t.Fatalf("independent explicit access lost on downgrade: %v %v", allowed, err)
	}
}

func TestResourceAdminACLMemberPagination(t *testing.T) {
	ctx := context.Background()
	ec, err := shareddata.NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	client := (*enterprise_ent.Client)(ec)
	defer client.Close()
	repo := NewAccessPolicyRepo(&Data{enterpriseClient: client}, nil, nil)
	tenant, resource := uuid.New(), uuid.New()
	accounts := []string{
		"00000000-0000-0000-0000-000000000101",
		"00000000-0000-0000-0000-000000000102",
		"00000000-0000-0000-0000-000000000103",
		"00000000-0000-0000-0000-000000000104",
	}
	// The second account has both an explicit grant and implicit admin membership;
	// the fourth account is implicit only.
	for _, typ := range biz.ListACLScopedResourceTypes() {
		for _, account := range accounts[:3] {
			if _, err := repo.ReplaceAccessPolicyIDsForAccountOnResource(ctx, tenant.String(), typ, resource.String(), account, []string{"default"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	role, err := client.RBACRole.Create().SetTenantID(tenant).SetType(rbacrole.TypeWorkspace).
		SetName("admin").SetRoleTemplateID(biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceManager)).
		SetIsBuiltin(true).SetCategory(rbacrole.CategoryGlobalSystemDefault).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{accounts[1], accounts[3]} {
		if err := client.RBACBinding.Create().SetTenantID(tenant).SetAccountID(uuid.MustParse(account)).SetRoleID(role.ID).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, typ := range biz.ListACLScopedResourceTypes() {
		for _, reverse := range []bool{false, true} {
			expected := slices.Clone(accounts)
			if reverse {
				slices.Reverse(expected)
			}
			var collected []string
			for pageNumber := int32(1); pageNumber <= 3; pageNumber++ {
				got, page, err := repo.ListResourceAccessPolicyAccountIDs(ctx, tenant.String(), typ, resource.String(),
					pagination.PageOption{PageNumber: pageNumber, ResultPerPage: 2, Reverse: reverse})
				if err != nil {
					t.Fatal(err)
				}
				if page == nil || page.TotalCount != 4 || page.TotalPages != 2 {
					t.Fatalf("%s reverse=%v: wrong totals: %+v", typ, reverse, page)
				}
				if pageNumber == 3 && len(got) != 0 {
					t.Fatalf("nonempty out-of-range page: %v", got)
				}
				collected = append(collected, got...)
			}
			if !slices.Equal(collected, expected) {
				t.Fatalf("%s reverse=%v: got %v want %v", typ, reverse, collected, expected)
			}
		}
	}
}
