package service

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/langgenius/rbac/pkg/rbac/biz"
)

func TestResolveRBACLocaleFromLanguageQueryParam(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  biz.Locale
	}{
		{name: "english", query: "language=en", want: biz.LocaleEN},
		{name: "japanese", query: "language=ja", want: biz.LocaleJA},
		{name: "simplified chinese", query: "language=zh", want: biz.LocaleZH},
		{name: "unsupported falls back to en", query: "language=xx", want: biz.LocaleEN},
		{name: "empty falls back to en", query: "", want: biz.LocaleEN},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := "/"
			if tc.query != "" {
				url += "?" + tc.query
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			got := resolveRBACLocaleFromRequest(req)
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestResolveRBACLocaleFromRequestAcceptLanguage(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   biz.Locale
	}{
		{name: "en-us", header: "en-US,en;q=0.9", want: biz.LocaleEN},
		{name: "en-us q only", header: "en-US;q=0.8", want: biz.LocaleEN},
		{name: "ja-jp", header: "ja-JP", want: biz.LocaleJA},
		{name: "zh-cn", header: "zh-CN", want: biz.LocaleZH},
		{name: "unsupported", header: "xx-XX,xx;q=0.8", want: biz.LocaleEN},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Language", tc.header)
		got := resolveRBACLocaleFromRequest(req)
		if got != tc.want {
			t.Fatalf("[%s] got %q want %q", tc.name, got, tc.want)
		}
	}
}

// Full param x header matrix. A supported param always wins; an absent or
// unsupported param defers to the header; an unrecognized header yields en.
func TestResolveRBACLocalePrecedenceMatrix(t *testing.T) {
	cases := []struct {
		param  string // "" means the language query param is absent
		header string // "" means the Accept-Language header is absent
		want   biz.Locale
	}{
		{param: "en", header: "en-US,en;q=0.9", want: biz.LocaleEN},
		{param: "en", header: "ja-JP", want: biz.LocaleEN},
		{param: "en", header: "zh-CN", want: biz.LocaleEN},
		{param: "en", header: "xx-XX", want: biz.LocaleEN},
		{param: "en", header: "", want: biz.LocaleEN},

		{param: "ja", header: "en-US,en;q=0.9", want: biz.LocaleJA},
		{param: "ja", header: "ja-JP", want: biz.LocaleJA},
		{param: "ja", header: "zh-CN", want: biz.LocaleJA},
		{param: "ja", header: "xx-XX", want: biz.LocaleJA},
		{param: "ja", header: "", want: biz.LocaleJA},

		{param: "zh", header: "en-US,en;q=0.9", want: biz.LocaleZH},
		{param: "zh", header: "ja-JP", want: biz.LocaleZH},
		{param: "zh", header: "zh-CN", want: biz.LocaleZH},
		{param: "zh", header: "xx-XX", want: biz.LocaleZH},
		{param: "zh", header: "", want: biz.LocaleZH},

		{param: "xx", header: "en-US,en;q=0.9", want: biz.LocaleEN},
		{param: "xx", header: "ja-JP", want: biz.LocaleJA},
		{param: "xx", header: "zh-CN", want: biz.LocaleZH},
		{param: "xx", header: "xx-XX", want: biz.LocaleEN},
		{param: "xx", header: "", want: biz.LocaleEN},

		{param: "", header: "en-US,en;q=0.9", want: biz.LocaleEN},
		{param: "", header: "ja-JP", want: biz.LocaleJA},
		{param: "", header: "zh-CN", want: biz.LocaleZH},
		{param: "", header: "xx-XX", want: biz.LocaleEN},
		{param: "", header: "", want: biz.LocaleEN},
	}

	for _, tc := range cases {
		name := fmt.Sprintf("param=%q/header=%q", tc.param, tc.header)
		t.Run(name, func(t *testing.T) {
			url := "/"
			if tc.param != "" {
				url += "?language=" + tc.param
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			if tc.header != "" {
				req.Header.Set("Accept-Language", tc.header)
			}
			if got := resolveRBACLocaleFromRequest(req); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestLocalizedRBACRoleDisplayBuiltin(t *testing.T) {
	role := &biz.RBACRole{
		ID:             "role-1",
		RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
		IsBuiltin:      true,
		Name:           "所有者",
		Description:    "",
	}

	cases := []struct {
		locale   biz.Locale
		wantName string
		wantDesc string
	}{
		{locale: biz.LocaleZH, wantName: "所有者", wantDesc: "拥有工作空间最高权限，可管理所有成员、角色与资源。"},
		{locale: biz.LocaleEN, wantName: "Owner", wantDesc: "Full control of the workspace, including members, roles, and resources."},
		{locale: biz.LocaleJA, wantName: "オーナー", wantDesc: "ワークスペースの最高権限を持ち、メンバー・ロール・リソースを管理できます。"},
	}

	for _, tc := range cases {
		t.Run(string(tc.locale), func(t *testing.T) {
			gotName, gotDesc := localizedRBACRoleDisplay(role, tc.locale)
			if gotName != tc.wantName || gotDesc != tc.wantDesc {
				t.Fatalf("got (%q, %q) want (%q, %q)", gotName, gotDesc, tc.wantName, tc.wantDesc)
			}
		})
	}
}

func TestLocalizedRBACRoleDisplayCustomRoleKeepsStoredValues(t *testing.T) {
	role := &biz.RBACRole{
		ID:          "role-2",
		IsBuiltin:   false,
		Name:        "Custom Role",
		Description: "Custom description",
	}

	gotName, gotDesc := localizedRBACRoleDisplay(role, biz.LocaleEN)
	if gotName != "Custom Role" || gotDesc != "Custom description" {
		t.Fatalf("got (%q, %q)", gotName, gotDesc)
	}
}

func TestLocalizedRBACRoleDisplayCopiedBuiltinRole(t *testing.T) {
	role := &biz.RBACRole{
		ID:             "role-3",
		RoleTemplateID: biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner).String(),
		IsBuiltin:      false,
		Name:           "所有者 copy 2",
		Description:    "",
	}

	gotName, gotDesc := localizedRBACRoleDisplay(role, biz.LocaleEN)
	if gotName != "Owner copy 2" {
		t.Fatalf("got name %q", gotName)
	}
	if gotDesc != "Full control of the workspace, including members, roles, and resources." {
		t.Fatalf("got desc %q", gotDesc)
	}
}

func TestSplitCopySuffix(t *testing.T) {
	cases := []struct {
		name         string
		baseExpected string
		suffix       string
		ok           bool
	}{
		{name: "中文 copy", baseExpected: "中文", suffix: "copy", ok: true},
		{name: "所有者 copy 3", baseExpected: "所有者", suffix: "copy 3", ok: true},
		{name: "no copy suffix", baseExpected: "Custom", suffix: "", ok: false},
		{name: "copy as word", baseExpected: "Copy", suffix: "", ok: false},
	}

	for _, tc := range cases {
		baseName, suffix, ok := splitCopySuffix(tc.name)
		if !ok && tc.ok {
			t.Fatalf("expected split for %q", tc.name)
		}
		if ok != tc.ok {
			t.Fatalf("name=%q got ok=%v want=%v", tc.name, ok, tc.ok)
		}
		if ok {
			if baseName != tc.baseExpected || suffix != tc.suffix {
				t.Fatalf("name=%q got base=%q suffix=%q, want base=%q suffix=%q", tc.name, baseName, suffix, tc.baseExpected, tc.suffix)
			}
		}
	}
}

func TestLocalizedRBACRoleTemplateDisplayBuiltin(t *testing.T) {
	role := &biz.RBACRoleTemplate{
		ID:          biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceMember).String(),
		IsBuiltin:   true,
		Name:        "普通用户",
		Description: "",
	}

	gotName, gotDesc := localizedRBACRoleTemplateDisplay(role, biz.LocaleJA)
	if gotName != "メンバー" || gotDesc != "許可された範囲でリソースを閲覧・利用できますが、管理はできません。" {
		t.Fatalf("got (%q, %q)", gotName, gotDesc)
	}
}

func TestLocalizedRBACAccessPolicyDisplayBuiltin(t *testing.T) {
	policy := &biz.AccessPolicy{
		PolicyKey:    "app.can_edit",
		IsBuiltin:    true,
		Name:         "编辑内容",
		Description:  "可编辑应用内容与配置，但不能管理访问权限。",
		ResourceType: biz.RBACResourceTypeApp,
	}

	cases := []struct {
		locale   biz.Locale
		wantName string
		wantDesc string
	}{
		{locale: biz.LocaleZH, wantName: "编辑内容", wantDesc: "可编辑应用内容与配置，但不能管理访问权限。"},
		{locale: biz.LocaleEN, wantName: "Edit Content", wantDesc: "Can edit app content and settings, but not access control."},
		{locale: biz.LocaleJA, wantName: "コンテンツ編集", wantDesc: "アプリの内容や設定を編集できますが、アクセス権は管理できません。"},
	}

	for _, tc := range cases {
		t.Run(string(tc.locale), func(t *testing.T) {
			gotName, gotDesc := localizedRBACAccessPolicyDisplay(policy, tc.locale)
			if gotName != tc.wantName || gotDesc != tc.wantDesc {
				t.Fatalf("got (%q, %q) want (%q, %q)", gotName, gotDesc, tc.wantName, tc.wantDesc)
			}
		})
	}
}

func TestLocalizedRBACAccessPolicyDisplayCustomPolicyKeepsStoredValues(t *testing.T) {
	policy := &biz.AccessPolicy{
		PolicyKey:    "app.custom.123",
		IsBuiltin:    false,
		Name:         "Custom Policy",
		Description:  "Custom description",
		ResourceType: biz.RBACResourceTypeApp,
	}

	gotName, gotDesc := localizedRBACAccessPolicyDisplay(policy, biz.LocaleEN)
	if gotName != "Custom Policy" || gotDesc != "Custom description" {
		t.Fatalf("got (%q, %q)", gotName, gotDesc)
	}
}

func TestLocalizedRBACAccessPolicyDisplayBuiltinPolicyNamesAndDescriptions(t *testing.T) {
	cases := []struct {
		name     string
		policy   *biz.AccessPolicy
		locale   biz.Locale
		wantName string
		wantDesc string
	}{
		{
			name:     "app full access zh",
			policy:   &biz.AccessPolicy{PolicyKey: "app.full_access", IsBuiltin: true, ResourceType: biz.RBACResourceTypeApp},
			locale:   biz.LocaleZH,
			wantName: "完全控制",
			wantDesc: "可管理应用的全部操作，包括访问权限。",
		},
		{
			name:     "app view monitoring and access points en",
			policy:   &biz.AccessPolicy{PolicyKey: "app.can_view_and_use", IsBuiltin: true, ResourceType: biz.RBACResourceTypeApp},
			locale:   biz.LocaleEN,
			wantName: "View Monitoring and Access Points",
			wantDesc: "Can view app runs, logs, monitoring data, and access points.",
		},
		{
			name:     "app preview en",
			policy:   &biz.AccessPolicy{PolicyKey: "app.can_preview", IsBuiltin: true, ResourceType: biz.RBACResourceTypeApp},
			locale:   biz.LocaleEN,
			wantName: "Preview App",
			wantDesc: "Can only see the app in the list, without opening details.",
		},
		{
			name:     "app preview ja",
			policy:   &biz.AccessPolicy{PolicyKey: "app.can_preview", IsBuiltin: true, ResourceType: biz.RBACResourceTypeApp},
			locale:   biz.LocaleJA,
			wantName: "アプリをプレビュー",
			wantDesc: "アプリを一覧で見ることだけができ、詳細は開けません。",
		},
		{
			name:     "dataset full access ja",
			policy:   &biz.AccessPolicy{PolicyKey: "dataset.full_access", IsBuiltin: true, ResourceType: biz.RBACResourceTypeDataset},
			locale:   biz.LocaleJA,
			wantName: "完全制御",
			wantDesc: "ナレッジの全操作とアクセス設定を管理できます。",
		},
		{
			name:     "dataset preview en",
			policy:   &biz.AccessPolicy{PolicyKey: "dataset.can_preview", IsBuiltin: true, ResourceType: biz.RBACResourceTypeDataset},
			locale:   biz.LocaleEN,
			wantName: "Preview Knowledge Base",
			wantDesc: "Can only see the knowledge base in the list, without opening details.",
		},
		{
			name:     "dataset preview ja",
			policy:   &biz.AccessPolicy{PolicyKey: "dataset.can_preview", IsBuiltin: true, ResourceType: biz.RBACResourceTypeDataset},
			locale:   biz.LocaleJA,
			wantName: "ナレッジをプレビュー",
			wantDesc: "ナレッジを一覧で見ることだけができ、詳細は開けません。",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotName, gotDesc := localizedRBACAccessPolicyDisplay(tc.policy, tc.locale)
			if gotName != tc.wantName || gotDesc != tc.wantDesc {
				t.Fatalf("got (%q, %q) want (%q, %q)", gotName, gotDesc, tc.wantName, tc.wantDesc)
			}
		})
	}
}

func TestConvertAccessPolicyTemplateToReplyLocalizedBuiltin(t *testing.T) {
	tpl := &biz.AccessPolicyTemplate{
		ID:           "tpl-1",
		ResourceType: biz.RBACResourceTypeApp,
		PolicyKey:    "app.can_edit",
		Name:         "可以编辑",
		Description:  "继承编辑者角色的应用资源权限，不含删除与访问控制配置。",
		IsBuiltin:    true,
	}

	got := convertAccessPolicyTemplateToReply(tpl, biz.LocaleEN)
	if got.Name != "Edit Content" {
		t.Fatalf("got name %q", got.Name)
	}
	if got.Description != "Can edit app content and settings, but not access control." {
		t.Fatalf("got description %q", got.Description)
	}
}

func TestConvertAccessPolicyTemplateToReplyCustomKeepsStoredValues(t *testing.T) {
	tpl := &biz.AccessPolicyTemplate{
		ID:           "tpl-2",
		ResourceType: biz.RBACResourceTypeDataset,
		PolicyKey:    "dataset.custom.123",
		Name:         "Custom Policy",
		Description:  "Custom description",
		IsBuiltin:    false,
	}

	got := convertAccessPolicyTemplateToReply(tpl, biz.LocaleEN)
	if got.Name != "Custom Policy" || got.Description != "Custom description" {
		t.Fatalf("got (%q, %q)", got.Name, got.Description)
	}
}
