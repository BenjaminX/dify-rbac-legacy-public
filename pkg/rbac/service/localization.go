package service

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	khttp "github.com/go-kratos/kratos/v2/transport/http"

	"github.com/langgenius/rbac/pkg/rbac/biz"
)

// biz declares the display text for every built-in entity alongside the entity
// itself. This file owns only locale resolution: reading the language a request
// asks for and handing it to biz.

func resolveRBACLocaleFromContext(ctx context.Context) biz.Locale {
	if req, ok := khttp.RequestFromServerContext(ctx); ok {
		return resolveRBACLocaleFromRequest(req)
	}
	return biz.LocaleEN
}

func resolveRBACLocaleFromRequest(r *http.Request) biz.Locale {
	if r == nil {
		return biz.LocaleEN
	}
	if locale := resolveRBACLocaleFromLanguageParam(r.URL.Query().Get("language")); locale != biz.LocaleUnknown {
		return locale
	}
	return resolveRBACLocaleFromAcceptLanguageHeader(r.Header.Get("Accept-Language"))
}

func parseAcceptLanguageHeader(value string) string {
	language := strings.ToLower(strings.TrimSpace(value))
	primary, _, _ := strings.Cut(language, ",")
	primary, _, _ = strings.Cut(primary, ";")
	return strings.TrimSpace(primary)
}

func resolveRBACLocaleFromAcceptLanguageHeader(value string) biz.Locale {
	switch parseAcceptLanguageHeader(value) {
	case "en", "en-us", "en-gb":
		return biz.LocaleEN
	case "ja", "ja-jp":
		return biz.LocaleJA
	case "zh", "zh-cn", "zh-hans":
		return biz.LocaleZH
	default:
		return biz.LocaleEN
	}
}

func resolveRBACLocaleFromLanguageParam(language string) biz.Locale {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "en":
		return biz.LocaleEN
	case "ja":
		return biz.LocaleJA
	case "zh":
		return biz.LocaleZH
	default:
		return biz.LocaleUnknown
	}
}

func splitCopySuffix(name string) (base string, suffix string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(name))
	if len(fields) < 2 {
		return strings.TrimSpace(name), "", false
	}
	if strings.EqualFold(fields[len(fields)-1], "copy") {
		return strings.Join(fields[:len(fields)-1], " "), "copy", true
	}
	n, err := strconv.Atoi(fields[len(fields)-1])
	if err != nil || n < 2 {
		return strings.TrimSpace(name), "", false
	}
	if !strings.EqualFold(fields[len(fields)-2], "copy") {
		return strings.TrimSpace(name), "", false
	}
	return strings.Join(fields[:len(fields)-2], " "), fmt.Sprintf("copy %d", n), true
}

func localizedRBACRoleDisplay(role *biz.RBACRole, locale biz.Locale) (string, string) {
	if role == nil {
		return "", ""
	}
	templateID := strings.TrimSpace(role.RoleTemplateID)
	if templateID == "" && !role.IsBuiltin {
		return role.Name, role.Description
	}
	code, ok := biz.BuiltinRBACRoleCodeByTemplateID(templateID)
	if !ok {
		return role.Name, role.Description
	}
	if text, ok := biz.BuiltinRBACRoleText(code, locale); ok {
		_, copySuffix, hasCopySuffix := splitCopySuffix(role.Name)
		displayName := text.Name
		if hasCopySuffix {
			displayName = fmt.Sprintf("%s %s", displayName, copySuffix)
		}
		return displayName, text.Description
	}
	return role.Name, role.Description
}

func localizedRBACRoleTemplateDisplay(role *biz.RBACRoleTemplate, locale biz.Locale) (string, string) {
	if role == nil {
		return "", ""
	}
	if !role.IsBuiltin {
		return role.Name, role.Description
	}
	code, ok := biz.BuiltinRBACRoleCodeByTemplateID(role.ID)
	if !ok {
		return role.Name, role.Description
	}
	if text, ok := biz.BuiltinRBACRoleText(code, locale); ok {
		return text.Name, text.Description
	}
	return role.Name, role.Description
}

func localizedRBACAccessPolicyDisplay(policy *biz.AccessPolicy, locale biz.Locale) (string, string) {
	if policy == nil {
		return "", ""
	}
	if !policy.IsBuiltin {
		return policy.Name, policy.Description
	}
	def, ok := biz.LookupBuiltinAccessPolicy(policy.PolicyKey)
	if !ok {
		return policy.Name, policy.Description
	}
	if text, ok := def.Text.Resolve(locale); ok {
		return text.Name, text.Description
	}
	return policy.Name, policy.Description
}

func localizedPermissionDisplay(permission biz.Permission, locale biz.Locale) (string, string) {
	if text, ok := biz.ResolvePermissionText(permission.Key, locale); ok {
		return text.Name, text.Description
	}
	return permission.Name, permission.Description
}
