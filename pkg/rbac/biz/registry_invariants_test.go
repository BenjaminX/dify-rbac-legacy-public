package biz

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Derivation cannot catch a table that contradicts itself: a policy naming a
// key its resource type does not declare, a role binding pointing at a renamed
// policy, two policies both claiming to grant everything. Consumers skip what
// they cannot resolve — the seed routine does a plain `if !ok { continue }` —
// so a contradiction silently shrinks the result set rather than erroring.
//
// This lives in the test binary because the tables are compile-time constants:
// a violation cannot reach a running server without first failing CI.
type registryCheck struct {
	name string
	run  func() []error
}

var registryChecks = []registryCheck{
	{"permission table", checkPermissionTable},
	{"resource types", checkResourceTypes},
	{"built-in access policies", checkBuiltinAccessPolicies},
	{"creator policy", checkCreatorPolicy},
	{"built-in role permission keys", checkBuiltinRolePermissionKeys},
	{"built-in access policy role bindings", checkBuiltinAccessPolicyRoleBindings},
}

// validateRegistries reports every way the declaration tables disagree with
// each other. It reports all violations rather than the first so a single run
// shows the whole picture.
func validateRegistries() error {
	var all []error
	for _, check := range registryChecks {
		for _, err := range check.run() {
			all = append(all, fmt.Errorf("%s: %w", check.name, err))
		}
	}
	return errors.Join(all...)
}

func checkPermissionTable() []error {
	var errs []error
	seen := make(map[string]struct{}, len(permissions))
	for _, p := range permissions {
		if p.Key == "" {
			errs = append(errs, fmt.Errorf("permission with empty key: %+v", p))
			continue
		}
		if _, dup := seen[p.Key]; dup {
			errs = append(errs, fmt.Errorf("duplicate permission key %q", p.Key))
		}
		seen[p.Key] = struct{}{}

		// A resource type that is neither the workspace nor ACL-scoped drops
		// the key from every whitelist and catalog without any error.
		if p.ResourceType != RBACResourceTypeGlobal && !p.ResourceType.IsACLScoped() {
			errs = append(errs, fmt.Errorf("permission %q declares resource type %q, which is neither the workspace nor an ACL-scoped type", p.Key, p.ResourceType))
		}
		if p.Name == "" || p.Description == "" {
			errs = append(errs, fmt.Errorf("permission %q has no display name or description", p.Key))
		}
	}
	return errs
}

func checkResourceTypes() []error {
	var errs []error
	for resourceType, info := range resourceTypes {
		if resourceType == RBACResourceTypeGlobal {
			errs = append(errs, errors.New("the workspace resource type must not be ACL-scoped"))
		}
		if info.IDParam == "" || info.ACLGroupName == "" || info.ACLGroupDescription == "" {
			errs = append(errs, fmt.Errorf("resource type %q has an incomplete descriptor: %+v", resourceType, info))
		}
		if len(resourceACLKeySets[resourceType]) == 0 {
			errs = append(errs, fmt.Errorf("resource type %q supports access policies but declares no ACL permission keys", resourceType))
		}
	}
	return errs
}

func checkBuiltinAccessPolicies() []error {
	var errs []error
	seen := make(map[AccessPolicyKey]struct{}, len(builtinAccessPolicies))
	for _, p := range builtinAccessPolicies {
		if p.Key == "" {
			errs = append(errs, fmt.Errorf("built-in access policy with empty key: %+v", p))
			continue
		}
		if _, dup := seen[p.Key]; dup {
			errs = append(errs, fmt.Errorf("duplicate built-in access policy key %q", p.Key))
		}
		seen[p.Key] = struct{}{}

		if !p.ResourceType.IsACLScoped() {
			errs = append(errs, fmt.Errorf("built-in access policy %q declares non-ACL resource type %q", p.Key, p.ResourceType))
			continue
		}
		if p.GrantsEveryResourceKey && len(p.PermissionKeys) > 0 {
			errs = append(errs, fmt.Errorf("built-in access policy %q both grants every resource key and lists keys explicitly; the list is silently ignored", p.Key))
		}
		// Catches a key that belongs to the other resource type, which
		// validateAccessPolicyPermissionKeys would reject at runtime but which
		// nothing rejects in the declaration itself.
		if err := validateAccessPolicyPermissionKeys(p.ResourceType, p.Keys()); err != nil {
			errs = append(errs, fmt.Errorf("built-in access policy %q: %w", p.Key, err))
		}
		if len(p.Keys()) == 0 {
			errs = append(errs, fmt.Errorf("built-in access policy %q grants no permission keys", p.Key))
		}
		if p.SeedName == "" || p.SeedDescription == "" {
			errs = append(errs, fmt.Errorf("built-in access policy %q has no seed name or description", p.Key))
		}
		for _, locale := range []Locale{LocaleZH, LocaleEN, LocaleJA} {
			text, ok := p.Text[locale]
			if !ok || text.Name == "" || text.Description == "" {
				errs = append(errs, fmt.Errorf("built-in access policy %q has no display text for locale %q", p.Key, locale))
			}
		}
	}
	return errs
}

// creatorPolicyKey returns the first policy granting every key of its resource
// type, so a second such policy would make the creator's grant depend on
// declaration order.
func checkCreatorPolicy() []error {
	var errs []error
	for resourceType := range resourceTypes {
		var found []AccessPolicyKey
		for _, p := range builtinAccessPolicies {
			if p.ResourceType == resourceType && p.GrantsEveryResourceKey {
				found = append(found, p.Key)
			}
		}
		switch {
		case len(found) == 0:
			errs = append(errs, fmt.Errorf("resource type %q has no policy granting every resource key, so a creator receives nothing", resourceType))
		case len(found) > 1:
			errs = append(errs, fmt.Errorf("resource type %q has %d policies granting every resource key (%v); the creator's policy would depend on declaration order", resourceType, len(found), found))
		}
	}
	return errs
}

// Permission keys and default policies live on the role row itself, so a role
// with no entry, or an entry for a role that does not exist, is no longer
// expressible. What remains checkable is whether the contents are coherent.
func checkBuiltinRolePermissionKeys() []error {
	var errs []error
	codes := make(map[RBACRoleCode]struct{}, len(builtinRBACRoles))
	tags := make(map[RBACRoleTag]struct{}, len(builtinRBACRoles))
	for _, role := range builtinRBACRoles {
		if role.Code == "" || role.Tag == "" || role.Name == "" {
			errs = append(errs, fmt.Errorf("built-in role %+v is missing a code, tag or seed name", role))
		}
		if role.TemplateID == uuid.Nil {
			errs = append(errs, fmt.Errorf("built-in role %q has no template id; every tenant would persist the nil uuid", role.Code))
		}
		if _, dup := codes[role.Code]; dup {
			errs = append(errs, fmt.Errorf("duplicate built-in role code %q", role.Code))
		}
		codes[role.Code] = struct{}{}
		if _, dup := tags[role.Tag]; dup {
			errs = append(errs, fmt.Errorf("duplicate built-in role tag %q; a tag identifies a role to API clients", role.Tag))
		}
		tags[role.Tag] = struct{}{}

		if err := validateRBACRolePermissionKeys(RBACRoleTypeWorkspace, role.PermissionKeys); err != nil {
			errs = append(errs, fmt.Errorf("built-in role %q: %w", role.Code, err))
		}
		seen := make(map[string]struct{}, len(role.PermissionKeys))
		for _, key := range role.PermissionKeys {
			if _, dup := seen[key]; dup {
				errs = append(errs, fmt.Errorf("built-in role %q lists permission key %q twice", role.Code, key))
			}
			seen[key] = struct{}{}
		}
		for _, locale := range []Locale{LocaleZH, LocaleEN, LocaleJA} {
			text, ok := role.Text[locale]
			if !ok || text.Name == "" || text.Description == "" {
				errs = append(errs, fmt.Errorf("built-in role %q has no display text for locale %q", role.Code, locale))
			}
		}
	}
	return errs
}

// A binding naming a policy or role that does not exist is skipped by the
// seed routine without an error, so the default access simply never appears.
func checkBuiltinAccessPolicyRoleBindings() []error {
	var errs []error
	roleTemplateIDs := make(map[string]struct{}, len(builtinRBACRoles))
	for _, role := range builtinRBACRoles {
		roleTemplateIDs[role.TemplateID.String()] = struct{}{}
		for _, policyKey := range role.DefaultAccessPolicies {
			policy, ok := builtinAccessPolicyByKey[policyKey]
			if !ok {
				errs = append(errs, fmt.Errorf("built-in role %q defaults to access policy %q, which is not declared", role.Code, policyKey))
				continue
			}
			// A policy scoped to a resource type is meaningless on a role
			// unless that type still supports access policies.
			if !policy.ResourceType.IsACLScoped() {
				errs = append(errs, fmt.Errorf("built-in role %q defaults to access policy %q, whose resource type %q is not ACL-scoped", role.Code, policyKey, policy.ResourceType))
			}
		}
	}
	seen := make(map[string]struct{})
	for _, binding := range BuiltinAccessPolicyTemplateRoleBindings() {
		if binding == nil {
			errs = append(errs, errors.New("nil role binding"))
			continue
		}
		if _, ok := builtinAccessPolicyByKey[binding.PolicyKey]; !ok {
			errs = append(errs, fmt.Errorf("role binding references undeclared access policy %q", binding.PolicyKey))
		}
		if _, ok := roleTemplateIDs[binding.RoleTemplateID.String()]; !ok {
			errs = append(errs, fmt.Errorf("role binding for policy %q references role template %s, which is not a built-in role", binding.PolicyKey, binding.RoleTemplateID))
		}
		pair := string(binding.PolicyKey) + "|" + binding.RoleTemplateID.String()
		if _, dup := seen[pair]; dup {
			errs = append(errs, fmt.Errorf("duplicate role binding: policy %q to role template %s", binding.PolicyKey, binding.RoleTemplateID))
		}
		seen[pair] = struct{}{}
	}
	return errs
}

func TestRegistriesSatisfyTheirInvariants(t *testing.T) {
	if err := validateRegistries(); err != nil {
		t.Fatalf("registry invariants violated:\n%v", err)
	}
}

// Each check must be able to fail. A check whose failure path is never
// exercised is indistinguishable from one that always returns nil, which is
// how a registry invariant quietly stops guarding anything.
//
// Every case mutates a package-level table and restores it, so they cannot run
// in parallel with each other or with anything else reading these tables.
func TestValidateRegistriesRejects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(t *testing.T)
		wantErr string
	}{
		{
			name: "permission with an unknown resource type",
			mutate: func(t *testing.T) {
				restorePermissions(t, append(permissions, Permission{
					Key: "workflow.acl.edit", ResourceType: RBACResourceType("workflow"),
					Group: CatalogGroupApp, Name: "n", Description: "d",
				}))
			},
			wantErr: "neither the workspace nor an ACL-scoped type",
		},
		{
			name: "duplicate permission key",
			mutate: func(t *testing.T) {
				restorePermissions(t, append(permissions, permissions[0]))
			},
			wantErr: "duplicate permission key",
		},
		{
			name: "policy carrying a key from another resource type",
			mutate: func(t *testing.T) {
				policy := builtinAccessPolicyByKey[AccessPolicyAppCanEdit]
				policy.PermissionKeys = []string{RBACPermissionDatasetACLEdit}
				restorePolicies(t, replacePolicy(policy))
			},
			wantErr: "unsupported access policy permission key",
		},
		{
			name: "two policies granting every key for one resource type",
			mutate: func(t *testing.T) {
				policy := builtinAccessPolicyByKey[AccessPolicyAppCanEdit]
				policy.GrantsEveryResourceKey = true
				policy.PermissionKeys = nil
				restorePolicies(t, replacePolicy(policy))
			},
			wantErr: "policies granting every resource key",
		},
		{
			name: "no policy granting every key for one resource type",
			mutate: func(t *testing.T) {
				policy := builtinAccessPolicyByKey[AccessPolicyAppFullAccess]
				policy.GrantsEveryResourceKey = false
				policy.PermissionKeys = []string{RBACPermissionAppACLEdit}
				restorePolicies(t, replacePolicy(policy))
			},
			wantErr: "no policy granting every resource key",
		},
		{
			name: "role holding a permission key that does not exist",
			mutate: func(t *testing.T) {
				restoreRoles(t, mutateRole(RBACRoleCodeWorkspaceEditor, func(r *builtinRBACRoleDef) {
					r.PermissionKeys = []string{"app.acl.edit_typo"}
				}))
			},
			wantErr: "unsupported permission key",
		},
		{
			name: "role defaulting to an access policy that does not exist",
			mutate: func(t *testing.T) {
				restoreRoles(t, mutateRole(RBACRoleCodeWorkspaceEditor, func(r *builtinRBACRoleDef) {
					r.DefaultAccessPolicies = []AccessPolicyKey{"dataset.can_edti"}
				}))
			},
			wantErr: "which is not declared",
		},
		{
			name: "two roles sharing a template id",
			mutate: func(t *testing.T) {
				restoreRoles(t, mutateRole(RBACRoleCodeWorkspaceEditor, func(r *builtinRBACRoleDef) {
					r.TemplateID = BuiltinRBACRoleTemplateID(RBACRoleCodeWorkspaceOwner)
				}))
			},
			wantErr: "duplicate role binding",
		},
		{
			name: "role missing a locale",
			mutate: func(t *testing.T) {
				restoreRoles(t, mutateRole(RBACRoleCodeWorkspaceEditor, func(r *builtinRBACRoleDef) {
					text := LocalizedTextSet{}
					for locale, v := range r.Text {
						if locale != LocaleJA {
							text[locale] = v
						}
					}
					r.Text = text
				}))
			},
			wantErr: `no display text for locale "ja"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate(t)
			err := validateRegistries()
			if err == nil {
				t.Fatalf("validateRegistries accepted %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateRegistries error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// The role bindings are a separate table keyed by policy key, so a renamed
// policy leaves them pointing at nothing. Before the key was typed this was
// the mutation the whole suite missed; the type now catches a typo at compile
// time and this catches a policy that is deleted or renamed wholesale.
func TestValidateRegistriesRejectsBindingToUnknownPolicy(t *testing.T) {
	remaining := make([]BuiltinAccessPolicy, 0, len(builtinAccessPolicies))
	for _, p := range builtinAccessPolicies {
		if p.Key != AccessPolicyAppCanPreview {
			remaining = append(remaining, p)
		}
	}
	restorePolicies(t, remaining)

	err := validateRegistries()
	if err == nil {
		t.Fatal("validateRegistries accepted a role binding pointing at a deleted policy")
	}
	if !strings.Contains(err.Error(), "undeclared access policy") {
		t.Fatalf("validateRegistries error = %v, want it to mention an undeclared access policy", err)
	}
}

func replacePolicy(replacement BuiltinAccessPolicy) []BuiltinAccessPolicy {
	out := make([]BuiltinAccessPolicy, 0, len(builtinAccessPolicies))
	for _, p := range builtinAccessPolicies {
		if p.Key == replacement.Key {
			out = append(out, replacement)
			continue
		}
		out = append(out, p)
	}
	return out
}

// restorePolicies swaps the policy table and the index derived from it,
// restoring both when the test ends.
func restorePolicies(t *testing.T, replacement []BuiltinAccessPolicy) {
	t.Helper()
	originalList, originalIndex := builtinAccessPolicies, builtinAccessPolicyByKey
	index := make(map[AccessPolicyKey]BuiltinAccessPolicy, len(replacement))
	for _, p := range replacement {
		index[p.Key] = p
	}
	builtinAccessPolicies, builtinAccessPolicyByKey = replacement, index
	t.Cleanup(func() {
		builtinAccessPolicies, builtinAccessPolicyByKey = originalList, originalIndex
	})
}

func restorePermissions(t *testing.T, replacement []Permission) {
	t.Helper()
	original := permissions
	permissions = replacement
	t.Cleanup(func() { permissions = original })
}

// mutateRole returns the role table with one role's row altered.
func mutateRole(code RBACRoleCode, apply func(*builtinRBACRoleDef)) []builtinRBACRoleDef {
	out := make([]builtinRBACRoleDef, 0, len(builtinRBACRoles))
	for _, role := range builtinRBACRoles {
		if role.Code == code {
			apply(&role)
		}
		out = append(out, role)
	}
	return out
}

// restoreRoles swaps the role table and the indexes derived from it,
// restoring all of them when the test ends.
func restoreRoles(t *testing.T, replacement []builtinRBACRoleDef) {
	t.Helper()
	originalList := builtinRBACRoles
	originalByCode, originalByTemplateID := builtinRoleByCode, builtinRoleByTemplateID

	byCode := make(map[RBACRoleCode]builtinRBACRoleDef, len(replacement))
	byTemplateID := make(map[string]builtinRBACRoleDef, len(replacement))
	for _, role := range replacement {
		byCode[role.Code] = role
		byTemplateID[role.TemplateID.String()] = role
	}
	builtinRBACRoles = replacement
	builtinRoleByCode, builtinRoleByTemplateID = byCode, byTemplateID

	t.Cleanup(func() {
		builtinRBACRoles = originalList
		builtinRoleByCode, builtinRoleByTemplateID = originalByCode, originalByTemplateID
	})
}
