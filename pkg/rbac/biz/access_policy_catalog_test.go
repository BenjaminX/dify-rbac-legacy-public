package biz

import (
	"slices"
	"testing"
)

// The tests below iterate the registry rather than naming policy keys, so a
// policy added to the table is covered automatically.

func TestEveryBuiltinAccessPolicyIsFullyDescribed(t *testing.T) {
	for _, p := range builtinAccessPolicies {
		if p.Key == "" {
			t.Fatalf("policy with empty key: %+v", p)
		}
		if !p.ResourceType.IsACLScoped() {
			t.Errorf("%s: declares non-ACL resource type %q", p.Key, p.ResourceType)
		}
		if p.SeedName == "" || p.SeedDescription == "" {
			t.Errorf("%s: missing seed name/description", p.Key)
		}
		if len(p.Keys()) == 0 {
			t.Errorf("%s: grants no permission keys", p.Key)
		}
		for _, key := range p.Keys() {
			if perm, ok := LookupPermission(key); !ok || !perm.IsResourceACL() || perm.ResourceType != p.ResourceType {
				t.Errorf("%s: grants %q which is not a resource ACL key of %s", p.Key, key, p.ResourceType)
			}
		}
		for _, locale := range []Locale{LocaleZH, LocaleEN, LocaleJA} {
			text, ok := p.Text[locale]
			if !ok || text.Name == "" || text.Description == "" {
				t.Errorf("%s: missing display text for locale %q", p.Key, locale)
			}
		}
	}
}

func TestBuiltinAccessPolicyKeysAreUnique(t *testing.T) {
	seen := map[AccessPolicyKey]struct{}{}
	for _, p := range builtinAccessPolicies {
		if _, dup := seen[p.Key]; dup {
			t.Fatalf("duplicate policy key %q", p.Key)
		}
		seen[p.Key] = struct{}{}
	}
}

// Every resource type must have a full-access policy that grants every ACL
// key of that type, and it must stay in sync automatically as keys are added.
func TestFullAccessPoliciesGrantEveryResourceACLKey(t *testing.T) {
	for resourceType := range resourceTypes {
		var full *BuiltinAccessPolicy
		for i := range builtinAccessPolicies {
			p := &builtinAccessPolicies[i]
			if p.ResourceType == resourceType && p.GrantsEveryResourceKey {
				full = p
				break
			}
		}
		if full == nil {
			t.Fatalf("%s has no full-access policy", resourceType)
		}
		want := ListAccessPolicyPermissionKeys(resourceType)
		got := full.Keys()
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s full-access policy = %v, want %v", full.Key, got, want)
		}
	}
}

func TestAppCanEditGrantsAccessPointViewOnly(t *testing.T) {
	policy := builtinAccessPolicyByKey[AccessPolicyAppCanEdit]
	if !slices.Contains(policy.Keys(), RBACPermissionAppACLAccessPointView) {
		t.Fatalf("%s missing %q", AccessPolicyAppCanEdit, RBACPermissionAppACLAccessPointView)
	}
	if slices.Contains(policy.Keys(), RBACPermissionAppACLAccessPointManage) {
		t.Fatalf("%s must not grant %q", AccessPolicyAppCanEdit, RBACPermissionAppACLAccessPointManage)
	}
}

func TestAppCanViewAndUseGrantsAccessPointViewOnly(t *testing.T) {
	policy := builtinAccessPolicyByKey[AccessPolicyAppCanViewAndUse]
	if !slices.Contains(policy.Keys(), RBACPermissionAppACLAccessPointView) {
		t.Fatalf("%s missing %q", AccessPolicyAppCanViewAndUse, RBACPermissionAppACLAccessPointView)
	}
	if slices.Contains(policy.Keys(), RBACPermissionAppACLAccessPointManage) {
		t.Fatalf("%s should not grant %q", AccessPolicyAppCanViewAndUse, RBACPermissionAppACLAccessPointManage)
	}
}

func TestAgentCanEditGrantsTestAndRun(t *testing.T) {
	policy := builtinAccessPolicyByKey[AccessPolicyAgentCanEdit]
	if !slices.Contains(policy.Keys(), RBACPermissionAgentACLTestAndRun) {
		t.Fatalf("%s missing %q", AccessPolicyAgentCanEdit, RBACPermissionAgentACLTestAndRun)
	}
}

func TestLookupBuiltinAccessPolicy(t *testing.T) {
	for _, p := range builtinAccessPolicies {
		got, ok := LookupBuiltinAccessPolicy(string(p.Key))
		if !ok {
			t.Fatalf("lookup miss for declared key %q", p.Key)
		}
		if got.Key != p.Key {
			t.Fatalf("lookup returned %q for key %q", got.Key, p.Key)
		}
	}
	if _, ok := LookupBuiltinAccessPolicy("not.a.policy"); ok {
		t.Fatal("unknown policy key returned ok=true")
	}
}

func TestBuiltinAccessPoliciesDerivedFromRegistry(t *testing.T) {
	defs := BuiltinAccessPolicies()
	if len(defs) != len(builtinAccessPolicies) {
		t.Fatalf("BuiltinAccessPolicies() returned %d, registry has %d", len(defs), len(builtinAccessPolicies))
	}
	for i, def := range defs {
		p := builtinAccessPolicies[i]
		if def.PolicyKey != string(p.Key) || def.ResourceType != p.ResourceType ||
			def.Name != p.SeedName || def.Description != p.SeedDescription {
			t.Fatalf("BuiltinAccessPolicies()[%d] = %+v does not match registry row %+v", i, def, p)
		}
		if !slices.Equal(def.PermissionKeys, p.Keys()) {
			t.Fatalf("BuiltinAccessPolicies()[%d] permission keys mismatch", i)
		}
	}
}

func TestReservedNameRejectsCustomPolicyWithBuiltinName(t *testing.T) {
	for _, p := range builtinAccessPolicies {
		if !isReservedBuiltinAccessPolicyDisplayName(p.ResourceType, p.SeedName) {
			t.Errorf("%s: seed name %q is not reserved", p.Key, p.SeedName)
		}
		for locale, text := range p.Text {
			if !isReservedBuiltinAccessPolicyDisplayName(p.ResourceType, text.Name) {
				t.Errorf("%s: %s display name %q is not reserved", p.Key, locale, text.Name)
			}
		}
	}
}
