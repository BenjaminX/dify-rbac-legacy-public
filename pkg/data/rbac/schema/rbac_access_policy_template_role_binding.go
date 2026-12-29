package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/data/schemautil"
)

// RBACAccessPolicyTemplateRoleBinding is the admin-console seed of default
// role templates attached to an `rbac_access_policy_templates` row. When a
// new tenant is bootstrapped, the bootstrap routine copies these bindings
// into the tenant's workspace-level rbac_workspace_access_policy_role_bindings
// so that every new workspace inherits the same default "policy -> roles"
// mapping defined at the admin console (PRD §3.2.4).
//
// Only role-template bindings are stored at the template level — PRD
// §3.2.4 says "管理后台: 仅可绑定角色".
type RBACAccessPolicyTemplateRoleBinding struct {
	ent.Schema
}

func (RBACAccessPolicyTemplateRoleBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		// access_policy_template_id references rbac_access_policy_templates.id.
		field.UUID("access_policy_template_id", uuid.UUID{}),
		field.UUID("role_template_id", uuid.UUID{}),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACAccessPolicyTemplateRoleBinding) Edges() []ent.Edge {
	return nil
}

func (RBACAccessPolicyTemplateRoleBinding) Indexes() []ent.Index {
	return []ent.Index{
		// One row per (template, role_template_id).
		index.Fields("access_policy_template_id", "role_template_id").Unique(),
		// Fast lookup when a role template is deleted so all of its
		// template-level bindings can be cleaned in one statement.
		index.Fields("role_template_id"),
	}
}

func (RBACAccessPolicyTemplateRoleBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_access_policy_template_role_bindings",
		},
	}
}
