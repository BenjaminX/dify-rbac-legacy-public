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

// RBACAccessPolicyRoleBinding binds a workspace role to a
// resource-access-policy attachment (one specific (resource, policy)
// pair). Scoping data like tenant_id / resource_type / resource_id /
// access_policy_id lives on the attachment row and is not duplicated
// here.
type RBACAccessPolicyRoleBinding struct {
	ent.Schema
}

func (RBACAccessPolicyRoleBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		// resource_access_policy_id references rbac_resource_access_policies.id.
		// Cascade cleanup is performed by the repository layer (see
		// DeleteAccessPolicy / DeleteRole).
		field.UUID("resource_access_policy_id", uuid.UUID{}),
		field.UUID("role_id", uuid.UUID{}),
		field.Bool("is_locked").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACAccessPolicyRoleBinding) Edges() []ent.Edge {
	return nil
}

func (RBACAccessPolicyRoleBinding) Indexes() []ent.Index {
	return []ent.Index{
		// One row per (attachment, role_id).
		index.Fields("resource_access_policy_id", "role_id").Unique(),
		// Fast lookup when a role is deleted so all its bindings can be
		// cleaned in one statement.
		index.Fields("role_id"),
	}
}

func (RBACAccessPolicyRoleBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_access_policy_role_bindings",
		},
	}
}
