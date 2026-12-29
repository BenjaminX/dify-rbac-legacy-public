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

// RBACWorkspaceAccessPolicyRoleBinding binds a workspace role to a
// workspace-level access-policy attachment (see RBACWorkspaceAccessPolicy).
// Mirrors RBACAccessPolicyRoleBinding but anchored to the workspace-level
// attachment table.
type RBACWorkspaceAccessPolicyRoleBinding struct {
	ent.Schema
}

func (RBACWorkspaceAccessPolicyRoleBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		// workspace_access_policy_id references rbac_workspace_access_policies.id.
		field.UUID("workspace_access_policy_id", uuid.UUID{}),
		field.UUID("role_id", uuid.UUID{}),
		field.Bool("is_locked").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACWorkspaceAccessPolicyRoleBinding) Edges() []ent.Edge {
	return nil
}

func (RBACWorkspaceAccessPolicyRoleBinding) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("workspace_access_policy_id", "role_id").Unique(),
		index.Fields("role_id"),
	}
}

func (RBACWorkspaceAccessPolicyRoleBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_workspace_access_policy_role_bindings",
		},
	}
}
