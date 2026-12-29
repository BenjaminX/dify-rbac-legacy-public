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

// RBACWorkspaceAccessPolicyMemberBinding binds an account directly to a
// workspace-level access-policy attachment (see RBACWorkspaceAccessPolicy).
type RBACWorkspaceAccessPolicyMemberBinding struct {
	ent.Schema
}

func (RBACWorkspaceAccessPolicyMemberBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("workspace_access_policy_id", uuid.UUID{}),
		field.UUID("account_id", uuid.UUID{}),
		field.Bool("is_locked").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACWorkspaceAccessPolicyMemberBinding) Edges() []ent.Edge {
	return nil
}

func (RBACWorkspaceAccessPolicyMemberBinding) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("workspace_access_policy_id", "account_id").Unique(),
		index.Fields("account_id"),
	}
}

func (RBACWorkspaceAccessPolicyMemberBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_workspace_access_policy_member_bindings",
		},
	}
}
