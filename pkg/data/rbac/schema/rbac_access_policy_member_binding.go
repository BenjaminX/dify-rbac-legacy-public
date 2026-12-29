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

// RBACAccessPolicyMemberBinding binds an individual member (Dify account)
// to a resource-access-policy attachment. Scoping data lives on the
// attachment row; each binding row is just the (attachment, account)
// edge.
type RBACAccessPolicyMemberBinding struct {
	ent.Schema
}

func (RBACAccessPolicyMemberBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		// resource_access_policy_id references rbac_resource_access_policies.id.
		field.UUID("resource_access_policy_id", uuid.UUID{}),
		field.UUID("account_id", uuid.UUID{}),
		field.Bool("is_locked").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACAccessPolicyMemberBinding) Edges() []ent.Edge {
	return nil
}

func (RBACAccessPolicyMemberBinding) Indexes() []ent.Index {
	return []ent.Index{
		// One row per (attachment, account_id).
		index.Fields("resource_access_policy_id", "account_id").Unique(),
		// Fast "which attachments does this account appear in" lookup.
		index.Fields("account_id"),
	}
}

func (RBACAccessPolicyMemberBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_access_policy_member_bindings",
		},
	}
}
