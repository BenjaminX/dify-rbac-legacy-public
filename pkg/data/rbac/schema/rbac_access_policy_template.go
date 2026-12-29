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

// RBACAccessPolicyTemplate is the system-wide blueprint for access policies.
// Each tenant derives its concrete RBACAccessPolicy rows from this table at
// bootstrap; administrators can edit / add templates to change the defaults
// every new tenant inherits.
//
// The schema mirrors RBACAccessPolicy but drops the `tenant_id` column,
// keeping `policy_key` unique within a `resource_type` scope.
type RBACAccessPolicyTemplate struct {
	ent.Schema
}

func (RBACAccessPolicyTemplate) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.Enum("resource_type").Values("app", "dataset", "agent"),
		field.String("policy_key").NotEmpty(),
		field.String("name").NotEmpty(),
		field.String("description").Default(""),
		field.JSON("permission_keys", []string{}).Default([]string{}),
		field.Bool("is_builtin").Default(false),
		field.Enum("category").Values("global_system_default", "global_custom").Default("global_custom"),
		field.Time("created_at").Default(schemautil.CurrentUTC),
		field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC),
	}
}

func (RBACAccessPolicyTemplate) Edges() []ent.Edge {
	return nil
}

func (RBACAccessPolicyTemplate) Indexes() []ent.Index {
	return []ent.Index{
		// policy_key is unique per resource_type across the system.
		index.Fields("resource_type", "policy_key").Unique(),
	}
}

func (RBACAccessPolicyTemplate) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_access_policy_templates",
		},
	}
}
