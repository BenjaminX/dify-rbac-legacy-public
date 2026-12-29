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

// RBACAccessPolicy represents a named, reusable permission bundle applied to
// either apps or knowledge bases. Each policy groups a set of fine-grained
// permission keys and is bound to workspace roles through
// RBACAccessPolicyRoleBinding.
type RBACAccessPolicy struct {
	ent.Schema
}

func (RBACAccessPolicy) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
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

func (RBACAccessPolicy) Edges() []ent.Edge {
	return nil
}

func (RBACAccessPolicy) Indexes() []ent.Index {
	return []ent.Index{
		// policy_key is unique within a tenant and resource_type scope.
		index.Fields("tenant_id", "resource_type", "policy_key").Unique(),
		// Secondary index to speed up listing by tenant + resource_type.
		index.Fields("tenant_id", "resource_type"),
	}
}

func (RBACAccessPolicy) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_access_policies",
		},
	}
}
