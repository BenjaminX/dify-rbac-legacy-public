package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/data/schemautil"
)

type RBACRoleTemplate struct {
	ent.Schema
}

func (RBACRoleTemplate) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.Enum("type").Values("workspace", "app", "dataset"),
		field.Enum("category").Values("global_system_default", "global_custom").Default("global_custom"),
		field.String("name").NotEmpty(),
		field.String("description").Default(""),
		field.JSON("permission_keys", []string{}).Default([]string{}),
		field.Bool("is_builtin").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
		field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC),
	}
}

func (RBACRoleTemplate) Edges() []ent.Edge {
	return nil
}

func (RBACRoleTemplate) Indexes() []ent.Index {
	return nil
}

func (RBACRoleTemplate) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_role_templates",
		},
	}
}
