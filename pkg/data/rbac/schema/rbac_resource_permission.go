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

type RBACResourcePermission struct {
	ent.Schema
}

func (RBACResourcePermission) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.String("resource_type").NotEmpty(),
		field.UUID("resource_id", uuid.UUID{}),
		field.String("action").NotEmpty(),
		field.Time("created_at").Default(schemautil.CurrentUTC),
		field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC),
	}
}

func (RBACResourcePermission) Edges() []ent.Edge {
	return nil
}

func (RBACResourcePermission) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "resource_type", "resource_id", "action").Unique(),
	}
}

func (RBACResourcePermission) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_resource_permissions",
		},
	}
}
