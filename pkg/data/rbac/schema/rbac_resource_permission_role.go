package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	entschema "entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type RBACResourcePermissionRole struct {
	ent.Schema
}

func (RBACResourcePermissionRole) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("resource_permission_id", uuid.UUID{}),
		field.UUID("role_id", uuid.UUID{}),
	}
}

func (RBACResourcePermissionRole) Edges() []ent.Edge {
	return nil
}

func (RBACResourcePermissionRole) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("resource_permission_id", "role_id").Unique(),
	}
}

func (RBACResourcePermissionRole) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_resource_permission_roles",
		},
	}
}
