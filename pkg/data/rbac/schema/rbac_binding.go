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

type RBACBinding struct {
	ent.Schema
}

func (RBACBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.UUID("account_id", uuid.UUID{}),
		field.UUID("role_id", uuid.UUID{}),
		field.Time("created_at").Default(schemautil.CurrentUTC),
		field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC),
	}
}

func (RBACBinding) Edges() []ent.Edge {
	return nil
}

func (RBACBinding) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "account_id", "role_id").Unique(),
		// Role-dimension lookups within a tenant: CountBindingsByRoleID,
		// DeleteRole, ListBindingsByRoleID(Page), and resourceAdminAccountIDs.
		index.Fields("tenant_id", "role_id"),
		// Cross-tenant account-dimension lookups: POST /inner/api/rbac/accounts/rbac-roles
		// (WHERE account_id = ? AND tenant_id IN (...)).
		index.Fields("account_id", "tenant_id"),
	}
}

func (RBACBinding) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_bindings",
		},
	}
}
