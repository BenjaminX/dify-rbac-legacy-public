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

type RBACRole struct {
	ent.Schema
}

func (RBACRole) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.UUID("role_template_id", uuid.UUID{}).Optional().Nillable(),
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

func (RBACRole) Edges() []ent.Edge {
	return nil
}

func (RBACRole) Indexes() []ent.Index {
	return []ent.Index{
		// Tenant-scoped lookups: ListRoles, RoleNameExists, SeedWorkspaceAccessPoliciesFromTemplates.
		index.Fields("tenant_id"),
		// Template-scoped lookups: ensureBuiltinRoles / resourceAdminAccountIDs
		// (role_template_id, tenant_id) and cross-tenant DeleteRoleTemplate /
		// sync-rbac-role-permission (leftmost prefix role_template_id).
		index.Fields("role_template_id", "tenant_id"),
	}
}

func (RBACRole) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_roles",
		},
	}
}
