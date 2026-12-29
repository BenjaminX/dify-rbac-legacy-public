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

// RBACResourceWhitelistScope stores the effective access scope for a
// resource whitelist. The member table keeps the account set; this table
// keeps resource-level whitelist flags as a single row per resource.
type RBACResourceWhitelistScope struct {
	ent.Schema
}

func (RBACResourceWhitelistScope) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.String("resource_type").NotEmpty(),
		field.UUID("resource_id", uuid.UUID{}),
		field.Enum("scope").Values("all", "specific", "only_me").Default("specific"),
		field.Bool("automatic_include_workspace_members").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
		field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC),
	}
}

func (RBACResourceWhitelistScope) Edges() []ent.Edge {
	return nil
}

func (RBACResourceWhitelistScope) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "resource_type", "resource_id").Unique(),
	}
}

func (RBACResourceWhitelistScope) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_resource_whitelist_scopes",
		},
	}
}
