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

type RBACAudit struct {
	ent.Schema
}

func (RBACAudit) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.UUID("account_id", uuid.UUID{}),
		field.String("event_type").NotEmpty(),
		field.String("resource_type").NotEmpty(),
		field.String("action").NotEmpty(),
		field.JSON("detail", map[string]any{}).Optional(),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACAudit) Edges() []ent.Edge {
	return nil
}

func (RBACAudit) Indexes() []ent.Index {
	return []ent.Index{
		// Bootstrap marker existence checks (hasAccessPolicyBootstrapMarker /
		// hasWorkspaceAccessPolicyBootstrapMarker) and tenant audit lookups.
		// Kept to 2 columns to stay well below MySQL/TiDB utf8mb4 3072-byte key limit.
		index.Fields("tenant_id", "event_type"),
	}
}

func (RBACAudit) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_audits",
		},
	}
}
