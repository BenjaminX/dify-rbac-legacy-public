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

type RBACResourceWhitelistMember struct {
	ent.Schema
}

func (RBACResourceWhitelistMember) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.String("resource_type").NotEmpty(),
		field.UUID("resource_id", uuid.UUID{}),
		field.UUID("account_id", uuid.UUID{}),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACResourceWhitelistMember) Edges() []ent.Edge {
	return nil
}

func (RBACResourceWhitelistMember) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "resource_type", "resource_id", "account_id").Unique(),
		index.Fields("tenant_id", "resource_type", "resource_id"),
		// Account-dimension queries within a tenant:
		//   - DeleteMemberAccessPolicyBindings: (tenant_id, account_id)
		//   - ListResourceWhitelistResourceIDs: (tenant_id, account_id, resource_type)
		// Explicit StorageKey keeps the identifier <= 63 bytes for PostgreSQL and MySQL.
		index.Fields("tenant_id", "account_id", "resource_type").
			StorageKey("idx_rbac_whitelist_member_tenant_account_type"),
	}
}

func (RBACResourceWhitelistMember) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_resource_whitelist_members",
		},
	}
}
