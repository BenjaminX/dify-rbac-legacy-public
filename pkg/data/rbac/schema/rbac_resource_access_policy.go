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

// RBACResourceAccessPolicy is the attachment between a concrete resource
// (app or knowledge base) and a tenant-level access policy. It is created
// on demand the first time a role/member binding is configured for the
// (resource, policy) pair, and cascaded-deleted by the repository layer
// when the upstream access policy is deleted.
//
// Role/member bindings hang off this attachment so the same policy can
// carry different role lists on different apps/datasets. Future principal
// types (e.g. CLI access tokens) should add their own attachment table
// alongside this one rather than widening it.
type RBACResourceAccessPolicy struct {
	ent.Schema
}

func (RBACResourceAccessPolicy) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.Enum("resource_type").Values("app", "dataset", "agent"),
		field.UUID("resource_id", uuid.UUID{}),
		field.UUID("access_policy_id", uuid.UUID{}),
		field.Bool("is_default").Default(false),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACResourceAccessPolicy) Edges() []ent.Edge {
	return nil
}

func (RBACResourceAccessPolicy) Indexes() []ent.Index {
	return []ent.Index{
		// One attachment per (tenant, resource, policy) triple.
		index.Fields("tenant_id", "resource_type", "resource_id", "access_policy_id").Unique(),
		// "List attachments for this resource" — drives the per-resource
		// matrix endpoint.
		index.Fields("tenant_id", "resource_type", "resource_id"),
		// "Which resources is this policy attached to" — used by the
		// DeleteAccessPolicy cascade.
		index.Fields("access_policy_id"),
	}
}

func (RBACResourceAccessPolicy) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_resource_access_policies",
		},
	}
}
