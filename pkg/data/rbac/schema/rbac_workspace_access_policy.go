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

// RBACWorkspaceAccessPolicy is the attachment between a tenant (workspace)
// and a tenant-level access policy, representing the workspace-level
// default Access Rule (PRD §3.3.3). It is analogous to
// `rbac_resource_access_policies` but scoped to the whole tenant rather
// than a single app/dataset.
//
// Query semantics (PRD §3.3.5): when the per-resource attachment is
// absent, the TestPermission path and the UI matrix fall back to the
// workspace-level attachment + its bindings.
type RBACWorkspaceAccessPolicy struct {
	ent.Schema
}

func (RBACWorkspaceAccessPolicy) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Unique().Default(uuid.New),
		field.UUID("tenant_id", uuid.UUID{}),
		field.Enum("resource_type").Values("app", "dataset", "agent"),
		field.UUID("access_policy_id", uuid.UUID{}),
		field.Time("created_at").Default(schemautil.CurrentUTC),
	}
}

func (RBACWorkspaceAccessPolicy) Edges() []ent.Edge {
	return nil
}

func (RBACWorkspaceAccessPolicy) Indexes() []ent.Index {
	return []ent.Index{
		// One attachment per (tenant, resource_type, policy).
		index.Fields("tenant_id", "resource_type", "access_policy_id").Unique(),
		// List workspace attachments for a tenant + resource_type.
		index.Fields("tenant_id", "resource_type"),
		// Cascade cleanup when the upstream access policy is deleted.
		index.Fields("access_policy_id"),
	}
}

func (RBACWorkspaceAccessPolicy) Annotations() []entschema.Annotation {
	return []entschema.Annotation{
		entsql.Annotation{
			Table: "rbac_workspace_access_policies",
		},
	}
}
