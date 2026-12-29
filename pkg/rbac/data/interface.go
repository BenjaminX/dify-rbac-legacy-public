package data

import enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"

// EnterpriseData exposes the enterprise client needed by RBAC repos without
// depending on the concrete enterprise/data.Data type.
type EnterpriseData interface {
	EnterpriseClient() *enterprise_ent.Client
}
