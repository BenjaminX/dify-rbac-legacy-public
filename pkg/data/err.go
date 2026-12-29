package data

import (
	"github.com/langgenius/rbac/pkg/data/rbac/ent"
)

func IsNotFound(err error) bool {
	return ent.IsNotFound(err)
}
