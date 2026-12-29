package server

import (
	"context"
	"testing"

	logmw "github.com/langgenius/rbac/pkg/util/log"
)

func TestEnrichInnerContext_SetsIdentity(t *testing.T) {
	ctx := enrichInnerContext(context.Background(), "tenant-1", "account-1")

	id := logmw.IdentityFromContext(ctx)
	if id == nil {
		t.Fatal("expected identity to be set on context")
	}
	if id.TenantID != "tenant-1" {
		t.Errorf("identity.tenant_id = %q, want tenant-1", id.TenantID)
	}
	if id.UserID != "account-1" {
		t.Errorf("identity.user_id = %q, want account-1", id.UserID)
	}
	if id.UserType != "inner" {
		t.Errorf("identity.user_type = %q, want inner", id.UserType)
	}
}

func TestEnrichInnerContext_EmptyIDsIsNoop(t *testing.T) {
	ctx := enrichInnerContext(context.Background(), "  ", "")
	if id := logmw.IdentityFromContext(ctx); id != nil && !id.IsEmpty() {
		t.Fatalf("expected no identity for empty tenant/account ids, got %+v", id)
	}
}
