package service

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/langgenius/rbac/pkg/rbac/biz"
	berrors "github.com/langgenius/rbac/pkg/rbac/errors"
)

// HeaderInnerAPIKey is the request header the gateway RBAC filter uses to
// authenticate itself when calling the inner check-access endpoint.
const HeaderInnerAPIKey = "Enterprise-Api-Secret-Key"

// InnerCheckAccessRequest is the JSON body accepted by the inner check-access
// endpoint. AccountID is required; TenantID falls back to the administrator
// configured default workspace when empty.
type InnerCheckAccessRequest struct {
	AccountID    string `json:"account_id"`
	TenantID     string `json:"tenant_id,omitempty"`
	Scene        string `json:"scene"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceID   string `json:"resource_id,omitempty"`
}

// InnerCheckAccessResponse mirrors the subset of the CheckAccess result
// needed by the gateway filter.
type InnerCheckAccessResponse struct {
	Allowed        bool     `json:"allowed"`
	Scene          string   `json:"scene"`
	TenantID       string   `json:"tenant_id"`
	ResourceType   string   `json:"resource_type,omitempty"`
	ResourceID     string   `json:"resource_id,omitempty"`
	AccountRoleIds []string `json:"account_role_ids"`
	MatchedRoleIds []string `json:"matched_role_ids"`
	Reason         string   `json:"reason,omitempty"`
}

// NewInnerCheckAccessHandler returns a plain http.Handler that performs an
// RBAC check without any kratos middleware involvement. The gateway RBAC
// filter calls this endpoint with the shared API secret in the
// Enterprise-Api-Secret-Key header.
func NewInnerCheckAccessHandler(uc *biz.RBACUsecase, apiSecretKey string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if strings.TrimSpace(apiSecretKey) == "" {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "inner api secret key not configured"})
			return
		}
		if r.Header.Get(HeaderInnerAPIKey) != apiSecretKey {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid inner api key"})
			return
		}

		var req InnerCheckAccessRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
			return
		}

		result, err := uc.CheckAccessForAccount(r.Context(), req.TenantID, req.AccountID, &biz.RBACCheckAccessRequest{
			Scene:        req.Scene,
			ResourceType: biz.RBACResourceType(req.ResourceType),
			ResourceID:   req.ResourceID,
		})
		if err != nil {
			slog.Default().Error("rbac check-access failed",
				"tenant_id", strings.TrimSpace(req.TenantID),
				"account_id", strings.TrimSpace(req.AccountID),
				"scene", strings.TrimSpace(req.Scene),
				"resource_type", strings.TrimSpace(req.ResourceType),
				"resource_id", strings.TrimSpace(req.ResourceID),
				"error", err,
			)
			status := http.StatusBadRequest
			if errors.Is(err, berrors.ErrorWorkspaceNotFound) {
				status = http.StatusFailedDependency
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}

		if !result.Allowed {
			slog.Default().Warn("rbac check-access denied",
				"tenant_id", strings.TrimSpace(req.TenantID),
				"account_id", strings.TrimSpace(req.AccountID),
				"scene", strings.TrimSpace(req.Scene),
				"resource_type", strings.TrimSpace(req.ResourceType),
				"resource_id", strings.TrimSpace(req.ResourceID),
				"account_role_ids", result.AccountRoleIds,
				"matched_role_ids", result.MatchedRoleIds,
				"reason", result.Reason,
			)
		}

		resp := InnerCheckAccessResponse{
			Allowed:        result.Allowed,
			Scene:          req.Scene,
			TenantID:       resolveTenantID(req.TenantID, result),
			ResourceType:   string(result.ResourceType),
			ResourceID:     result.ResourceID,
			AccountRoleIds: result.AccountRoleIds,
			MatchedRoleIds: result.MatchedRoleIds,
			Reason:         result.Reason,
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

func resolveTenantID(requested string, _ *biz.RBACPermissionTestResult) string {
	// The result does not carry the tenant id explicitly; echo the request.
	return strings.TrimSpace(requested)
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
