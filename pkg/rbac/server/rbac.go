package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/middleware/recovery"
	"github.com/go-kratos/kratos/v2/middleware/selector"
	"github.com/go-kratos/kratos/v2/middleware/validate"
	"github.com/go-kratos/kratos/v2/transport"
	"github.com/go-kratos/kratos/v2/transport/http"
	conf "github.com/langgenius/rbac/pkg/apis/rbac-conf/v1"
	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	"github.com/langgenius/rbac/pkg/auth"
	obstrace "github.com/langgenius/rbac/pkg/observability/trace"
	"github.com/langgenius/rbac/pkg/rbac/service"
	logmw "github.com/langgenius/rbac/pkg/util/log"
)

// NewRBACHTTPServer creates a focused HTTP server that exposes only the RBAC
// surface: EnterpriseRBAC proto endpoints (protected by enterprise JWT auth)
// and the /inner/api/rbac/* plain-HTTP routes (authenticated in-handler via
// the Enterprise-Api-Secret-Key header).
//
// This constructor is intended for the standalone cmd/rbac entry point and
// intentionally omits the full enterprise middleware stack (session, MFA,
// license, SCIM, etc.) to keep the service minimal.
func NewRBACHTTPServer(c *conf.Server, logger *slog.Logger, rbac *service.RBACService) *http.Server {
	opts := []http.ServerOption{
		http.Middleware(
			recovery.Recovery(),
			obstrace.Middleware(),
			InnerIdentityMiddleware(),
			validate.Validator(),
			logmw.Server(logger),
			selector.Server(
				auth.FromCookieOrHeader().
					WithKey(c.Enterprise.JwtToken).
					WithVerifier(auth.ValidateDynamic).
					AsMiddleware(),
			).Match(NewJWTAuthSkipMatcher()).Build(),
		),
	}
	if c.Http.Network != "" {
		opts = append(opts, http.Network(c.Http.Network))
	}
	if c.Http.Addr != "" {
		opts = append(opts, http.Address(fmt.Sprintf("%s:%d", c.Http.Addr, c.Http.Port)))
	}
	if c.Http.Timeout != nil {
		opts = append(opts, http.Timeout(c.Http.Timeout.AsDuration()))
	}

	srv := http.NewServer(opts...)

	// Kratos proto-generated routes.
	v1.RegisterEnterpriseRBACHTTPServer(srv, rbac)

	// Inner routes are also registered through Kratos so they participate in
	// the same middleware chain, including request logging.
	inner := srv.Route("/")
	service.RegisterRBACInnerRoutesWithLogging(inner, rbac.Uc(), rbac.AccessPolicy(), c.Enterprise.ApiSecretKey)

	return srv
}

// NewJWTAuthSkipMatcher disables enterprise JWT auth for inner RBAC routes.
// Those routes authenticate with Enterprise-Api-Secret-Key inside the handler.
func NewJWTAuthSkipMatcher() selector.MatchFunc {
	return func(ctx context.Context, operation string) bool {
		return !strings.HasPrefix(operation, "/inner/api/rbac/")
	}
}

// InnerIdentityMiddleware enriches the request context for /inner/api/rbac/*
// operations with the inner caller's tenant_id + account_id, read from the
// X-Inner-Tenant-Id / X-Inner-Account-Id headers. It does two things:
//
//  1. log.WithIdentity — the request-log middleware (which runs inner to this
//     one) emits identity on every inner request line, so each /inner/api/rbac
//     log entry carries tenant_id + account_id (previously empty).
//  2. log.WithLogger — an enriched logger is stored in the context, so every
//     downstream log.FromContext call (handlers, usecases, data layer) also
//     carries tenant_id + account_id, tying a business log line to the request
//     that produced it.
//
// It is positioned outside the request-log middleware so the identity it sets
// is visible when that middleware writes its line. It performs no auth; inner
// routes still authenticate via Enterprise-Api-Secret-Key in-handler.
func InnerIdentityMiddleware() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			if tr, ok := transport.FromServerContext(ctx); ok && strings.HasPrefix(tr.Operation(), "/inner/api/rbac/") {
				if httpReq, ok := http.RequestFromServerContext(ctx); ok {
					ctx = enrichInnerContext(
						ctx,
						strings.TrimSpace(httpReq.Header.Get(service.HeaderInnerTenantID)),
						strings.TrimSpace(httpReq.Header.Get(service.HeaderInnerAccountID)),
					)
				}
			}
			return handler(ctx, req)
		}
	}
}

// enrichInnerContext injects the inner caller's tenant_id + account_id into the
// context: identity (for the request-log line) and an enriched logger (for
// downstream log.FromContext callers). It is split out from the middleware so
// the enrichment logic is unit-testable without a kratos transport context.
func enrichInnerContext(ctx context.Context, tenantID, accountID string) context.Context {
	tenantID = strings.TrimSpace(tenantID)
	accountID = strings.TrimSpace(accountID)
	if tenantID == "" && accountID == "" {
		return ctx // nothing to correlate against
	}
	ctx = logmw.WithIdentity(ctx, &logmw.Identity{
		TenantID: tenantID,
		UserID:   accountID,
		UserType: "inner",
	})
	ctx = logmw.WithLogger(ctx, slog.Default().With(
		slog.String("tenant_id", tenantID),
		slog.String("account_id", accountID),
		slog.String("source", "inner"),
	))
	return ctx
}
