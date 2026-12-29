package integration

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/go-kratos/kratos/v2/middleware/auth/jwt"
	conf "github.com/langgenius/rbac/pkg/apis/rbac-conf/v1"
	v1 "github.com/langgenius/rbac/pkg/apis/rbac/v1"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	rbacdata "github.com/langgenius/rbac/pkg/rbac/data"
	rbacserver "github.com/langgenius/rbac/pkg/rbac/server"
	"github.com/langgenius/rbac/pkg/rbac/service"
	"github.com/langgenius/rbac/test/testdb"
)

const testJWTSecret = "integration-test-secret-key"

type TestFixture struct {
	EntClient *enterprise_ent.Client
	Service   *service.RBACService
	Server    *khttp.Server
	HTTPSrv   *httptest.Server
	Client    v1.EnterpriseRBACHTTPClient
	TenantID  string
	UserID    string
	jwtToken  string
}

func NewTestFixture(t *testing.T) *TestFixture {
	t.Helper()

	ctx := context.Background()
	ds := testdb.NewTestDataSourceForTest(t)

	entClient, err := shareddata.NewEnterpriseClient(ds)
	if err != nil {
		t.Fatalf("NewEnterpriseClient: %v", err)
	}
	ec := (*enterprise_ent.Client)(entClient)
	if err := ec.Schema.Create(ctx); err != nil {
		t.Fatalf("Schema.Create: %v", err)
	}

	driver := ds.GetDriver()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	data, err := rbacdata.NewData(entClient, driver, logger)
	if err != nil {
		t.Fatalf("NewData: %v", err)
	}

	accessPolicyTemplateRepo := rbacdata.NewAccessPolicyTemplateRepo(data, logger)
	accessPolicyRepo := rbacdata.NewAccessPolicyRepo(data, logger, accessPolicyTemplateRepo)
	rbacRepo := rbacdata.NewRBACRepo(data, logger)

	rbacUc := biz.NewRBACUsecase(rbacRepo, accessPolicyRepo, accessPolicyTemplateRepo)
	accessPolicyUc := biz.NewAccessPolicyUsecase(accessPolicyRepo, accessPolicyTemplateRepo, rbacRepo)

	svc := service.NewRBACService(rbacUc, accessPolicyUc)

	confServer := &conf.Server{
		Http: &conf.Server_HTTP{
			Network: "tcp",
			Addr:    "127.0.0.1",
			Port:    0,
			Timeout: durationPtr(30 * time.Second),
		},
		Enterprise: &conf.Server_Enterprise{
			JwtToken: testJWTSecret,
		},
	}

	hs := rbacserver.NewRBACHTTPServer(confServer, logger, svc)

	ts := httptest.NewServer(hs)
	t.Cleanup(func() {
		ts.Close()
		ec.Close()
	})

	kratosClient, err := khttp.NewClient(context.Background(), khttp.WithEndpoint(ts.URL))
	if err != nil {
		t.Fatalf("khttp.NewClient: %v", err)
	}
	client := v1.NewEnterpriseRBACHTTPClient(kratosClient)

	tenantID := uuid.NewString()
	userID := uuid.NewString()

	authCtx := jwt.NewContext(ctx, &jwtv5.MapClaims{
		"user_id":      userID,
		"workspace_id": tenantID,
		"jti":          uuid.NewString(),
	})
	includeOwner := true
	builtinRoles, _, err := rbacUc.ListRoles(authCtx, tenantID, biz.RBACListOption{IncludeOwner: &includeOwner})
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	var ownerRoleID string
	for _, r := range builtinRoles {
		if r.RoleTag == biz.RBACRoleTagWorkspaceOwner {
			ownerRoleID = r.ID
			break
		}
	}
	if ownerRoleID == "" {
		t.Fatal("owner role not found")
	}
	if _, err := rbacUc.ReplaceBindingsByAccount(authCtx, tenantID, userID, []string{ownerRoleID}); err != nil {
		t.Fatalf("ReplaceBindingsByAccount: %v", err)
	}

	jwtToken, err := generateJWT(userID, tenantID)
	if err != nil {
		t.Fatalf("generateJWT: %v", err)
	}

	return &TestFixture{
		EntClient: ec,
		Service:   svc,
		Server:    hs,
		HTTPSrv:   ts,
		Client:    client,
		TenantID:  tenantID,
		UserID:    userID,
		jwtToken:  jwtToken,
	}
}

func (f *TestFixture) AuthContext(ctx context.Context) context.Context {
	claims := &jwtv5.MapClaims{
		"user_id":      f.UserID,
		"workspace_id": f.TenantID,
		"jti":          uuid.NewString(),
	}
	return jwt.NewContext(ctx, claims)
}

func (f *TestFixture) AuthOpts() []khttp.CallOption {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+f.jwtToken)
	return []khttp.CallOption{
		khttp.Header(&header),
	}
}

func generateJWT(userID, workspaceID string) (string, error) {
	claims := &jwtv5.MapClaims{
		"user_id":      userID,
		"workspace_id": workspaceID,
		"jti":          uuid.NewString(),
	}
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, claims)
	return token.SignedString([]byte(testJWTSecret))
}

func durationPtr(d time.Duration) *durationpb.Duration {
	return durationpb.New(d)
}
