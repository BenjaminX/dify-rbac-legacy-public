//go:build wireinject

// The build tag makes sure the stub is not built in the final build.

package main

import (
	"log/slog"

	"github.com/go-kratos/kratos/v2"
	"github.com/google/wire"
	conf "github.com/langgenius/rbac/pkg/apis/rbac-conf/v1"
	"github.com/langgenius/rbac/pkg/util/bootstrap"
	rbacbiz "github.com/langgenius/rbac/pkg/rbac/biz"
	rbacdata "github.com/langgenius/rbac/pkg/rbac/data"
	rbacserver "github.com/langgenius/rbac/pkg/rbac/server"
	rbacservice "github.com/langgenius/rbac/pkg/rbac/service"
)

// wireApp init kratos application.
func wireApp(bootstrap.ServiceInfo, *conf.Server, *conf.Data, *slog.Logger) (*kratos.App, func(), error) {
	panic(wire.Build(
		// data layer — only what RBAC needs
		rbacdata.NewEnterpriseEntClient,
		rbacdata.NewDriver,
		rbacdata.NewData,
		rbacdata.NewRBACRepo,
		rbacdata.NewAccessPolicyTemplateRepo,
		rbacdata.NewAccessPolicyRepo,
		// biz layer
		rbacbiz.NewRBACUsecase,
		rbacbiz.NewAccessPolicyUsecase,
		// service layer
		rbacservice.NewRBACService,
		// server + app
		rbacserver.NewRBACHTTPServer,
		newApp,
	))
}
