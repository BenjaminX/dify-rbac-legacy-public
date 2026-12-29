package main

import (
	"flag"
	"log/slog"
	"os"
	"runtime/debug"

	"github.com/go-kratos/kratos/v2"
	"github.com/go-kratos/kratos/v2/transport/http"
	conf "github.com/langgenius/rbac/pkg/apis/rbac-conf/v1"
	"github.com/langgenius/rbac/pkg/util/bootstrap"
	utilLog "github.com/langgenius/rbac/pkg/util/log"
)

// go build -ldflags "-X main.Name=x -X main.Version=x.y.z"
var (
	Name     = "rbac"
	Version  = "dev"
	flagconf string
)

func init() {
	flag.StringVar(&flagconf, "conf", "./configs", "config path, eg: -conf config.yaml")
}

func newApp(info bootstrap.ServiceInfo, logger *slog.Logger, hs *http.Server) *kratos.App {
	return kratos.New(
		kratos.ID(info.ID),
		kratos.Name(info.Name),
		kratos.Version(info.Version),
		kratos.Metadata(map[string]string{}),
		kratos.Logger(utilLog.NewKratosAdapter(logger)),
		kratos.Server(hs),
	)
}

func main() {
	flag.Parse()

	info := bootstrap.NewServiceInfo(Name, Version)
	logger := bootstrap.NewLogger(info)
	slog.SetDefault(logger)

	// Configure gRPC global logger.
	utilLog.ConfigureGrpcLogger(logger)

	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic recovered", "error", r, "stack_trace", string(debug.Stack()))
			os.Exit(1)
		}
	}()

	bc, configCleanup := bootstrap.MustLoadConfig[conf.Bootstrap](flagconf, bootstrap.WithEnvSource(), bootstrap.WithLogger(logger))
	defer configCleanup()

	app, cleanup, err := wireApp(info, bc.Server, bc.Data, logger)
	if err != nil {
		slog.Error("failed to initialize app", "error", err)
		os.Exit(1)
	}
	defer cleanup()

	if err := app.Run(); err != nil {
		slog.Error("app run failed", "error", err)
		os.Exit(1)
	}
}
