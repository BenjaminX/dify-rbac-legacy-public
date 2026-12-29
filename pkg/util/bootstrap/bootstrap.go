package bootstrap

import (
	"io"
	"log/slog"
	"os"

	"github.com/go-kratos/kratos/v2/config"
	"github.com/go-kratos/kratos/v2/config/env"
	"github.com/go-kratos/kratos/v2/config/file"
	kratoslog "github.com/go-kratos/kratos/v2/log"
	utilLog "github.com/langgenius/rbac/pkg/util/log"
	"go.uber.org/automaxprocs/maxprocs"
)

func init() {
	// Set GOMAXPROCS silently (no logging)
	maxprocs.Set(maxprocs.Logger(func(string, ...any) {}))
}

// ServiceInfo contains service metadata
type ServiceInfo struct {
	Name    string
	Version string
	ID      string
}

// NewServiceInfo creates ServiceInfo with hostname as default ID
func NewServiceInfo(name, version string) ServiceInfo {
	id, _ := os.Hostname()
	return ServiceInfo{
		Name:    name,
		Version: version,
		ID:      id,
	}
}

// LoggerOption configures logger creation
type LoggerOption func(*loggerOptions)

type loggerOptions struct {
	writer    io.Writer
	logLevel  string
	logFormat string
}

// WithWriter sets custom writer for logger
func WithWriter(w io.Writer) LoggerOption {
	return func(o *loggerOptions) {
		o.writer = w
	}
}

// WithLogLevel sets log level (defaults to LOG_LEVEL env var)
func WithLogLevel(level string) LoggerOption {
	return func(o *loggerOptions) {
		o.logLevel = level
	}
}

// WithLogFormat sets log format (defaults to LOG_FORMAT env var)
func WithLogFormat(format string) LoggerOption {
	return func(o *loggerOptions) {
		o.logFormat = format
	}
}

// NewLogger creates a configured slog.Logger with appropriate handler
// Environment variables:
//   - LOG_LEVEL: debug, info, warn, error (default: info)
//   - LOG_FORMAT: json, text (default: json)
func NewLogger(info ServiceInfo, opts ...LoggerOption) *slog.Logger {
	options := &loggerOptions{
		writer:    os.Stdout,
		logLevel:  os.Getenv("LOG_LEVEL"),
		logFormat: os.Getenv("LOG_FORMAT"),
	}
	for _, opt := range opts {
		opt(options)
	}

	logLevel := utilLog.ParseLogLevel(options.logLevel)
	logFormat := utilLog.ParseLogFormat(options.logFormat)

	logger := utilLog.NewLogger(
		utilLog.WithWriter(options.writer),
		utilLog.WithLevel(logLevel),
		utilLog.WithService(info.Name),
		utilLog.WithSource(true),
		utilLog.WithFormat(logFormat),
	)

	// Set as default logger
	slog.SetDefault(logger)

	// Also set in utilLog for global access
	utilLog.Logger = logger

	// Redirect Go's standard log package to slog
	// This ensures third-party libraries (database drivers, etc.) use the same format
	utilLog.RedirectStdLog(logger)

	return logger
}

// ConfigOption configures config loading
type ConfigOption func(*configOptions)

type configOptions struct {
	useEnv bool
	logger *slog.Logger
}

// WithEnvSource enables environment variable source
func WithEnvSource() ConfigOption {
	return func(o *configOptions) {
		o.useEnv = true
	}
}

// WithLogger sets logger for config loading (suppresses default kratos logs)
func WithLogger(logger *slog.Logger) ConfigOption {
	return func(o *configOptions) {
		o.logger = logger
	}
}

// LoadConfig loads configuration from file and optionally environment variables
func LoadConfig[T any](configPath string, opts ...ConfigOption) (*T, func(), error) {
	options := &configOptions{
		useEnv: false,
	}
	for _, opt := range opts {
		opt(options)
	}

	// Set kratos global logger to use our slog logger (suppresses default DEBUG logs)
	if options.logger != nil {
		kratoslog.SetLogger(utilLog.NewKratosAdapter(options.logger))
	}

	var sources []config.Source
	if options.useEnv {
		sources = append(sources, env.NewSource(""))
	}
	sources = append(sources, file.NewSource(configPath))

	c := config.New(
		config.WithSource(sources...),
		config.WithResolveActualTypes(true),
	)

	if err := c.Load(); err != nil {
		return nil, nil, err
	}

	var bc T
	if err := c.Scan(&bc); err != nil {
		c.Close()
		return nil, nil, err
	}

	cleanup := func() {
		c.Close()
	}

	return &bc, cleanup, nil
}

// MustLoadConfig loads configuration and exits on error
func MustLoadConfig[T any](configPath string, opts ...ConfigOption) (*T, func()) {
	bc, cleanup, err := LoadConfig[T](configPath, opts...)
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}
	return bc, cleanup
}
