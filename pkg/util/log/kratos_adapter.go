package log

import (
	"context"
	"log/slog"

	kratosLog "github.com/go-kratos/kratos/v2/log"
)

// KratosAdapter adapts *slog.Logger to kratos log.Logger interface
type KratosAdapter struct {
	logger *slog.Logger
}

// NewKratosAdapter creates a new kratos log.Logger adapter from *slog.Logger
func NewKratosAdapter(logger *slog.Logger) kratosLog.Logger {
	return &KratosAdapter{logger: logger}
}

// Log implements kratos log.Logger interface
func (a *KratosAdapter) Log(level kratosLog.Level, keyvals ...any) error {
	// Convert kratos level to slog level
	slogLevel := kratosLevelToSlog(level)

	// Extract message and attributes from keyvals
	msg := ""
	var attrs []any
	for i := 0; i < len(keyvals); i += 2 {
		if i+1 < len(keyvals) {
			key, ok := keyvals[i].(string)
			if !ok {
				continue
			}
			if key == "msg" || key == "message" {
				if s, ok := keyvals[i+1].(string); ok {
					msg = s
					continue
				}
			}
			attrs = append(attrs, key, keyvals[i+1])
		}
	}

	a.logger.Log(context.Background(), slogLevel, msg, attrs...)
	return nil
}

// kratosLevelToSlog converts kratos log level to slog level
func kratosLevelToSlog(level kratosLog.Level) slog.Level {
	switch level {
	case kratosLog.LevelDebug:
		return slog.LevelDebug
	case kratosLog.LevelInfo:
		return slog.LevelInfo
	case kratosLog.LevelWarn:
		return slog.LevelWarn
	case kratosLog.LevelError:
		return slog.LevelError
	case kratosLog.LevelFatal:
		return slog.LevelError + 4 // FATAL is higher than ERROR
	default:
		return slog.LevelInfo
	}
}
