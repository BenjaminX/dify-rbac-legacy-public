// Package schemautil provides common utility functions for Ent schemas.
package schemautil

import "time"

// CurrentUTC returns the current time in UTC.
// This function is designed to be used as a default value generator
// for Ent schema time fields (e.g., created_at, updated_at).
//
// Usage:
//
//	field.Time("created_at").Default(schemautil.CurrentUTC)
//	field.Time("updated_at").Default(schemautil.CurrentUTC).UpdateDefault(schemautil.CurrentUTC)
func CurrentUTC() time.Time {
	return time.Now().UTC()
}
