package redact

import "strings"

const (
	// Passed by front-end if redacted field is unchanged
	RedactedInput = "[__HIDDEN__]"

	// Passed to front-end if the field need redaction
	RedactedOutput = "********"

	// The frontend is unaware of redacted field, in which case it should pass the field as it is
	// this is used for dynamic forms like credentials
	// TODO (yunluw): refactor the dynamic form, add a field to indicate if the field is redacted or not
	// and apply same logic as RedactedInput and RedactedOutput
	//
	// Deprecated: avoid using this value in new code
	RedactedDynamic = "********"
)

func HiddenJudgement(newValue, oldValue string) string {
	if isHidden(newValue) {
		return oldValue
	}
	return newValue
}

func isHidden(value string) bool {
	return strings.EqualFold(value, RedactedInput)
}
