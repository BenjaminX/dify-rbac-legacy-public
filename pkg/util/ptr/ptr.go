package ptr

func StringPtr(s string) *string {
	return new(s)
}

func IntPtr(i int) *int {
	return new(i)
}

func BoolPtr(b bool) *bool {
	return new(b)
}

//go:fix inline
func ToPtr[T any](v T) *T {
	return new(v)
}
