package pagination

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PageOption provides common pagination options for list queries.
type PageOption struct {
	PageNumber    int32
	ResultPerPage int32
	Reverse       bool
}

// Pagination represents pagination metadata for list responses.
type Pagination struct {
	TotalCount  int32
	PerPage     int32
	CurrentPage int32
	TotalPages  int32
}

// Cursor identifies a stable position in a sorted list.
type Cursor struct {
	Time time.Time
	ID   string
}

// CursorPagination represents pagination metadata for cursor-based responses.
type CursorPagination struct {
	PageSize    int32
	NextCursor  string
	PrevCursor  string
	HasNextPage *bool
	HasPrevPage *bool
	TotalCount  *int64
}

// NormalizePageOption sets defaults for page number and page size.
func NormalizePageOption(option PageOption, defaultPerPage int32) PageOption {
	if option.PageNumber <= 0 {
		option.PageNumber = 1
	}
	if option.ResultPerPage <= 0 {
		option.ResultPerPage = defaultPerPage
	}
	return option
}

// CalcOffset returns the offset for a page number and page size.
func CalcOffset(pageNumber, resultPerPage int32) int {
	if pageNumber <= 1 || resultPerPage <= 0 {
		return 0
	}
	return int(resultPerPage * (pageNumber - 1))
}

// CalcTotalPages returns the total pages for total count and page size.
func CalcTotalPages(totalCount, resultPerPage int32) int32 {
	if totalCount <= 0 || resultPerPage <= 0 {
		return 0
	}
	return (totalCount + resultPerPage - 1) / resultPerPage
}

// BuildPagination constructs a Pagination with computed total pages.
func BuildPagination(totalCount, resultPerPage, currentPage int32) *Pagination {
	return &Pagination{
		TotalCount:  totalCount,
		PerPage:     resultPerPage,
		CurrentPage: currentPage,
		TotalPages:  CalcTotalPages(totalCount, resultPerPage),
	}
}

// EncodeCursor encodes a cursor using UTC milliseconds + ID.
func EncodeCursor(t time.Time, id string) string {
	raw := fmt.Sprintf("%d:%s", t.UTC().UnixMilli(), id)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeCursor decodes a cursor into time and ID.
func DecodeCursor(token string) (Cursor, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return Cursor{}, fmt.Errorf("invalid cursor encoding: %w", err)
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return Cursor{}, fmt.Errorf("invalid cursor format")
	}
	ms, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return Cursor{}, fmt.Errorf("invalid cursor time: %w", err)
	}
	return Cursor{
		Time: time.UnixMilli(ms).UTC(),
		ID:   parts[1],
	}, nil
}

// SliceWindow returns the [start, end) indices for a page into a slice of
// known total length. Both indices are clamped to [0, total].
func SliceWindow(page, limit int32, total int64) (start, end int64) {
	start = int64(page-1) * int64(limit)
	if start >= total {
		return total, total
	}
	end = start + int64(limit)
	if end > total {
		end = total
	}
	return start, end
}

// BuildCursorPagination constructs a CursorPagination result.
func BuildCursorPagination(pageSize int32, nextCursor string, hasNextPage bool, prevCursor string, hasPrevPage bool) *CursorPagination {
	hn := hasNextPage
	cp := &CursorPagination{
		PageSize:    pageSize,
		NextCursor:  nextCursor,
		HasNextPage: &hn,
	}
	if prevCursor != "" || hasPrevPage {
		hp := hasPrevPage
		cp.PrevCursor = prevCursor
		cp.HasPrevPage = &hp
	}
	return cp
}
