package testdb

import (
	"fmt"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"

	"github.com/langgenius/rbac/pkg/apis/common"
)

const (
	testSource = "file::memory:?cache=shared&_fk=1"
	testDriver = "sqlite3"
)

type TestDataSource struct {
	source string
}

func (t *TestDataSource) GetDriver() common.DBDriver {
	return common.DBDriver(testDriver)
}

func (t *TestDataSource) GetSource() (string, error) {
	if t.source != "" {
		return t.source, nil
	}
	return testSource, nil
}

// NewTestDataSource returns a shared in-memory DB for serial tests.
// Prefer NewUniqueTestDataSource when tests run in parallel or mutate schema.
func NewTestDataSource() common.DataSource {
	return &TestDataSource{}
}

// NewUniqueTestDataSource returns a DataSource with an isolated in-memory DB.
// Use for parallel tests to avoid concurrent schema creation on a shared DB.
func NewUniqueTestDataSource() common.DataSource {
	return &TestDataSource{
		source: fmt.Sprintf("file:test-%s?mode=memory&cache=shared&_fk=1", uuid.New().String()),
	}
}
