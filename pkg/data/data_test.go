package data

import (
	"context"
	"testing"

	"github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacroletemplate"
	"github.com/langgenius/rbac/test/testdb"
	"github.com/stretchr/testify/assert"
)

type fakeTransactionalRepository struct {
	client *ent.Client
	tx     *ent.Tx
}

func (f *fakeTransactionalRepository) Begin(ctx context.Context) (TransactionalRepository[fakeTransactionalRepository], error) {
	tx, err := f.client.Tx(ctx)
	if err != nil {
		return nil, err
	}
	return &fakeTransactionalRepository{client: tx.Client(), tx: tx}, nil
}

func (f *fakeTransactionalRepository) GetTx() Transaction {
	return f.tx
}

func (f *fakeTransactionalRepository) Unwrap() fakeTransactionalRepository {
	return *f
}

// Panic should rollback the transaction and not commit it
func TestPanic(t *testing.T) {

	entClient, err := NewEnterpriseClientWithMigrate(testdb.NewTestDataSourceForTest(t))
	assert.NoError(t, err)
	if entClient == nil {
		t.FailNow()
	}
	t.Cleanup(func() {
		(*ent.Client)(entClient).Close()
	})

	entClient.RBACRoleTemplate.Create().
		SetName("test").
		SetType("workspace").
		SetCategory("global_custom").
		SetPermissionKeys([]string{"workspace.member.manage"}).
		Exec(context.Background())

	defer func() {
		recover()
		role, err := entClient.RBACRoleTemplate.Query().Where(rbacroletemplate.Name("test")).First(context.Background())
		assert.NoError(t, err)
		assert.Equal(t, "test", role.Name)
		assert.Equal(t, rbacroletemplate.Type("workspace"), role.Type)
	}()

	WithTx(context.Background(), &fakeTransactionalRepository{client: entClient}, func(ctx context.Context, tx fakeTransactionalRepository) error {
		tx.client.RBACRoleTemplate.Delete().Where(rbacroletemplate.Name("test")).Exec(ctx)
		panic("test panic")
	})

}
