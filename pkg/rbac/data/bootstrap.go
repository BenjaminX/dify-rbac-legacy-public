package data

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/langgenius/rbac/pkg/apis/common"
	conf "github.com/langgenius/rbac/pkg/apis/rbac-conf/v1"
	shareddata "github.com/langgenius/rbac/pkg/data"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
)

type Data struct {
	enterpriseClient *enterprise_ent.Client
	Driver           common.DBDriver
}

func NewEnterpriseEntClient(c *conf.Data) (shareddata.EnterpriseClient, func(), error) {
	enterpriseDataSource, err := common.ConfigFromDbInstance(c.DbInstance, c.EnterpriseDb)
	if err != nil {
		return nil, nil, err
	}
	ret, err := shareddata.NewEnterpriseClient(enterpriseDataSource)
	if err != nil {
		return nil, nil, err
	}
	if err := (*enterprise_ent.Client)(ret).Schema.Create(context.Background()); err != nil {
		return nil, nil, fmt.Errorf("failed creating schema resources: %w", err)
	}
	cleanup := func() {
		(*enterprise_ent.Client)(ret).Close()
	}
	return ret, cleanup, nil
}

func NewData(enterpriseClient shareddata.EnterpriseClient, driver common.DBDriver, logger *slog.Logger) (*Data, error) {
	ret := &Data{
		enterpriseClient: enterpriseClient,
		Driver:           driver,
	}

	return ret, nil
}

func (d *Data) EnterpriseClient() *enterprise_ent.Client {
	return d.enterpriseClient
}

func NewDriver(c *conf.Data) common.DBDriver {
	if c == nil || c.DbInstance == nil {
		return common.EnginePostgres
	}
	switch c.DbInstance.Engine {
	case string(common.EngineMySQL):
		return common.EngineMySQL
	case string(common.EngineTiDB):
		return common.EngineTiDB
	default:
		return common.EnginePostgres
	}
}
