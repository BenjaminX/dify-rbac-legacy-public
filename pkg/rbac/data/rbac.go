package data

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/google/uuid"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicyrolebinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacbinding"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacresourceaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacrole"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacroletemplate"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicy"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacworkspaceaccesspolicyrolebinding"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	errors2 "github.com/langgenius/rbac/pkg/rbac/errors"
)

// Each lookup binds one parameter per ID plus one tenant/account ID. Keep
// 5,534 parameters of headroom below PostgreSQL's 65,535-parameter limit.
const rbacLookupBatchSize = 60_000

// rbacRoleSummaryFields lists every rbac_roles column except permission_keys
// so summary lookups avoid reading potentially large JSON / TOAST payloads.
var rbacRoleSummaryFields = []string{
	rbacrole.FieldID,
	rbacrole.FieldTenantID,
	rbacrole.FieldRoleTemplateID,
	rbacrole.FieldType,
	rbacrole.FieldCategory,
	rbacrole.FieldName,
	rbacrole.FieldDescription,
	rbacrole.FieldIsBuiltin,
	rbacrole.FieldCreatedAt,
	rbacrole.FieldUpdatedAt,
}

type rbacRepo struct {
	data   EnterpriseData
	logger *slog.Logger
}

func NewRBACRepo(data EnterpriseData, logger *slog.Logger) biz.RBACRepo {
	return &rbacRepo{
		data:   data,
		logger: logger,
	}
}

func (r *rbacRepo) ensureBuiltinRoles(ctx context.Context, tenantID string) error {
	builtinRoles := biz.BuiltinRBACRoles()
	roleTemplateIDs := make([]uuid.UUID, 0, len(builtinRoles))
	for _, role := range builtinRoles {
		roleTemplateIDs = append(roleTemplateIDs, mustParseUUID(role.RoleTemplateID))
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}

	rows, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.RoleTemplateIDIn(roleTemplateIDs...)).
		All(ctx)
	if err != nil {
		return err
	}

	existing := make(map[string][]*enterprise_ent.RBACRole, len(rows))
	for _, row := range rows {
		if row.RoleTemplateID == nil {
			continue
		}
		existing[row.RoleTemplateID.String()] = append(existing[row.RoleTemplateID.String()], row)
	}

	builders := make([]*enterprise_ent.RBACRoleCreate, 0, len(builtinRoles))
	updates := make([]*enterprise_ent.RBACRoleUpdateOne, 0, len(builtinRoles))
	for _, role := range builtinRoles {
		templateID := mustParseUUID(role.RoleTemplateID)
		existingRows := existing[templateID.String()]
		if len(existingRows) > 0 {
			// Keep exactly one canonical row per role template, and repair
			// any duplicates to non-builtin custom roles.
			canonical := existingRows[0]
			for _, row := range existingRows {
				if row.IsBuiltin && row.Category == rbacrole.CategoryGlobalSystemDefault {
					canonical = row
					break
				}
			}
			for _, row := range existingRows {
				if row.ID == canonical.ID {
					if row.Type != rbacrole.Type(role.Type) ||
						row.Category != rbacrole.Category(role.Category) ||
						row.Name != role.Name ||
						row.Description != role.Description ||
						!slices.Equal(row.PermissionKeys, role.PermissionKeys) ||
						!row.IsBuiltin {
						updater := row.Update().
							SetType(rbacrole.Type(role.Type)).
							SetCategory(rbacrole.Category(role.Category)).
							SetName(role.Name).
							SetDescription(role.Description).
							SetPermissionKeys(append([]string(nil), role.PermissionKeys...)).
							SetIsBuiltin(true).
							SetRoleTemplateID(templateID)
						updates = append(updates, updater)
					}
					continue
				}
				if row.Category != rbacrole.CategoryGlobalCustom {
					updates = append(updates, row.Update().
						SetCategory(rbacrole.CategoryGlobalCustom).
						SetType(rbacrole.TypeWorkspace).
						SetIsBuiltin(false).
						ClearRoleTemplateID())
				}
			}
			continue
		}
		builders = append(builders, r.data.EnterpriseClient().RBACRole.Create().
			SetRoleTemplateID(templateID).
			SetTenantID(tid).
			SetType(rbacrole.Type(role.Type)).
			SetCategory(rbacrole.Category(role.Category)).
			SetName(role.Name).
			SetDescription(role.Description).
			SetPermissionKeys(append([]string(nil), role.PermissionKeys...)).
			SetIsBuiltin(true))
	}
	if len(builders) == 0 {
		for _, updater := range updates {
			if err := updater.Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	}
	if err := r.data.EnterpriseClient().RBACRole.CreateBulk(builders...).Exec(ctx); err != nil {
		return err
	}
	for _, updater := range updates {
		if err := updater.Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (r *rbacRepo) ensureGlobalRoleTemplates(ctx context.Context) error {
	builtinRoles := biz.BuiltinRBACRoles()
	roleTemplateIDs := make([]uuid.UUID, 0, len(builtinRoles))
	for _, role := range builtinRoles {
		roleTemplateIDs = append(roleTemplateIDs, mustParseUUID(role.RoleTemplateID))
	}

	rows, err := r.data.EnterpriseClient().RBACRoleTemplate.Query().
		Where(rbacroletemplate.IDIn(roleTemplateIDs...)).
		All(ctx)
	if err != nil {
		return err
	}

	existing := make(map[string]*enterprise_ent.RBACRoleTemplate, len(rows))
	for _, row := range rows {
		existing[row.ID.String()] = row
	}

	builders := make([]*enterprise_ent.RBACRoleTemplateCreate, 0, len(builtinRoles))
	updates := make([]*enterprise_ent.RBACRoleTemplateUpdateOne, 0, len(builtinRoles))
	for _, role := range builtinRoles {
		templateID := mustParseUUID(role.RoleTemplateID)
		if row, ok := existing[templateID.String()]; ok {
			if row.Type != rbacroletemplate.Type(role.Type) ||
				row.Category != rbacroletemplate.Category(role.Category) ||
				row.Name != role.Name ||
				!slices.Equal(row.PermissionKeys, role.PermissionKeys) ||
				!row.IsBuiltin {
				updates = append(updates, row.Update().
					SetType(rbacroletemplate.Type(role.Type)).
					SetCategory(rbacroletemplate.Category(role.Category)).
					SetName(role.Name).
					SetPermissionKeys(append([]string(nil), role.PermissionKeys...)).
					SetIsBuiltin(true))
			}
			continue
		}
		builders = append(builders, r.data.EnterpriseClient().RBACRoleTemplate.Create().
			SetID(templateID).
			SetType(rbacroletemplate.Type(role.Type)).
			SetCategory(rbacroletemplate.Category(role.Category)).
			SetName(role.Name).
			SetDescription(role.Description).
			SetPermissionKeys(append([]string(nil), role.PermissionKeys...)).
			SetIsBuiltin(true))
	}
	if len(builders) > 0 {
		if err := r.data.EnterpriseClient().RBACRoleTemplate.CreateBulk(builders...).
			OnConflictColumns(rbacroletemplate.FieldID).
			DoNothing().
			Exec(ctx); err != nil {
			return err
		}
	}
	for _, updater := range updates {
		if err := updater.Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

// CountBindingsByRoleID counts user ↔ role edges in the tenant that
// reference the given role_id. Used by the biz DeleteRole path to reject
// deletions that would orphan accounts.
func (r *rbacRepo) CountBindingsByRoleID(ctx context.Context, tenantID string, roleID string) (int, error) {
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return 0, errors2.ErrorInvalidID
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	roleUUID, err := uuid.Parse(roleID)
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	return r.data.EnterpriseClient().RBACBinding.Query().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.RoleIDEQ(roleUUID)).
		Count(ctx)
}

func (r *rbacRepo) CountRolesByIDs(ctx context.Context, tenantID string, roleIDs []string) (int, error) {
	if len(roleIDs) == 0 {
		return 0, nil
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, tenantID); err != nil {
		return 0, err
	}
	return r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.IDIn(stringSliceToUUIDs(roleIDs)...)).
		Count(ctx)
}

func (r *rbacRepo) ListRoles(ctx context.Context, tenantID string, opt biz.RBACListOption) ([]*biz.RBACRole, *pagination.Pagination, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	query := r.data.EnterpriseClient().RBACRole.Query().Where(rbacrole.TenantIDEQ(tid))
	if opt.IncludeOwner != nil && !*opt.IncludeOwner {
		query = query.Where(
			rbacrole.Not(rbacrole.And(
				rbacrole.IsBuiltinEQ(true),
				rbacrole.CategoryEQ(rbacrole.CategoryGlobalSystemDefault),
				rbacrole.TypeEQ(rbacrole.TypeWorkspace),
				rbacrole.RoleTemplateIDEQ(biz.BuiltinRBACRoleTemplateID(biz.RBACRoleCodeWorkspaceOwner)),
			)),
		)
	}
	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	order := enterprise_ent.Asc(rbacrole.FieldCreatedAt, rbacrole.FieldID)
	if opt.Reverse {
		order = enterprise_ent.Desc(rbacrole.FieldCreatedAt, rbacrole.FieldID)
	}
	rows, err := query.
		Order(order).
		Offset(pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)).
		Limit(int(opt.ResultPerPage)).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	roles := make([]*biz.RBACRole, 0, len(rows))
	for _, row := range rows {
		roles = append(roles, rowToRBACRole(row))
	}
	biz.SortRBACRoles(roles)
	return roles, pagination.BuildPagination(int32(totalCount), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *rbacRepo) GetRole(ctx context.Context, tenantID string, id string) (*biz.RBACRole, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	// Treat a non-UUID role id as "not found" (404) rather than as an
	// "invalid id" (400), so that typo'd or stale URLs surface a clean
	// error instead of the confusing INVALID_UUID reason.
	roleID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACRoleNotFound
	}
	row, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.IDEQ(roleID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACRoleNotFound
		}
		return nil, err
	}
	return rowToRBACRole(row), nil
}

func (r *rbacRepo) GetRoleByID(ctx context.Context, id string) (*biz.RBACRole, error) {
	roleID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACRoleNotFound
	}
	row, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.IDEQ(roleID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACRoleNotFound
		}
		return nil, err
	}
	return rowToRBACRole(row), nil
}

func (r *rbacRepo) GetRolesByIDs(ctx context.Context, ids []string) ([]*biz.RBACRole, error) {
	return r.getRolesByIDs(ctx, r.data.EnterpriseClient().RBACRole.Query(), ids, true)
}

// GetRoleSummariesByIDs reads existing roles by ID without loading the
// permission_keys column (avoiding large JSON / TOAST I/O) and without
// initializing or repairing builtin roles.
func (r *rbacRepo) GetRoleSummariesByIDs(ctx context.Context, ids []string) ([]*biz.RBACRole, error) {
	return r.getRolesByIDs(ctx, r.data.EnterpriseClient().RBACRole.Query(), ids, false)
}

// GetRolesByTenantAndIDs reads existing roles without initializing or repairing
// builtin roles. Binding writes and ListRoles retain that responsibility.
func (r *rbacRepo) GetRolesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*biz.RBACRole, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	query := r.data.EnterpriseClient().RBACRole.Query().Where(rbacrole.TenantIDEQ(tid))
	return r.getRolesByIDs(ctx, query, ids, true)
}

// GetRoleSummariesByTenantAndIDs reads existing tenant-scoped roles without
// loading permission_keys or initializing/repairing builtin roles.
func (r *rbacRepo) GetRoleSummariesByTenantAndIDs(ctx context.Context, tenantID string, ids []string) ([]*biz.RBACRole, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	query := r.data.EnterpriseClient().RBACRole.Query().Where(rbacrole.TenantIDEQ(tid))
	return r.getRolesByIDs(ctx, query, ids, false)
}

func (r *rbacRepo) getRolesByIDs(ctx context.Context, query *enterprise_ent.RBACRoleQuery, ids []string, includePermissions bool) ([]*biz.RBACRole, error) {
	if len(ids) == 0 {
		return []*biz.RBACRole{}, nil
	}
	roleIDs := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]struct{}, len(ids))
	for _, id := range ids {
		roleID, err := uuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, errors2.ErrorRBACRoleNotFound
		}
		if _, ok := seen[roleID]; ok {
			continue
		}
		seen[roleID] = struct{}{}
		roleIDs = append(roleIDs, roleID)
	}
	var rows []*enterprise_ent.RBACRole
	for batch := range slices.Chunk(roleIDs, rbacLookupBatchSize) {
		batchQuery := query.Clone().Where(rbacrole.IDIn(batch...))
		if !includePermissions {
			batchQuery.Select(rbacRoleSummaryFields...)
		}
		batchRows, err := batchQuery.All(ctx)
		if err != nil {
			return nil, err
		}
		rows = append(rows, batchRows...)
	}
	roles := make([]*biz.RBACRole, 0, len(rows))
	for _, row := range rows {
		roles = append(roles, rowToRBACRole(row))
	}
	return roles, nil
}

func (r *rbacRepo) RoleNameExists(ctx context.Context, tenantID string, roleType biz.RBACRoleType, name string) (bool, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return false, errors2.ErrorInvalidID
	}
	count, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(
			rbacrole.TenantIDEQ(tid),
			rbacrole.TypeEQ(rbacrole.Type(roleType)),
			rbacrole.NameEQ(strings.TrimSpace(name)),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *rbacRepo) CreateRole(ctx context.Context, role *biz.RBACRole) (*biz.RBACRole, error) {
	tid, err := uuid.Parse(strings.TrimSpace(role.TenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, role.TenantID); err != nil {
		return nil, err
	}
	builder := r.data.EnterpriseClient().RBACRole.Create().
		SetTenantID(tid).
		SetType(rbacrole.Type(role.Type)).
		SetCategory(rbacrole.Category(role.Category)).
		SetName(role.Name).
		SetDescription(role.Description).
		SetPermissionKeys(role.PermissionKeys).
		SetIsBuiltin(role.IsBuiltin)
	if roleTemplateID, ok := roleTemplateIDFromRole(role); ok {
		builder.SetRoleTemplateID(roleTemplateID)
	}
	row, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToRBACRole(row), nil
}

func (r *rbacRepo) UpdateRole(ctx context.Context, role *biz.RBACRole) (*biz.RBACRole, error) {
	tid, err := uuid.Parse(strings.TrimSpace(role.TenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, role.TenantID); err != nil {
		return nil, err
	}
	roleID, err := uuid.Parse(strings.TrimSpace(role.ID))
	if err != nil {
		return nil, errors2.ErrorRBACRoleNotFound
	}
	existing, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.IDEQ(roleID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACRoleNotFound
		}
		return nil, err
	}
	builder := r.data.EnterpriseClient().RBACRole.UpdateOneID(existing.ID).
		SetType(rbacrole.Type(role.Type)).
		SetCategory(rbacrole.Category(role.Category)).
		SetName(role.Name).
		SetDescription(role.Description).
		SetPermissionKeys(role.PermissionKeys)
	if roleTemplateID, ok := roleTemplateIDFromRole(role); ok {
		builder.SetRoleTemplateID(roleTemplateID)
	} else {
		builder.ClearRoleTemplateID()
	}
	row, err := builder.Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToRBACRole(row), nil
}

// DeleteRole removes a workspace role and every row that still points at
// its role_id in the same tenant, inside one transaction:
//   - rbac_bindings (user <-> role)
//   - rbac_access_policy_role_bindings (per-resource)
//   - rbac_workspace_access_policy_role_bindings (workspace-level)
func (r *rbacRepo) DeleteRole(ctx context.Context, tenantID string, id string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	roleID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return errors2.ErrorRBACRoleNotFound
	}
	// Fetch the role up-front so we know its role_id for cascade cleanup.
	role, err := r.data.EnterpriseClient().RBACRole.Query().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.IDEQ(roleID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return errors2.ErrorRBACRoleNotFound
		}
		return err
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	// Remove every user <-> role edge for this role in the tenant so
	// accounts aren't left pointing at a dead role_id.
	if _, err := tx.RBACBinding.Delete().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.RoleIDEQ(role.ID)).
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	attachments, err := tx.RBACResourceAccessPolicy.Query().
		Where(rbacresourceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(attachments) > 0 {
		if _, err := tx.RBACAccessPolicyRoleBinding.Delete().
			Where(
				rbacaccesspolicyrolebinding.ResourceAccessPolicyIDIn(attachments...),
				rbacaccesspolicyrolebinding.RoleIDEQ(role.ID),
			).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	wsAttachments, err := tx.RBACWorkspaceAccessPolicy.Query().
		Where(rbacworkspaceaccesspolicy.TenantIDEQ(tid)).
		IDs(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if len(wsAttachments) > 0 {
		if _, err := tx.RBACWorkspaceAccessPolicyRoleBinding.Delete().
			Where(
				rbacworkspaceaccesspolicyrolebinding.WorkspaceAccessPolicyIDIn(wsAttachments...),
				rbacworkspaceaccesspolicyrolebinding.RoleIDEQ(role.ID),
			).
			Exec(ctx); err != nil {
			return rollbackEnterpriseTx(tx, err)
		}
	}
	n, err := tx.RBACRole.Delete().
		Where(rbacrole.TenantIDEQ(tid), rbacrole.IDEQ(roleID)).
		Exec(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if n == 0 {
		return rollbackEnterpriseTx(tx, errors2.ErrorRBACRoleNotFound)
	}
	return tx.Commit()
}

func (r *rbacRepo) ListRoleTemplates(ctx context.Context, opt biz.RBACListOption) ([]*biz.RBACRoleTemplate, *pagination.Pagination, error) {
	if err := r.ensureGlobalRoleTemplates(ctx); err != nil {
		return nil, nil, err
	}
	query := r.data.EnterpriseClient().RBACRoleTemplate.Query()
	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	order := enterprise_ent.Asc(rbacroletemplate.FieldCreatedAt, rbacroletemplate.FieldID)
	if opt.Reverse {
		order = enterprise_ent.Desc(rbacroletemplate.FieldCreatedAt, rbacroletemplate.FieldID)
	}
	rows, err := query.
		Order(order).
		Offset(pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)).
		Limit(int(opt.ResultPerPage)).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	roles := make([]*biz.RBACRoleTemplate, 0, len(rows))
	for _, row := range rows {
		roles = append(roles, rowToRBACRoleTemplate(row))
	}
	return roles, pagination.BuildPagination(int32(totalCount), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *rbacRepo) GetRoleTemplate(ctx context.Context, id string) (*biz.RBACRoleTemplate, error) {
	if err := r.ensureGlobalRoleTemplates(ctx); err != nil {
		return nil, err
	}
	// Non-UUID ids are treated as "not found" so that typo'd URLs such as
	// `/role-templates/default-access-control` (the retired static path)
	// surface a clean 404 rather than the misleading INVALID_UUID 400.
	roleID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACRoleTemplateNotFound
	}
	row, err := r.data.EnterpriseClient().RBACRoleTemplate.Query().
		Where(rbacroletemplate.IDEQ(roleID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACRoleTemplateNotFound
		}
		return nil, err
	}
	return rowToRBACRoleTemplate(row), nil
}

func (r *rbacRepo) RoleTemplateNameExists(ctx context.Context, roleType biz.RBACRoleType, name string) (bool, error) {
	count, err := r.data.EnterpriseClient().RBACRoleTemplate.Query().
		Where(
			rbacroletemplate.TypeEQ(rbacroletemplate.Type(roleType)),
			rbacroletemplate.NameEQ(strings.TrimSpace(name)),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r *rbacRepo) CreateRoleTemplate(ctx context.Context, role *biz.RBACRoleTemplate) (*biz.RBACRoleTemplate, error) {
	if err := r.ensureGlobalRoleTemplates(ctx); err != nil {
		return nil, err
	}
	row, err := r.data.EnterpriseClient().RBACRoleTemplate.Create().
		SetType(rbacroletemplate.Type(role.Type)).
		SetCategory(rbacroletemplate.Category(role.Category)).
		SetName(role.Name).
		SetDescription(role.Description).
		SetPermissionKeys(role.PermissionKeys).
		SetIsBuiltin(role.IsBuiltin).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToRBACRoleTemplate(row), nil
}

func (r *rbacRepo) UpdateRoleTemplate(ctx context.Context, role *biz.RBACRoleTemplate) (*biz.RBACRoleTemplate, error) {
	if err := r.ensureGlobalRoleTemplates(ctx); err != nil {
		return nil, err
	}
	roleID, err := uuid.Parse(strings.TrimSpace(role.ID))
	if err != nil {
		return nil, errors2.ErrorRBACRoleTemplateNotFound
	}
	row, err := r.data.EnterpriseClient().RBACRoleTemplate.UpdateOneID(roleID).
		SetType(rbacroletemplate.Type(role.Type)).
		SetCategory(rbacroletemplate.Category(role.Category)).
		SetName(role.Name).
		SetDescription(role.Description).
		SetPermissionKeys(role.PermissionKeys).
		Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACRoleTemplateNotFound
		}
		return nil, err
	}
	return rowToRBACRoleTemplate(row), nil
}

func (r *rbacRepo) DeleteRoleTemplate(ctx context.Context, id string) error {
	roleID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return errors2.ErrorRBACRoleTemplateNotFound
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	if err := tx.RBACRole.Update().
		Where(rbacrole.RoleTemplateIDEQ(roleID)).
		ClearRoleTemplateID().
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	n, err := tx.RBACRoleTemplate.Delete().
		Where(rbacroletemplate.IDEQ(roleID)).
		Exec(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if n == 0 {
		return rollbackEnterpriseTx(tx, errors2.ErrorRBACRoleTemplateNotFound)
	}
	return tx.Commit()
}

func (r *rbacRepo) ListBindingsByAccount(ctx context.Context, tenantID string, accountID string) ([]*biz.RBACBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rows, err := r.data.EnterpriseClient().RBACBinding.Query().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.AccountIDEQ(aid)).
		Order(enterprise_ent.Asc(rbacbinding.FieldRoleID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.RBACBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, &biz.RBACBinding{
			ID:        row.ID.String(),
			TenantID:  row.TenantID.String(),
			AccountID: row.AccountID.String(),
			RoleID:    row.RoleID.String(),
			CreatedAt: row.CreatedAt,
			UpdatedAt: row.UpdatedAt,
		})
	}
	return result, nil
}

func rowsToRBACBindings(rows []*enterprise_ent.RBACBinding) []*biz.RBACBinding {
	result := make([]*biz.RBACBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, &biz.RBACBinding{
			ID:        row.ID.String(),
			TenantID:  row.TenantID.String(),
			AccountID: row.AccountID.String(),
			RoleID:    row.RoleID.String(),
			CreatedAt: row.CreatedAt,
			UpdatedAt: row.UpdatedAt,
		})
	}
	return result
}

func (r *rbacRepo) ListBindingsByRoleID(ctx context.Context, tenantID string, roleID string) ([]*biz.RBACBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(roleID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rows, err := r.data.EnterpriseClient().RBACBinding.Query().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.RoleIDEQ(rid)).
		Order(enterprise_ent.Asc(rbacbinding.FieldAccountID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return rowsToRBACBindings(rows), nil
}

func (r *rbacRepo) ListBindingsByRoleIDPage(ctx context.Context, tenantID string, roleID string, opt biz.RBACListOption) ([]*biz.RBACBinding, *pagination.Pagination, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	rid, err := uuid.Parse(strings.TrimSpace(roleID))
	if err != nil {
		return nil, nil, errors2.ErrorInvalidID
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	query := r.data.EnterpriseClient().RBACBinding.Query().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.RoleIDEQ(rid))
	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	order := enterprise_ent.Asc(rbacbinding.FieldAccountID)
	if opt.Reverse {
		order = enterprise_ent.Desc(rbacbinding.FieldAccountID)
	}
	rows, err := query.
		Order(order).
		Offset(pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)).
		Limit(int(opt.ResultPerPage)).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	return rowsToRBACBindings(rows), pagination.BuildPagination(int32(totalCount), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *rbacRepo) ListBindingsByAccounts(ctx context.Context, tenantID string, accountIDs []string) ([]*biz.RBACBinding, error) {
	if len(accountIDs) == 0 {
		return []*biz.RBACBinding{}, nil
	}
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	accounts := make([]uuid.UUID, 0, len(accountIDs))
	seen := make(map[uuid.UUID]struct{}, len(accountIDs))
	for _, accountID := range accountIDs {
		aid, err := uuid.Parse(strings.TrimSpace(accountID))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		if _, ok := seen[aid]; ok {
			continue
		}
		seen[aid] = struct{}{}
		accounts = append(accounts, aid)
	}
	var rows []*enterprise_ent.RBACBinding
	for batch := range slices.Chunk(accounts, rbacLookupBatchSize) {
		batchRows, err := r.data.EnterpriseClient().RBACBinding.Query().
			Where(rbacbinding.TenantIDEQ(tid), rbacbinding.AccountIDIn(batch...)).
			All(ctx)
		if err != nil {
			return nil, err
		}
		rows = append(rows, batchRows...)
	}
	// Preserve the global account/role ordering across batch boundaries.
	slices.SortFunc(rows, func(a, b *enterprise_ent.RBACBinding) int {
		if order := strings.Compare(a.AccountID.String(), b.AccountID.String()); order != 0 {
			return order
		}
		return strings.Compare(a.RoleID.String(), b.RoleID.String())
	})
	result := make([]*biz.RBACBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, &biz.RBACBinding{
			ID:        row.ID.String(),
			TenantID:  row.TenantID.String(),
			AccountID: row.AccountID.String(),
			RoleID:    row.RoleID.String(),
			CreatedAt: row.CreatedAt,
			UpdatedAt: row.UpdatedAt,
		})
	}
	return result, nil
}

// ListBindingsByAccountAndTenants reads only (tenant_id, role_id) for one
// account across multiple tenants, matching the (account_id, tenant_id) index.
func (r *rbacRepo) ListBindingsByAccountAndTenants(ctx context.Context, accountID string, tenantIDs []string) ([]*biz.RBACBinding, error) {
	if len(tenantIDs) == 0 {
		return []*biz.RBACBinding{}, nil
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tenants := make([]uuid.UUID, 0, len(tenantIDs))
	seen := make(map[uuid.UUID]struct{}, len(tenantIDs))
	for _, tenantID := range tenantIDs {
		tid, err := uuid.Parse(strings.TrimSpace(tenantID))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		if _, ok := seen[tid]; ok {
			continue
		}
		seen[tid] = struct{}{}
		tenants = append(tenants, tid)
	}
	type bindingTenantRoleRow struct {
		TenantID uuid.UUID `sql:"tenant_id" json:"tenant_id"`
		RoleID   uuid.UUID `sql:"role_id" json:"role_id"`
	}
	var rows []bindingTenantRoleRow
	for batch := range slices.Chunk(tenants, rbacLookupBatchSize) {
		var batchRows []bindingTenantRoleRow
		if err := r.data.EnterpriseClient().RBACBinding.Query().
			Where(rbacbinding.AccountIDEQ(aid), rbacbinding.TenantIDIn(batch...)).
			Select(rbacbinding.FieldTenantID, rbacbinding.FieldRoleID).
			Scan(ctx, &batchRows); err != nil {
			return nil, err
		}
		rows = append(rows, batchRows...)
	}
	// Preserve deterministic tenant/role ordering across batch boundaries.
	slices.SortFunc(rows, func(a, b bindingTenantRoleRow) int {
		if order := bytes.Compare(a.TenantID[:], b.TenantID[:]); order != 0 {
			return order
		}
		return bytes.Compare(a.RoleID[:], b.RoleID[:])
	})
	accountIDStr := aid.String()
	result := make([]*biz.RBACBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, &biz.RBACBinding{
			TenantID:  row.TenantID.String(),
			AccountID: accountIDStr,
			RoleID:    row.RoleID.String(),
		})
	}
	return result, nil
}

func (r *rbacRepo) CreateBindingsByAccount(ctx context.Context, tenantID string, accountID string, roleIDs []string) ([]*biz.RBACBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, tenantID); err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		return r.ListBindingsByAccount(ctx, tenantID, accountID)
	}
	builders := make([]*enterprise_ent.RBACBindingCreate, 0, len(roleIDs))
	seen := make(map[uuid.UUID]struct{}, len(roleIDs))
	for _, roleID := range roleIDs {
		rid, err := uuid.Parse(strings.TrimSpace(roleID))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		if _, ok := seen[rid]; ok {
			continue
		}
		seen[rid] = struct{}{}
		builders = append(builders, r.data.EnterpriseClient().RBACBinding.Create().
			SetTenantID(tid).
			SetAccountID(aid).
			SetRoleID(rid))
	}
	if len(builders) == 0 {
		return r.ListBindingsByAccount(ctx, tenantID, accountID)
	}
	if err := r.data.EnterpriseClient().RBACBinding.CreateBulk(builders...).
		OnConflictColumns(rbacbinding.FieldTenantID, rbacbinding.FieldAccountID, rbacbinding.FieldRoleID).
		Ignore().Exec(ctx); err != nil {
		return nil, err
	}
	return r.ListBindingsByAccount(ctx, tenantID, accountID)
}

func (r *rbacRepo) ReplaceBindingsByAccount(ctx context.Context, tenantID string, accountID string, roleIDs []string) ([]*biz.RBACBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	if err := r.ensureBuiltinRoles(ctx, tenantID); err != nil {
		return nil, err
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.RBACBinding.Delete().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.AccountIDEQ(aid)).
		Exec(ctx); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if len(roleIDs) > 0 {
		builders := make([]*enterprise_ent.RBACBindingCreate, 0, len(roleIDs))
		for _, roleID := range roleIDs {
			roleUUID, err := uuid.Parse(strings.TrimSpace(roleID))
			if err != nil {
				return nil, errors2.ErrorInvalidID
			}
			builders = append(builders, tx.RBACBinding.Create().
				SetTenantID(tid).
				SetAccountID(aid).
				SetRoleID(roleUUID))
		}
		if err := tx.RBACBinding.CreateBulk(builders...).Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListBindingsByAccount(ctx, tenantID, accountID)
}

// DeleteBindingsByAccount removes every user ↔ role edge for accountID inside
// the tenant. Called when a member is removed from a workspace so their role
// membership does not outlive their membership. rbac_bindings carries both
// tenant_id and account_id directly, so no attachment join is needed. This is
// the account-side counterpart to the rbac_binding delete performed inside
// DeleteRole (which cleans by tenant_id + role_id).
func (r *rbacRepo) DeleteBindingsByAccount(ctx context.Context, tenantID, accountID string) error {
	tid, err := uuid.Parse(strings.TrimSpace(tenantID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(accountID))
	if err != nil {
		return errors2.ErrorInvalidID
	}
	_, err = r.data.EnterpriseClient().RBACBinding.Delete().
		Where(rbacbinding.TenantIDEQ(tid), rbacbinding.AccountIDEQ(aid)).
		Exec(ctx)
	return err
}

func (r *rbacRepo) CreateAudit(ctx context.Context, audit *biz.RBACAudit) (*biz.RBACAudit, error) {
	tid, err := uuid.Parse(strings.TrimSpace(audit.TenantID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	aid, err := uuid.Parse(strings.TrimSpace(audit.AccountID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}

	detailMap := map[string]any{}
	if strings.TrimSpace(audit.Detail) != "" {
		if err := json.Unmarshal([]byte(audit.Detail), &detailMap); err != nil {
			return nil, err
		}
	}

	row, err := r.data.EnterpriseClient().RBACAudit.Create().
		SetTenantID(tid).
		SetAccountID(aid).
		SetEventType(audit.EventType).
		SetResourceType(string(audit.ResourceType)).
		SetAction(audit.Action).
		SetDetail(detailMap).
		Save(ctx)
	if err != nil {
		return nil, err
	}

	detailBytes, err := json.Marshal(row.Detail)
	if err != nil {
		return nil, err
	}

	return &biz.RBACAudit{
		ID:           row.ID.String(),
		TenantID:     row.TenantID.String(),
		AccountID:    row.AccountID.String(),
		EventType:    row.EventType,
		ResourceType: biz.RBACResourceType(row.ResourceType),
		Action:       row.Action,
		Detail:       string(detailBytes),
		CreatedAt:    row.CreatedAt,
	}, nil
}

func rowToRBACRole(row *enterprise_ent.RBACRole) *biz.RBACRole {
	templateID := roleTemplateIDString(row.RoleTemplateID)
	code, _ := biz.BuiltinRBACRoleCodeByTemplateID(templateID)
	tag, _ := biz.RBACRoleTagByTemplateID(templateID)
	return &biz.RBACRole{
		ID:             row.ID.String(),
		TenantID:       row.TenantID.String(),
		RoleTemplateID: templateID,
		Code:           code,
		RoleTag:        tag,
		Type:           biz.RBACRoleType(row.Type),
		Category:       biz.RBACRoleCategory(row.Category),
		Name:           row.Name,
		Description:    row.Description,
		PermissionKeys: append([]string(nil), row.PermissionKeys...),
		IsBuiltin:      row.IsBuiltin,
		CreatedAt:      row.CreatedAt,
		UpdatedAt:      row.UpdatedAt,
	}
}

func rowToRBACRoleTemplate(row *enterprise_ent.RBACRoleTemplate) *biz.RBACRoleTemplate {
	return &biz.RBACRoleTemplate{
		ID:             row.ID.String(),
		Type:           biz.RBACRoleType(row.Type),
		Category:       biz.RBACRoleCategory(row.Category),
		Name:           row.Name,
		Description:    row.Description,
		PermissionKeys: append([]string(nil), row.PermissionKeys...),
		IsBuiltin:      row.IsBuiltin,
		CreatedAt:      row.CreatedAt,
		UpdatedAt:      row.UpdatedAt,
	}
}

func rollbackEnterpriseTx(tx *enterprise_ent.Tx, err error) error {
	if rerr := tx.Rollback(); rerr != nil {
		err = fmt.Errorf("%w: %v", err, rerr)
	}
	return err
}

func stringSliceToUUIDs(values []string) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		id, err := uuid.Parse(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		out = append(out, id)
	}
	return out
}

func roleAliasFromTemplateID(templateID *uuid.UUID, fallback string) string {
	if templateID != nil {
		if code, ok := biz.BuiltinRBACRoleCodeByTemplateID(templateID.String()); ok {
			return string(code)
		}
	}
	return fallback
}

func roleTemplateIDString(templateID *uuid.UUID) string {
	if templateID == nil {
		return ""
	}
	return templateID.String()
}

func roleTemplateIDFromRole(role *biz.RBACRole) (uuid.UUID, bool) {
	if role == nil {
		return uuid.UUID{}, false
	}
	if strings.TrimSpace(role.RoleTemplateID) == "" {
		return uuid.UUID{}, false
	}
	id, err := uuid.Parse(strings.TrimSpace(role.RoleTemplateID))
	if err != nil {
		return uuid.UUID{}, false
	}
	if id == uuid.Nil {
		return uuid.UUID{}, false
	}
	return id, true
}

func mustParseUUID(value string) uuid.UUID {
	return uuid.MustParse(strings.TrimSpace(value))
}

var _ biz.RBACRepo = (*rbacRepo)(nil)
