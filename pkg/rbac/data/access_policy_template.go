package data

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/google/uuid"
	enterprise_ent "github.com/langgenius/rbac/pkg/data/rbac/ent"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicytemplate"
	"github.com/langgenius/rbac/pkg/data/rbac/ent/rbacaccesspolicytemplaterolebinding"
	"github.com/langgenius/rbac/pkg/pagination"
	"github.com/langgenius/rbac/pkg/rbac/biz"
	errors2 "github.com/langgenius/rbac/pkg/rbac/errors"
)

type accessPolicyTemplateRepo struct {
	data   EnterpriseData
	logger *slog.Logger
}

// NewAccessPolicyTemplateRepo implements biz.AccessPolicyTemplateRepo backed
// by the rbac_access_policy_templates table.
func NewAccessPolicyTemplateRepo(data EnterpriseData, logger *slog.Logger) biz.AccessPolicyTemplateRepo {
	return &accessPolicyTemplateRepo{
		data:   data,
		logger: logger,
	}
}

// EnsureBuiltinAccessPolicyTemplates seeds the template table with the
// hardcoded built-in definitions from biz.BuiltinAccessPolicies() if they
// are not already present. Safe to call multiple times.
//
// Role bindings are kept in sync with the built-in policy matrix. Existing
// template bindings are preserved; missing defaults are added back.
func (r *accessPolicyTemplateRepo) EnsureBuiltinAccessPolicyTemplates(ctx context.Context) error {
	builtins := biz.BuiltinAccessPolicies()
	if len(builtins) == 0 {
		return nil
	}
	existing, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Query().
		Where(rbacaccesspolicytemplate.IsBuiltinEQ(true)).
		All(ctx)
	if err != nil {
		return err
	}
	existingRowsByKey := make(map[string]*enterprise_ent.RBACAccessPolicyTemplate, len(existing))
	for _, row := range existing {
		existingRowsByKey[row.PolicyKey] = row
	}
	builders := make([]*enterprise_ent.RBACAccessPolicyTemplateCreate, 0, len(builtins))
	for _, def := range builtins {
		if row, ok := existingRowsByKey[def.PolicyKey]; ok {
			permissionKeys := append([]string(nil), def.PermissionKeys...)
			if row.Name != def.Name || row.Description != def.Description || row.ResourceType != rbacaccesspolicytemplate.ResourceType(def.ResourceType) || row.Category != rbacaccesspolicytemplate.CategoryGlobalSystemDefault || row.IsBuiltin != true || !slices.Equal(row.PermissionKeys, permissionKeys) {
				if _, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.UpdateOneID(row.ID).
					SetName(def.Name).
					SetDescription(def.Description).
					SetPermissionKeys(permissionKeys).
					SetIsBuiltin(true).
					SetCategory(rbacaccesspolicytemplate.CategoryGlobalSystemDefault).
					Save(ctx); err != nil {
					return err
				}
			}
			continue
		}
		templateID := uuid.New()
		builders = append(builders,
			r.data.EnterpriseClient().RBACAccessPolicyTemplate.Create().
				SetID(templateID).
				SetResourceType(rbacaccesspolicytemplate.ResourceType(def.ResourceType)).
				SetPolicyKey(def.PolicyKey).
				SetName(def.Name).
				SetDescription(def.Description).
				SetPermissionKeys(append([]string(nil), def.PermissionKeys...)).
				SetIsBuiltin(true).
				SetCategory(rbacaccesspolicytemplate.CategoryGlobalSystemDefault),
		)
	}
	if len(builders) > 0 {
		if err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.CreateBulk(builders...).
			OnConflictColumns(
				rbacaccesspolicytemplate.FieldResourceType,
				rbacaccesspolicytemplate.FieldPolicyKey,
			).
			Ignore().
			Exec(ctx); err != nil {
			return err
		}
	}
	return r.EnsureBuiltinAccessPolicyTemplateRoleBindings(ctx)
}

// EnsureBuiltinAccessPolicyTemplateRoleBindings seeds the default role
// bindings for built-in access policy templates. It is idempotent — existing
// bindings are kept, only missing ones are created.
func (r *accessPolicyTemplateRepo) EnsureBuiltinAccessPolicyTemplateRoleBindings(ctx context.Context) error {
	defs := biz.BuiltinAccessPolicyTemplateRoleBindings()
	if len(defs) == 0 {
		return nil
	}

	// Load all built-in template rows to map policy_key → template ID.
	templateRows, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Query().
		Where(rbacaccesspolicytemplate.IsBuiltinEQ(true)).
		All(ctx)
	if err != nil {
		return err
	}
	templateIDByKey := make(map[biz.AccessPolicyKey]uuid.UUID, len(templateRows))
	for _, t := range templateRows {
		templateIDByKey[biz.AccessPolicyKey(t.PolicyKey)] = t.ID
	}

	// Load existing bindings to avoid duplicates.
	existingBindings, err := r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Query().
		All(ctx)
	if err != nil {
		return err
	}
	type bindingPair struct {
		TemplateID uuid.UUID
		RoleID     uuid.UUID
	}
	existing := make(map[bindingPair]struct{}, len(existingBindings))
	for _, b := range existingBindings {
		existing[bindingPair{b.AccessPolicyTemplateID, b.RoleTemplateID}] = struct{}{}
	}

	var builders []*enterprise_ent.RBACAccessPolicyTemplateRoleBindingCreate
	for _, def := range defs {
		tplID, ok := templateIDByKey[def.PolicyKey]
		if !ok {
			continue
		}
		pair := bindingPair{tplID, def.RoleTemplateID}
		if _, exists := existing[pair]; exists {
			continue
		}
		builders = append(builders,
			r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Create().
				SetAccessPolicyTemplateID(tplID).
				SetRoleTemplateID(def.RoleTemplateID),
		)
	}
	if len(builders) == 0 {
		return nil
	}
	return r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.CreateBulk(builders...).
		OnConflictColumns(
			rbacaccesspolicytemplaterolebinding.FieldAccessPolicyTemplateID,
			rbacaccesspolicytemplaterolebinding.FieldRoleTemplateID,
		).
		Ignore().
		Exec(ctx)
}

func (r *accessPolicyTemplateRepo) ListAccessPolicyTemplates(ctx context.Context, opt biz.AccessPolicyTemplateListOption) ([]*biz.AccessPolicyTemplate, *pagination.Pagination, error) {
	query := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Query()
	if opt.ResourceType != "" {
		query = query.Where(rbacaccesspolicytemplate.ResourceTypeEQ(rbacaccesspolicytemplate.ResourceType(opt.ResourceType)))
	}
	totalCount, err := query.Clone().Count(ctx)
	if err != nil {
		return nil, nil, err
	}
	order := enterprise_ent.Asc(rbacaccesspolicytemplate.FieldCreatedAt)
	if opt.Reverse {
		order = enterprise_ent.Desc(rbacaccesspolicytemplate.FieldCreatedAt)
	}
	rows, err := query.
		Order(order).
		Offset(pagination.CalcOffset(opt.PageNumber, opt.ResultPerPage)).
		Limit(int(opt.ResultPerPage)).
		All(ctx)
	if err != nil {
		return nil, nil, err
	}
	templates := make([]*biz.AccessPolicyTemplate, 0, len(rows))
	for _, row := range rows {
		templates = append(templates, rowToAccessPolicyTemplate(row))
	}
	return templates, pagination.BuildPagination(int32(totalCount), opt.ResultPerPage, opt.PageNumber), nil
}

func (r *accessPolicyTemplateRepo) GetAccessPolicyTemplate(ctx context.Context, id string) (*biz.AccessPolicyTemplate, error) {
	tplID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return nil, errors2.ErrorRBACAccessPolicyNotFound
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Query().
		Where(rbacaccesspolicytemplate.IDEQ(tplID)).
		Only(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
		return nil, err
	}
	return rowToAccessPolicyTemplate(row), nil
}

func (r *accessPolicyTemplateRepo) CreateAccessPolicyTemplate(ctx context.Context, tpl *biz.AccessPolicyTemplate) (*biz.AccessPolicyTemplate, error) {
	row, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Create().
		SetResourceType(rbacaccesspolicytemplate.ResourceType(tpl.ResourceType)).
		SetPolicyKey(tpl.PolicyKey).
		SetName(tpl.Name).
		SetDescription(tpl.Description).
		SetPermissionKeys(append([]string(nil), tpl.PermissionKeys...)).
		SetIsBuiltin(tpl.IsBuiltin).
		SetCategory(rbacaccesspolicytemplate.Category(tpl.Category)).
		Save(ctx)
	if err != nil {
		return nil, err
	}
	return rowToAccessPolicyTemplate(row), nil
}

func (r *accessPolicyTemplateRepo) UpdateAccessPolicyTemplate(ctx context.Context, tpl *biz.AccessPolicyTemplate) (*biz.AccessPolicyTemplate, error) {
	tplID, err := uuid.Parse(strings.TrimSpace(tpl.ID))
	if err != nil {
		return nil, errors2.ErrorRBACAccessPolicyNotFound
	}
	row, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.UpdateOneID(tplID).
		SetName(tpl.Name).
		SetDescription(tpl.Description).
		SetPermissionKeys(append([]string(nil), tpl.PermissionKeys...)).
		Save(ctx)
	if err != nil {
		if enterprise_ent.IsNotFound(err) {
			return nil, errors2.ErrorRBACAccessPolicyNotFound
		}
		return nil, err
	}
	return rowToAccessPolicyTemplate(row), nil
}

// DeleteAccessPolicyTemplate cascades through any template-level role
// bindings so deleting a template never leaves orphan admin-console
// bindings behind.
func (r *accessPolicyTemplateRepo) DeleteAccessPolicyTemplate(ctx context.Context, id string) error {
	tplID, err := uuid.Parse(strings.TrimSpace(id))
	if err != nil {
		return errors2.ErrorRBACAccessPolicyNotFound
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.RBACAccessPolicyTemplateRoleBinding.Delete().
		Where(rbacaccesspolicytemplaterolebinding.AccessPolicyTemplateIDEQ(tplID)).
		Exec(ctx); err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	n, err := tx.RBACAccessPolicyTemplate.Delete().
		Where(rbacaccesspolicytemplate.IDEQ(tplID)).
		Exec(ctx)
	if err != nil {
		return rollbackEnterpriseTx(tx, err)
	}
	if n == 0 {
		return rollbackEnterpriseTx(tx, errors2.ErrorRBACAccessPolicyNotFound)
	}
	return tx.Commit()
}

// ---- Template role bindings (PRD §3.2.4) ----

func (r *accessPolicyTemplateRepo) ListAccessPolicyTemplateRoleBindings(ctx context.Context, templateID string) ([]*biz.AccessPolicyTemplateRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(templateID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	rows, err := r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Query().
		Where(rbacaccesspolicytemplaterolebinding.AccessPolicyTemplateIDEQ(tid)).
		Order(enterprise_ent.Asc(rbacaccesspolicytemplaterolebinding.FieldRoleTemplateID)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]*biz.AccessPolicyTemplateRoleBinding, 0, len(rows))
	for _, row := range rows {
		result = append(result, rowToAccessPolicyTemplateRoleBinding(row))
	}
	return result, nil
}

func (r *accessPolicyTemplateRepo) ListAccessPolicyTemplateRoleBindingsBulk(ctx context.Context, templateIDs []string) (map[string][]*biz.AccessPolicyTemplateRoleBinding, error) {
	if len(templateIDs) == 0 {
		return map[string][]*biz.AccessPolicyTemplateRoleBinding{}, nil
	}
	ids := make([]uuid.UUID, 0, len(templateIDs))
	for _, id := range templateIDs {
		parsed, err := uuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, errors2.ErrorInvalidID
		}
		ids = append(ids, parsed)
	}
	rows, err := r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Query().
		Where(rbacaccesspolicytemplaterolebinding.AccessPolicyTemplateIDIn(ids...)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]*biz.AccessPolicyTemplateRoleBinding, len(templateIDs))
	for _, row := range rows {
		key := row.AccessPolicyTemplateID.String()
		result[key] = append(result[key], rowToAccessPolicyTemplateRoleBinding(row))
	}
	return result, nil
}

func (r *accessPolicyTemplateRepo) ReplaceAccessPolicyTemplateRoleBindings(ctx context.Context, templateID string, roleTemplateIDs []string) ([]*biz.AccessPolicyTemplateRoleBinding, error) {
	tid, err := uuid.Parse(strings.TrimSpace(templateID))
	if err != nil {
		return nil, errors2.ErrorInvalidID
	}
	tx, err := r.data.EnterpriseClient().Tx(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.RBACAccessPolicyTemplateRoleBinding.Delete().
		Where(rbacaccesspolicytemplaterolebinding.AccessPolicyTemplateIDEQ(tid)).
		Exec(ctx); err != nil {
		return nil, rollbackEnterpriseTx(tx, err)
	}
	if len(roleTemplateIDs) > 0 {
		builders := make([]*enterprise_ent.RBACAccessPolicyTemplateRoleBindingCreate, 0, len(roleTemplateIDs))
		for _, roleTemplateID := range roleTemplateIDs {
			rtid, err := uuid.Parse(strings.TrimSpace(roleTemplateID))
			if err != nil {
				return nil, rollbackEnterpriseTx(tx, errors2.ErrorInvalidID)
			}
			builders = append(builders,
				tx.RBACAccessPolicyTemplateRoleBinding.Create().
					SetAccessPolicyTemplateID(tid).
					SetRoleTemplateID(rtid),
			)
		}
		if err := tx.RBACAccessPolicyTemplateRoleBinding.CreateBulk(builders...).Exec(ctx); err != nil {
			return nil, rollbackEnterpriseTx(tx, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r.ListAccessPolicyTemplateRoleBindings(ctx, templateID)
}

// CountTemplateRoleBindingsByRoleTemplateID counts template default bindings
// that reference the given role_template_id. Used by DeleteRoleTemplate to
// reject deletions that would orphan admin-console bindings.
func (r *accessPolicyTemplateRepo) CountTemplateRoleBindingsByRoleTemplateID(ctx context.Context, roleTemplateID string) (int, error) {
	roleTemplateID = strings.TrimSpace(roleTemplateID)
	if roleTemplateID == "" {
		return 0, errors2.ErrorInvalidID
	}
	rtid, err := uuid.Parse(roleTemplateID)
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	return r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Query().
		Where(rbacaccesspolicytemplaterolebinding.RoleTemplateIDEQ(rtid)).
		Count(ctx)
}

// CountAccessPolicyTemplateRoleBindings counts the default role bindings
// attached to the given template.
func (r *accessPolicyTemplateRepo) CountAccessPolicyTemplateRoleBindings(ctx context.Context, templateID string) (int, error) {
	tid, err := uuid.Parse(strings.TrimSpace(templateID))
	if err != nil {
		return 0, errors2.ErrorInvalidID
	}
	return r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Query().
		Where(rbacaccesspolicytemplaterolebinding.AccessPolicyTemplateIDEQ(tid)).
		Count(ctx)
}

func (r *accessPolicyTemplateRepo) DeleteTemplateRoleBindingsByRoleTemplateID(ctx context.Context, roleTemplateID string) error {
	roleTemplateID = strings.TrimSpace(roleTemplateID)
	if roleTemplateID == "" {
		return errors2.ErrorInvalidID
	}
	rtid, err := uuid.Parse(roleTemplateID)
	if err != nil {
		return errors2.ErrorInvalidID
	}
	_, err = r.data.EnterpriseClient().RBACAccessPolicyTemplateRoleBinding.Delete().
		Where(rbacaccesspolicytemplaterolebinding.RoleTemplateIDEQ(rtid)).
		Exec(ctx)
	return err
}

func rowToAccessPolicyTemplateRoleBinding(row *enterprise_ent.RBACAccessPolicyTemplateRoleBinding) *biz.AccessPolicyTemplateRoleBinding {
	return &biz.AccessPolicyTemplateRoleBinding{
		ID:                     row.ID.String(),
		AccessPolicyTemplateID: row.AccessPolicyTemplateID.String(),
		RoleTemplateID:         row.RoleTemplateID.String(),
		CreatedAt:              row.CreatedAt,
	}
}

func (r *accessPolicyTemplateRepo) AccessPolicyTemplateNameExists(ctx context.Context, resourceType biz.RBACResourceType, name string) (bool, error) {
	n, err := r.data.EnterpriseClient().RBACAccessPolicyTemplate.Query().
		Where(
			rbacaccesspolicytemplate.ResourceTypeEQ(rbacaccesspolicytemplate.ResourceType(resourceType)),
			rbacaccesspolicytemplate.NameEQ(strings.TrimSpace(name)),
		).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func rowToAccessPolicyTemplate(row *enterprise_ent.RBACAccessPolicyTemplate) *biz.AccessPolicyTemplate {
	return &biz.AccessPolicyTemplate{
		ID:             row.ID.String(),
		ResourceType:   biz.RBACResourceType(row.ResourceType),
		PolicyKey:      row.PolicyKey,
		Name:           row.Name,
		Description:    row.Description,
		PermissionKeys: append([]string(nil), row.PermissionKeys...),
		IsBuiltin:      row.IsBuiltin,
		Category:       biz.RBACRoleCategory(row.Category),
		CreatedAt:      row.CreatedAt,
		UpdatedAt:      row.UpdatedAt,
	}
}

var _ biz.AccessPolicyTemplateRepo = (*accessPolicyTemplateRepo)(nil)
