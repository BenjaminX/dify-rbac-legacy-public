package biz

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/langgenius/rbac/pkg/pagination"
	rbacerrors "github.com/langgenius/rbac/pkg/rbac/errors"
)

// AccessPolicy is a named, reusable bundle of fine-grained permission keys
// applied to either apps or knowledge bases. Access policies take the place
// of the legacy permission_level enum; a workspace role is granted
// "manage-level access on apps" by being bound to, e.g., the "Full access"
// policy for resource_type=app.
type AccessPolicy struct {
	ID             string
	TenantID       string
	ResourceType   RBACResourceType
	PolicyKey      string
	Name           string
	Description    string
	PermissionKeys []string
	IsBuiltin      bool
	IsDefault      bool
	Category       RBACRoleCategory
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func SystemOwnedAccessPolicy(isBuiltin bool, category RBACRoleCategory) bool {
	return isBuiltin || category == RBACRoleCategoryGlobalSystemDefault
}

// AccessPolicyTemplate is the system-wide blueprint for an AccessPolicy.
// Each tenant derives its concrete AccessPolicy rows from these templates
// at bootstrap; administrators can edit / add templates to change the
// defaults every new tenant inherits.
type AccessPolicyTemplate struct {
	ID             string
	ResourceType   RBACResourceType
	PolicyKey      string
	Name           string
	Description    string
	PermissionKeys []string
	IsBuiltin      bool
	Category       RBACRoleCategory
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// AccessPolicyRoleBinding attaches a workspace role to one (resource,
// policy) attachment. ResourceID identifies which specific app/dataset/agent
// this binding applies to; AccessPolicyID identifies which policy the
// role is granted.
type AccessPolicyRoleBinding struct {
	ID             string
	TenantID       string
	AccessPolicyID string
	ResourceType   RBACResourceType
	ResourceID     string
	RoleID         string
	RoleTag        RBACRoleTag
	IsLocked       bool
	CreatedAt      time.Time
}

// AccessPolicyBindingLookup describes a binding row found by id, without
// exposing the role/member payload. Used by the lock/unlock API to resolve
// tenant ownership before mutating state.
type AccessPolicyBindingLookup struct {
	ID             string
	TenantID       string
	AccessPolicyID string
	ResourceType   RBACResourceType
	ResourceID     string
	IsLocked       bool
}

// AccessPolicyMemberBinding attaches an individual member (Dify account)
// to one (resource, policy) attachment.
type AccessPolicyMemberBinding struct {
	ID             string
	TenantID       string
	AccessPolicyID string
	ResourceType   RBACResourceType
	ResourceID     string
	AccountID      string
	IsLocked       bool
	CreatedAt      time.Time
}

// AccessPolicyWithBinding pairs an access policy with the role ID it is
// bound to on a specific resource. Used by the resource-permission
// resolution path in RBACUsecase.TestPermission.
type AccessPolicyWithBinding struct {
	Policy     *AccessPolicy
	ResourceID string
	RoleID     string
}

// AccessPolicyBindings is the full binding snapshot for one access policy
// on one resource. Used by the merged role/member binding save endpoints.
type AccessPolicyBindings struct {
	Policy         *AccessPolicy
	RoleBindings   []*AccessPolicyRoleBinding
	MemberBindings []*AccessPolicyMemberBinding
}

// ResourceWhitelistConfig captures the scope and member set for one
// resource-specific whitelist.
type ResourceWhitelistConfig struct {
	LockedAccountIDs                 []string
	Scope                            string
	AutomaticIncludeWorkspaceMembers bool
	AccountIDs                       []string
}

// AccessPolicyTemplateRoleBinding is the admin-console seed of default
// role IDs on an access-policy template (PRD §3.2.4). Each row
// represents one (template, role_template_id) pair.
type AccessPolicyTemplateRoleBinding struct {
	ID                     string
	AccessPolicyTemplateID string
	RoleTemplateID         string
	CreatedAt              time.Time
}

// AccessPolicyListOption paginates access policy queries. ResourceType is
// optional; when empty, both app and dataset policies are returned.
type AccessPolicyListOption struct {
	pagination.PageOption
	ResourceType RBACResourceType
}

// AccessPolicyRepo abstracts persistence operations required by the
// access-policy usecase. The data-layer implementation is provided by
// pkg/enterprise/data/access_policy.go.
//
// The binding-related methods operate through the rbac_resource_access_policies
// attachment table: each (tenant_id, resource_type, resource_id,
// access_policy_id) tuple is represented by one attachment row, and role /
// member bindings reference the attachment's id rather than the policy
// directly. This lets the same policy carry different role/member sets on
// different apps or datasets.
type AccessPolicyRepo interface {
	EnsureBuiltinAccessPolicies(ctx context.Context, tenantID string) error
	ListAccessPolicies(ctx context.Context, tenantID string, opt AccessPolicyListOption) ([]*AccessPolicy, *pagination.Pagination, error)
	GetAccessPolicy(ctx context.Context, tenantID, id string) (*AccessPolicy, error)
	GetAccessPolicyByID(ctx context.Context, id string) (*AccessPolicy, error)
	CreateAccessPolicy(ctx context.Context, policy *AccessPolicy) (*AccessPolicy, error)
	UpdateAccessPolicy(ctx context.Context, policy *AccessPolicy) (*AccessPolicy, error)
	// DeleteAccessPolicy cascades: role/member bindings anchored to any
	// attachment of this policy, plus the attachments themselves, are all
	// removed atomically before the policy row is deleted.
	DeleteAccessPolicy(ctx context.Context, tenantID, id string) error
	AccessPolicyNameExists(ctx context.Context, tenantID string, resourceType RBACResourceType, name string) (bool, error)

	// ListAccessPolicyRoleBindings returns the role bindings anchored to
	// the (tenant, resource, policy) attachment. Returns an empty slice
	// when the attachment does not yet exist.
	ListAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyRoleBinding, error)
	// ReplaceAccessPolicyRoleBindings upserts the (tenant, resource,
	// policy) attachment and then atomically replaces the set of role
	// bindings under it.
	ReplaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error)
	// ReplaceAccessPolicyBindings updates both role and member bindings in
	// one transaction for the same (tenant, resource, policy) attachment.
	ReplaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error)
	// GetAccessPolicyBindingByID resolves any binding row by its global id.
	GetAccessPolicyBindingByID(ctx context.Context, bindingID string) (*AccessPolicyBindingLookup, error)
	// SetAccessPolicyBindingLockState toggles the lock bit for a single binding row.
	SetAccessPolicyBindingLockState(ctx context.Context, bindingID string, locked bool) (*AccessPolicyBindingLookup, error)
	// ListAccessPoliciesOnResource returns every access policy attached to the
	// given resource, regardless of the current role/member bindings.
	ListAccessPoliciesOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]*AccessPolicy, error)
	// ListAccessPoliciesForRolesOnResource returns every (policy, role_id)
	// pair bound to the given resource for the specified role_ids. Used
	// by TestPermission Path A.
	ListAccessPoliciesForRolesOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, roleIDs []string) ([]*AccessPolicyWithBinding, error)
	// ListAccessPoliciesForRolesOnResources is the batched form used by
	// permission snapshots to avoid one query chain per resource.
	ListAccessPoliciesForRolesOnResources(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string, roleIDs []string) ([]*AccessPolicyWithBinding, error)

	// ListAccessPolicyMemberBindings returns the member bindings anchored
	// to the (tenant, resource, policy) attachment.
	ListAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyMemberBinding, error)
	// CreateAccessPolicyMemberBindings appends member bindings onto the
	// given attachment without removing existing rows.
	CreateAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error)
	// ReplaceAccessPolicyMemberBindings upserts the attachment and
	// replaces its member bindings.
	ReplaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error)
	// DeleteAccessPolicyMemberBindings removes selected member bindings from
	// one attachment without touching other rows.
	DeleteAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) error
	// ListAccessPoliciesForAccountOnResource returns every access policy
	// this account is directly member-bound to on the given resource.
	ListAccessPoliciesForAccountOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string) ([]*AccessPolicy, error)
	// ListResourceAccessPolicyAccountIDs returns distinct account ids with
	// direct access-policy bindings on a resource, paginated in storage.
	ListResourceAccessPolicyAccountIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, opt pagination.PageOption) ([]string, *pagination.Pagination, error)
	// ListAccessPoliciesForAccountOnResources is the batched form used by
	// permission snapshots to avoid one query chain per resource.
	ListAccessPoliciesForAccountOnResources(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string, accountID string) ([]*AccessPolicyWithBinding, error)
	// ReplaceAccessPolicyIDsForAccountOnResource atomically replaces one
	// account's policy bindings on a resource without changing other members.
	// A non-empty policy set also puts the account into the resource whitelist;
	// an empty policy set removes the account from that whitelist.
	ReplaceAccessPolicyIDsForAccountOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string, accessPolicyIDs []string) ([]*AccessPolicy, error)
	// ReplaceAccessPolicyIDsForAccountsOnResource atomically replaces multiple
	// accounts' policy bindings on a resource in one batch.
	ReplaceAccessPolicyIDsForAccountsOnResource(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs, accessPolicyIDs []string) ([]*ResourceUserAccessPolicies, error)

	// ListResourceWhitelistAccountIDs returns the account IDs allowed to
	// access one resource, independently of access-policy definitions.
	ListResourceWhitelistAccountIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]string, error)
	// GetResourceWhitelistConfig returns the stored scope and account list
	// for a resource whitelist.
	GetResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) (*ResourceWhitelistConfig, error)
	// ReplaceResourceWhitelistScope updates the compatibility scope and clears the existing
	// whitelist and per-account access-policy bindings for one resource.
	ReplaceResourceWhitelistScope(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, scope string) error
	// ReplaceResourceWhitelistConfig updates whitelist flags without changing
	// existing whitelist members or per-account access-policy bindings.
	ReplaceResourceWhitelistConfig(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, automaticIncludeWorkspaceMembers bool) error
	// ReplaceResourceWhitelistMembers atomically replaces the explicit member
	// set for one resource. Removed members also lose per-account access-policy
	// bindings on that resource.
	ReplaceResourceWhitelistMembers(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string, accountIDs []string) error
	// IsAccountInResourceWhitelist performs the permission-check fast path.
	IsAccountInResourceWhitelist(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string) (bool, error)
	// ListResourceWhitelistResourceIDs returns every resource of one type
	// whose whitelist contains the account.
	ListResourceWhitelistResourceIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, accountID string) ([]string, error)
	ListConfiguredResourceWhitelistIDs(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceIDs []string) ([]string, error)

	// DeleteRoleBindingsByRoleID removes every role binding whose role_id
	// matches within the tenant. Called from RBACRepo.DeleteRole so that
	// deleting a workspace role does not leave orphan role bindings behind.
	DeleteRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) error

	// DeleteMemberAccessPolicyBindings removes every access-policy member
	// binding (per-resource and workspace-level) and resource-whitelist row
	// owned by accountID in the tenant. Called from the member-removal flow
	// so a removed member's access-policy grants and whitelist membership do
	// not outlive their membership or leak into another workspace.
	DeleteMemberAccessPolicyBindings(ctx context.Context, tenantID, accountID string) error

	// CountAttachmentsByAccessPolicyID sums the number of per-resource AND
	// workspace-level attachments that still reference the given access
	// policy. Used by DeleteAccessPolicy to reject deletions that would
	// drop any currently-applied access rule.
	CountAttachmentsByAccessPolicyID(ctx context.Context, tenantID, accessPolicyID string) (int, error)

	// CountRoleBindingsByRoleID returns how many per-resource role
	// bindings reference this role_id in the tenant.
	CountRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) (int, error)

	// ---- Workspace-level (tenant-wide default) Access Rules ----
	//
	// Mirror of the per-resource operations above but anchored to the
	// rbac_workspace_access_policies attachment. Used by the
	// `/rbac/workspace/{apps|datasets}/...` endpoints and by the
	// fallback path of TestPermission when a specific resource has no
	// bindings of its own (PRD §3.3.3 / §3.3.5).

	ListWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyRoleBinding, error)
	ReplaceWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error)
	ListWorkspaceAccessPoliciesForRoles(ctx context.Context, tenantID string, resourceType RBACResourceType, roleIDs []string) ([]*AccessPolicyWithBinding, error)

	ListWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyMemberBinding, error)
	ReplaceWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error)
	// ReplaceWorkspaceAccessPolicyBindings updates both role and member
	// bindings for the workspace-level attachment in one transaction.
	ReplaceWorkspaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error)
	// ListWorkspaceAccessPolicies returns every access policy attached at the
	// workspace level for the given resource type, regardless of current
	// role/member bindings.
	ListWorkspaceAccessPolicies(ctx context.Context, tenantID string, resourceType RBACResourceType) ([]*AccessPolicy, error)
	ListWorkspaceAccessPoliciesForAccount(ctx context.Context, tenantID string, resourceType RBACResourceType, accountID string) ([]*AccessPolicy, error)

	// HasResourceAttachments returns true if the given resource has at
	// least one per-resource attachment configured. Used by the fallback
	// path to decide whether to consult workspace-level bindings.
	HasResourceAttachments(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) (bool, error)
	// ListResourceIDsWithAttachments returns every resource_id that has at
	// least one per-resource attachment configured inside the tenant. Used
	// to build "default + overrides" permission snapshots without enumerating
	// all apps / datasets from Dify tables.
	ListResourceIDsWithAttachments(ctx context.Context, tenantID string, resourceType RBACResourceType) ([]string, error)

	// DeleteWorkspaceRoleBindingsByRoleID parallels
	// DeleteRoleBindingsByRoleID for the workspace-level table.
	DeleteWorkspaceRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) error

	// CountWorkspaceRoleBindingsByRoleID parallels
	// CountRoleBindingsByRoleID for the workspace-level table.
	CountWorkspaceRoleBindingsByRoleID(ctx context.Context, tenantID, roleID string) (int, error)

	// SeedWorkspaceAccessPoliciesFromTemplates derives the tenant's
	// workspace-level Access Rules from the admin-console template role
	// bindings. Idempotent: only seeds rows for (tenant, policy) pairs
	// that do not yet have workspace attachments. Called from the
	// tenant bootstrap flow (PRD §3.1.4).
	SeedWorkspaceAccessPoliciesFromTemplates(ctx context.Context, tenantID string) error
}

// AccessPolicyTemplateListOption paginates template queries.
type AccessPolicyTemplateListOption struct {
	pagination.PageOption
	ResourceType RBACResourceType
}

// AccessPolicyTemplateRepo abstracts persistence for access-policy
// templates. Implementation lives in
// pkg/enterprise/data/access_policy_template.go.
type AccessPolicyTemplateRepo interface {
	EnsureBuiltinAccessPolicyTemplates(ctx context.Context) error
	ListAccessPolicyTemplates(ctx context.Context, opt AccessPolicyTemplateListOption) ([]*AccessPolicyTemplate, *pagination.Pagination, error)
	GetAccessPolicyTemplate(ctx context.Context, id string) (*AccessPolicyTemplate, error)
	CreateAccessPolicyTemplate(ctx context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error)
	UpdateAccessPolicyTemplate(ctx context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error)
	DeleteAccessPolicyTemplate(ctx context.Context, id string) error
	AccessPolicyTemplateNameExists(ctx context.Context, resourceType RBACResourceType, name string) (bool, error)

	// ---- Template default role bindings (PRD §3.2.4) ----

	ListAccessPolicyTemplateRoleBindings(ctx context.Context, accessPolicyTemplateID string) ([]*AccessPolicyTemplateRoleBinding, error)
	ListAccessPolicyTemplateRoleBindingsBulk(ctx context.Context, accessPolicyTemplateIDs []string) (map[string][]*AccessPolicyTemplateRoleBinding, error)
	ReplaceAccessPolicyTemplateRoleBindings(ctx context.Context, accessPolicyTemplateID string, roleTemplateIDs []string) ([]*AccessPolicyTemplateRoleBinding, error)
	// DeleteTemplateRoleBindingsByRoleTemplateID is called when a role template is
	// deleted, so template-level default bindings pointing at that key
	// don't leak into future tenant bootstraps.
	DeleteTemplateRoleBindingsByRoleTemplateID(ctx context.Context, roleTemplateID string) error

	// CountTemplateRoleBindingsByRoleTemplateID counts how many admin-console
	// template default bindings reference the given role_template_id. Used by
	// DeleteRoleTemplate to reject deletions that would orphan template
	// bindings.
	CountTemplateRoleBindingsByRoleTemplateID(ctx context.Context, roleTemplateID string) (int, error)

	// CountAccessPolicyTemplateRoleBindings counts how many default role
	// bindings are attached to a given template. Used by
	// DeleteAccessPolicyTemplate.
	CountAccessPolicyTemplateRoleBindings(ctx context.Context, accessPolicyTemplateID string) (int, error)
}

// BuiltinAccessPolicyDef describes one built-in access policy template.
// The seed routine (data layer) creates a concrete AccessPolicy per tenant
// using these definitions when the tenant is first bootstrapped.
type BuiltinAccessPolicyDef struct {
	ResourceType   RBACResourceType
	PolicyKey      string
	Name           string
	Description    string
	PermissionKeys []string
}

// BuiltinAccessPolicyTemplateRoleBinding describes a default role binding
// for a built-in access policy template. These are seeded once during
// initialization so that new tenants automatically get the correct
// workspace-level access-policy → role mapping.
type BuiltinAccessPolicyTemplateRoleBinding struct {
	PolicyKey      AccessPolicyKey
	RoleTemplateID uuid.UUID
}

// BuiltinAccessPolicyTemplateRoleBindings flattens the role registry into the
// policy-to-role pairs the seed routine writes. A projection, not a second
// declaration: a role's defaults are changed by editing that role.
func BuiltinAccessPolicyTemplateRoleBindings() []*BuiltinAccessPolicyTemplateRoleBinding {
	size := 0
	for _, role := range builtinRBACRoles {
		size += len(role.DefaultAccessPolicies)
	}
	out := make([]*BuiltinAccessPolicyTemplateRoleBinding, 0, size)
	for _, role := range builtinRBACRoles {
		for _, policyKey := range role.DefaultAccessPolicies {
			out = append(out, &BuiltinAccessPolicyTemplateRoleBinding{
				PolicyKey:      policyKey,
				RoleTemplateID: role.TemplateID,
			})
		}
	}
	return out
}

// AccessPolicyUsecase wraps business rules for managing access policies.
type AccessPolicyUsecase struct {
	repo         AccessPolicyRepo
	templateRepo AccessPolicyTemplateRepo
	rbacRepo     RBACRepo
}

func NewAccessPolicyUsecase(repo AccessPolicyRepo, templateRepo AccessPolicyTemplateRepo, rbacRepo RBACRepo) *AccessPolicyUsecase {
	return &AccessPolicyUsecase{
		repo:         repo,
		templateRepo: templateRepo,
		rbacRepo:     rbacRepo,
	}
}

// AccessPolicyTemplateRepo exposes the underlying template repo to callers
// that need to bootstrap the template table before copying into a tenant.
func (uc *AccessPolicyUsecase) AccessPolicyTemplateRepo() AccessPolicyTemplateRepo {
	return uc.templateRepo
}

// --- Access-policy template CRUD ---

// ListAccessPolicyTemplates returns the system-wide access-policy templates,
// optionally filtered by resource_type.
func (uc *AccessPolicyUsecase) ListAccessPolicyTemplates(ctx context.Context, opt AccessPolicyTemplateListOption) ([]*AccessPolicyTemplate, *pagination.Pagination, error) {
	if uc.templateRepo == nil {
		return nil, nil, rbacerrors.ErrorInternal
	}
	if err := uc.templateRepo.EnsureBuiltinAccessPolicyTemplates(ctx); err != nil {
		return nil, nil, err
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return uc.templateRepo.ListAccessPolicyTemplates(ctx, opt)
}

// GetAccessPolicyTemplate returns a single template by id.
func (uc *AccessPolicyUsecase) GetAccessPolicyTemplate(ctx context.Context, id string) (*AccessPolicyTemplate, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.templateRepo.GetAccessPolicyTemplate(ctx, id)
}

// CreateAccessPolicyTemplate creates a custom system-wide template.
func (uc *AccessPolicyUsecase) CreateAccessPolicyTemplate(ctx context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	if err := uc.normalizeTemplateForCreate(tpl); err != nil {
		return nil, err
	}
	if err := uc.validateTemplate(tpl); err != nil {
		return nil, err
	}
	exists, err := uc.templateRepo.AccessPolicyTemplateNameExists(ctx, tpl.ResourceType, tpl.Name)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, rbacerrors.ErrorRBACAccessPolicyTemplateAlreadyExists
	}
	return uc.templateRepo.CreateAccessPolicyTemplate(ctx, tpl)
}

// UpdateAccessPolicyTemplate edits a template. Per PRD §3.1 说明 and
// §4.1.1:
//   - system_default (builtin) templates: only `description` may be
//     changed. `name` and `permission_keys` are forced back to the
//     existing values.
//   - custom templates: name / description / permission_keys are all
//     editable.
func (uc *AccessPolicyUsecase) UpdateAccessPolicyTemplate(ctx context.Context, tpl *AccessPolicyTemplate) (*AccessPolicyTemplate, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	tpl.ID = strings.TrimSpace(tpl.ID)
	if tpl.ID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	existing, err := uc.templateRepo.GetAccessPolicyTemplate(ctx, tpl.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyTemplateNotFound
	}
	// Immutable fields come from the existing row.
	tpl.ResourceType = existing.ResourceType
	tpl.PolicyKey = existing.PolicyKey
	tpl.IsBuiltin = existing.IsBuiltin
	tpl.Category = existing.Category
	tpl.CreatedAt = existing.CreatedAt
	tpl.Description = strings.TrimSpace(tpl.Description)
	// PRD rule: built-in templates only expose description to the admin
	// console. Force name / permission_keys to the existing values so any
	// attempt to mutate them is silently ignored rather than errored—the
	// frontend still sends the full payload.
	if existing.IsBuiltin || existing.Category == RBACRoleCategoryGlobalSystemDefault {
		tpl.Name = existing.Name
		tpl.PermissionKeys = append([]string(nil), existing.PermissionKeys...)
	} else {
		tpl.Name = strings.TrimSpace(tpl.Name)
		tpl.PermissionKeys = deduplicateStrings(tpl.PermissionKeys)
	}
	if err := uc.validateTemplate(tpl); err != nil {
		return nil, err
	}
	if tpl.Name != existing.Name {
		exists, err := uc.templateRepo.AccessPolicyTemplateNameExists(ctx, tpl.ResourceType, tpl.Name)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, rbacerrors.ErrorRBACAccessPolicyTemplateAlreadyExists
		}
	}
	return uc.templateRepo.UpdateAccessPolicyTemplate(ctx, tpl)
}

// CopyAccessPolicyTemplate duplicates an existing template. The copy is
// always category=global_custom / is_builtin=false, with a derived unique
// name ("<original> copy", "<original> copy 2", …) and a fresh policy_key.
func (uc *AccessPolicyUsecase) CopyAccessPolicyTemplate(ctx context.Context, id string) (*AccessPolicyTemplate, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	src, err := uc.GetAccessPolicyTemplate(ctx, id)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyTemplateNotFound
	}
	newName, err := uc.generateTemplateCopyName(ctx, src.ResourceType, src.Name)
	if err != nil {
		return nil, err
	}
	newPolicyKey, err := generateCopyPolicyKey(src.PolicyKey)
	if err != nil {
		return nil, err
	}
	clone := &AccessPolicyTemplate{
		ResourceType:   src.ResourceType,
		PolicyKey:      newPolicyKey,
		Name:           newName,
		Description:    src.Description,
		PermissionKeys: append([]string(nil), src.PermissionKeys...),
		IsBuiltin:      false,
		Category:       RBACRoleCategoryGlobalCustom,
	}
	return uc.templateRepo.CreateAccessPolicyTemplate(ctx, clone)
}

// generateTemplateCopyName mirrors generateCopyName (see AccessPolicy) but
// queries the template table instead.
func (uc *AccessPolicyUsecase) generateTemplateCopyName(ctx context.Context, resourceType RBACResourceType, baseName string) (string, error) {
	baseName = strings.TrimSpace(baseName)
	if baseName == "" {
		return "", invalidArgument("access policy template name must not be empty")
	}
	candidate := baseName + " copy"
	for i := 2; i <= 100; i++ {
		exists, err := uc.templateRepo.AccessPolicyTemplateNameExists(ctx, resourceType, candidate)
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s copy %d", baseName, i)
	}
	return "", invalidArgument("failed to generate a unique access policy template copy name")
}

// DeleteAccessPolicyTemplate removes a custom template. Built-in templates
// cannot be deleted. Rejected if the template still carries any default
// role binding (clear those first via ReplaceAccessPolicyTemplateRoleBindings).
func (uc *AccessPolicyUsecase) DeleteAccessPolicyTemplate(ctx context.Context, id string) error {
	if uc.templateRepo == nil {
		return rbacerrors.ErrorInternal
	}
	if strings.TrimSpace(id) == "" {
		return rbacerrors.ErrorInvalidID
	}
	existing, err := uc.templateRepo.GetAccessPolicyTemplate(ctx, id)
	if err != nil {
		if err == rbacerrors.ErrorRBACAccessPolicyNotFound {
			return nil
		}
		return err
	}
	if existing == nil {
		return nil
	}
	if SystemOwnedAccessPolicy(existing.IsBuiltin, existing.Category) {
		return rbacerrors.ErrorRBACAccessPolicyTemplateBuiltinDeleteForbidden
	}
	bindingCount, err := uc.templateRepo.CountAccessPolicyTemplateRoleBindings(ctx, id)
	if err != nil {
		return err
	}
	if bindingCount > 0 {
		return rbacerrors.ErrorRBACAccessPolicyTemplateInUse
	}
	if err := uc.templateRepo.DeleteAccessPolicyTemplate(ctx, id); err != nil {
		if err == rbacerrors.ErrorRBACAccessPolicyNotFound {
			return nil
		}
		return err
	}
	return nil
}

func (uc *AccessPolicyUsecase) normalizeTemplateForCreate(tpl *AccessPolicyTemplate) error {
	if tpl == nil {
		return invalidArgument("access policy template must not be nil")
	}
	tpl.ResourceType = RBACResourceType(strings.TrimSpace(string(tpl.ResourceType)))
	tpl.Name = strings.TrimSpace(tpl.Name)
	tpl.Description = strings.TrimSpace(tpl.Description)
	tpl.PermissionKeys = deduplicateStrings(tpl.PermissionKeys)
	if strings.TrimSpace(tpl.PolicyKey) == "" {
		tpl.PolicyKey = generateCustomPolicyKey(tpl.ResourceType)
	}
	tpl.Category = RBACRoleCategoryGlobalCustom
	tpl.IsBuiltin = false
	return nil
}

func (uc *AccessPolicyUsecase) validateTemplate(tpl *AccessPolicyTemplate) error {
	if tpl == nil {
		return invalidArgument("access policy template must not be nil")
	}
	if tpl.Name == "" {
		return invalidArgument("access policy template name must not be empty")
	}
	if tpl.PolicyKey == "" {
		return invalidArgument("access policy template policy_key must not be empty")
	}
	if !tpl.ResourceType.IsACLScoped() {
		return invalidArgument(fmt.Sprintf("unsupported access policy template resource type: %q", tpl.ResourceType))
	}
	if tpl.Category != RBACRoleCategoryGlobalSystemDefault && tpl.Category != RBACRoleCategoryGlobalCustom {
		return invalidArgument(fmt.Sprintf("unsupported access policy template category: %q", tpl.Category))
	}
	// PRD §3.2.3 / §3.3.4: 至少勾选 1 项二级资源权限后方可保存。
	if len(tpl.PermissionKeys) == 0 {
		return invalidArgument("access policy template must contain at least one permission key")
	}
	return validateAccessPolicyPermissionKeys(tpl.ResourceType, tpl.PermissionKeys)
}

// ListAccessPolicies returns the access policies for the tenant, optionally
// filtered by resource_type.
func (uc *AccessPolicyUsecase) ListAccessPolicies(ctx context.Context, tenantID string, opt AccessPolicyListOption) ([]*AccessPolicy, *pagination.Pagination, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, nil, invalidArgument("tenant_id is required")
	}
	if err := uc.repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	return uc.repo.ListAccessPolicies(ctx, tenantID, opt)
}

// GetAccessPolicy returns a single access policy by id.
func (uc *AccessPolicyUsecase) GetAccessPolicy(ctx context.Context, tenantID, id string) (*AccessPolicy, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetAccessPolicy(ctx, tenantID, id)
}

func (uc *AccessPolicyUsecase) GetAccessPolicyByID(ctx context.Context, id string) (*AccessPolicy, error) {
	if strings.TrimSpace(id) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetAccessPolicyByID(ctx, id)
}

// CreateAccessPolicy creates a new custom access policy for the tenant.
func (uc *AccessPolicyUsecase) CreateAccessPolicy(ctx context.Context, policy *AccessPolicy) (*AccessPolicy, error) {
	if err := uc.normalizePolicyForCreate(policy); err != nil {
		return nil, err
	}
	if err := uc.validatePolicy(policy); err != nil {
		return nil, err
	}
	exists, err := uc.repo.AccessPolicyNameExists(ctx, policy.TenantID, policy.ResourceType, policy.Name)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, rbacerrors.ErrorRBACAccessPolicyAlreadyExists
	}
	return uc.repo.CreateAccessPolicy(ctx, policy)
}

// UpdateAccessPolicy updates a tenant-scoped access policy. Per PRD
// §3 说明 and §4.1.1: inside a workspace the system-default / builtin
// access policies are READ-ONLY — even their description cannot be
// modified. Only custom policies can be edited here.
func (uc *AccessPolicyUsecase) UpdateAccessPolicy(ctx context.Context, policy *AccessPolicy) (*AccessPolicy, error) {
	policy.ID = strings.TrimSpace(policy.ID)
	if policy.ID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	existing, err := uc.repo.GetAccessPolicy(ctx, policy.TenantID, policy.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if existing.IsBuiltin || existing.Category == RBACRoleCategoryGlobalSystemDefault {
		return nil, rbacerrors.ErrorRBACAccessPolicyBuiltinUpdateForbidden
	}
	if err := uc.normalizePolicyForUpdate(policy, existing); err != nil {
		return nil, err
	}
	if err := uc.validatePolicy(policy); err != nil {
		return nil, err
	}
	if policy.Name != existing.Name {
		exists, err := uc.repo.AccessPolicyNameExists(ctx, policy.TenantID, policy.ResourceType, policy.Name)
		if err != nil {
			return nil, err
		}
		if exists || isReservedBuiltinAccessPolicyDisplayName(policy.ResourceType, policy.Name) {
			return nil, rbacerrors.ErrorRBACAccessPolicyAlreadyExists
		}
	}
	return uc.repo.UpdateAccessPolicy(ctx, policy)
}

// CopyAccessPolicy duplicates an existing policy. The copy gets a fresh id,
// a derived unique name ("<original> copy", "<original> copy 2", …), a
// fresh policy_key, and is marked category=global_custom, is_builtin=false.
func (uc *AccessPolicyUsecase) CopyAccessPolicy(ctx context.Context, tenantID, id string) (*AccessPolicy, error) {
	src, err := uc.GetAccessPolicy(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	newName, err := uc.generateCopyName(ctx, tenantID, src.ResourceType, src.Name)
	if err != nil {
		return nil, err
	}
	newPolicyKey, err := generateCopyPolicyKey(src.PolicyKey)
	if err != nil {
		return nil, err
	}
	clone := &AccessPolicy{
		TenantID:       tenantID,
		ResourceType:   src.ResourceType,
		PolicyKey:      newPolicyKey,
		Name:           newName,
		Description:    src.Description,
		PermissionKeys: append([]string(nil), src.PermissionKeys...),
		IsBuiltin:      false,
		Category:       RBACRoleCategoryGlobalCustom,
	}
	return uc.repo.CreateAccessPolicy(ctx, clone)
}

// DeleteAccessPolicy removes a custom policy. Built-in policies cannot be
// deleted. Any per-resource or workspace-level bindings referencing the
// policy are removed by the repository as part of the delete transaction.
func (uc *AccessPolicyUsecase) DeleteAccessPolicy(ctx context.Context, tenantID, id string) error {
	if strings.TrimSpace(id) == "" {
		return rbacerrors.ErrorInvalidID
	}
	existing, err := uc.repo.GetAccessPolicy(ctx, tenantID, id)
	if err != nil {
		if err == rbacerrors.ErrorRBACAccessPolicyNotFound {
			return nil
		}
		return err
	}
	if existing == nil {
		return nil
	}
	if SystemOwnedAccessPolicy(existing.IsBuiltin, existing.Category) {
		return rbacerrors.ErrorRBACAccessPolicyBuiltinDeleteForbidden
	}
	if err := uc.repo.DeleteAccessPolicy(ctx, tenantID, id); err != nil {
		if err == rbacerrors.ErrorRBACAccessPolicyNotFound {
			return nil
		}
		return err
	}
	return nil
}

// ListAccessPolicyRoleBindings returns the workspace roles currently bound
// to a given (resource, policy) pair.
func (uc *AccessPolicyUsecase) ListAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyRoleBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.ListAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
}

// AccessControlMatrixItem pairs one access policy with the workspace role
// keys AND individual member account ids currently bound to it ON A
// SPECIFIC resource (one app or one dataset). Policies that have no
// bindings on this resource are still included with empty slices so the
// UI can render the full set of access levels.
type AccessControlMatrixItem struct {
	Policy         *AccessPolicy
	RoleBindings   []*AccessPolicyRoleBinding
	MemberBindings []*AccessPolicyMemberBinding
}

// ListAccessControlMatrix returns every access policy of the given
// resource_type for this tenant together with the role/member bindings
// currently configured on the given resource_id. Policies that have not been
// materialised on the resource return workspace-level bindings as inherited
// defaults. Once a specific policy has a per-resource attachment, that policy
// is read strictly from resource-level bindings so edits become an override
// without affecting the fallback view for other policies.
func (uc *AccessPolicyUsecase) ListAccessControlMatrix(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID string) ([]*AccessControlMatrixItem, error) {
	tenantID = strings.TrimSpace(tenantID)
	resourceID = strings.TrimSpace(resourceID)
	if tenantID == "" || resourceID == "" {
		return nil, invalidArgument("tenant_id and resource_id are required")
	}
	if !resourceType.IsACLScoped() {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if err := uc.repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		return nil, err
	}
	if err := uc.repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID); err != nil {
		return nil, err
	}
	policies, _, err := uc.repo.ListAccessPolicies(ctx, tenantID, AccessPolicyListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
		ResourceType: resourceType,
	})
	if err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return []*AccessControlMatrixItem{}, nil
	}
	resourcePolicies, err := uc.repo.ListAccessPoliciesOnResource(ctx, tenantID, resourceType, resourceID)
	if err != nil {
		return nil, err
	}
	resourcePolicyIDs := make(map[string]struct{}, len(resourcePolicies))
	for _, policy := range resourcePolicies {
		if policy == nil {
			continue
		}
		resourcePolicyIDs[policy.ID] = struct{}{}
	}
	roleBindingRowsByPolicy := make(map[string][]*AccessPolicyRoleBinding, len(policies))
	memberBindingRowsByPolicy := make(map[string][]*AccessPolicyMemberBinding, len(policies))
	for _, p := range policies {
		var bindings []*AccessPolicyRoleBinding
		var members []*AccessPolicyMemberBinding
		if _, hasResourcePolicy := resourcePolicyIDs[p.ID]; hasResourcePolicy {
			bindings, err = uc.repo.ListAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, p.ID)
		} else {
			bindings, err = uc.repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, p.ID)
		}
		if err != nil {
			return nil, err
		}
		roleBindingRowsByPolicy[p.ID] = bindings

		if _, hasResourcePolicy := resourcePolicyIDs[p.ID]; hasResourcePolicy {
			members, err = uc.repo.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, p.ID)
		} else {
			members, err = uc.repo.ListWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, p.ID)
		}
		if err != nil {
			return nil, err
		}
		memberBindingRowsByPolicy[p.ID] = members
	}
	result := make([]*AccessControlMatrixItem, 0, len(policies))
	for _, p := range policies {
		result = append(result, &AccessControlMatrixItem{
			Policy:         p,
			RoleBindings:   roleBindingRowsByPolicy[p.ID],
			MemberBindings: memberBindingRowsByPolicy[p.ID],
		})
	}
	return result, nil
}

// ListAccessPolicyMemberBindings returns the individual members bound
// directly to a given (resource, policy) pair.
func (uc *AccessPolicyUsecase) ListAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string) ([]*AccessPolicyMemberBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID)
}

// CreateAccessPolicyMemberBindings appends members to an access policy on a
// specific resource. Existing member bindings are preserved.
func (uc *AccessPolicyUsecase) CreateAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	if !strings.EqualFold(accessPolicyID, "default") {
		policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
		if err != nil {
			return nil, err
		}
		if policy == nil {
			return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
		}
		if policy.ResourceType != resourceType {
			return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
		}
	}
	return uc.repo.CreateAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, deduplicateStrings(accountIDs))
}

// ReplaceAccessPolicyMemberBindings replaces the set of members bound
// directly to an access policy on a specific resource.
func (uc *AccessPolicyUsecase) ReplaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	if !strings.EqualFold(accessPolicyID, "default") {
		policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
		if err != nil {
			return nil, err
		}
		if policy == nil {
			return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
		}
		if policy.ResourceType != resourceType {
			return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
		}
	}
	accountIDs = deduplicateStrings(accountIDs)
	return uc.repo.ReplaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, accountIDs)
}

// SyncCreatorAccessPolicyMemberBindings appends the given account onto the
// resource's manage access policy member bindings. Existing member bindings
// are preserved.
func (uc *AccessPolicyUsecase) SyncCreatorAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accountID string) ([]*AccessPolicyMemberBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accountID = strings.TrimSpace(accountID)
	if resourceID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	if accountID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policyKey, ok := creatorPolicyKey(resourceType)
	if !ok {
		return nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	policies, _, err := uc.ListAccessPolicies(ctx, tenantID, AccessPolicyListOption{
		PageOption: pagination.PageOption{
			PageNumber:    1,
			ResultPerPage: 1000,
		},
		ResourceType: resourceType,
	})
	if err != nil {
		return nil, err
	}
	var policy *AccessPolicy
	for _, item := range policies {
		if item == nil {
			continue
		}
		if item.PolicyKey == string(policyKey) {
			policy = item
			break
		}
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if uc.rbacRepo == nil {
		return uc.repo.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, policy.ID)
	}
	if _, err := uc.repo.CreateAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, policy.ID, []string{accountID}); err != nil {
		return nil, err
	}
	return uc.repo.ListAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, policy.ID)
}

// DeleteAccessPolicyMemberBindings removes a subset of members from a
// specific (resource, policy) attachment.
func (uc *AccessPolicyUsecase) DeleteAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, accountIDs []string) error {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return rbacerrors.ErrorInvalidID
	}
	if !strings.EqualFold(accessPolicyID, "default") {
		policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
		if err != nil {
			return err
		}
		if policy == nil {
			return rbacerrors.ErrorRBACAccessPolicyNotFound
		}
		if policy.ResourceType != resourceType {
			return invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
		}
	}
	accountIDs = deduplicateStrings(accountIDs)
	return uc.repo.DeleteAccessPolicyMemberBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, accountIDs)
}

// DeleteMemberAccessPolicyBindings removes every access-policy member binding
// and resource-whitelist row owned by accountID in the tenant. Used by the
// member-removal flow so a removed member's access-policy grants (including
// workspace-level defaults) and whitelist membership don't outlive their
// membership or leak into another workspace.
func (uc *AccessPolicyUsecase) DeleteMemberAccessPolicyBindings(ctx context.Context, tenantID, accountID string) error {
	tenantID = strings.TrimSpace(tenantID)
	accountID = strings.TrimSpace(accountID)
	if tenantID == "" || accountID == "" {
		return rbacerrors.ErrorInvalidID
	}
	return uc.repo.DeleteMemberAccessPolicyBindings(ctx, tenantID, accountID)
}

func (uc *AccessPolicyUsecase) findWorkspaceRoleByName(ctx context.Context, tenantID, name string) (*RBACRole, error) {
	if uc.rbacRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, nil
	}
	for pageNumber := int32(1); pageNumber <= 100; pageNumber++ {
		roles, _, err := uc.rbacRepo.ListRoles(ctx, tenantID, RBACListOption{
			PageOption: pagination.PageOption{
				PageNumber:    pageNumber,
				ResultPerPage: 1000,
			},
		})
		if err != nil {
			return nil, err
		}
		if len(roles) == 0 {
			return nil, nil
		}
		for _, role := range roles {
			if role == nil {
				continue
			}
			if role.Type != RBACRoleTypeWorkspace {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(role.Name), name) {
				return role, nil
			}
		}
		if len(roles) < 1000 {
			return nil, nil
		}
	}
	return nil, nil
}

// ReplaceAccessPolicyRoleBindings replaces the set of roles bound to an
// access policy on a specific resource. Caller-side validation ensures
// every role_id exists in the tenant's role table.
func (uc *AccessPolicyUsecase) ReplaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if policy.ResourceType != resourceType {
		return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
	}
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) > 0 {
		count, err := uc.rbacRepo.CountRolesByIDs(ctx, tenantID, roleIDs)
		if err != nil {
			return nil, err
		}
		if count != len(roleIDs) {
			return nil, invalidArgument("one or more role_ids do not exist")
		}
	}
	return uc.repo.ReplaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, roleIDs)
}

// ReplaceAccessPolicyBindings replaces both the role and member bindings
// attached to a specific (resource, policy) pair in one transaction.
func (uc *AccessPolicyUsecase) ReplaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, resourceID, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error) {
	resourceID = strings.TrimSpace(resourceID)
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if resourceID == "" || accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if policy.ResourceType != resourceType {
		return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
	}
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) > 0 {
		count, err := uc.rbacRepo.CountRolesByIDs(ctx, tenantID, roleIDs)
		if err != nil {
			return nil, err
		}
		if count != len(roleIDs) {
			return nil, invalidArgument("one or more role_ids do not exist")
		}
	}
	accountIDs = deduplicateStrings(accountIDs)
	return uc.repo.ReplaceAccessPolicyBindings(ctx, tenantID, resourceType, resourceID, accessPolicyID, roleIDs, accountIDs)
}

// GetAccessPolicyBindingByID resolves a binding row by id so callers can
// authorise lock/unlock operations without knowing whether the row lives in
// the role or member binding table.
func (uc *AccessPolicyUsecase) GetAccessPolicyBindingByID(ctx context.Context, bindingID string) (*AccessPolicyBindingLookup, error) {
	if strings.TrimSpace(bindingID) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.GetAccessPolicyBindingByID(ctx, bindingID)
}

// SetAccessPolicyBindingLockState toggles a binding row's lock bit.
func (uc *AccessPolicyUsecase) SetAccessPolicyBindingLockState(ctx context.Context, bindingID string, locked bool) (*AccessPolicyBindingLookup, error) {
	if strings.TrimSpace(bindingID) == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.SetAccessPolicyBindingLockState(ctx, bindingID, locked)
}

// --- Workspace-level Access Rules (tenant defaults) ---

// ListWorkspaceAccessControlMatrix returns every access policy of the
// given resource_type together with the workspace-level role/member
// bindings currently configured. Drives the "Settings > Access Rules"
// page (PRD §3.3.3).
func (uc *AccessPolicyUsecase) ListWorkspaceAccessControlMatrix(ctx context.Context, tenantID string, resourceType RBACResourceType, opt AccessPolicyListOption) ([]*AccessControlMatrixItem, *pagination.Pagination, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, nil, invalidArgument("tenant_id is required")
	}
	if !resourceType.IsACLScoped() {
		return nil, nil, invalidArgument(fmt.Sprintf("unsupported resource type: %q", resourceType))
	}
	if err := uc.repo.EnsureBuiltinAccessPolicies(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	if err := uc.repo.SeedWorkspaceAccessPoliciesFromTemplates(ctx, tenantID); err != nil {
		return nil, nil, err
	}
	opt.PageOption = pagination.NormalizePageOption(opt.PageOption, 20)
	opt.ResourceType = resourceType
	policies, page, err := uc.repo.ListAccessPolicies(ctx, tenantID, opt)
	if err != nil {
		return nil, nil, err
	}
	if len(policies) == 0 {
		return []*AccessControlMatrixItem{}, page, nil
	}
	result := make([]*AccessControlMatrixItem, 0, len(policies))
	for _, p := range policies {
		roleBindings, err := uc.repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, p.ID)
		if err != nil {
			return nil, nil, err
		}
		memberBindings, err := uc.repo.ListWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, p.ID)
		if err != nil {
			return nil, nil, err
		}
		result = append(result, &AccessControlMatrixItem{
			Policy:         p,
			RoleBindings:   roleBindings,
			MemberBindings: memberBindings,
		})
	}
	return result, page, nil
}

// ListWorkspaceAccessPolicyRoleBindings returns the workspace-level roles
// bound to a given access policy.
func (uc *AccessPolicyUsecase) ListWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyRoleBinding, error) {
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.ListWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, accessPolicyID)
}

// ReplaceWorkspaceAccessPolicyRoleBindings replaces the workspace-level
// role list on an access policy.
func (uc *AccessPolicyUsecase) ReplaceWorkspaceAccessPolicyRoleBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs []string) ([]*AccessPolicyRoleBinding, error) {
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if policy.ResourceType != resourceType {
		return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
	}
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) > 0 {
		count, err := uc.rbacRepo.CountRolesByIDs(ctx, tenantID, roleIDs)
		if err != nil {
			return nil, err
		}
		if count != len(roleIDs) {
			return nil, invalidArgument("one or more role_ids do not exist")
		}
	}
	return uc.repo.ReplaceWorkspaceAccessPolicyRoleBindings(ctx, tenantID, resourceType, accessPolicyID, roleIDs)
}

// ReplaceWorkspaceAccessPolicyBindings replaces both the role and member
// bindings attached to a workspace-level access policy in one transaction.
func (uc *AccessPolicyUsecase) ReplaceWorkspaceAccessPolicyBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, roleIDs, accountIDs []string) (*AccessPolicyBindings, error) {
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if policy.ResourceType != resourceType {
		return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
	}
	roleIDs = deduplicateStrings(roleIDs)
	if len(roleIDs) > 0 {
		count, err := uc.rbacRepo.CountRolesByIDs(ctx, tenantID, roleIDs)
		if err != nil {
			return nil, err
		}
		if count != len(roleIDs) {
			return nil, invalidArgument("one or more role_ids do not exist")
		}
	}
	accountIDs = deduplicateStrings(accountIDs)
	return uc.repo.ReplaceWorkspaceAccessPolicyBindings(ctx, tenantID, resourceType, accessPolicyID, roleIDs, accountIDs)
}

// ListWorkspaceAccessPolicyMemberBindings returns workspace-level members
// bound to a given access policy.
func (uc *AccessPolicyUsecase) ListWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string) ([]*AccessPolicyMemberBinding, error) {
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.repo.ListWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, accessPolicyID)
}

// ReplaceWorkspaceAccessPolicyMemberBindings replaces the workspace-level
// member list on an access policy.
func (uc *AccessPolicyUsecase) ReplaceWorkspaceAccessPolicyMemberBindings(ctx context.Context, tenantID string, resourceType RBACResourceType, accessPolicyID string, accountIDs []string) ([]*AccessPolicyMemberBinding, error) {
	accessPolicyID = strings.TrimSpace(accessPolicyID)
	if accessPolicyID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	policy, err := uc.repo.GetAccessPolicy(ctx, tenantID, accessPolicyID)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyNotFound
	}
	if policy.ResourceType != resourceType {
		return nil, invalidArgument(fmt.Sprintf("access policy %s does not belong to resource type %q", policy.ID, resourceType))
	}
	accountIDs = deduplicateStrings(accountIDs)
	return uc.repo.ReplaceWorkspaceAccessPolicyMemberBindings(ctx, tenantID, resourceType, accessPolicyID, accountIDs)
}

// --- Admin-console template default role bindings ---

// ListAccessPolicyTemplateRoleBindings returns the default role bindings
// attached to an access-policy template.
func (uc *AccessPolicyUsecase) ListAccessPolicyTemplateRoleBindings(ctx context.Context, templateID string) ([]*AccessPolicyTemplateRoleBinding, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	templateID = strings.TrimSpace(templateID)
	if templateID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	return uc.templateRepo.ListAccessPolicyTemplateRoleBindings(ctx, templateID)
}

// BatchListAccessPolicyTemplateRoleBindings returns the default role bindings
// attached to each requested access-policy template id.
func (uc *AccessPolicyUsecase) BatchListAccessPolicyTemplateRoleBindings(ctx context.Context, templateIDs []string) (map[string][]*AccessPolicyTemplateRoleBinding, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	normalized := deduplicateStrings(templateIDs)
	if len(normalized) == 0 {
		return map[string][]*AccessPolicyTemplateRoleBinding{}, nil
	}
	return uc.templateRepo.ListAccessPolicyTemplateRoleBindingsBulk(ctx, normalized)
}

// ReplaceAccessPolicyTemplateRoleBindings replaces the default role
// bindings on an access-policy template. Template-level bindings apply
// only to future tenants (PRD §3.1.4 "快照继承"); existing tenants are
// unaffected by changes here.
func (uc *AccessPolicyUsecase) ReplaceAccessPolicyTemplateRoleBindings(ctx context.Context, templateID string, roleIDs []string) ([]*AccessPolicyTemplateRoleBinding, error) {
	if uc.templateRepo == nil {
		return nil, rbacerrors.ErrorInternal
	}
	templateID = strings.TrimSpace(templateID)
	if templateID == "" {
		return nil, rbacerrors.ErrorInvalidID
	}
	tpl, err := uc.templateRepo.GetAccessPolicyTemplate(ctx, templateID)
	if err != nil {
		return nil, err
	}
	if tpl == nil {
		return nil, rbacerrors.ErrorRBACAccessPolicyTemplateNotFound
	}
	roleIDs = deduplicateStrings(roleIDs)
	// Template role IDs are validated against the global role-template
	// table rather than a specific tenant's rbac_roles: admin console
	// uses global templates.
	if len(roleIDs) > 0 && uc.rbacRepo != nil {
		templates, _, err := uc.rbacRepo.ListRoleTemplates(ctx, RBACListOption{
			PageOption: pagination.PageOption{PageNumber: 1, ResultPerPage: 1000},
		})
		if err != nil {
			return nil, err
		}
		known := make(map[string]struct{}, len(templates))
		for _, t := range templates {
			known[t.ID] = struct{}{}
		}
		for _, roleID := range roleIDs {
			if _, ok := known[roleID]; !ok {
				return nil, invalidArgument(fmt.Sprintf("unknown role_template_id: %q", roleID))
			}
		}
	}
	return uc.templateRepo.ReplaceAccessPolicyTemplateRoleBindings(ctx, templateID, roleIDs)
}

func (uc *AccessPolicyUsecase) normalizePolicyForCreate(policy *AccessPolicy) error {
	if policy == nil {
		return invalidArgument("access policy must not be nil")
	}
	policy.TenantID = strings.TrimSpace(policy.TenantID)
	policy.ResourceType = RBACResourceType(strings.TrimSpace(string(policy.ResourceType)))
	policy.Name = strings.TrimSpace(policy.Name)
	policy.Description = strings.TrimSpace(policy.Description)
	policy.PermissionKeys = deduplicateStrings(policy.PermissionKeys)
	// policy_key is server-assigned for custom policies to avoid collision.
	if strings.TrimSpace(policy.PolicyKey) == "" {
		policy.PolicyKey = generateCustomPolicyKey(policy.ResourceType)
	}
	// User-created policies can never be system-default.
	policy.Category = RBACRoleCategoryGlobalCustom
	policy.IsBuiltin = false
	return nil
}

func (uc *AccessPolicyUsecase) normalizePolicyForUpdate(policy, existing *AccessPolicy) error {
	if policy == nil || existing == nil {
		return invalidArgument("policy and existing access policy must not be nil")
	}
	// Immutable fields taken from the existing row.
	policy.TenantID = existing.TenantID
	policy.ResourceType = existing.ResourceType
	policy.PolicyKey = existing.PolicyKey
	policy.IsBuiltin = existing.IsBuiltin
	policy.Category = existing.Category
	policy.CreatedAt = existing.CreatedAt
	policy.Name = strings.TrimSpace(policy.Name)
	policy.Description = strings.TrimSpace(policy.Description)
	policy.PermissionKeys = deduplicateStrings(policy.PermissionKeys)
	return nil
}

func (uc *AccessPolicyUsecase) validatePolicy(policy *AccessPolicy) error {
	if policy == nil {
		return invalidArgument("access policy must not be nil")
	}
	if policy.TenantID == "" || policy.Name == "" || policy.PolicyKey == "" {
		return invalidArgument("tenant_id, name and policy_key are required")
	}
	if !policy.ResourceType.IsACLScoped() {
		return invalidArgument(fmt.Sprintf("unsupported access policy resource type: %q", policy.ResourceType))
	}
	if policy.Category != RBACRoleCategoryGlobalSystemDefault && policy.Category != RBACRoleCategoryGlobalCustom {
		return invalidArgument(fmt.Sprintf("unsupported access policy category: %q", policy.Category))
	}
	// PRD §3.3.4: 保存权限集前必须至少勾选 1 项二级资源权限。
	// Built-in seed 流程不走这条路径，但 `can_preview` 系内置策略比照 PRD
	// 仅带预览权，所以不会出现空的情况。
	if len(policy.PermissionKeys) == 0 {
		return invalidArgument("access policy must contain at least one permission key")
	}
	return validateAccessPolicyPermissionKeys(policy.ResourceType, policy.PermissionKeys)
}

// generateCopyName looks up the target resource_type's policies and returns
// a non-colliding "<base> copy[ N]" variant. The generated sequence is:
//
//	"<base> copy", "<base> copy 2", "<base> copy 3", ...
//
// This matches the UX described in the product spec. We cap the search at
// 100 attempts to avoid an infinite loop if the repo is mis-configured.
func (uc *AccessPolicyUsecase) generateCopyName(ctx context.Context, tenantID string, resourceType RBACResourceType, baseName string) (string, error) {
	baseName = strings.TrimSpace(baseName)
	if baseName == "" {
		return "", invalidArgument("base name must not be empty")
	}
	candidate := baseName + " copy"
	for i := 2; i <= 100; i++ {
		exists, err := uc.repo.AccessPolicyNameExists(ctx, tenantID, resourceType, candidate)
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s copy %d", baseName, i)
	}
	return "", invalidArgument("failed to generate a unique access policy copy name")
}

func generateCustomPolicyKey(resourceType RBACResourceType) string {
	// Use nanosecond timestamp + resource_type as a short, unique,
	// URL-safe key. Not cryptographic — uniqueness is enforced by the
	// (tenant_id, resource_type, policy_key) unique index.
	return fmt.Sprintf("%s.custom.%d", strings.TrimSpace(string(resourceType)), time.Now().UnixNano())
}

func generateCopyPolicyKey(srcPolicyKey string) (string, error) {
	src := strings.TrimSpace(srcPolicyKey)
	if src == "" {
		return "", invalidArgument("source policy_key must not be empty")
	}
	return fmt.Sprintf("%s.copy.%d", src, time.Now().UnixNano()), nil
}

// AccessPolicyToJSON is a debug helper so the service layer can embed a
// machine-readable audit trail when policies are mutated.
func AccessPolicyToJSON(policy *AccessPolicy) string {
	if policy == nil {
		return "{}"
	}
	b, err := json.Marshal(struct {
		ID             string           `json:"id"`
		TenantID       string           `json:"tenant_id"`
		ResourceType   RBACResourceType `json:"resource_type"`
		PolicyKey      string           `json:"policy_key"`
		Name           string           `json:"name"`
		Description    string           `json:"description"`
		PermissionKeys []string         `json:"permission_keys"`
		IsBuiltin      bool             `json:"is_builtin"`
		Category       RBACRoleCategory `json:"category"`
	}{
		ID:             policy.ID,
		TenantID:       policy.TenantID,
		ResourceType:   policy.ResourceType,
		PolicyKey:      policy.PolicyKey,
		Name:           policy.Name,
		Description:    policy.Description,
		PermissionKeys: append([]string(nil), policy.PermissionKeys...),
		IsBuiltin:      policy.IsBuiltin,
		Category:       policy.Category,
	})
	if err != nil {
		return "{}"
	}
	return string(b)
}
