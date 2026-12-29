package biz

import (
	"context"
	"slices"
)

// knowledgeFSResourceScenes are the dataset scenes a workspace grant projects
// onto every KnowledgeFS control space.
var knowledgeFSResourceScenes = []string{
	"dataset_readonly",
	"dataset_edit",
	"dataset_delete_file",
	"dataset_delete",
	"dataset_access_config",
	"dataset_retrieval_recall",
}

// ListKnowledgeFSPermissionKeysByIDs projects the account's workspace knowledge
// base grants onto Dify's control-space IDs. Dify filters these IDs by tenant,
// visibility and local owner/editor/viewer role. Classic dataset whitelists and
// per-dataset policies belong to a separate resource identity.
func (uc *RBACUsecase) ListKnowledgeFSPermissionKeysByIDs(ctx context.Context, tenantID, accountID string, controlSpaceIDs []string) (map[string][]string, error) {
	controlSpaceIDs = deduplicateStrings(controlSpaceIDs)
	result := make(map[string][]string, len(controlSpaceIDs))
	if len(controlSpaceIDs) == 0 {
		return result, nil
	}

	roles, keys, err := uc.listKnowledgeFSWorkspaceGrants(ctx, tenantID, accountID)
	if err != nil {
		return nil, err
	}
	scenes := []string{}
	if slices.ContainsFunc(roles, func(role *RBACRole) bool {
		return slices.Contains(role.PermissionKeys, RBACPermissionDatasetCreate)
	}) {
		scenes = append(scenes, "dataset_create_and_management")
	}
	for _, scene := range knowledgeFSResourceScenes {
		if slices.Contains(keys, datasetResourceScenes[scene]) {
			scenes = append(scenes, scene)
		}
	}
	for _, id := range controlSpaceIDs {
		result[id] = slices.Clone(scenes)
	}
	return result, nil
}

// listKnowledgeFSWorkspaceGrants returns the account's bound roles and the
// dataset permission keys they grant workspace-wide: role keys, workspace role
// policies and direct member workspace policies. Existing spaces and the
// initial sharing check both resolve through it, so a grant cannot hold for
// one and not the other.
func (uc *RBACUsecase) listKnowledgeFSWorkspaceGrants(ctx context.Context, tenantID, accountID string) ([]*RBACRole, []string, error) {
	boundRoles, err := uc.ListBoundRolesByAccounts(ctx, tenantID, []string{accountID})
	if err != nil {
		return nil, nil, err
	}
	roles := boundRoles[accountID]
	roleIDs := make([]string, 0, len(roles))
	for _, role := range roles {
		roleIDs = append(roleIDs, role.ID)
	}
	roleKeys := roleResourcePermissionKeys(RBACResourceTypeDataset, roles)
	if uc.accessPolicyRepo == nil {
		return roles, roleKeys, nil
	}
	keys, err := uc.listGrantedDefaultResourcePermissionKeys(ctx, tenantID, accountID, RBACResourceTypeDataset, roleIDs, roleKeys)
	if err != nil {
		return nil, nil, err
	}
	return roles, keys, nil
}
