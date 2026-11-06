import type { Role } from '@/api/types';
import rolePermissions from './role-permissions.json';

/**
 * The effective permission list the API returns for a role (GET /v1/me -> permissions): a snapshot of the backend's own
 * rbac.py table. tests/contract/test_ui_permissions.py fails when the snapshot differs from the backend, so a test that
 * uses permsFor('soc_manager') is exercising what the real API would send, not a hand-written guess.
 */
export const permsFor = (role: Role | undefined): readonly string[] | undefined => (role ? (rolePermissions as unknown as Record<string, string[]>)[role] : undefined);
