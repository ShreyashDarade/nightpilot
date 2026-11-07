import { expect, test } from '@playwright/test';
import { CAPABILITY_PERMISSION, type Capability } from '../src/lib/auth/capability-map';
import { ROLES, api, goTo, myPermissions, requireLiveStack, signIn, type RoleKey } from './support/live';

/**
 * F6 on the live stack: what the console shows is decided by the API's effective permission list (GET /v1/me), and the API
 * enforces the same thing. For every role: the sidebar links and the connector controls follow /v1/me, and a write the
 * console disables is refused by the API with 403 (a write the console enables is not).
 */
requireLiveStack();

const holds = (perms: string[], cap: Capability) => {
  const need = CAPABILITY_PERMISSION[cap];
  return need.allOf.every((p) => perms.includes(p)) && !(need.noneOf ?? []).some((p) => perms.includes(p));
};

// Sidebar entries that are gated by a capability (Frontend/src/app/nav.ts)
const NAV: [string, Capability][] = [
  ['/rules', 'readRules'],
  ['/admin/users', 'manageUsers'],
  ['/admin/notifications', 'viewNotifications'],
  ['/admin/ingestion', 'manageDeadLetters'],
  ['/admin/compliance', 'viewAdminSettings'],
  ['/admin/ai', 'viewAi'],
];

for (const role of ROLES.filter((r): r is Exclude<RoleKey, 'viewer'> => r !== 'viewer')) {
  test(`${role}: sidebar and connector controls match the API's permissions`, async ({ page }) => {
    await signIn(page, role);
    const { permissions } = await myPermissions(page);
    for (const [to, cap] of NAV) {
      const shown = (await page.locator(`a[href="${to}"]`).count()) > 0;
      expect(shown, `${role}: sidebar link ${to} (${cap}); API permissions ${permissions.length}`).toBe(holds(permissions, cap));
    }
    await goTo(page, '/integrations', /Integrations/);
    const add = page.getByRole('button', { name: /^Add connector/ }).first();
    await expect(add).toBeVisible();
    expect(await add.isEnabled(), `${role}: Add connector`).toBe(holds(permissions, 'manageConnectors'));
    // The API agrees. Only roles WITHOUT the permission are probed, with a complete valid body: the answer must be 403 and nothing may be created.
    // (A holder is not probed: the write would succeed and leave a connector behind; the console's enabled button above is their check.)
    // Note: an empty body gets 422 for every role today (validation runs before the permission check), which is why the probe is complete.
    if (!holds(permissions, 'manageConnectors')) {
      const w = await api<{ id: string }>(page, 'POST', '/v1/connectors', { type: 'webhook', name: `e2e role probe ${role}`, config: {} });
      if (w.status === 201 && w.data?.id) await api(page, 'DELETE', `/v1/connectors/${w.data.id}`); // the API let a forbidden role create one: clean up, then fail below
      expect(w.status, `${role} must be refused with 403: ${JSON.stringify(w.error)}`).toBe(403);
    }
  });
}

test('viewer (customer): the console routes to the portal, and the API gives it no analyst data', async ({ page }) => {
  await signIn(page, 'viewer');
  expect(new URL(page.url()).pathname).toMatch(/^\/portal/);
  const { permissions } = await myPermissions(page);
  expect(permissions).not.toContain('alerts:read');
  expect(holds(permissions, 'portal')).toBe(true);
  expect((await api(page, 'GET', '/v1/alerts')).status).toBe(403);
});

test('soc_manager does not get connector management (the drift this suite exists to catch)', async ({ page }) => {
  await signIn(page, 'manager');
  const { permissions } = await myPermissions(page);
  expect(permissions).not.toContain('connectors:manage');
  await goTo(page, '/integrations', /Integrations/);
  await expect(page.getByRole('button', { name: /^Add connector/ }).first()).toBeDisabled();
});
