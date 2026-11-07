import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { api, goTo, requireLiveStack, signIn, skipIfMissing } from './support/live';

/**
 * The ingest_service role ("Service account") on Users & access against the LIVE stack: an administrator creates one in the console, it carries the label,
 * the API agrees (role + service_account), and a human role needs no password. Nothing is faked. The account cannot be deleted, so the test disables it at the end.
 */
requireLiveStack();
test.setTimeout(300_000);
test.use({ trace: 'off' });

interface AdminUser { id: string; email: string; role: string; status: string; service_account?: boolean }

test('Users & access: an administrator creates a service account, it is labelled, and a human role asks for no password', async ({ page }) => {
  await signIn(page, 'admin');
  const list = await api<AdminUser[]>(page, 'GET', '/v1/admin/users');
  skipIfMissing(list, 'GET /v1/admin/users');
  expect(list.status, JSON.stringify(list.error)).toBe(200);
  if (!(list.data ?? []).every((u) => typeof u.service_account === 'boolean')) {
    test.info().annotations.push({ type: 'unverified', description: 'GET /v1/admin/users has no service_account flag on this stack (older API image), so the label was not compared with it' });
    test.skip(true, 'the API on this stack does not know the service_account flag');
  }

  const email = `svc-${Date.now()}@a.scan.example`;
  const password = `${randomUUID()}${randomUUID()}`.slice(0, 24); // a throw-away secret for this run only; never printed
  await goTo(page, '/admin/users', /Users/);
  await page.getByRole('button', { name: 'Invite user' }).click();
  const dlg = page.getByRole('dialog', { name: 'Invite a user' });
  await dlg.getByLabel('Email').fill(email);

  // a human role: no password field
  await expect(dlg.getByLabel('Password (required)')).toHaveCount(0);

  // the service role: the form changes, and Create stays off until the password is long enough
  await dlg.getByLabel('Role').selectOption('ingest_service');
  const svc = page.getByRole('dialog', { name: 'Create a service account' });
  await expect(svc).toContainText('cannot read anything');
  const create = svc.getByRole('button', { name: 'Create service account' });
  await expect(create).toBeDisabled();
  await svc.getByLabel('Password (required)').fill('short');
  await expect(svc).toContainText('At least 12 characters');
  await expect(create).toBeDisabled();
  await svc.getByLabel('Password (required)').fill(password);
  await expect(create).toBeEnabled();
  await create.click();
  await expect(page.getByText('Service account created')).toBeVisible();

  // the row carries the label, and the API agrees
  const row = page.getByRole('table', { name: 'Users' }).locator('tr', { hasText: email });
  await expect(row).toContainText('Service account');
  const after = await api<AdminUser[]>(page, 'GET', '/v1/admin/users');
  const made = (after.data ?? []).find((u) => u.email === email);
  expect(made?.role).toBe('ingest_service');
  expect(made?.service_account).toBe(true);
  expect((after.data ?? []).filter((u) => u.role !== 'ingest_service').every((u) => u.service_account === false)).toBe(true);

  // clean up: a service account cannot be deleted, so switch it off
  const off = await api(page, 'PATCH', `/v1/admin/users/${made!.id}`, { status: 'disabled' });
  expect(off.status, JSON.stringify(off.error)).toBe(200);
});
