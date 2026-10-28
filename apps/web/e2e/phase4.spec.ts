import { expect, test, type Page } from '@playwright/test';

/** Phase 4 against the mock API (src/mocks/p4.ts): SSO, administration, connectors, rules, portal, PDF. */
async function login(page: Page, label: RegExp, home: string | RegExp = 'Overview') {
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: home, exact: typeof home === 'string' })).toBeVisible({ timeout: 60_000 });
}

/** Client-side sign-out keeps the in-memory mock state (a reload would reset it). */
async function switchUser(page: Page, label: RegExp) {
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({ timeout: 60_000 });
}

async function nav(page: Page, name: string, heading: string) {
  await page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name }).click();
  await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible({ timeout: 60_000 });
}

test.describe('sign-in', () => {
  test('OIDC authorization code + PKCE through the mock IdP, then sign out revokes the session', async ({ page }) => {
    await page.goto('/login');
    await page.getByRole('button', { name: 'Sign in with SSO' }).click();
    await expect(page).toHaveURL(/\/mock-idp\/authorize\?/);
    const url = new URL(page.url());
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get('scope')).toContain('openid');
    expect(url.searchParams.get('prompt')).toBeNull();
    await page.getByLabel('Account').selectOption('manager@acme.test');
    await page.getByLabel('IdP password').fill('demo1234');
    const cb = page.waitForRequest((r) => r.url().includes('/v1/auth/oidc/callback') && r.method() === 'POST');
    await page.getByRole('button', { name: 'Continue' }).click();
    const body = (await cb).postDataJSON() as { code: string; code_verifier: string; redirect_uri: string; state?: string };
    expect(body.code_verifier).toMatch(/^[A-Za-z0-9\-._~]{43,128}$/);
    expect(body.redirect_uri).toMatch(/\/auth\/callback$/);
    await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({ timeout: 60_000 });
    // the code and state never stay in the address bar
    expect(page.url()).not.toContain('code=');

    const out = page.waitForRequest((r) => r.url().includes('/v1/auth/logout') && r.method() === 'POST');
    await page.getByRole('button', { name: /^Account menu for/ }).click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await out;
    await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toBeVisible();
  });

  test('a replayed callback (state already used) is refused', async ({ page }) => {
    await page.goto('/auth/callback?code=abc&state=never-issued');
    await expect(page.getByText(/This sign-in link is invalid or expired/)).toBeVisible();
  });

  test('with local login disabled the password form and demo accounts are hidden', async ({ page }) => {
    await page.goto('/login');
    await page.evaluate(() => localStorage.setItem('tp_mock_local_login', '0'));
    await page.reload();
    await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toBeVisible();
    await expect(page.getByText('Local password sign-in is disabled for this deployment. Use single sign-on.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Platform admin/ })).toHaveCount(0);
    await page.evaluate(() => localStorage.removeItem('tp_mock_local_login'));
  });

  test('429 RATE_LIMITED on sign-in says when to retry', async ({ page }) => {
    await page.goto('/login');
    await page.getByRole('textbox', { name: 'Email' }).fill('l1@acme.test');
    await page.getByRole('textbox', { name: 'Password' }).fill('wrong-password');
    for (let i = 0; i < 5; i++) {
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.getByText('Invalid email or password.')).toBeVisible();
    }
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByText(/Too many attempts, retry in \d+s\./)).toBeVisible();
  });

  test('an expired access token is refreshed once through the httpOnly cookie and the request retried', async ({ page }) => {
    await login(page, /SOC Manager/);
    const refreshed = page.waitForResponse((r) => r.url().includes('/v1/auth/refresh') && r.ok());
    // Simulate token expiry: the mock rejects this token, the client rotates via /v1/auth/refresh and retries.
    await page.evaluate(() => localStorage.setItem('tp_mock_expire_once', '1'));
    await page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name: 'Cases' }).click();
    await refreshed;
    await expect(page.getByRole('heading', { name: 'Cases', exact: true })).toBeVisible();
    await expect(page).toHaveURL(/\/cases$/);
  });
});

test.describe('administration', () => {
  test('users & roles: invite, change role, guard self-demotion, revoke sessions; SCIM token shown once', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Users', 'Users & access');
    const table = page.getByRole('table', { name: 'Users' });
    await expect(table.getByText('admin@northstar.test')).toBeVisible();
    // the only admin cannot disable or demote themself
    await expect(page.getByRole('button', { name: 'Disable admin@northstar.test' })).toBeDisabled();
    const myRole = page.getByLabel('Role for admin@northstar.test');
    await expect(myRole.locator('option[value="soc_manager"]')).toBeDisabled();
    // SSO/SCIM users: the IdP owns the role; status is per tenant
    await expect(page.getByLabel('Role for l1@acme.test')).toBeDisabled();
    await expect(table.getByText('active in this tenant').first()).toBeVisible();

    await page.getByRole('button', { name: 'Invite user' }).click();
    const dlg = page.getByRole('dialog', { name: 'Invite a user' });
    await dlg.getByLabel('Email').fill('newhire@acme.test');
    await dlg.getByLabel('Display name').fill('New Hire');
    await dlg.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByText('User created')).toBeVisible();
    await expect(table.getByText('newhire@acme.test')).toBeVisible();
    await page.getByLabel('Role for newhire@acme.test').selectOption('responder_l2');
    await expect(page.getByText('Role changed')).toBeVisible();
    await page.getByRole('button', { name: 'Revoke sessions for l1@acme.test' }).click();
    await expect(page.getByText('Sessions revoked')).toBeVisible();

    await page.getByRole('tab', { name: 'SCIM tokens' }).click();
    await expect(page.getByText('•••• q7Rk')).toBeVisible();
    await expect(page.getByText(/\/scim\/v2$/).first()).toBeVisible();
    await page.getByRole('button', { name: 'New token' }).click();
    const nd = page.getByRole('dialog', { name: 'New SCIM token' });
    await nd.getByLabel('Name').fill('Okta');
    await nd.getByRole('checkbox', { name: /grant the admin role/ }).check();
    await expect(nd.getByRole('alert')).toContainText('can then create administrators');
    await nd.getByRole('checkbox', { name: /grant the admin role/ }).uncheck();
    await nd.getByRole('button', { name: 'Create token' }).click();
    const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
    await reauth.getByRole('textbox', { name: 'Password' }).fill('demo1234');
    await reauth.getByRole('button', { name: 'Confirm' }).click();
    const shown = page.getByRole('dialog', { name: 'SCIM token created' });
    const token = (await shown.getByLabel('New SCIM token').textContent())!.trim();
    expect(token).toMatch(/^tpscim\./);
    await shown.getByRole('button', { name: 'I’ve stored it' }).click();
    await expect(page.getByText(`•••• ${token.slice(-4)}`)).toBeVisible();
    expect(await page.content()).not.toContain(token);
    await page.getByRole('button', { name: `Revoke token ending ${token.slice(-4)}` }).click();
    await expect(page.getByText('SCIM token revoked')).toBeVisible();
  });

  test('notification channels: write-only secret, test, delivery log', async ({ page }) => {
    const SECRET = 'whsec_e2e_never_render_me_4242';
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Notifications', 'Notifications');
    await expect(page.getByRole('listitem', { name: 'On-call bridge (PagerDuty-style) channel' })).toContainText('secret set');
    await page.getByRole('button', { name: 'Add channel' }).click();
    const dlg = page.getByRole('dialog', { name: 'Add a notification channel' });
    await dlg.getByLabel('Name').fill('E2E hook');
    await dlg.getByLabel('Endpoint URL').fill('https://hooks.example.test/e2e');
    const secret = dlg.getByLabel('HMAC signing secret');
    await expect(secret).toHaveAttribute('type', 'password');
    await secret.fill(SECRET);
    await dlg.getByRole('checkbox', { name: /Report ready/ }).check();
    await dlg.getByRole('button', { name: 'Save channel' }).click();
    await expect(page.getByText('Channel created')).toBeVisible();
    const card = page.getByRole('listitem', { name: 'E2E hook channel' });
    await expect(card).toContainText('secret set');
    expect(await page.content()).not.toContain(SECRET);
    // editing shows an empty field with a "stored" placeholder, never the value
    await card.getByRole('button', { name: 'Edit' }).click();
    const edit = page.getByRole('dialog', { name: 'Edit E2E hook' });
    await expect(edit.getByLabel('HMAC signing secret')).toHaveValue('');
    await expect(edit.getByLabel('HMAC signing secret')).toHaveAttribute('placeholder', /stored/);
    await edit.getByRole('button', { name: 'Cancel' }).click();
    await card.getByRole('button', { name: 'Send a test to E2E hook' }).click();
    await expect(page.getByText('Test delivered')).toBeVisible();
    await expect(page.getByRole('table', { name: 'Notification deliveries' }).getByText('test').first()).toBeVisible();
  });

  test('compliance: audit sink verify, retention validation, export with checksums, metering CSV', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Compliance', 'Data & compliance');
    await page.getByRole('button', { name: 'Verify hash chain' }).click();
    await expect(page.getByText(/Chain intact through/)).toBeVisible();

    await page.getByRole('tab', { name: 'Retention' }).click();
    const audit = page.getByLabel('Audit (days)');
    await audit.fill('100');
    await expect(page.getByText('Audit needs 365–3650 days.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Save retention' })).toBeDisabled();
    await audit.fill('400');
    await page.getByRole('button', { name: 'Save retention' }).click();
    await expect(page.getByText('Retention saved')).toBeVisible();

    await page.getByRole('tab', { name: 'Data export' }).click();
    await page.getByRole('button', { name: 'Start full export' }).click();
    await expect(page.getByText('Export started')).toBeVisible();
    await expect(page.getByText(/Manifest sha256/)).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole('table', { name: /^Files in / }).getByText(/sha256 [0-9a-f]{16}/).first()).toBeVisible();

    await page.getByRole('tab', { name: 'Usage metering' }).click();
    await expect(page.getByText('Ingested events', { exact: true })).toBeVisible();
    const dl = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download CSV' }).click();
    expect((await dl).suggestedFilename()).toMatch(/\.csv$/);
  });

  test('analysts do not see administration entries', async ({ page }) => {
    await login(page, /Analyst L1/);
    const side = page.getByRole('complementary', { name: 'Primary' });
    await expect(side.getByRole('link', { name: 'Administration · Users' })).toHaveCount(0);
    await expect(side.getByRole('link', { name: 'Administration · Compliance' })).toHaveCount(0);
    await expect(side.getByRole('link', { name: 'Detection rules' })).toHaveCount(0);
  });
});

test('connector wizard: manifest review, write-only credential, test, backfill progress', async ({ page }) => {
  const PASS = 'wazuh-e2e-secret-9911';
  await login(page, /Platform admin/);
  await nav(page, 'Integrations', 'Integrations');
  await page.getByRole('button', { name: 'Add connector' }).click();
  const w = page.getByRole('dialog', { name: 'Add a connector' });
  await w.getByRole('radio', { name: /Wazuh/ }).click();
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByRole('heading', { name: 'Required scopes' })).toBeVisible();
  await expect(w.getByRole('heading', { name: 'Egress hosts' })).toBeVisible();
  await expect(w.getByText(/Licensing:/)).toBeVisible();
  await expect(w.getByRole('button', { name: 'Next' })).toBeDisabled();
  await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
  await w.getByRole('button', { name: 'Next' }).click();
  await w.getByLabel('Name', { exact: true }).fill('Wazuh e2e');
  await w.getByLabel('Manager API URL').fill('https://wazuh.acme.test:55000');
  await w.getByLabel('API user').fill('triagepilot');
  await w.getByLabel('TLS verification').selectOption('verify');
  const pw = w.getByLabel('API password');
  await expect(pw).toHaveAttribute('type', 'password');
  await pw.fill(PASS);
  await w.getByRole('button', { name: 'Create and test' }).click();
  await expect(w.getByText('Connection test passed')).toBeVisible();
  expect(await page.content()).not.toContain(PASS);
  await w.getByRole('button', { name: /Backfill history/ }).click();
  await w.getByRole('button', { name: 'Start backfill' }).click();
  await expect(w.getByRole('progressbar', { name: 'Backfill progress' })).toBeVisible();
  await expect(w.getByText('Backfill complete')).toBeVisible({ timeout: 20_000 });
  await w.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByText('Wazuh e2e').first()).toBeVisible();
});

test('detection rules: import Sigma, run tests, two-person promotion', async ({ page }) => {
  const YAML = ['title: E2E suspicious certutil download', 'id: 5b1e0c3a-e2e0-4d1a-9a55-000000000001', 'license: DRL-1.1', 'tags:', '  - attack.t1105', '  - attack.t1218', 'detection:', '  selection:', '    Image|endswith: \\certutil.exe', '    CommandLine|contains: urlcache', '  condition: selection'].join('\n');
  await login(page, /SOC Manager/);
  await nav(page, 'Detection rules', 'Detection rules');
  await expect(page.getByRole('table', { name: 'Detection rules' }).getByText('Production').first()).toBeVisible();
  await page.getByRole('button', { name: 'Import Sigma' }).click();
  const imp = page.getByRole('dialog', { name: 'Import a Sigma rule' });
  await imp.getByLabel('Sigma YAML').fill(YAML);
  await imp.getByRole('button', { name: 'Import' }).click();
  const rule = page.getByRole('dialog', { name: 'E2E suspicious certutil download' });
  await expect(rule.getByRole('link', { name: 'T1105' })).toBeVisible();
  await expect(rule.getByRole('link', { name: 'T1218' })).toBeVisible();
  await expect(rule.getByRole('button', { name: 'Request promotion' })).toBeDisabled();
  await rule.getByRole('button', { name: 'Run tests' }).click();
  await expect(page.getByText('All fixtures passed')).toBeVisible();
  await rule.getByRole('button', { name: 'Request promotion' }).click();
  await expect(page.getByText('Promotion requested')).toBeVisible();
  // the proposer cannot approve their own request
  await expect(rule.getByRole('button', { name: 'Approve promotion' })).toBeDisabled();
  await expect(rule.getByText(/Two-person rule: you requested this promotion/)).toBeVisible();
  await page.keyboard.press('Escape');

  await switchUser(page, /Platform admin/);
  await nav(page, 'Detection rules', 'Detection rules');
  await page.getByRole('button', { name: 'E2E suspicious certutil download' }).click();
  const r2 = page.getByRole('dialog', { name: 'E2E suspicious certutil download' });
  await expect(r2.getByText(/Requested by/)).toBeVisible();
  await r2.getByRole('button', { name: 'Approve promotion' }).click();
  await expect(page.getByText('Promoted to production')).toBeVisible();
  const dl = page.waitForEvent('download');
  await r2.getByRole('button', { name: 'Export YAML' }).click();
  expect((await dl).suggestedFilename()).toMatch(/\.ya?ml$/);
});

test('report viewer exports PDF', async ({ page }) => {
  await login(page, /SOC Manager/);
  await nav(page, 'Reports', 'SOC reporting');
  await page.getByRole('button', { name: 'Generate report' }).click();
  const dlg = page.getByRole('dialog', { name: 'Generate a report' });
  await dlg.getByRole('radio', { name: /SOC metrics/ }).click();
  await dlg.getByRole('button', { name: 'Generate' }).click();
  await expect(page.locator('#ai-summary')).toBeVisible({ timeout: 20_000 });
  const req = page.waitForRequest((r) => /\/v1\/reports\/[^/]+\/export\?format=pdf/.test(r.url()));
  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'PDF' }).click();
  await req;
  expect((await dl).suggestedFilename()).toMatch(/\.pdf$/);
});

test.describe('customer portal', () => {
  test('customer viewer lands in the read-only portal and cannot reach staff pages', async ({ page }) => {
    await login(page, /Customer \(portal\)/, 'Overview');
    await expect(page).toHaveURL(/\/portal$/);
    const portalNav = page.getByRole('navigation', { name: 'Portal' });
    for (const n of ['Overview', 'Incidents', 'Cases', 'Reports']) await expect(portalNav.getByRole('link', { name: n })).toBeVisible();
    await expect(page.getByRole('complementary', { name: 'Primary' })).toHaveCount(0);
    await expect(page.getByText(/Hunting|AI models|Administration/)).toHaveCount(0);

    await portalNav.getByRole('link', { name: 'Cases' }).click();
    await expect(page.getByRole('heading', { name: 'Cases', exact: true })).toBeVisible();
    await page.getByRole('table', { name: 'Cases' }).getByRole('link').first().click();
    await expect(page.getByRole('heading', { name: 'Updates' })).toBeVisible();
    // comments are enabled for Acme in the mock
    await page.getByLabel('Add a comment for your SOC team').fill('We confirmed the host owner is on leave.');
    await page.getByRole('button', { name: 'Send comment' }).click();
    await expect(page.getByText('Comment added')).toBeVisible();

    await portalNav.getByRole('link', { name: 'Reports' }).click();
    await page.getByRole('list').getByRole('button').first().click();
    await expect(page.getByRole('button', { name: 'PDF' })).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole('button', { name: 'JSON' })).toHaveCount(0);

    // staff routes send a customer back to the portal
    await page.goto('/hunting');
    await expect(page).toHaveURL(/\/portal$/);
    await page.goto('/admin/ai');
    await expect(page).toHaveURL(/\/portal$/);
  });
});
