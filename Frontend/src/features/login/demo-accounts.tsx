/** Demo accounts for dev and mock builds. Imported lazily by login-page.tsx and absent from production bundles. */
import { USE_MOCKS } from '@/lib/config/env';

const DEMO = [
  { email: 'l1@acme.test', label: 'Analyst L1', tenant: 'Acme' },
  { email: 'l2@acme.test', label: 'Responder L2', tenant: 'Acme' },
  { email: 'manager@acme.test', label: 'SOC Manager', tenant: 'Acme' },
  { email: 'admin@northstar.test', label: 'Platform admin', tenant: 'MSSP · all tenants' },
  { email: 'analyst@globex.test', label: 'Analyst L1', tenant: 'Globex' },
  ...(USE_MOCKS ? [{ email: 'customer@acme.test', label: 'Customer (portal)', tenant: 'Acme' }] : []),
];
const DEMO_PASSWORD = 'demo1234';

export function DemoAccounts({ onPick, mock }: { onPick: (email: string, password: string) => void; mock: boolean }) {
  return (
    <section aria-labelledby="demo-h" className="mt-6 border-t border-line/20 pt-4">
      <h2 id="demo-h" className="label-caps mb-2">
        Demo accounts <span className="normal-case tracking-normal text-subtle">· password {DEMO_PASSWORD}{mock ? ' · mock API' : ''}</span>
      </h2>
      <ul className="grid gap-1.5 sm:grid-cols-2">
        {DEMO.map((d) => (
          <li key={d.email}>
            <button
              type="button"
              onClick={() => onPick(d.email, DEMO_PASSWORD)}
              className="w-full rounded-lg border border-line/20 bg-raised/40 px-3 py-2 text-left text-sm hover:border-cyan/50 hover:bg-cyan/10"
            >
              <span className="block font-medium">{d.label}</span>
              <span className="block truncate font-mono text-[11px] text-subtle">{d.email}</span>
              <span className="block text-[11px] text-muted">{d.tenant}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
