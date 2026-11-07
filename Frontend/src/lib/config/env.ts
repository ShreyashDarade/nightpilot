/** VITE_APP_ENV=prod: production build (password sign-in is off until the API says otherwise). */
export const APP_ENV = (import.meta.env.VITE_APP_ENV ?? 'dev') as string;
// Compared directly against the build-time literal (no `??` or cast in between) so the bundler folds it to a constant and
// drops everything behind `!IS_PROD` from a production bundle (scripts/check-prod-bundle.mjs proves that).
export const IS_PROD = import.meta.env.VITE_APP_ENV === 'prod';
export const API_URL = (import.meta.env.VITE_API_URL ?? 'http://localhost:8000').replace(/\/$/, '');
