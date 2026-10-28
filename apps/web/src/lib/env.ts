/** VITE_USE_MOCKS=false switches from MSW to the real API at VITE_API_URL. */
export const USE_MOCKS = import.meta.env.VITE_USE_MOCKS !== 'false';
/** VITE_APP_ENV=prod: production build (no demo users or demo hints, ever). */
export const APP_ENV = (import.meta.env.VITE_APP_ENV ?? 'dev') as string;
export const IS_PROD = APP_ENV === 'prod';
export const API_URL = (import.meta.env.VITE_API_URL ?? 'http://localhost:8000').replace(/\/$/, '');
