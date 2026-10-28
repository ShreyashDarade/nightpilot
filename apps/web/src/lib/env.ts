/** VITE_USE_MOCKS=false switches from MSW to the real API at VITE_API_URL. */
export const USE_MOCKS = import.meta.env.VITE_USE_MOCKS !== 'false';
export const API_URL = (import.meta.env.VITE_API_URL ?? 'http://localhost:8000').replace(/\/$/, '');
