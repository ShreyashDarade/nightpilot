import { createContext, useContext } from 'react';

/** True inside the customer portal: views drop raw evidence and staff-only links. */
export const PortalMode = createContext(false);
export const usePortalMode = () => useContext(PortalMode);
