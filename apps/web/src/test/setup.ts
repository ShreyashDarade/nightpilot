import '@testing-library/jest-dom/vitest';

// jsdom lacks these; React Flow / Radix expect them.
class RO {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= RO as unknown as typeof ResizeObserver;
window.matchMedia ??= ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
Element.prototype.scrollIntoView ??= () => {};
// jsdom has no PointerEvent; MouseEvent carries the same button/coords for our handlers.
(window as unknown as { PointerEvent?: unknown }).PointerEvent ??= MouseEvent;
