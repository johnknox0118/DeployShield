import "@testing-library/jest-dom/vitest";
if (!window.matchMedia) window.matchMedia = ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false, onchange: null })) as unknown as typeof window.matchMedia;
class IO { observe() {} disconnect() {} unobserve() {} } (globalThis as unknown as { IntersectionObserver: unknown }).IntersectionObserver ??= IO;
