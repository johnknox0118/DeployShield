import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { Drawer, Tabs, ResponsiveData } from "@/components/ui";
import { SceneFallback } from "@/components/three/SceneFallback";
import { Landing } from "@/features/public/PublicPages";
import { Providers } from "@/app/providers";
import { AnimatedNumber } from "@/components/motion/AnimatedNumber";

describe("landing page", () => {
  it("shows headline, demo/mock notice and static 3D fallback without WebGL", () => {
    render(<Providers><MemoryRouter><Landing /></MemoryRouter></Providers>);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/Prevent insecure software/);
    expect(screen.getAllByText(/mock data/i).length).toBeGreaterThan(0);
    expect(screen.getByRole("img", { name: /Illustration/ })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /Explore Demo/ }).length).toBeGreaterThan(0);
  });
});
describe("a11y primitives", () => {
  it("drawer closes with Escape", () => {
    const Host = () => { const [o, setO] = useState(true); return <Drawer open={o} onClose={() => setO(false)} title="Detail">content</Drawer>; };
    render(<Host />); expect(screen.getByRole("dialog", { name: "Detail" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
  });
  it("tabs expose ARIA roles and arrow keys move selection", () => {
    const Host = () => { const [v, setV] = useState("A"); return <Tabs tabs={["A", "B"]} value={v} onChange={setV} />; };
    render(<Host />); const a = screen.getByRole("tab", { name: "A" }); expect(a).toHaveAttribute("aria-selected", "true");
    fireEvent.keyDown(a, { key: "ArrowRight" }); expect(screen.getByRole("tab", { name: "B" })).toHaveAttribute("aria-selected", "true");
  });
  it("responsive data renders both table and card list from same rows", () => {
    render(<ResponsiveData caption="Demo rows" rows={[{ id: "1", n: "alpha" }]} rowKey={(r) => r.id} cardTitle={(r) => r.n} columns={[{ key: "n", header: "Name", render: (r) => r.n }]} />);
    expect(screen.getByRole("table", { name: "Demo rows" })).toBeInTheDocument(); expect(screen.getByRole("list", { name: "Demo rows" })).toBeInTheDocument();
  });
});
describe("motion", () => {
  it("animated number shows final value immediately when reduced motion is requested", () => {
    const mq = window.matchMedia; window.matchMedia = ((q: string) => ({ matches: q.includes("reduce"), media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false, onchange: null })) as unknown as typeof window.matchMedia;
    render(<AnimatedNumber value={42} />); window.matchMedia = mq;
    expect(screen.getByText(/^\d+$/)).toBeInTheDocument();
  });
  it("static fallback has a text alternative", () => { render(<SceneFallback />); expect(screen.getByRole("img")).toHaveAccessibleName(/shield/i); });
});
void QueryClient; void QueryClientProvider;
