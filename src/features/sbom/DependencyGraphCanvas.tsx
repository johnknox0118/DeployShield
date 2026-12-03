import { useEffect, useRef } from "react";
import cytoscape, { type Core } from "cytoscape";
import type { DependencyGraphData } from "@/types";

interface Props {
  graph: DependencyGraphData;
  selectedId?: string;
  onSelectNode: (nodeId: string) => void;
  highlightedPath?: string[];
}

export function DependencyGraphCanvas({ graph, selectedId, onSelectNode, highlightedPath }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !graph.nodes.length) return;

    const pathSet = new Set(highlightedPath ?? []);
    const cy = cytoscape({
      container: el,
      elements: [
        ...graph.nodes.map((n) => ({
          data: {
            id: n.id,
            label: `${n.name}\n${n.version}`,
            vulnerabilities: n.vulnerabilities,
            depType: n.dependencyType,
            root: n.root ? "yes" : "no",
            onPath: pathSet.has(`${n.name}@${n.version}`) || pathSet.has(n.name) ? "yes" : "no",
          },
        })),
        ...graph.edges.map((e) => ({
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.relationshipType,
          },
        })),
      ],
      style: [
        {
          selector: "node",
          style: {
            "background-color": "#334155",
            color: "#e2e8f0",
            label: "data(label)",
            "text-wrap": "wrap",
            "font-size": 10,
            "text-valign": "center",
            "text-halign": "center",
            width: 54,
            height: 36,
            shape: "round-rectangle",
            "border-width": 1.5,
            "border-color": "#64748b",
          },
        },
        {
          selector: 'node[root = "yes"]',
          style: {
            "background-color": "#0f766e",
            "border-color": "#2dd4bf",
            "border-width": 2,
          },
        },
        {
          selector: "node[vulnerabilities > 0]",
          style: {
            "background-color": "#7f1d1d",
            "border-color": "#f87171",
            "border-width": 2,
          },
        },
        {
          selector: 'node[depType = "unknown"]',
          style: {
            "border-style": "dashed",
            "border-color": "#f59e0b",
          },
        },
        {
          selector: 'node[onPath = "yes"]',
          style: {
            "border-color": "#38bdf8",
            "border-width": 3,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-color": "#22d3ee",
            "border-width": 3,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#475569",
            "target-arrow-color": "#64748b",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
          },
        },
      ],
      layout: {
        name: graph.edges.length > 0 ? "breadthfirst" : "grid",
        directed: true,
        padding: 20,
        spacingFactor: 1.15,
        animate: false,
      } as cytoscape.LayoutOptions,
    });

    cy.on("tap", "node", (evt) => {
      onSelectNode(evt.target.id());
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [graph, highlightedPath, onSelectNode]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.nodes().unselect();
    if (selectedId) {
      cy.getElementById(selectedId).select();
    }
  }, [selectedId]);

  const zoomBy = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  };

  const fit = () => {
    cyRef.current?.fit(undefined, 24);
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
        <div className="flex flex-wrap items-center gap-3 text-muted">
          <span className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm bg-[#0f766e] border border-[#2dd4bf]" />Direct / root</span>
          <span className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm bg-[#7f1d1d] border border-[#f87171]" />Vulnerable</span>
          <span className="inline-flex items-center gap-1"><span className="inline-block h-2.5 w-2.5 rounded-sm bg-[#334155] border border-dashed border-[#f59e0b]" />Unknown relationship</span>
        </div>
        <div className="flex gap-1.5">
          <button type="button" className="btn h-7 px-2 text-[12px]" onClick={() => zoomBy(1.25)} aria-label="Zoom in dependency graph">Zoom in</button>
          <button type="button" className="btn h-7 px-2 text-[12px]" onClick={() => zoomBy(0.8)} aria-label="Zoom out dependency graph">Zoom out</button>
          <button type="button" className="btn h-7 px-2 text-[12px]" onClick={fit} aria-label="Fit dependency graph">Fit</button>
        </div>
      </div>
      <div
        ref={containerRef}
        className="h-[420px] w-full rounded-xl border border-line bg-[rgb(8_15_28)]"
        role="region"
        aria-label="Interactive software dependency graph"
      />
    </div>
  );
}
