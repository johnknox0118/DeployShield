import { useEffect, useRef } from "react";
import cytoscape, { type Core } from "cytoscape";
import type { SecurityGraph } from "@/types";

const SHAPE: Record<string, string> = { internet: "ellipse", endpoint: "round-rectangle", service: "round-hexagon", container: "round-tag", dependency: "diamond", secret: "star", identity: "round-triangle", database: "barrel", file: "rectangle", finding: "octagon" };
const css = (n: string) => `rgb(${getComputedStyle(document.documentElement).getPropertyValue(n).trim().split(" ").join(",")})`;

export type GraphMode = "Topology" | "Risk Path" | "Dependency" | "Exposure";
export interface GraphCanvasProps {
  graph: SecurityGraph;
  onSelect: (id: string | null) => void;
  onSelectEdge?: (id: string | null) => void;
  mode: GraphMode;
  search: string;
  types: string[];
  risks: string[];
  focusId: string | null;
  highlightedPathNodeIds?: string[];
  highlightedPathEdgeIds?: string[];
  cyRef?: React.MutableRefObject<Core | null>;
}
export function GraphCanvas({ graph, onSelect, onSelectEdge, mode, search, types, risks, focusId, highlightedPathNodeIds, highlightedPathEdgeIds, cyRef }: GraphCanvasProps) {
  const el = useRef<HTMLDivElement>(null); const cy = useRef<Core | null>(null);
  useEffect(() => {
    const riskColor = { critical: css("--critical"), high: css("--high"), medium: css("--medium"), low: css("--low"), none: css("--text-secondary") };
    const c = cytoscape({
      container: el.current, elements: [...graph.nodes.map((n) => ({ data: { ...n, color: riskColor[n.risk] } })), ...graph.edges.map((e) => ({ data: e }))],
      layout: { name: "cose", animate: false, padding: 30 }, wheelSensitivity: 0.3,
      style: [
        { selector: "node", style: { label: "data(label)", "background-color": "data(color)", "background-opacity": 0.25, "border-width": 2, "border-color": "data(color)", color: css("--text-primary"), "font-size": 10, "text-valign": "bottom", "text-margin-y": 4, width: 34, height: 34 } },
        ...Object.entries(SHAPE).map(([t, s]) => ({ selector: `node[type = "${t}"]`, style: { shape: s as cytoscape.Css.Node["shape"] } })),
        { selector: "node[risk = 'critical']", style: { "border-width": 4, "border-style": "double" } },
        { selector: "edge", style: { width: 1.5, "line-color": css("--border"), "target-arrow-color": css("--border"), "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(type)", "font-size": 8, color: css("--text-secondary"), "text-rotation": "autorotate" } },
        { selector: 'edge[certainty = "AMBIGUOUS"], edge[certainty = "UNKNOWN"], edge[certainty = "INFERRED_DEFAULT"], edge[certainty = "POTENTIAL"]', style: { "line-style": "dashed", "line-dash-pattern": [6, 3], "line-color": css("--medium"), "target-arrow-color": css("--medium") } },
        { selector: ".dim", style: { opacity: 0.12 } }, { selector: ":selected", style: { "border-color": css("--brand"), "border-width": 4 } },
        { selector: "node.pathHighlight", style: { "border-color": css("--brand"), "border-width": 4, "background-opacity": 0.45 } },
        { selector: "edge.path", style: { "line-color": css("--critical"), "target-arrow-color": css("--critical"), width: 3 } },
      ],
    });
    c.on("tap", "node", (e) => { onSelectEdge?.(null); onSelect(e.target.id()); });
    c.on("tap", "edge", (e) => { onSelect(null); onSelectEdge?.(e.target.id()); });
    c.on("tap", (e) => { if (e.target === c) { onSelect(null); onSelectEdge?.(null); } });
    cy.current = c; if (cyRef) cyRef.current = c; return () => { c.destroy(); cy.current = null; };
  }, [graph]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const c = cy.current; if (!c) return;
    c.elements().removeClass("dim path pathHighlight");
    const q = search.trim().toLowerCase();
    c.nodes().forEach((n) => {
      const d = n.data();
      if ((q && !String(d.label).toLowerCase().includes(q)) || !types.includes(d.type) || !risks.includes(d.risk)) n.addClass("dim");
    });
    const inet = c.nodes("[type = 'internet']");
    const mark = (keep: cytoscape.Collection) => { c.elements().not(keep).addClass("dim"); keep.edges().addClass("path"); };
    if (highlightedPathNodeIds && highlightedPathNodeIds.length > 0) {
      const nodeSet = new Set(highlightedPathNodeIds);
      const edgeSet = new Set(highlightedPathEdgeIds ?? []);
      const keep = c.elements().filter((ele) => (ele.isNode() ? nodeSet.has(ele.id()) : edgeSet.has(ele.id())));
      c.elements().not(keep).addClass("dim");
      keep.nodes().addClass("pathHighlight");
      keep.edges().addClass("path");
    } else if (mode === "Risk Path") {
      let keep = c.collection();
      c.nodes("[risk = 'critical']").forEach((n) => { const r = c.elements().aStar({ root: inet, goal: n, directed: true }); if (r.found) keep = keep.union(r.path); });
      mark(keep);
    } else if (mode === "Exposure") {
      mark(inet.union(inet.successors()));
    } else if (mode === "Dependency") {
      const deps = c.edges("[type = 'depends_on'], [type = 'affected_by']"); mark(deps.union(deps.connectedNodes()));
    }
    if (focusId) { const hood = c.getElementById(focusId).closedNeighborhood(); c.elements().not(hood).addClass("dim"); c.animate({ fit: { eles: hood, padding: 60 } }, { duration: 200 }); }
  }, [mode, search, types, risks, focusId, highlightedPathNodeIds, highlightedPathEdgeIds]);
  return <div ref={el} className="h-full w-full" role="img" aria-label="Security graph. Use the node list for keyboard access." />;
}
