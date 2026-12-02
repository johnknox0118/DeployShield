import { render, screen } from "@testing-library/react";
import { SeverityBadge, GateBadge } from "@/components/ui";
import { can } from "@/app/permissions";
import { MockDeployShieldApi as api } from "@/mocks/mockApi";

describe("severity rendering", () => {
  it("shows text label, not colour only", () => { render(<SeverityBadge severity="CRITICAL" />); expect(screen.getByText("Critical")).toBeInTheDocument(); });
  it("renders gate result", () => { render(<GateBadge result="FAIL" />); expect(screen.getByText("FAIL")).toBeInTheDocument(); });
});
describe("permissions", () => {
  it("developer cannot manage policies", () => expect(can("Developer", "policy:manage")).toBe(false));
  it("admin can view admin", () => expect(can("Administrator", "admin:view")).toBe(true));
});
describe("mock adapter", () => {
  it("lists findings", async () => expect((await api.findings.list()).length).toBeGreaterThan(5));
  it("production gate fails on mock p1", async () => expect((await api.policies.evaluate("p1", "Production")).result).toBe("FAIL"));
  it("scanners report Not connected", async () => expect((await api.admin.scannerHealth()).every((s) => s.status === "Not connected")).toBe(true));
});
