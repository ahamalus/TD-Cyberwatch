import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { expect, it } from "vitest";
import { InvestigationResultView } from "../components/investigation";
import { theme } from "../design/theme";
import { ComponentPlanCard, ExplanationBlock, type Explanation } from "../pages/app/Vulnerabilities";

const wrap = (ui: React.ReactNode) => render(<MantineProvider theme={theme}><MemoryRouter>{ui}</MemoryRouter></MantineProvider>);

const explanation: Explanation = {
  technical: {
    what: "Elementor Pro <= 4.2.1 - Unauthenticated Arbitrary File Upload.", how: "Unrestricted file upload: the attacker uploads a file the server will run.",
    who: "Anyone on the internet: no WordPress account is needed.", authentication: "No.", consequences: "Typical consequence of this weakness: full control of the website (remote code execution).",
    exploitation: "Not listed in CISA's Known Exploited Vulnerabilities catalogue.", component: "Elementor Pro 3.18.2 in /demo.trustdata.ng/",
    fixed_version: "4.2.2 (the first fixed version above the installed one).", remediation: "Back up the site, then update Elementor Pro to 4.2.2.",
    verification: "After the change, CyberWatch's next scan must read version 4.2.2 or later.",
  },
  executive: { summary: "Elementor Pro on this website has a critical vulnerability (CVSS 9.8) that anyone on the internet could use.", impact: "Full control of the website.", decision: "Approve updating Elementor Pro to 4.2.2 or later.", urgency: "Within 24 hours: critical and needs no login." },
  cwe: ["CWE-434"], sources: [{ name: "Wordfence Intelligence", id: "ep-upload" }, { name: "NVD", id: "CVE-2026-32475", scored_by: "audit@patchstack.com" }], not_stated: [],
};

it("shows the 10-point technical explanation and the executive summary from the sources", () => {
  wrap(<ExplanationBlock e={explanation} />);
  fireEvent.click(screen.getByRole("button", { name: "Technical explanation" }));
  for (const label of ["What it is", "How it works", "Who could exploit it", "Login required", "Possible consequences", "Known exploitation", "Affected component", "Fixed version", "Safest remediation", "How the fix is verified"]) {
    expect(screen.getByText(label)).toBeTruthy();
  }
  expect(screen.getByText(/scored by audit@patchstack.com/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Executive summary" }));
  expect(screen.getByText(/Within 24 hours/)).toBeTruthy();
});

it("keeps exposure and compromise apart in the remediation plan", () => {
  wrap(<ComponentPlanCard c={{
    type: "plugin", product: "wordpress-plugin", slug: "kirki", name: "Kirki Customizer Framework", root: "demo.trustdata.ng/", version: "5.1.0", latest_version: "6.3.4",
    release_status: "ok", outdated: true, classification: "confirmed_vulnerable", detail: "", vuln_info: "available", evaluated_at: null, open_findings: 3,
    plan: { action: "update", method: "wordpress_org", installed_version: "5.1.0", required_version: "6.3.2", recommended_version: "6.3.4", latest_version: "6.3.4", maintained: "maintained", notes: ["Needs PHP 7.4 or later on the server."], summary: "Back up the site, then update Kirki Customizer Framework from 5.1.0 to 6.3.4.", steps: ["Take a full backup."], rollback: "Reinstall the previous version 5.1.0.", automatable: true, authorisation: "Any change needs an authorised service request." },
    exposure: { state: "compromise_indicators", summary: "Signs of possible compromise were found.", indicators: [{ kind: "risky_code", path: "demo.trustdata.ng/wp-content/plugins/kirki/x.php", detail: "likely malicious code" }], not_checked: ["administrator accounts"], exposed: true },
  }} />);
  expect(screen.getByText("Signs of compromise")).toBeTruthy();
  expect(screen.getByText(/likely malicious code/)).toBeTruthy();
  expect(screen.getByText(/Not checked yet/)).toBeTruthy();
  expect(screen.getByText(/verified official package after authorisation/)).toBeTruthy();
});

it("reports the true number of vulnerabilities and the fix for the installed branch", () => {
  const vulns = Array.from({ length: 12 }, (_, i) => ({ id: `v${i}`, title: `Advisory ${i}`, cvss: 9 - i * 0.1, cve: null, patched_versions: ["4.7.40", "6.8.13"], fix_version: "6.8.13", needs_verification: i === 1, possible_duplicate: false, known_exploited: false }));
  wrap(<InvestigationResultView inv={{ status: "succeeded", result: { pivots: [], attacker_ips: [], hypotheses: [], notes: [], software: [{ type: "core", slug: "wordpress", name: "WordPress", root: "demo.trustdata.ng/", version: "6.8.2", latest: "7.1.5", outdated: true, classification: "confirmed_vulnerable", recommended_version: "6.8.13", vulnerability_count: 12, vulnerabilities: vulns }] } }} />);
  expect(screen.getByText("12 known vulnerabilities")).toBeTruthy();
  expect(screen.getByText(/Showing the 3 most serious of 12/)).toBeTruthy();
  expect(screen.getAllByText(/fixed in 6.8.13 for this version/).length).toBe(3);
  expect(screen.queryByText(/4\.7\.40/)).toBeNull();
  expect(screen.getByText("1 to verify")).toBeTruthy();
});
