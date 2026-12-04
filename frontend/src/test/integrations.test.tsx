import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { theme } from "../design/theme";
import { IntegrationCard } from "../pages/admin/Admin";

afterEach(() => vi.restoreAllMocks());

const wordfence = {
  name: "wordfence", label: "Wordfence Intelligence", purpose: "Vulnerability data", source: "platform" as const,
  verified: "Key accepted by Wordfence", verified_at: "2026-11-29T10:00:00+00:00", updated_by: "admin@trustdata.ng",
  fields: [{ name: "api_key", label: "API key", secret: true, required: true, kind: "text" as const, set_here: true, hint: "…abcd" as string | undefined }],
};

function renderCard(item: Parameters<typeof IntegrationCard>[0]["item"] = wordfence) {
  const changed = vi.fn();
  render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter><IntegrationCard item={item} onChanged={changed} /></MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
  return changed;
}

it("never shows a saved key, only its last characters, and offers to keep it", () => {
  renderCard();
  expect(screen.getByText("Configured here")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Update API configuration" }));
  const input = screen.getByLabelText(/API key/) as HTMLInputElement;
  expect(input.value).toBe("");
  expect(input.placeholder).toContain("…abcd");
  expect(input.placeholder).toContain("leave empty to keep");
  expect(screen.getByRole("button", { name: "Remove (use .env)" })).toBeTruthy();
});

it("saves and tests a new key, then clears the field", async () => {
  const put = vi.spyOn(api, "put").mockResolvedValue({ confirmed: "Key accepted by Wordfence" } as never);
  const changed = renderCard();
  fireEvent.click(screen.getByRole("button", { name: "Update API configuration" }));
  const input = screen.getByLabelText(/API key/) as HTMLInputElement;
  fireEvent.change(input, { target: { value: "new-key-9999" } });
  fireEvent.click(screen.getByRole("button", { name: "Save and test" }));
  expect(await screen.findByText("Key accepted by Wordfence")).toBeTruthy();
  expect(put).toHaveBeenCalledWith("/admin/integrations/wordfence", { values: { api_key: "new-key-9999" } });
  expect(changed).toHaveBeenCalled();
  expect(input.value).toBe("");
});

it("shows why a key was rejected", async () => {
  vi.spyOn(api, "put").mockRejectedValue(new ApiError(422, "integration_rejected", "Wordfence rejected the key (HTTP 401)."));
  renderCard({ ...wordfence, source: "not_set" as never, fields: [{ ...wordfence.fields[0], hint: undefined, set_here: false }] });
  expect(screen.getAllByText("Not set").length).toBeGreaterThan(0);
  fireEvent.change(screen.getByLabelText(/API key/), { target: { value: "bad" } });
  fireEvent.click(screen.getByRole("button", { name: "Save and test" }));
  expect(await screen.findByText(/rejected the key/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Remove (use .env)" })).toBeNull();
});

const connected = {
  ...wordfence, status: "connected" as const,
  last_test: { at: "2026-11-29T10:00:00+00:00", ok: true, message: "Connected", http_status: 200 },
  intel: { api_version: "v3", feed: "production", endpoint: "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production", state: "ok", records: 31234, vulnerabilities: 30001, last_sync_at: "2026-11-29T10:05:00+00:00", last_failure_at: null, last_error: null },
};

it("shows Wordfence connection, API version, sync and record counts", () => {
  renderCard(connected);
  expect(screen.getByText("Connected")).toBeTruthy();
  expect(screen.getByText(/Wordfence Intelligence v3 \(production feed\)/)).toBeTruthy();
  expect(screen.getByText(/31,234 \(from 30,001 vulnerabilities\)/)).toBeTruthy();
  expect(screen.getByText(/Saved here, encrypted \(…abcd\)/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Retest connection" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Sync now" })).toBeTruthy();
});

it("retests the key in use and explains a retired API", async () => {
  vi.spyOn(api, "post").mockRejectedValue(new ApiError(422, "integration_test_failed", "Retired endpoint (HTTP 410): this Wordfence Intelligence API version has been removed. This is not a key problem."));
  const changed = renderCard(connected);
  fireEvent.click(screen.getByRole("button", { name: "Retest connection" }));
  expect(await screen.findByText(/not a key problem/)).toBeTruthy();
  expect(changed).toHaveBeenCalled();
});

it("reports a failed sync and a rejected replacement key while keeping the key in use", () => {
  renderCard({
    ...connected,
    last_rejected: { at: "2026-11-29T11:00:00+00:00", ok: false, message: "Authentication failed (HTTP 401): the API key is missing or invalid.", http_status: 401 },
    intel: { ...connected.intel, last_failure_at: "2026-11-29T12:00:00+00:00", last_error: "Rate limit exceeded (HTTP 429).", next_retry_at: "2026-11-29T12:10:00+00:00", next_request_allowed_at: "2026-11-29T13:00:00+00:00" },
  });
  expect(screen.getByText("A new value was rejected")).toBeTruthy();
  expect(screen.getByText(/The configuration in use was kept/)).toBeTruthy();
  expect(screen.getByText("The last synchronisation failed")).toBeTruthy();
  expect(screen.getByText(/last successful sync is still used/)).toBeTruthy();
  expect(screen.getByText(/Next automatic sync attempt/)).toBeTruthy();
  expect(screen.getByText(/To protect the key from suspension/)).toBeTruthy();
});
