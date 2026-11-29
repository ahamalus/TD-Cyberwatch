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

function renderCard(item = wordfence) {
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
  const input = screen.getByLabelText(/API key/) as HTMLInputElement;
  expect(input.value).toBe("");
  expect(input.placeholder).toContain("…abcd");
  expect(input.placeholder).toContain("leave empty to keep");
  expect(screen.getByRole("button", { name: "Remove (use .env)" })).toBeTruthy();
});

it("saves and tests a new key, then clears the field", async () => {
  const put = vi.spyOn(api, "put").mockResolvedValue({ confirmed: "Key accepted by Wordfence" } as never);
  const changed = renderCard();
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
  expect(screen.getByText("Not set")).toBeTruthy();
  fireEvent.change(screen.getByLabelText(/API key/), { target: { value: "bad" } });
  fireEvent.click(screen.getByRole("button", { name: "Save and test" }));
  expect(await screen.findByText(/rejected the key/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Remove (use .env)" })).toBeNull();
});
