import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import * as auth from "../api/auth";
import { api } from "../api/client";
import { theme } from "../design/theme";
import { TelegramConnect } from "../pages/app/Settings";

afterEach(() => vi.restoreAllMocks());

function renderWith(preferences: Record<string, unknown>) {
  vi.spyOn(auth, "useMe").mockReturnValue({ data: { preferences } } as never);
  vi.spyOn(auth, "useRefreshMe").mockReturnValue(() => undefined as never);
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter><TelegramConnect /></MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

it("creates a one-time link to the bot", async () => {
  const post = vi.spyOn(api, "post").mockResolvedValue({ url: "https://t.me/CyberWatchAlertsBot?start=abc", bot: "@CyberWatchAlertsBot", expires_in_minutes: 15 } as never);
  renderWith({ telegram_connected: false });
  fireEvent.click(screen.getByRole("button", { name: "Connect Telegram" }));
  const open = await screen.findByRole("link", { name: "Open Telegram" });
  expect(open.getAttribute("href")).toBe("https://t.me/CyberWatchAlertsBot?start=abc");
  expect(screen.getByText(/works once, for 15 minutes/)).toBeTruthy();
  expect(post).toHaveBeenCalledWith("/auth/me/telegram");
});

it("shows a connected chat with a way to disconnect", () => {
  renderWith({ telegram_connected: true, telegram_linked_at: "2026-11-30T10:00:00+00:00" });
  expect(screen.getByText(/Connected since/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Disconnect" })).toBeTruthy();
});
