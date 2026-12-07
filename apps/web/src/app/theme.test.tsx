// @vitest-environment jsdom
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { runInNewContext } from "node:vm";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  getTheme,
  resetThemeForTest,
  restoreTheme,
  setTheme,
  THEME_STORAGE_KEY,
} from "./theme";

beforeEach(() => {
  localStorage.clear();
  resetThemeForTest();
});

afterEach(() => {
  vi.restoreAllMocks();
  resetThemeForTest();
});

describe("theme", () => {
  it("defaults to light and applies it to the document root", () => {
    expect(getTheme()).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("switches and persists the selected theme", () => {
    setTheme("dark");
    expect(getTheme()).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("dark");
  });

  it("applies the saved theme before the module entry loads", async () => {
    const html = await readFile(resolve(process.cwd(), "index.html"), "utf8");
    const bootstrap = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
    expect(bootstrap).toBeDefined();
    expect(html.indexOf("<script>")).toBeLessThan(
      html.indexOf('type="module"'),
    );
    localStorage.setItem(THEME_STORAGE_KEY, "dark");
    delete document.documentElement.dataset.theme;
    runInNewContext(bootstrap!, { document, localStorage });
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("restores a valid saved theme and ignores an invalid value", () => {
    localStorage.setItem(THEME_STORAGE_KEY, "dark");
    restoreTheme();
    expect(getTheme()).toBe("dark");
    localStorage.setItem(THEME_STORAGE_KEY, "sepia");
    restoreTheme();
    expect(getTheme()).toBe("light");
  });

  it("still switches when storage is unavailable", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage blocked");
    });
    expect(() => setTheme("dark")).not.toThrow();
    expect(getTheme()).toBe("dark");
  });
});
