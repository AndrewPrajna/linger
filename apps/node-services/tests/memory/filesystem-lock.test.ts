import { once } from "node:events";
import { execFile, spawn } from "node:child_process";
import type { Stats } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  canonicalRealDirectory,
  withDirectoryLock,
} from "../../src/memory/filesystem-lock.js";

import { symlinkDirectory } from "./symlink-directory.js";

const roots: string[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    roots
      .splice(0)
      .map((root) => fs.rm(root, { recursive: true, force: true })),
  );
});
async function fixture() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "wiki-process-lock-"));
  roots.push(root);
  return root;
}

describe("Wiki filesystem writer lock", () => {
  it("serializes local callers and releases the lock after failure", async () => {
    const root = await fixture();
    const order: number[] = [];
    const first = withDirectoryLock(root, async () => {
      order.push(1);
      await new Promise((resolve) => setTimeout(resolve, 30));
      order.push(2);
      throw new Error("failed writer");
    });
    const second = withDirectoryLock(root, async () => {
      order.push(3);
    });
    await expect(first).rejects.toThrow("failed writer");
    await second;
    expect(order).toEqual([1, 2, 3]);
    await expect(fs.stat(`${root}.lock`)).rejects.toMatchObject({
      code: "ENOENT",
    });
  });

  it("serializes independent CLI processes over the same directory", async () => {
    const root = await fixture();
    await fs.writeFile(path.join(root, "counter"), "0");
    const moduleUrl = new URL(
      "../../src/memory/filesystem-lock.ts",
      import.meta.url,
    ).href;
    const code = `import { withDirectoryLock } from ${JSON.stringify(moduleUrl)};
      import fs from 'node:fs/promises';
      await withDirectoryLock(${JSON.stringify(root)}, async () => {
        const file = ${JSON.stringify(path.join(root, "counter"))};
        const value = Number(await fs.readFile(file, 'utf8'));
        await new Promise(resolve => setTimeout(resolve, 200));
        await fs.writeFile(file, String(value + 1));
      });`;
    await Promise.all(
      [0, 1].map(() =>
        promisify(execFile)(process.execPath, [
          "--import",
          "tsx",
          "--input-type=module",
          "-e",
          code,
        ]),
      ),
    );
    expect(await fs.readFile(path.join(root, "counter"), "utf8")).toBe("2");
    await expect(fs.stat(`${root}.lock`)).rejects.toMatchObject({
      code: "ENOENT",
    });
  });

  it("recovers an expired lock left by a killed CLI process", async () => {
    const root = await fixture();
    const moduleUrl = new URL(
      "../../src/memory/filesystem-lock.ts",
      import.meta.url,
    ).href;
    const code = `import { withDirectoryLock } from ${JSON.stringify(moduleUrl)};
      await withDirectoryLock(${JSON.stringify(root)}, async () => {
        process.stdout.write('locked');
        await new Promise(() => setInterval(() => {}, 1000));
      });`;
    const child = spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "-e", code],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    try {
      await once(child.stdout, "data");
      const exited = once(child, "exit");
      child.kill("SIGKILL");
      await exited;
      const stale = new Date(Date.now() - 121_000);
      await fs.utimes(`${root}.lock`, stale, stale);
      await expect(
        withDirectoryLock(root, async () => "recovered"),
      ).resolves.toBe("recovered");
    } finally {
      if (child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
    }
  });

  it("allows a write root beneath a symlinked ancestor", async (ctx) => {
    const root = await fixture();
    const realParent = path.join(root, "real");
    const linkedParent = path.join(root, "linked");
    const target = path.join(linkedParent, "workspace");
    await fs.mkdir(realParent);
    if (!(await symlinkDirectory(realParent, linkedParent, ctx))) return;

    await expect(withDirectoryLock(target, async () => "locked")).resolves.toBe(
      "locked",
    );
  });

  it("allows a macOS /var path alias without treating it as a link", async () => {
    const root = await fixture();
    const aliasedParent = path.join(root, "var", "tmp");
    const canonicalParent = path.join(root, "private", "var", "tmp");
    const aliasedTarget = path.join(aliasedParent, "workspace");
    const canonicalTarget = path.join(canonicalParent, "workspace");
    await fs.mkdir(aliasedTarget, { recursive: true });
    await fs.mkdir(canonicalTarget, { recursive: true });
    const realpath = fs.realpath.bind(fs);
    vi.spyOn(fs, "realpath").mockImplementation(async (candidate) => {
      const resolved = path.resolve(String(candidate));
      if (resolved === aliasedParent) return canonicalParent;
      if (resolved === aliasedTarget) return canonicalTarget;
      return realpath(candidate);
    });

    await expect(
      withDirectoryLock(aliasedTarget, async () => "locked"),
    ).resolves.toBe("locked");
  });

  it("allows a Windows 8.3 alias for the target entry", async () => {
    const root = await fixture();
    const parent = path.join(root, "workspaces");
    const shortTarget = path.join(parent, "WORKSP~1");
    const longTarget = path.join(parent, "workspace");
    await fs.mkdir(shortTarget, { recursive: true });
    await fs.mkdir(longTarget, { recursive: true });
    const realpath = fs.realpath.bind(fs);
    vi.spyOn(fs, "realpath").mockImplementation(async (candidate) => {
      if (path.resolve(String(candidate)) === shortTarget)
        return realpath(longTarget);
      return realpath(candidate);
    });

    await expect(
      withDirectoryLock(shortTarget, async () => "locked"),
    ).resolves.toBe("locked");
  });

  it("rejects a reparse point that reports itself as a real directory", async () => {
    const root = await fixture();
    const target = path.join(root, "workspace");
    vi.spyOn(fs, "lstat").mockResolvedValue({
      isDirectory: () => true,
      isSymbolicLink: () => false,
    } as Stats);
    vi.spyOn(fs, "readlink").mockResolvedValue("reparse-target");
    await expect(
      canonicalRealDirectory(target, "Unsafe write directory"),
    ).rejects.toThrow("Unsafe write directory");
  });

  it("rejects a canonical target outside its canonical parent", async () => {
    const root = await fixture();
    const target = path.join(root, "workspace");
    const canonicalParent = path.join(root, "canonical-parent");
    const escapedTarget = path.join(root, "escaped", "workspace");
    vi.spyOn(fs, "lstat").mockResolvedValue({
      isDirectory: () => true,
      isSymbolicLink: () => false,
    } as Stats);
    vi.spyOn(fs, "readlink").mockRejectedValue(
      Object.assign(new Error("not a link"), { code: "EINVAL" }),
    );
    vi.spyOn(fs, "realpath").mockImplementation(async (candidate) => {
      const resolved = path.resolve(String(candidate));
      if (resolved === path.dirname(target)) return canonicalParent;
      if (resolved === target) return escapedTarget;
      throw new Error(`unexpected realpath: ${resolved}`);
    });
    await expect(
      canonicalRealDirectory(target, "Unsafe write directory"),
    ).rejects.toThrow("Unsafe write directory");
  });

  it("rejects a symlink write root", async (ctx) => {
    const root = await fixture();
    const linked = path.join(root, "link");
    if (!(await symlinkDirectory(root, linked, ctx))) return;
    await expect(
      withDirectoryLock(linked, async () => undefined),
    ).rejects.toThrow("symbolic link");
  });
});
