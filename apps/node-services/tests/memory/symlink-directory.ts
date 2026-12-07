import fs from "node:fs/promises";

export async function symlinkDirectory(
  target: string,
  link: string,
  ctx: { skip: () => void },
) {
  try {
    await fs.symlink(
      target,
      link,
      process.platform === "win32" ? "junction" : "dir",
    );
  } catch (error) {
    if (
      process.platform === "win32" &&
      (error as NodeJS.ErrnoException).code === "EPERM"
    ) {
      ctx.skip();
      return false;
    }
    throw error;
  }
  return true;
}
