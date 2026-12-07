import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

const schema = JSON.parse(
  await readFile(
    resolve(import.meta.dirname, "../runner-gateway/envelope.schema.json"),
    "utf8",
  ),
) as {
  $defs: {
    LocalTtsVoice: { properties: Record<string, unknown> };
  };
};

describe("Runner Gateway LocalTtsVoice contract", () => {
  it("keeps RunnerHello fields out of LocalTtsVoice", () => {
    expect(Object.keys(schema.$defs.LocalTtsVoice.properties).sort()).toEqual([
      "gender",
      "id",
      "is_clone",
      "language",
      "name",
    ]);
  });
});
