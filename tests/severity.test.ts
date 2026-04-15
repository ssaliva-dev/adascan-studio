import { describe, expect, it } from "vitest";

import { highestSeverity, normalizeSeverity } from "../src/severity";

describe("severity helpers", () => {
  it("normalizes mixed-case severities", () => {
    expect(normalizeSeverity("Moderate")).toBe("moderate");
    expect(normalizeSeverity("MINOR")).toBe("minor");
    expect(normalizeSeverity(" serious ")).toBe("serious");
  });

  it("returns null for unknown values", () => {
    expect(normalizeSeverity("info")).toBeNull();
    expect(normalizeSeverity(undefined)).toBeNull();
  });

  it("chooses highest severity from candidates", () => {
    expect(highestSeverity(["minor", "moderate", "serious"])).toBe("serious");
    expect(highestSeverity(["unknown", "minor"])).toBe("minor");
    expect(highestSeverity(["foo", null, undefined])).toBeNull();
  });
});
