import { describe, expect, it } from "vitest";
import { normalize } from "../src/textnorm.js";

describe("normalize", () => {
  it("trims and lowers", () => {
    expect(normalize("  HeLLo ")).toBe("hello");
  });
  it("rejects non string", () => {
    expect(() => normalize(5)).toThrow(TypeError);
  });
});
