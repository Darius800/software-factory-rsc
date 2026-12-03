const { normalize } = require("../src/textnorm.js");

describe("normalize", () => {
  test("trims and lowers", () => {
    expect(normalize("  HeLLo ")).toBe("hello");
  });
  test("rejects non string", () => {
    expect(() => normalize(5)).toThrow(TypeError);
  });
});
