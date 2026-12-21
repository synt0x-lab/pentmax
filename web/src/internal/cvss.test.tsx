import { describe, expect, it } from "vitest";
import { baseComplete, buildVector, cvssMetrics, parseVector, vectorVersion } from "./cvss";

describe("CVSS vectors in the calculator", () => {
  it("recognizes the supported versions only", () => {
    expect(vectorVersion(" CVSS:3.1/AV:N")).toBe("3.1");
    expect(vectorVersion("CVSS:4.0/AV:N")).toBe("4.0");
    expect(vectorVersion("CVSS:3.0/AV:N")).toBeUndefined();
    expect(vectorVersion("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBeUndefined();
  });

  it("parses metrics, keeping the first of a duplicate", () => {
    const m = parseVector("CVSS:3.1/AV:N/AV:L/AC:L/bogus/E:X");
    expect([...m.entries()]).toEqual([
      ["AV", "N"],
      ["AC", "L"],
      ["E", "X"],
    ]);
    expect(parseVector("garbage").size).toBe(0);
  });

  it("builds vectors in specification order without X and unknown values", () => {
    const m = new Map([
      ["A", "H"],
      ["AV", "N"],
      ["E", "X"],
      ["RL", "O"],
      ["C", "Q"],
      ["ZZ", "1"],
    ]);
    expect(buildVector("3.1", m)).toBe("CVSS:3.1/AV:N/A:H/RL:O");
    expect(buildVector("4.0", new Map([["U", "Red"], ["AV", "P"]]))).toBe("CVSS:4.0/AV:P/U:Red");
  });

  it("knows when the base metrics are complete", () => {
    const full = parseVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
    expect(baseComplete("4.0", full)).toBe(true);
    expect(baseComplete("4.0", parseVector("CVSS:4.0/AV:N/AC:L"))).toBe(false);
    expect(cvssMetrics["3.1"][0]?.metrics).toHaveLength(8);
    expect(cvssMetrics["4.0"][0]?.metrics).toHaveLength(11);
  });
});
