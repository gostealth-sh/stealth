import { describe, expect, it } from "vitest";
import { InsufficientFunds } from "../src/fees.js";
import { ProvenanceError } from "../src/provenance.js";

// An error's name is what survives a worker or a realm (structured clone keeps name and message, not the class), and
// what an app and a log show: each SDK error class sets its own.

describe("the SDK's error classes", () => {
  it("carry their own name", () => {
    expect(new InsufficientFunds("Not enough.").name).toBe("InsufficientFunds");
    const p = new ProvenanceError("blocked", "An origin is in the list.");
    expect(p.name).toBe("ProvenanceError");
    expect(p.reason).toBe("blocked");
    expect(String(p)).toBe("ProvenanceError: An origin is in the list.");
  });
});
