import assert from "node:assert/strict";

/** The value, or a failed test when there is none. */
export function must<T>(value: T | null | undefined): T {
  assert.ok(value !== null && value !== undefined, "expected a value");
  return value;
}
