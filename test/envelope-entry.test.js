// The sealing entry point on its own: what a host that only seals and opens envelopes imports.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as envelope from "@fascia/passport-core/envelope";
import * as core from "@fascia/passport-core";

test("the envelope entry point exports sealing and nothing else", () => {
  assert.deepEqual(Object.keys(envelope).sort(), ["MAX_ENVELOPE_LIFE", "makeBoxKey", "open", "seal"]);
  for (const name of Object.keys(envelope)) assert.equal(envelope[name], core[name]);
});
