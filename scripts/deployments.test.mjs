// What the deployment records name and how long it has left, offline:
// node --test scripts/deployments.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { contractsOf, lifeOf, verdictOf, verifierToReuse } from "./deployments.mjs";

const plain = { network: "testnet", contract: "CAAA", wasm_sha256: "aa", events: [] };
const pool = {
  network: "testnet", events: [], token: "CTOKEN",
  verifier: { id: "CVER", wasm_sha256: "11", wasm_bytes: 114416 },
  association: { id: "CASSOC", wasm_sha256: "22" },
  pool: { id: "CPOOL", wasm_sha256: "33" },
  wallet: { wasm_sha256: "44", wasm_bytes: 4071 },
  wallet_factory: { id: "CFACT", wasm_sha256: "55" },
};

test("a plain record names one contract; the savings pool's, every one it keeps alive", () => {
  assert.deepEqual(contractsOf(plain), [{ name: "contract", id: "CAAA" }]);
  // The withdrawal verifier was born with seven days and nothing listed it (23 November).
  assert.deepEqual(contractsOf(pool), [
    { name: "verifier", id: "CVER" }, { name: "association", id: "CASSOC" }, { name: "pool", id: "CPOOL" },
    { name: "wallet_factory", id: "CFACT" }, { name: "wallet", code: "44" },
  ]);
  // Before the factory: no wallet yet. The token is not ours to keep alive.
  const { wallet, wallet_factory, ...early } = pool;
  assert.deepEqual(contractsOf(early).map((c) => c.name), ["verifier", "association", "pool"]);
  assert.deepEqual(contractsOf({ network: "testnet", events: [] }), []);
  assert.deepEqual(contractsOf(null), []);
  // The one-step recovery: the seed-proof verifier and the contract that asks it.
  const recovery = { network: "testnet", events: [], verifier: { id: "CSEED", wasm_sha256: "66" }, recovery: { id: "CREC", wasm_sha256: "77" } };
  assert.deepEqual(contractsOf(recovery), [{ name: "verifier", id: "CSEED" }, { name: "recovery", id: "CREC" }]);
});

// A network at ledger 1000: what each read answers.
const network = (instances, codes) => ({
  instance: async (id) => instances[id] ?? null,
  code: async (hex) => codes[hex] ?? null,
});

test("a contract is live while both its instance and its code are", async () => {
  const read = network(
    { CVER: { liveUntil: 5000, wasmHex: "11" }, COLD: { liveUntil: 5000, wasmHex: "66" }, CLATE: { liveUntil: 900, wasmHex: "11" } },
    { 11: 4000, 66: 999, 44: 3000 },
  );
  assert.deepEqual(await lifeOf({ name: "verifier", id: "CVER" }, read, 1000),
    { name: "verifier", contract: "CVER", instance_live_until: 5000, code_live_until: 4000, state: "live" });
  assert.equal((await lifeOf({ name: "contract", id: "COLD" }, read, 1000)).state, "archived", "its code ran out");
  assert.equal((await lifeOf({ name: "contract", id: "CLATE" }, read, 1000)).state, "archived", "its instance ran out");
  assert.equal((await lifeOf({ name: "contract", id: "CNONE" }, read, 1000)).state, "gone");
  // Code with no instance of its own (the wallet's, before any wallet is deployed).
  assert.deepEqual(await lifeOf({ name: "wallet", code: "44" }, read, 1000),
    { name: "wallet", contract: null, code_live_until: 3000, state: "live" });
  assert.equal((await lifeOf({ name: "wallet", code: "77" }, read, 1000)).state, "gone");
  // The ledger an entry lives until is still a live one.
  assert.equal((await lifeOf({ name: "wallet", code: "44" }, read, 3000)).state, "live");
  assert.equal((await lifeOf({ name: "wallet", code: "44" }, read, 3001)).state, "archived");
});

test("a network that cannot be read is not one that was reset", async () => {
  // The redeployment script goes ahead on "every contract is gone". A server that is down, or that
  // limits the calls, must stop the reading; it used to count as gone.
  const down = { instance: async () => { throw new Error("429 Too Many Requests"); }, code: async () => { throw new Error("timeout"); } };
  await assert.rejects(lifeOf({ name: "contract", id: "CAAA" }, down, 1000), /429/);
  await assert.rejects(lifeOf({ name: "wallet", code: "44" }, down, 1000), /timeout/);
});

test("the verdict is what the redeployment script reads", () => {
  const rows = (...states) => states.map((state) => ({ state }));
  assert.match(verdictOf(rows("gone", "gone")), /^every contract is gone: testnet was reset/);
  assert.match(verdictOf(rows("live", "archived")), /^every contract is still on testnet/);
  assert.match(verdictOf(rows("live", "gone", "gone")), /^2 of 3 contracts are gone/);
});

// Second reading, 24 December 2026: `recovery-proof.mjs deploy` took up a verifier already in the
// record whatever its code. The recovery contract sees nothing of a proof's setting but its
// verifier's answer, so a record left with the verifier of before (which takes settings this
// tree's refuses) put that verifier behind a new recovery contract, unnoticed.
test("a verifier already in the record stands behind a new contract only if it is the code this tree builds", () => {
  const record = { network: "testnet", events: [], verifier: { id: "CSEED", wasm_sha256: "66", wasm_bytes: 121284 } };
  // The same code: it is taken up, and not created twice.
  assert.deepEqual(verifierToReuse(record, "66"), record.verifier);
  // No verifier yet: one is to be created.
  assert.equal(verifierToReuse({ network: "testnet", events: [] }, "66"), null);
  assert.equal(verifierToReuse(null, "66"), null);
  // Another code, or none recorded: refused, naming both.
  assert.throws(() => verifierToReuse(record, "67"), /CSEED.*66.*67/s);
  assert.throws(() => verifierToReuse({ verifier: { id: "CSEED" } }, "66"), /CSEED/);
});
