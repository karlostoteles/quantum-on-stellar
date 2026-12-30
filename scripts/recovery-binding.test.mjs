// The binding of a one-step recovery as a wallet computes it, against the proofs the contract's
// tests accept (proofs/seed, made by scripts/recovery-proof-proofs.sh): offline.
// node --test scripts/recovery-binding.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Networks, StrKey } from "@stellar/stellar-sdk";
import { bindingFor, TAG } from "./recovery-binding.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const proven = (name) => JSON.parse(readFileSync(join(ROOT, "proofs/seed", `${name}.json`), "utf8")).statement.binding;
// What contracts/recovery-proof/tests/onchain.rs sets up: testnet's id, a contract at 32 bytes
// 0x5e, account 0 of SEP-0005's test 1 (a published test vector), and keys of 1,312 equal bytes.
const meant = {
  passphrase: Networks.TESTNET,
  contract: StrKey.encodeContract(Buffer.alloc(32, 0x5e)),
  account: Buffer.from("e3726830a0b60cb5f52c844cffcd4eed65eba5c155e89b26411562724e71e544", "hex"),
  newKey: Buffer.alloc(1312, 0xa5),
};
const hex = (b) => Buffer.from(b).toString("hex");

test("the binding is the one the committed proofs carry and the contract accepts", () => {
  assert.equal(hex(bindingFor(meant)), proven("recovery-owner"));
  assert.equal(hex(bindingFor({ ...meant, newKey: Buffer.alloc(1312, 0x5a) })), proven("recovery-other-seed"));
  assert.equal(TAG.toString(), "stellar-seed-recovery-proof-v0");
});

test("another network, contract, account or new key is another binding", () => {
  const base = hex(bindingFor(meant));
  const others = [
    { ...meant, passphrase: Networks.PUBLIC },
    { ...meant, contract: StrKey.encodeContract(Buffer.alloc(32, 0x5f)) },
    { ...meant, account: Buffer.from(meant.account).fill(0, 31) },
    { ...meant, newKey: Buffer.alloc(1311, 0xa5) },
  ].map((m) => hex(bindingFor(m)));
  assert.equal(new Set([base, ...others]).size, 5);
});

test("only a contract address and a 32-byte account are taken", () => {
  assert.throws(() => bindingFor({ ...meant, contract: StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 1)) }));
  assert.throws(() => bindingFor({ ...meant, account: Buffer.alloc(31) }));
});
