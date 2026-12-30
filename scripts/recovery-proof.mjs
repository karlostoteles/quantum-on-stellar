// The one-step seed recovery on testnet (contracts/seed and contracts/recovery-proof). TEST SEEDS
// ONLY: the account is m/44'/148'/0' of SEP-0005's test 1, a published test vector, and its seed is
// only ever given to the prover.
//
//   node scripts/recovery-proof.mjs testnet plan              reads the network and prints what `deploy` would
//                                                             send; sends nothing and needs no key
//   node scripts/recovery-proof.mjs testnet deploy [queries]  uploads and creates both contracts; the cutoff is
//                                                             the current ledger, `queries` the least number of
//                                                             queries a proof must have (default 16, which is
//                                                             the verifier's own floor)
//   node scripts/recovery-proof.mjs testnet binding           what the proof has to be bound to, for the prover
//   node scripts/recovery-proof.mjs testnet recover <proof>   the recovery, with the calls that must be refused
//                                                             simulated before and after it
//   node scripts/recovery-proof.mjs testnet keep <days>       keeps the recovery's record live as long
//
// Between `binding` and `recover`, the proof (the seed of that account is in
// scripts/recovery-proof-proofs.sh):
//   cargo run --release -p stwo-soroban-prover --features seed -- seed-prove --seed <64 hex> \
//     --binding <64 hex> --out proof.bin
// The contracts themselves are kept live with scripts/extend-ttl.mjs.
//
// Build first: SEED=1 FAST=1 SHAKE=1 ./scripts/build-contract.sh and
// RECOVERY_PROOF=1 SHAKE=1 ./scripts/build-contract.sh. Fees are paid by the key in
// .keys/<network>.json. Logs to deployments/<network>-recovery-proof.json: contracts, transactions
// and results, no account address and no seed.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Address, Contract, Keypair, Networks, Operation, SorobanDataBuilder, TransactionBuilder, nativeToScVal, scValToNative, rpc, xdr,
} from "@stellar/stellar-sdk";
import { bindingFor } from "./recovery-binding.mjs";
import { verifierToReuse } from "./deployments.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WASM = {
  verifier: join(ROOT, "target/wasm32v1-none/contract-fast/stwo_soroban_seed.shaken.wasm"),
  recovery: join(ROOT, "target/wasm32v1-none/contract/stwo_soroban_recovery_proof.shaken.wasm"),
};
const NETS = {
  testnet: { rpc: "https://soroban-testnet.stellar.org", passphrase: Networks.TESTNET, explorer: "https://stellar.expert/explorer/testnet" },
};
// Account 0 of SEP-0005's test 1 and the one after it: public keys of published test vectors.
const ACCOUNT = Buffer.from("e3726830a0b60cb5f52c844cffcd4eed65eba5c155e89b26411562724e71e544", "hex");
const OTHER_ACCOUNT = Buffer.from("416edcd6746d5293579a7039ac67bcf1a8698efecf81183bbb0ac877da86ada3", "hex");
const ACCOUNT_LABEL = "SEP-0005 test 1, m/44'/148'/0'";
// The owner's new key and a thief's: filler the size of an ML-DSA-44 public key.
const ML_DSA_44_PUBLIC_KEY_BYTES = 1312;
const OWNER_KEY = Buffer.alloc(ML_DSA_44_PUBLIC_KEY_BYTES, 0xa5);
const THIEF_KEY = Buffer.alloc(ML_DSA_44_PUBLIC_KEY_BYTES, 0x5a);

const [netName, cmd, ...args] = process.argv.slice(2);
const net = NETS[netName];
if (!net || !["plan", "deploy", "binding", "recover", "keep"].includes(cmd)) {
  console.error("usage: node scripts/recovery-proof.mjs testnet <plan|deploy [queries]|binding|recover <proof.bin>|keep <days>>");
  process.exit(1);
}
const server = new rpc.Server(net.rpc);
const logPath = join(ROOT, "deployments", `${netName}-recovery-proof.json`);
const log = existsSync(logPath) ? JSON.parse(readFileSync(logPath, "utf8")) : { network: netName, events: [] };
const save = () => writeFileSync(logPath, JSON.stringify(log, null, 2) + "\n");
const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();
const hex = (b) => Buffer.from(b).toString("hex");
const bytes = (b) => nativeToScVal(b, { type: "bytes" });
const plain = (v) => JSON.parse(JSON.stringify(v, function (key, x) {
  const raw = this[key]; // before toJSON, so Buffers and Uint8Arrays are still bytes
  return typeof raw === "bigint" ? Number(raw) : ArrayBuffer.isView(raw) ? hex(raw) : x;
}));
// The SDK's ledger entries serialize to JSON with snake_case fields.
const json = (v) => JSON.parse(JSON.stringify(v, (k, x) => (typeof x === "bigint" ? x.toString() : x)));
const wasmOf = (name) => {
  const wasm = readFileSync(WASM[name]);
  return { wasm, hash: createHash("sha256").update(wasm).digest() };
};
const setting = async (name) => {
  const key = xdr.LedgerKey.configSetting(new xdr.LedgerKeyConfigSetting({ configSettingId: xdr.ConfigSettingId.fromName(name) }));
  return json((await server.getLedgerEntries(key)).entries[0].val).config_setting;
};

if (cmd === "plan") {
  const [network, health, archival] = [await server.getNetwork(), await server.getHealth(), await setting("configSettingStateArchival")];
  console.log(`network: ${network.passphrase}, protocol ${network.protocolVersion}, latest ledger ${health.latestLedger}`);
  console.log(`state archival: ${JSON.stringify(archival.state_archival)}`);
  for (const name of ["verifier", "recovery"]) {
    const { wasm, hash } = wasmOf(name);
    console.log(`${name}: ${wasm.length} bytes, sha256 ${hex(hash)} (${WASM[name].slice(ROOT.length + 1)})`);
  }
  console.log("deploy would send four transactions: upload and create the verifier, upload and create the recovery");
  console.log(`  (cutoff ledger ${health.latestLedger}, at least 16 queries); recover sends one; keeping them live, three more.`);
  process.exit(0);
}

const kp = Keypair.fromSecret(JSON.parse(readFileSync(join(ROOT, ".keys", `${netName}.json`), "utf8")).secret);

async function build(op, data) {
  const account = await server.getAccount(kp.publicKey());
  const tx = new TransactionBuilder(account, { fee: "1000000", networkPassphrase: net.passphrase }).addOperation(op);
  if (data) tx.setSorobanData(data);
  return tx.setTimeout(120).build();
}

/// Simulates, signs and sends one operation, and waits for it. What it cost is what the
/// simulation declared. `inspect` sees what the simulation declared before anything is signed,
/// and stops the send by throwing.
async function send(op, label, data, inspect) {
  const tx = await build(op, data);
  const sim = await server.simulateTransaction(tx);
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(`${label}: simulation failed: ${sim.error}`);
  const declared = sim.transactionData.build();
  inspect?.(declared);
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`${label}: send failed: ${JSON.stringify(sent.errorResult)}`);
  for (let i = 0; i < 60; i++) {
    const r = await server.getTransaction(sent.hash);
    if (r.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      const step = {
        step: label, tx: sent.hash, ledger: r.ledger,
        instructions: Number(declared.resources.instructions), resource_fee_stroops: Number(declared.resourceFee),
        envelope_bytes: prepared.toEnvelope().toXDR().length,
        result: r.returnValue ? plain(scValToNative(r.returnValue)) : null,
      };
      console.log(`${label}: ledger ${step.ledger}, ${step.instructions} instructions, ${step.envelope_bytes} B, fee ${step.resource_fee_stroops} stroops, ${net.explorer}/tx/${step.tx}`);
      return { step };
    }
    if (r.status === rpc.Api.GetTransactionStatus.FAILED) throw new Error(`${label}: failed ${sent.hash}`);
    await new Promise((s) => setTimeout(s, 2000));
  }
  throw new Error(`${label}: ${sent.hash} not found after 120 s`);
}

/// Simulates a call that must fail and returns how: the contract's error, or the start of the
/// host's (a trap).
async function refused(op) {
  const sim = await server.simulateTransaction(await build(op));
  if (rpc.Api.isSimulationSuccess(sim)) throw new Error("a call that must be refused went through in simulation");
  return sim.error.match(/Error\(Contract, #\d+\)/)?.[0] ?? sim.error.match(/Error\([A-Za-z]+, [A-Za-z]+\)/)?.[0] ?? sim.error.slice(0, 120);
}

async function read(contract, fn, ...a) {
  const sim = await server.simulateTransaction(await build(new Contract(contract).call(fn, ...a)));
  if (!rpc.Api.isSimulationSuccess(sim)) throw new Error(`${fn}: ${sim.error}`);
  return plain(scValToNative(sim.result.retval));
}

const deployed = () => {
  if (!log.recovery?.id) throw new Error(`no contracts in ${logPath}; run deploy first`);
  return new Contract(log.recovery.id);
};
const meant = (newKey = OWNER_KEY, account = ACCOUNT) => ({ passphrase: net.passphrase, contract: log.recovery.id, account, newKey });
/// The one ledger entry a recovery leaves: the contract's persistent `Recovered(account)`.
const recordKey = (account = ACCOUNT) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
  contract: Address.fromString(log.recovery.id).toScAddress(),
  key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Recovered"), bytes(account)]),
  durability: xdr.ContractDataDurability.fromName("persistent"),
}));

if (cmd === "deploy") {
  if (log.recovery?.id) throw new Error(`already deployed: ${logPath} has the recovery contract ${log.recovery.id}`);
  // The least number of queries the recovery asks of a proof. Until 25 December 2026 the
  // contract took a number by Stwo's formula here (152), and the record of the deployment of
  // 9 December keeps it under `min_security_bits`.
  const minQueries = Number(args[0] ?? 16);
  // The record is written after every transaction, so that a run that stops half way can be read
  // and taken up again: a verifier already in the record is not created twice. It is taken up
  // only if it is the code this tree builds (`verifierToReuse`): the recovery contract sees
  // nothing of a proof's setting but its verifier's answer, and a verifier of before takes
  // settings this tree's refuses.
  const event = { at: new Date().toISOString(), kind: "deploy", steps: [] };
  log.events.push(event);
  const sent = async (op, label) => {
    const { step } = await send(op, label);
    event.steps.push(step);
    save();
    return step;
  };
  const create = async (name, constructorArgs) => {
    const { wasm, hash } = wasmOf(name);
    await sent(Operation.uploadContractWasm({ wasm }), `upload the ${name}`);
    const made = await sent(Operation.createCustomContract({
      address: Address.fromString(kp.publicKey()), wasmHash: hash,
      salt: createHash("sha256").update(`seed-recovery-proof-${name}-${Date.now()}`).digest(), constructorArgs,
    }), `create the ${name}`);
    return { id: made.result, wasm_bytes: wasm.length, wasm_sha256: hex(hash) };
  };
  if (!verifierToReuse(log, hex(wasmOf("verifier").hash))) {
    log.verifier = await create("verifier", []);
    save();
  }
  // getHealth gives the latest ledger as a number (getLatestLedger also decodes the header).
  const cutoff = (await server.getHealth()).latestLedger;
  log.recovery = {
    ...(await create("recovery", [
      nativeToScVal(Address.fromString(log.verifier.id)), nativeToScVal(cutoff, { type: "u32" }), nativeToScVal(minQueries, { type: "u32" }),
    ])),
    cutoff_ledger: cutoff, min_queries: minQueries,
  };
  save();
  console.log(`verifier: ${log.verifier.id}\nrecovery: ${log.recovery.id} ${net.explorer}/contract/${log.recovery.id}`);
} else if (cmd === "binding") {
  deployed();
  const wallet = hex(bindingFor(meant()));
  // The contract's own answer must be the wallet's.
  const asked = await read(log.recovery.id, "binding", bytes(ACCOUNT), bytes(sha256(OWNER_KEY)));
  if (asked !== wallet) throw new Error(`the contract binds to ${asked}, this script to ${wallet}`);
  console.log(wallet);
} else if (cmd === "recover") {
  const c = deployed();
  const proof = readFileSync(args[0]);
  const call = (raw, account, key) => c.call("recover", bytes(raw), bytes(account), bytes(key));
  // Before: the proof with a thief's key, for another account, and with one bit changed.
  const altered = Buffer.from(proof);
  altered[Math.floor(altered.length / 2)] ^= 1;
  const before = {
    copied_with_another_key: await refused(call(proof, ACCOUNT, THIEF_KEY)),
    claimed_for_another_account: await refused(call(proof, OTHER_ACCOUNT, OWNER_KEY)),
    one_bit_changed: await refused(call(altered, ACCOUNT, OWNER_KEY)),
  };
  console.log(`refused before: ${JSON.stringify(before)} (WrongBinding is #2, ProofRejected #1)`);
  // Nothing is sent unless the recovery writes its record and nothing else.
  const record = recordKey().toXDR("base64");
  const { step } = await send(call(proof, ACCOUNT, OWNER_KEY), "recover", undefined, (declared) => {
    const written = declared.resources.footprint.readWrite.map((k) => k.toXDR("base64"));
    if (written.length !== 1 || written[0] !== record) throw new Error(`the recovery would write ${written.length} entries, and its record is not the only one`);
  });
  // The record of the run is written as soon as the transaction is in; the checks come after.
  const keyHash = hex(sha256(OWNER_KEY));
  const event = {
    at: new Date().toISOString(), kind: "recover", account: ACCOUNT_LABEL, owner_key_sha256: keyHash,
    proof_bytes: proof.length, proof_sha256: hex(sha256(proof)), binding: hex(bindingFor(meant())),
    refused_before: before, step,
  };
  log.record_key = record;
  log.events.push(event);
  save();
  event.the_same_again = await refused(call(proof, ACCOUNT, OWNER_KEY));
  console.log(`the same recovery again: refused with ${event.the_same_again} (AlreadyRecovered is #3)`);
  event.recovered = await read(log.recovery.id, "recovered", bytes(ACCOUNT));
  event.record_live_until_ledger = (await server.getLedgerEntries(recordKey())).entries[0]?.liveUntilLedgerSeq ?? null;
  save();
  console.log(`recovered: ${JSON.stringify(event.recovered)}; the owner's key hash ${keyHash}; the record lives until ledger ${event.record_live_until_ledger}`);
  if (event.recovered?.new_key_sha256 !== keyHash) throw new Error("the owner's key was not recorded");
  if (!event.record_live_until_ledger) throw new Error("the record is not on the ledger where this script looks for it");
} else {
  // keep: the record of the recovery is a ledger entry of its own, with its own life.
  deployed();
  if (!log.record_key) throw new Error("no recovery recorded yet; run recover first");
  const days = Number(args[0]);
  if (!(days > 0)) throw new Error("keep <days>");
  const key = xdr.LedgerKey.fromXDR(log.record_key, "base64");
  const data = new SorobanDataBuilder().setReadOnly([key]).build();
  const { step } = await send(Operation.extendFootprintTtl({ extendTo: Math.round(days * 17_280) }), `keep the record for ${days} days`, data);
  const live = (await server.getLedgerEntries(key)).entries[0]?.liveUntilLedgerSeq;
  console.log(`the record lives until ledger ${live}`);
  log.events.push({ at: new Date().toISOString(), kind: "keep", days, step, record_live_until_ledger: live });
  save();
}
