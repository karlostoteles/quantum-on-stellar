// What the records of deployments/ name on the network, and how long each has left. Kept apart from
// testnet-status.mjs, which asks the network, so that this part runs offline (deployments.test.mjs).

/// The contracts a record names, as [{ name, id }], and code with no instance of its own, as
/// [{ name, code }] (its hash in hex). A plain record names one contract ("contract"). The savings
/// pool's record keeps several, each under its name: the withdrawal verifier, the association set,
/// the pool, the wallet factory, and the wallet's code, which the factory deploys from. The
/// one-step recovery's keeps two: its verifier and the recovery. Each is archived on its own when
/// its life runs out.
export function contractsOf(log) {
  const out = [];
  if (typeof log?.contract === "string") out.push({ name: "contract", id: log.contract });
  for (const name of ["verifier", "association", "pool", "wallet_factory", "recovery"]) {
    if (typeof log?.[name]?.id === "string") out.push({ name, id: log[name].id });
  }
  if (typeof log?.wallet?.wasm_sha256 === "string") out.push({ name: "wallet", code: log.wallet.wasm_sha256 });
  return out;
}

/// One contract's (or one code entry's) state at ledger `latest`. `read.instance(id)` answers
/// { liveUntil, wasmHex }, or null if the instance is not on the network; `read.code(hex)` answers
/// the ledger the code lives until, or null if it is not there. "live": every entry is;
/// "archived": one ran out and has to be restored; "gone": never deployed, or wiped by a reset.
/// A read that fails (the server is down, or limits the calls) is not an answer: it throws, so
/// that a network that cannot be read is never taken for one that was reset.
export async function lifeOf(c, read, latest) {
  const row = { name: c.name, contract: c.id ?? null };
  let wasmHex = c.code;
  if (c.id) {
    const instance = await read.instance(c.id);
    if (instance === null) return { ...row, state: "gone" };
    row.instance_live_until = instance.liveUntil;
    wasmHex = instance.wasmHex;
  }
  row.code_live_until = await read.code(wasmHex);
  if (!c.id && row.code_live_until === null) return { ...row, state: "gone" };
  const alive = (until) => (until ?? 0) >= latest;
  row.state = (!c.id || alive(row.instance_live_until)) && alive(row.code_live_until) ? "live" : "archived";
  return row;
}

/// The verifier a record already names, if it can stand behind a contract deployed now: only when
/// it is, byte for byte, the code this tree builds (`builtSha256Hex`). A contract that asks a
/// verifier sees nothing of a proof's setting but the verifier's answer, so an older verifier,
/// which takes settings this tree's refuses, would stand behind the new contract unnoticed
/// (second reading, 24 December 2026). Null when the record names no verifier: one is to be
/// created. Throws when it names another code, or records no hash for it.
export function verifierToReuse(log, builtSha256Hex) {
  const verifier = log?.verifier;
  if (typeof verifier?.id !== "string") return null;
  if (verifier.wasm_sha256 !== builtSha256Hex) {
    throw new Error(
      `the record's verifier ${verifier.id} is the code ${verifier.wasm_sha256 ?? "(no hash recorded)"}, not the one this tree ` +
      `builds (${builtSha256Hex}): it may take settings this tree's verifier refuses. Archive the record, or take its ` +
      `verifier out of it, to deploy a new one`,
    );
  }
  return verifier;
}

/// The last line testnet-status.mjs prints; scripts/redeploy-testnet.sh reads its first words.
export function verdictOf(rows) {
  const gone = rows.filter((r) => r.state === "gone").length;
  if (gone === rows.length) return "every contract is gone: testnet was reset, run scripts/redeploy-testnet.sh";
  if (gone === 0) return "every contract is still on testnet: nothing to redeploy";
  return `${gone} of ${rows.length} contracts are gone: look before redeploying`;
}
