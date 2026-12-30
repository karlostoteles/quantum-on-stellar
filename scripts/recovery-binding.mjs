// What a seed proof has to be bound to for the one-step recovery (contracts/recovery-proof), as a
// wallet computes it off chain:
//
//   SHA-256(tag || network id || the contract's address as XDR || account || SHA-256(new key))
//
// The network id is the SHA-256 of the network's passphrase. The address is the XDR of an ScVal
// holding a contract address: 40 bytes. Kept apart from recovery-proof.mjs, which asks the network,
// so that this part runs offline (recovery-binding.test.mjs).
import { createHash } from "node:crypto";
import { Address } from "@stellar/stellar-sdk";

export const TAG = Buffer.from("stellar-seed-recovery-proof-v0");

const sha256 = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();

/// `contract` is a C... address; `account` the 32 bytes of the account's Ed25519 key; `newKey` the
/// new key's bytes. Returns the 32 bytes to give the prover as `--binding`.
export function bindingFor({ passphrase, contract, account, newKey }) {
  if (!contract.startsWith("C")) throw new Error("the recovery contract's address starts with C");
  if (account.length !== 32) throw new Error("an account key is 32 bytes");
  const address = Address.fromString(contract).toScVal().toXDR();
  if (address.length !== 40) throw new Error(`a contract address is 40 bytes of XDR, not ${address.length}`);
  return sha256(TAG, sha256(Buffer.from(passphrase)), address, Buffer.from(account), sha256(Buffer.from(newKey)));
}
