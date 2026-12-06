// SPDX-License-Identifier: Apache-2.0
//
// Verify a signed native-lane transaction before it is broadcast: the
// secp256k1 signature, the ML-DSA-87 layer against the account's registered
// key, and that the signer recorded in the transaction is the expected key.

import { verifyHybridTx, type ClassicalKeyType } from "@qorechain/qoresign";

import { decodeTx } from "./decode.js";
import { toHex } from "./proto.js";

export interface VerifyTxArgs {
  /** Encoded `TxRaw`. */
  txBytes: Uint8Array;
  chainId: string;
  /** From `/cosmos/auth/v1beta1/account_info/{address}`. */
  accountNumber: bigint | number;
  /** The signer's 33-byte compressed secp256k1 public key. */
  classicalPublicKey: Uint8Array;
  /** `secp256k1` (coin type 118 accounts, default) or `eth_secp256k1` (eth-native accounts). */
  classicalKeyType?: ClassicalKeyType;
  /** The ML-DSA-87 key registered for the account (`/qorechain/pqc/v1/account/{address}`). Omit to check the classical signature only. */
  pqPublicKey?: Uint8Array;
  /** Sign-bytes version of the ML-DSA-87 layer. Default `v2`, what both public networks verify. */
  signBytesVersion?: "v1" | "v2" | "either";
}

export interface VerifyTxResult {
  /** True when every check that was asked for passed. */
  valid: boolean;
  classical: boolean;
  /** `match`, `absent` (the transaction carries no public key; the account's stored key applies) or `mismatch`. */
  signerKey: "match" | "absent" | "mismatch";
  /** `null` when no ML-DSA-87 key was given. */
  pq: { valid: boolean; signBytesVersion: string | null; reason: string | null } | null;
}

const SIGN_MODE_DIRECT = 1;

/** The only public key type URL a transaction signed with each classical key type may record. */
const PUBLIC_KEY_TYPE_URLS: Readonly<Record<string, string>> = {
  secp256k1: "/cosmos.crypto.secp256k1.PubKey",
  eth_secp256k1: "/cosmos.evm.crypto.v1.ethsecp256k1.PubKey",
};

/**
 * Verify a single-signer transaction. Throws on malformed input, never on a bad signature.
 * `valid` also requires SIGN_MODE_DIRECT and exactly the expected public key type.
 */
export function verifyTx(args: VerifyTxArgs): VerifyTxResult {
  const decoded = decodeTx(args.txBytes);
  const keyType = args.classicalKeyType ?? "secp256k1";
  const signer = decoded.signers.length === 1 ? decoded.signers[0]! : null;
  let signerKey: VerifyTxResult["signerKey"] = "mismatch";
  if (signer && signer.publicKeyType === null) signerKey = "absent";
  else if (
    signer &&
    signer.publicKeyType === PUBLIC_KEY_TYPE_URLS[keyType] &&
    signer.publicKey !== null &&
    signer.publicKey === toHex(args.classicalPublicKey)
  ) {
    signerKey = "match";
  }
  const direct = signer !== null && signer.signMode === SIGN_MODE_DIRECT;
  const r = verifyHybridTx({
    txBytes: args.txBytes,
    chainId: args.chainId,
    accountNumber: args.accountNumber,
    classicalPublicKey: args.classicalPublicKey,
    classicalKeyType: keyType,
    pqPublicKey: args.pqPublicKey,
    signBytesVersion: args.signBytesVersion ?? "v2",
  });
  const pq = r.pq
    ? { valid: r.pq.valid, signBytesVersion: r.pq.signBytesVersion ?? null, reason: r.pq.reason ?? null }
    : null;
  return { valid: r.valid && signerKey !== "mismatch" && direct, classical: r.classical, signerKey, pq };
}
