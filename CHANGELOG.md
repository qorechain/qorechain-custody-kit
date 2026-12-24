<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes are listed here.

## [0.1.3] - 2026-12-24

### Changed

- Documentation for chain release v3.3.0, applied on the testnet at height
  11,529,500 and on mainnet at height 4,881,500 (22 December 2026): the proof
  of possession is required when an ML-DSA-87 key is registered (`pqc` code
  231, refused before a block with no fee); `pqc` code 8 for classical-only
  transactions from accounts without a key; one EVM transaction may ask for at
  most 16,777,216 gas; event searches matching more than 100,000 results are
  refused, so deposit queries should carry height bounds. The sign-bytes check
  reads the `pqc-sign-bytes-v2` protocol feature first and falls back to the
  applied upgrades `v3.2.0` or `v3.1.98`.
- QoreSign 0.3.2 in Go, Rust, TypeScript and Python (was 0.1.0, and 0.1.1 in
  Python), and 0.3.1 in Java (was 0.1.0) until 0.3.2 is on Maven Central.
  `verifyTx` returns false for an ML-DSA-87 key whose structure is not what an
  honest key generation produces, as the network does.

## [0.1.2] - 2026-12-15

### Changed

- `extractDeposits` in every language credits a transfer only when the
  `tx_response` is final and well formed: `code` present and 0, `txhash`
  exactly 64 hex characters, and `height` present and above 0. Before, a
  response without a `code` was treated as successful. Transfers in any other
  response are returned with `creditable: false` and the new reason
  `code_missing`, `invalid_txhash` or `invalid_height` (the first check that
  failed). A `code` other than 0 still gives no entries.
- Test vectors add deposit cases for a missing or null code, a code given as a
  string, a missing, short, long, non-hex or `0x`-prefixed hash, and a missing,
  empty, zero, negative or non-numeric height.
- `decodeTx` in every language refuses with `MALFORMED_TX` a transaction in
  which a field that is not repeated appears more than once, at every level
  (TxRaw, TxBody, messages, Any, Coin, AuthInfo, Fee, SignerInfo, public key,
  mode info, timestamp, ML-DSA-87 layer). Protobuf decoders disagree on which
  occurrence wins, so the decoded view could differ from what the network
  executes. A mode info with both `single` and `multi` is refused too.
- A coin amount must be a non-empty string of decimal digits: an empty or
  missing amount is `MALFORMED_TX`, never read as zero.
- uint32 fields (`months`, `algorithm_id`, the ML-DSA-87 layer algorithm id)
  refuse a varint above 2^32-1 instead of showing a value the network would
  truncate.
- `verifyTx` compares the signer's public key type exactly with the expected
  key type: any other type URL, known or not, is `signerKey: "mismatch"`
  instead of `absent`. `valid` also requires `SIGN_MODE_DIRECT`.
- Test vectors add the malformed cases above and three validly signed
  transactions `verifyTx` must not accept.

## [0.1.1] - 2026-11-12

### Changed

- `decodeTx` in every language reads `MsgOpenEVMWindow` fields 5 to 9
  (`native_only`, `allowed_targets`, and from chain v3.2.8 `validators`,
  `staking_validators`, `ibc_receivers`) instead of refusing them as unknown.
  Any other unknown field is still refused.
- The guide covers the chain v3.2.8 window rules: standard precompile methods
  need a list that admits them (`staking_validators` for delegate and
  redelegate, `ibc_receivers` for ICS-20), and rotating, migrating or
  re-registering the PQC key closes the window and EIP-7702 consent.
- Test vectors add a window message with fields 5 to 9 and a malformed one with
  an unknown field.

## [0.1.0] - 2026-10-27

### Added

- Integration guide: signing per lane, addresses and derivation, deposit detection, withdrawals and gas rules, staking and staking tiers, errors, key management, test environment, checklist, FAQ.
- Reference code in TypeScript, Python, Go, Rust and Java: `validateAddress`, `decodeTx`, `verifyTx` (over QoreSign; in Python it requires `qorechain-qoresign` 0.1.1), `buildDepositQuery` and `extractDeposits`, and a command-line example per language.
- Test vectors `vectors/custody-v1.json` (addresses, a hybrid-signed delegation, a hybrid-signed EVM window opening, staking and window messages, malformed transactions, deposit queries and deposit extraction), and the QoreSign v0.1.0 vectors by reference.
- Read-only live checks against the testnet (`QORE_LIVE_TEST=1`).
