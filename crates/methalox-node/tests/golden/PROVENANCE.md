# Golden vector provenance

- Reference source: /home/box/Desktop/Methalox_v13.5.1/src/main.rs as of 2026-12-12 20:52 CST
  (contains the founder-key fix and restore_saved_state founder binding).
  - md5    384c5cff1a59cf26fece9d08a7e1f93b
  - sha256 44d02f3f97bb5497baa86a16c8869b33708db354618cf218fd75fa0859eddb6f
- Reference test run before capture: 70 passed, 0 failed, 1 ignored (snapshot of the same folder
  ~8 min earlier; the later snapshot was re-verified by the golden checks below).
- Captured with: rustc 1.100.1, unmodified reference main.rs + the golden_vectors module only,
  in a scratch copy (/workspace/methalox-golden-capture), via
  `METHALOX_GOLDEN_OUT=... cargo test golden_vectors::capture -- --ignored`.
- Signed vectors: throwaway ML-DSA-44 and secp256k1 keys generated at capture time. Only public
  keys and signatures were stored; the secret keys were dropped in memory and never written.

Covered: tx bincode encoding (Transfer, Stake), tx signing bytes, secp256k1 digest, founder
address derivation, genesis hash + fingerprint + encoding, fixed block hash + encoding, block
signing bytes, SyncMessage encodings, fee rule, ML-DSA-44 tx and block signature verification,
secp256k1 tx signature verification, tamper rejection.
