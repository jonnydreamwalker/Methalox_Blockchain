# ML-DSA-44: plan for the full switch to RustCrypto ml-dsa (not implemented)

Status today: verification uses RustCrypto ml-dsa 0.1.3, behind methalox-crypto (verify_mldsa44 /
verify_detached_signature). Signing and key loading still use pqcrypto-mldsa 0.1.2 with avx2 off.

## Why signing is not switched yet
- Every existing ML-DSA-44 secret key is in pqcrypto's 2560-byte expanded format. That includes the founder key in
  cold storage, validator keys, domain authority keys and account keys (mldsa44.sk).
- ml-dsa prefers the 32-byte FIPS 204 seed. It only loads 2560-byte keys through a deprecated function,
  ExpandedSigningKey::from_expanded. An expanded key cannot be turned back into a seed.
- Public keys (1312 B) and signatures (2420 B) are already byte-compatible in both directions. Tests:
  crates/methalox-node/src/mldsa_compat.rs (7,002 tx and 291 block signatures from the recorded chain).

## Plan
1. Signer backend inside methalox-crypto only. MlDsaSigner gets a private backend enum:
   Pqcrypto(SecretKey) | Expanded(ml_dsa::ExpandedSigningKey) | Seed(ml_dsa::SigningKey). No caller changes.
2. Load existing keys unchanged. A 2560-byte file is loaded with from_expanded, behind a single wrapper with a
   documented deprecation exception. Checks before use:
   - Derived public key == configured public key.
   - A probe signature verifies under both pqcrypto and ml-dsa.
3. New keys are seed-based. keygen writes a new versioned file format: magic "MLXSK2", 32-byte seed and public key
   hash. The secret file never leaves the machine. Old-format files stay valid.
4. Founder key, offline and owner-run only: an optional tool that re-checks the cold-storage key on the owner's
   machine. It never sends key bytes anywhere and never runs on a server. The founder key cannot become seed-based.
   Moving to a seed-based founder key would be a founder-key rotation (new public key, new genesis or a
   governance step), which is Jonny's decision.
5. Signing determinism: v13.5.1 signatures are randomized (hedged). Decide hedged vs deterministic ML-DSA. Both
   verify identically, so this does not affect consensus.
6. Gates for each step:
   - Golden vectors and the full recorded-chain replay.
   - Cross-verification: every signature from each backend verifies under the other.
   - Wycheproof ML-DSA-44 vectors run against verify_mldsa44.
   - 3-node and mixed-version simulations.
7. Remove pqcrypto-mldsa once no pqcrypto-format key needs loading, or keep it behind a feature for legacy keys.
   This closes RUSTSEC-2026-0586, 0657 and 0166.

## Open decisions (Jonny)
- Keep the founder key in expanded format forever, or plan a founder-key rotation?
- Hedged or deterministic signing?
