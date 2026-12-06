# Switchover to MethaloxChain v9 (new founder, new chain)

v9 is a **new chain**: new chain id (`methalox-testnet-v9`), new genesis, new founder. v8 state, v8 peers
and the v8 founder key are not carried over. The founder private key was created **only on the owner's
Mac**, never on a server, never in a repository. This guide moves nothing secret anywhere: the node
only ever holds the founder's *public* key and *address*.

**Live founder address (already set in `src/main.rs`):** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`

The founder public constants are in the source. What remains is the operational switchover on the
machine that currently runs the old node: copy or pull this branch locally, build, stop the old
node, back up and remove the old state, start v9, and verify. There is no git push involved; you
can copy the folder or fetch the `methalox-v9` branch from a local clone.

Conventions: `$NODE` = the node source tree (this repo). Commands marked **[node]** run on the
machine that currently runs the old node. Commands marked **[Mac]** are the already-completed
founder-key steps, kept here as a record.

---

## Operational checklist (the machine that runs the old node)

### 0. Before you start

* Keep the v8 binary and the current `chain_state.bin` (see Rollback). Nothing below deletes them
  before you have copies.
* You need Rust >= 1.85 (`rustc --version`).
* Confirm the source has the live founder constants (address `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`). Recheck if you want:

```bash
cd $NODE
./target/release/methalox_end_game check-founder "<FOUNDER_MLDSA_PUBLIC_HEX>" "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93"
# OK: founder address 13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93 = hex(SHA-256(ML-DSA-44 public key, 1312 bytes))
```

A wrong length, wrong address, a placeholder, or the retired v8 founder is refused. The node also
refuses to start if those constants are ever reverted to placeholders.

### 1. Get the v9 source onto the machine (no push required)

Either copy the `Warroom Blockchain` folder (branch `methalox-v9`) onto the machine, or in an
existing clone of this repo:

```bash
git fetch <your-local-or-already-copied-remote>   # only if you already have one; do not need a push
git checkout methalox-v9
```

### 2. Build

```bash
cd $NODE
cargo build --release
cargo test                     # 29 unit tests; they use their own in-memory throwaway founder
```

### 3. Stop the old node and wipe the old state

```bash
# Stop the old node cleanly (Ctrl-C saves its state), or kill the PID of YOUR node only.
mkdir -p ~/methalox-backup
cp chain_state.bin ~/methalox-backup/chain_state.v8.bin     # keep a copy for rollback
# If METHALOX_STATE_FILE is set, copy and remove THAT path too.
rm chain_state.bin
# and, if set:  rm "$METHALOX_STATE_FILE"
```

Do not skip the `rm`: v9 refuses to start on a state file from another chain (step 5), so the old
file would simply block the start.

### 4. Start v9

```bash
METHALOX_NODE_ADDRESS=13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93 ./target/release/methalox_end_game
```

Expected first lines:

```
MethaloxChain node v9 | chain id: methalox-testnet-v9
Founder address verified: 13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93 (SHA-256 of ML-DSA-44 key)
No saved state found — starting fresh genesis
Genesis hash: <64 hex>
JSON-RPC server listening on 0.0.0.0:9933
```

Never set `METHALOX_DEV_FOUNDER_PUBKEY_HEX` on a real node: it is a test-only override that moves the
node to the separate chain id `methalox-testnet-v9-dev` and prints a warning.

### 5. Verify

```bash
curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_stats","params":[]}' http://127.0.0.1:9933
# "chain_id":"methalox-testnet-v9", "genesis_hash":"<same as the log>", "validators":1, "total_stake":10000000

curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":["13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93","XSX"]}' http://127.0.0.1:9933
# >= 21000000000 (genesis allocation + block rewards; fees add to it)

curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":["87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9","XSX"]}' http://127.0.0.1:9933
# 0  (the retired v8 founder holds nothing on the new chain)
```

Old state is refused (this only reads the file; it does not modify it):

```bash
METHALOX_STATE_FILE=~/methalox-backup/chain_state.v8.bin ./target/release/methalox_end_game
# ERROR: state file ... belongs to a different chain ... It is probably a v8 chain_state.bin ... rm ...   (exit 1)
```

Old peers are refused: v8 nodes gossip on `/meshsub/1.1.0` and topics `methalox-*`; v9 speaks
`/methalox-testnet-v9/1.1.0` and topics `methalox-testnet-v9/*`, and every sync message carries the
genesis hash. A v8 node that connects over TCP exchanges no blocks or transactions with v9. (TCP and
mDNS discovery still connect; nothing is accepted.) The v9 log never shows `Accepted incoming block`
for a v8 peer.

### 6. Back up the founder keystore (offline)

This was done when the key was created. Recheck:

* The encrypted keystore (`methalox-founder-keystore.json`) is on **two** offline media, kept in
  different places. The file is encrypted, but treat it as a secret.
* The passphrase is stored separately (password manager + a paper copy in a safe), never next to the file.
* Prove the backup works, on the Mac: `METHALOX_KEYSTORE=<backup copy> ./target/release/methalox account export-founder founder`
  must print the same two constant lines (address `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`).
* Losing the keystore or the passphrase means the founder allocation can never be spent. There is no
  recovery. A founder transaction is signed by `methalox send --from founder ...` on the Mac (or on an
  offline machine via `create-unsigned` / `sign-offline` / `broadcast`, see the wallet README).
* Preferred operation: keep the founder key offline (cold flow) and move working funds to other
  accounts (hot ML-DSA or hardware) with small amounts first.

### 7. Hardware wallets and Tangem

Ledger, Trezor and Tangem accounts use secp256k1 and sign an EIP-191 `personal_sign` of the SHA-256
of the transaction; v9 verifies that form (by recovering the signer key) and also plain ECDSA with
high-S normalised. Fund one with a small amount first (a normal transfer from the founder to its
address), then spend from it.

* Tangem Ring / Wallet 2.0: follow `docs/TANGEM.md` in the wallet repo (WalletConnect project id,
  pairing, funding, signing). It has been tested end to end only with a fake Tangem app, not yet with
  a real Ring.
* Ledger / Trezor: see the wallet README (`methalox ledger pair`, `methalox trezor pair`,
  `sign-offline --hardware ledger|trezor`). Only tested against simulated devices so far.

### 8. Rollback

Rollback returns you to the old v8 chain; everything done on v9 (balances, transactions) stays on the
v9 chain only.

```bash
# stop v9 (Ctrl-C, or kill the PID of your v9 node)
mv chain_state.bin ~/methalox-backup/chain_state.v9.bin          # keep v9 state in case you switch again
cp ~/methalox-backup/chain_state.v8.bin chain_state.bin          # or the path METHALOX_STATE_FILE uses
# start the v8 binary you kept (Methalox_v8/target/release/methalox_end_game) with its usual env
```

To undo a source change: `git checkout -- src/main.rs` or switch back to the branch you were on.
The v8 founder key is retired by v9, so rolling back means running the old chain with the old key.
Decide that deliberately.

---

## Already completed: founder key on the Mac

The owner generated the founder ML-DSA-44 keypair offline, stored the private key on an external
drive, and supplied only the public key and short address. Those two constants are now in
`src/main.rs`. The steps below are the record of how that was done, in case it ever has to be
repeated (for example after a key rotation). Do **not** generate a new founder key unless you
intentionally want a new chain.

### [Mac] Build the wallet

```bash
cd Methalox_Wallet
cargo build --release          # CLI only: no USB, no GUI, no extra system libraries
./target/release/methalox --version
```

(The CLI build only needs a C compiler. It is tested on Linux with rustc 1.85.1; it has not been built
on macOS by the authors, so read any build error carefully and do not skip a failing `cargo test`.)

### [Mac] Generate the founder key in an encrypted keystore

```bash
export METHALOX_KEYSTORE="$HOME/methalox-founder-keystore.json"
# Do NOT set METHALOX_WALLET_PASSPHRASE: it would end up in your shell history. Let the CLI prompt.
./target/release/methalox init                                   # asks for a passphrase twice
./target/release/methalox account new --name founder --scheme mldsa44
./target/release/methalox account show founder                    # scheme ML-DSA-44, 1312-byte public key
```

The keystore is Argon2id + XChaCha20-Poly1305 encrypted. Use a long random passphrase (a password
manager, or 6+ random words). The passphrase and the keystore file together are the founder key.

### [Mac] Export only the public part

```bash
./target/release/methalox account export-founder founder
```

It prints exactly two lines and needs no passphrase (public data only):

```
const FOUNDER_ADDRESS: &str = "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "<2624 hex chars>";
```

These two lines are the only thing that leaves the Mac. Never send the keystore file or the
passphrase to anyone (including support chats and assistants).

If the constants ever had to be pasted again: put them in the `FOUNDER CONSTANTS` block of
`$NODE/src/main.rs` (same names, same order). If your tree keeps a mirror copy `methalox_v9.rs`,
refresh it with `cp src/main.rs methalox_v9.rs`. Then `cargo build --release && cargo test`.

---

## Open items (known, documented, not changed here)

* **Chain id is not in the transaction signing message.** A transaction signed for v9 could be replayed
  on another chain where the same sender has the same nonce. The chain id already separates networks
  (gossip protocol, topics, genesis, sync). Adding it to the signing message changes the wire format and
  needs the wallet to change with it; it is the owner's decision.
* **Blocks are not signed.** `Block.signature` is still empty and not verified (v8 behaviour): a block's
  validator is just an address in the block, so any node started with `METHALOX_NODE_ADDRESS=<validator
  address>` can produce blocks for that validator. The founder key is therefore not needed to run a
  founder node, and fees/rewards of a validator go to its address. Fix: validators need on-chain public
  keys and block signatures.
* ML-DSA public keys have no structural validity check beyond the 1312-byte length; the address hash
  is the guard.
