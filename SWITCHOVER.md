# Switchover to MethaloxChain v9 (new founder, new chain)

v9 is a **new chain**: new chain id (`methalox-testnet-v9`), new genesis, new founder. v8 state, v8 peers
and the v8 founder key are not carried over. The founder private key is created **only on the owner's
Mac**, never on a server, never in a repository. This guide moves nothing secret anywhere: the node
only ever receives the founder's *public* key and *address*.

Conventions: `$NODE` = the node source tree (this repo), `$WALLET` = the Methalox wallet source tree.
Commands marked **[Mac]** run on the owner's Mac, **[node]** on the machine that runs the node.

---

## 0. Before you start

* Keep the v8 binary and the current `chain_state.bin` (see Rollback). Nothing below deletes them
  before you have copies.
* You need Rust >= 1.85 (`rustc --version`). On macOS: `xcode-select --install` (C compiler for the
  post-quantum crypto) and `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`.
* Founder identity = ML-DSA-44 (post-quantum). secp256k1 is hardware-wallet-only and **cannot** be the
  founder: the node rejects it.

## 1. [Mac] Build the wallet

Get the wallet source onto the Mac (clone it after it is published, or copy the folder / a
`git bundle`). Then:

```bash
cd Methalox_Wallet
cargo build --release          # CLI only: no USB, no GUI, no extra system libraries
./target/release/methalox --version
```

(The CLI build only needs a C compiler. It is tested on Linux with rustc 1.85.1; it has not been built
on macOS by the authors, so read any build error carefully and do not skip a failing `cargo test`.)

Optional sanity check on the Mac: `cargo test` (expect all tests to pass).

## 2. [Mac] Generate the founder key in an encrypted keystore

```bash
export METHALOX_KEYSTORE="$HOME/methalox-founder-keystore.json"
# Do NOT set METHALOX_WALLET_PASSPHRASE: it would end up in your shell history. Let the CLI prompt.
./target/release/methalox init                                   # asks for a passphrase twice
./target/release/methalox account new --name founder --scheme mldsa44
./target/release/methalox account show founder                    # scheme ML-DSA-44, 1312-byte public key
```

The keystore is Argon2id + XChaCha20-Poly1305 encrypted. Use a long random passphrase (a password
manager, or 6+ random words). The passphrase and the keystore file together are the founder key.

## 3. [Mac] Export only the public part

```bash
./target/release/methalox account export-founder founder
```

It prints exactly two lines and needs no passphrase (public data only):

```
const FOUNDER_ADDRESS: &str = "<64 hex chars>";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "<2624 hex chars>";
```

These two lines are the only thing that leaves the Mac. Never send the keystore file or the
passphrase to anyone (including support chats and assistants).

## 4. Verify the pair (anywhere)

Either with the node binary (authoritative, uses the node's own rules):

```bash
cd $NODE && cargo build --release
./target/release/methalox_end_game check-founder "<FOUNDER_MLDSA_PUBLIC_HEX>" "<FOUNDER_ADDRESS>"
# OK: founder address ... = hex(SHA-256(ML-DSA-44 public key, 1312 bytes))
```

or with plain Python (independent of the node code):

```bash
python3 -c 'import sys,hashlib;p,a=sys.argv[1:];b=bytes.fromhex(p);print("OK" if len(b)==1312 and hashlib.sha256(b).hexdigest()==a else "MISMATCH")' "<PUBLIC_HEX>" "<ADDRESS>"
```

Both must say OK. A wrong length, wrong address, a placeholder, or the retired v8 founder is refused.

## 5. [node] Paste the constants and rebuild

In `$NODE/src/main.rs`, in the `FOUNDER CONSTANTS` block, replace the **two** placeholder lines with the
two lines from step 3 (same names, same order). Nothing else changes. If your tree keeps a mirror copy
`methalox_v9.rs` (the `Methalox_v9` working folder does), refresh it: `cp src/main.rs methalox_v9.rs`.

```bash
cd $NODE
cargo build --release
cargo test                     # all tests pass; tests use their own throwaway founder
git diff                       # exactly two changed lines
```

## 6. [node] Stop the old node and wipe the old state

```bash
# stop the old node cleanly (Ctrl-C saves its state), or:  kill <PID>   (use the PID of YOUR node)
mkdir -p ~/methalox-backup
cp chain_state.bin ~/methalox-backup/chain_state.v8.bin     # keep a copy for rollback
rm chain_state.bin                                           # and the file METHALOX_STATE_FILE points to, if set
```

Do not skip the `rm`: v9 refuses to start on a state file from another chain (step 8), so the old
file would simply block the start.

## 7. [node] Start v9

```bash
METHALOX_NODE_ADDRESS=<FOUNDER_ADDRESS> ./target/release/methalox_end_game
```

Expected first lines:

```
MethaloxChain node v9 | chain id: methalox-testnet-v9
Founder address verified: <FOUNDER_ADDRESS> (SHA-256 of ML-DSA-44 key)
No saved state found — starting fresh genesis
Genesis hash: <64 hex>
JSON-RPC server listening on 0.0.0.0:9933
```

Never set `METHALOX_DEV_FOUNDER_PUBKEY_HEX` on a real node: it is a test-only override that moves the
node to the separate chain id `methalox-testnet-v9-dev` and prints a warning.

## 8. Verify

```bash
curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_stats","params":[]}' http://127.0.0.1:9933
# "chain_id":"methalox-testnet-v9", "genesis_hash":"<same as the log>", "validators":1, "total_stake":10000000

curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_balance","params":["<FOUNDER_ADDRESS>","XSX"]}' http://127.0.0.1:9933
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
mDNS discovery still connect; nothing is accepted.) Check that a v8 peer cannot inject blocks: the v9
log never shows `Accepted incoming block` for it.

## 9. Back up the founder keystore (offline)

* Copy `~/methalox-founder-keystore.json` to **two** offline media (encrypted USB drives) kept in
  different places. The file is encrypted, but treat it as a secret.
* Store the passphrase separately (password manager + a paper copy in a safe). Never next to the file.
* Prove the backup works: on the Mac, `METHALOX_KEYSTORE=<backup copy> ./target/release/methalox account export-founder founder`
  must print the same two lines.
* Losing the keystore or the passphrase means the founder allocation can never be spent. There is no
  recovery. A founder transaction is signed by `methalox send --from founder ...` on the Mac (or on an
  offline machine via `create-unsigned` / `sign-offline` / `broadcast`, see the wallet README).
* Preferred operation: keep the founder key offline (cold flow) and move working funds to other
  accounts (hot ML-DSA or hardware) with small amounts first.

## 10. Hardware wallets and Tangem

Ledger, Trezor and Tangem accounts use secp256k1 and sign an EIP-191 `personal_sign` of the SHA-256
of the transaction; v9 verifies that form (by recovering the signer key) and also plain ECDSA with
high-S normalised. Fund one with a small amount first (a normal transfer from the founder to its
address), then spend from it.

* Tangem Ring / Wallet 2.0: follow `docs/TANGEM.md` in the wallet repo (WalletConnect project id,
  pairing, funding, signing). It has been tested end to end only with a fake Tangem app, not yet with
  a real Ring.
* Ledger / Trezor: see the wallet README (`methalox ledger pair`, `methalox trezor pair`,
  `sign-offline --hardware ledger|trezor`). Only tested against simulated devices so far.

## 11. Rollback

Rollback returns you to the old v8 chain; everything done on v9 (balances, transactions) stays on the
v9 chain only.

```bash
# stop v9 (Ctrl-C, or kill the PID of your v9 node)
mv chain_state.bin ~/methalox-backup/chain_state.v9.bin          # keep v9 state in case you switch again
cp ~/methalox-backup/chain_state.v8.bin chain_state.bin          # or the path METHALOX_STATE_FILE uses
# start the v8 binary you kept (Methalox_v8/target/release/methalox_end_game) with its usual env
```

To undo the source change: `git checkout -- src/main.rs` (discard the pasted constants) or switch back
to the branch you were on. The v8 founder key is retired by v9, so rolling back means running the old
chain with the old key. Decide that deliberately.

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
