# Switchover from MethaloxChain v9 to v10 (signed blocks, new chain)

v10 is a **new chain**: chain id `methalox-testnet-v10`, a new genesis, signed blocks and strong fork
prevention. **v9 (`methalox-testnet-v9`, branch `methalox-v9`, desktop copy `Methalox_v9/`) is the
previous version** and stays as it is; you can roll back to it (step 9). v9 state, v9 peers and v9
transaction signatures are not carried over: v10 refuses all of them.

The **founder is unchanged** (`13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`), and its
private key stays offline on the owner's Mac. **No node needs the founder private key.** What is new:
the first validator node needs its own ML-DSA-44 **block key**, whose *public* key you put into the
source as the genesis validator before the first start.

Conventions: `$NODE` = the v10 node source tree (`Warroom Blockchain` on branch `methalox-v10`, or the
desktop project `Methalox_v10/`). **[validator]** = the machine that will run the first v10 validator.
**[Mac]** = the owner's Mac with the founder keystore.

---

## 0. Before you start

* Keep the v9 binary and the v9 `chain_state.bin` for rollback. Nothing below deletes them before you
  have copies.
* Rust 1.85 (`rustc --version`).
* Rebuild the wallet from branch `v10` (it signs for `methalox-testnet-v10`; the v9 wallet cannot sign
  for v10 and the v10 wallet cannot sign for v9).

## 1. [validator] Get the v10 source and build

Copy the `Methalox_v10/` desktop project, or in an existing clone: `git checkout methalox-v10` (no push
or pull is needed if you copy the folder).

```bash
cd $NODE
cargo build --release
cargo test --release           # 50 tests; they use in-memory throwaway keys
```

## 2. [validator] Create the genesis validator block key

```bash
./target/release/methalox_end_game validator-keygen
# Validator key created: /home/<you>/.methalox/validator.key (mode 0600; keep it on this machine, back it up offline)
# Public key file:       /home/<you>/.methalox/validator.key.pub
# Public key (hex):      <2624 hex characters>
```

* The key file is created with mode 0600 in a 0700 directory and is never overwritten. The node
  refuses to use a key file that others can read or that lies inside a git checkout. Use another
  path with `validator-keygen /path/to/validator.key` and `METHALOX_VALIDATOR_KEY=/path/to/validator.key`.
* Back the key file up offline. It is **not encrypted** (open limit); protect the machine. If it is
  lost or leaks, the founder replaces it with a `RotateValidatorKey` transaction (step 8).
* Never put the key file (or anything `*.key`) into a repository.

## 3. [validator] Set the genesis validator constant

Copy the **public** key (`cat ~/.methalox/validator.key.pub`) into `src/main.rs`:

```rust
const GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX: &str = "<2624 hex characters from validator.key.pub>";
```

In the desktop project also refresh the mirror: `cp src/main.rs methalox_v10.rs`. Then:

```bash
cargo build --release
./target/release/methalox_end_game check-genesis-validator "$(cat ~/.methalox/validator.key.pub)"
# OK: genesis validator key id <64 hex> (ML-DSA-44, 1312 bytes, not the founder key)
```

The node refuses to start while the constant is a placeholder, if it is not a valid ML-DSA-44 key, or
if it equals the founder key. Every v10 node of the network must be built with the **same** constant
(it is part of the genesis hash).

## 4. [validator] Stop v9 and move its state away

```bash
# Stop the v9 node cleanly (Ctrl-C saves its state), or kill the PID of YOUR node only.
mkdir -p ~/methalox-backup
cp chain_state.bin ~/methalox-backup/chain_state.v9.bin      # keep it for rollback
rm chain_state.bin
# If METHALOX_STATE_FILE was set, back up and remove THAT path instead.
```

v10 refuses a v9 file instead of overwriting it, so the old file would only block the start:

```
ERROR: state file chain_state.bin is not a v10 state file: it is probably a chain_state.bin of a retired
chain (methalox-testnet-v9, methalox-testnet-v8). ... Remove it to start the v10 chain: rm chain_state.bin
```

## 5. [validator] Start v10

```bash
export METHALOX_VALIDATOR_KEY=$HOME/.methalox/validator.key     # or rely on the default path
./target/release/methalox_end_game
```

Expected first lines:

```
MethaloxChain node v10 | chain id: methalox-testnet-v10
Founder address verified: 13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93 (SHA-256 of ML-DSA-44 key)
Genesis validator key id: <64 hex>
Validator key loaded from /home/<you>/.methalox/validator.key (key id <same 64 hex>)
No saved state found — starting fresh genesis
Genesis hash: <64 hex>            <- write this down; every v10 node must print the same
Validator: block key registered to 13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93
JSON-RPC server listening on 0.0.0.0:9933
BLOCK PRODUCED #1 slot ... by 13a3df12...
```

`METHALOX_NODE_ADDRESS` is ignored since v10 (the node prints a note). Never set the
`METHALOX_DEV_*` variables on a real node: they move it to `methalox-testnet-v10-dev`.

Follower nodes: build with the same constant, start without a key (or with their own unregistered key),
set `METHALOX_BOOTNODE=/ip4/<validator ip>/tcp/4001/p2p/<peer id from the validator log>`.

## 6. Verify

```bash
rpc() { curl -s -X POST -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" http://127.0.0.1:9933; echo; }
rpc get_stats        # "chain_id":"methalox-testnet-v10", "genesis_hash":"<as in the log>", "validators":1, "total_stake":10000000
rpc get_head         # height grows about one block per 2-second slot; finalized_height = height - 64
rpc get_validators   # founder address, stake 10000000, key_id = genesis validator key id, eligible true
rpc get_balance '["13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93","XSX"]'   # >= 21000000000
rpc get_balance '["87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9","XSX"]'   # 0 (retired v8 founder)
rpc get_equivocations   # []
```

v9 peers are refused: they gossip on `/methalox-testnet-v9/1.1.0` and topics `methalox-testnet-v9/*`;
v10 uses `/methalox-testnet-v10/1.1.0`, `methalox-testnet-v10/*`, and every block and sync message is
bound to the v10 chain id and genesis. A v9 transaction signature does not verify on v10.

## 7. [Mac] Wallet

Build the wallet from branch `v10`. It signs for `methalox-testnet-v10` by default and refuses to
submit to a node that reports another chain id. Founder transactions work as before (`methalox send
--from founder ...`, or the cold flow `create-unsigned` / `sign-offline` / `broadcast`). Unsigned files
from the v9 wallet (format `/1`) are refused; create them again with the v10 wallet.

## 8. Adding validators and rotating keys

* **New validator**: on its machine `methalox_end_game validator-keygen`, then
  `methalox_end_game validator-pop <STAKER_ADDRESS>` (prints the proof of possession). In the wallet:
  `methalox send --from <staker> --stake --amount <N> --validator-pubkey-file validator.key.pub --validator-pop <POP>`.
  The staker's account key signs the stake; the block key never leaves the validator machine. The
  validator starts producing once the stake is in a block.
* **Rotate the genesis validator key** (lost or leaked key, or moving the validator): create a new key
  on the new machine, `validator-pop 13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`,
  then on the Mac `methalox validator rotate --from founder --validator-pubkey-file <pub> --validator-pop <POP>`
  (add `--unsigned-out rotate.json` for the cold flow). The founder key signs; no node ever sees it.
* **Stop a validator**: `methalox validator unregister --from <staker>` (the stake stays locked; the last
  validator cannot unregister).

## 9. Rollback to v9

Rollback returns you to the v9 chain; everything done on v10 stays on v10 only.

```bash
# stop v10 (Ctrl-C, or kill the PID of your v10 node)
mv chain_state.bin ~/methalox-backup/chain_state.v10.bin       # keep v10 state in case you switch again
cp ~/methalox-backup/chain_state.v9.bin chain_state.bin
# start the v9 binary (Methalox_v9/target/release/methalox_end_game, branch methalox-v9) with its usual env
```

Use the v9 wallet build (wallet `main`) for v9: v10 wallet signatures are bound to the v10 chain id.

---

## Record: founder key on the Mac (already completed in v9, unchanged)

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
`$NODE/src/main.rs` (same names, same order). If your tree keeps a mirror copy `methalox_v10.rs`,
refresh it with `cp src/main.rs methalox_v10.rs`. Then `cargo build --release && cargo test`.

---

---

## Open limits (known, documented)

* No slashing of equivocation and no unstaking yet.
* The leader schedule is predictable (denial of service on a known leader is possible).
* Finality is a local 64-block checkpoint; a partition longer than that needs a manual resync
  (stop, move the state file aside, restart and sync).
* The validator key file is plaintext (0600, outside any repository).
* Hardware wallets are tested only against simulators.

See the white paper, section 11.
