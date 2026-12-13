// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Client commands (keygen, transfers, offline signing, private-domain signing, load generation)
//! run as: methalox <command> ... Moved from the v13.5.1 node; output, messages and exit codes
//! unchanged.

use methalox_consensus::*;
use methalox_crypto::*;
use methalox_private::*;
use methalox_rpc::*;
use methalox_types::Transaction;
use methalox_types::TransactionKind;
use methalox_types::CHAIN_ID;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

pub const CLIENT_USAGE: &str = "usage:
  keygen <mldsa44|secp256k1|dual> <account_dir> [card_secp256k1_pubkey_hex]
  kem-keygen [secret_file]
  account-info <account_dir>
  transfer <rpc_http> <account_dir> <to_address> <amount>
  stake <rpc_http> <account_dir> <amount>                      (ML-DSA-44 accounts only)
  loadgen <rpc_http> <account_dir> [count] [amount] [max_secs]
  prepare-tx <rpc_http> <account_dir> <to_address> <amount> <tx_file>
  submit-tx <rpc_http> <account_dir> <tx_file> [secp256k1_signature_hex]
  card-sign-test <secp256k1.sk> <digest_hex>                   (TEST ONLY card stand-in)
  private-sign <participant_mldsa44.sk> <payload_hex>          (private-domain transfer payloads only)";

/// Run a client subcommand. Returns None when `command` is not one (the node starts instead).
pub fn run_client_command(command: &str, rest: &[String]) -> Option<Result<(), String>> {
    let arg = |i: usize| rest.get(i).map(|s| s.as_str());
    let need = |i: usize| arg(i).ok_or_else(|| CLIENT_USAGE.to_string());
    let amount = |i: usize| -> Result<u64, String> {
        need(i)?
            .parse::<u64>()
            .ok()
            .filter(|&a| a > 0)
            .ok_or_else(|| format!("amount must be a positive integer\n{CLIENT_USAGE}"))
    };
    let result = match command {
        "keygen" => (|| cmd_keygen(need(0)?, need(1)?, arg(2)))(),
        "kem-keygen" => {
            cmd_kem_keygen(arg(0).unwrap_or("participant_mlkem768.sk"));
            Ok(())
        }
        "account-info" => (|| {
            let signer = load_account_dir(Path::new(need(0)?))?;
            println!("mode={}", signer.key.scheme.name());
            println!("address={}", signer.key.address());
            println!("quantum_safe={}", signer.key.scheme.is_quantum_safe());
            println!("public_key={}", hex::encode(signer.key.encode()));
            Ok(())
        })(),
        "transfer" => (|| {
            cmd_send(
                need(0)?,
                need(1)?,
                SendAction::Transfer {
                    to: need(2)?.to_string(),
                },
                amount(3)?,
            )
        })(),
        "stake" => (|| cmd_send(need(0)?, need(1)?, SendAction::Stake, amount(2)?))(),
        "loadgen" => (|| {
            let count = arg(2)
                .map(|c| {
                    c.parse::<u64>()
                        .map_err(|_| "count must be an integer".to_string())
                })
                .transpose()?
                .unwrap_or(20);
            let value = arg(3).map(|_| amount(3)).transpose()?.unwrap_or(1);
            let max_secs = arg(4)
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| "max_secs must be an integer".to_string())
                })
                .transpose()?;
            cmd_loadgen(need(0)?, need(1)?, count, value, max_secs)
        })(),
        "prepare-tx" => (|| cmd_prepare_tx(need(0)?, need(1)?, need(2)?, amount(3)?, need(4)?))(),
        "submit-tx" => (|| cmd_submit_tx(need(0)?, need(1)?, need(2)?, arg(3)))(),
        "card-sign-test" => (|| cmd_card_sign_test(need(0)?, need(1)?))(),
        "private-sign" => (|| cmd_private_sign(need(0)?, need(1)?))(),
        "help" | "--help" | "-h" => {
            println!("{CLIENT_USAGE}");
            Ok(())
        }
        _ => return None,
    };
    Some(result)
}

pub enum SendAction {
    Transfer { to: String },
    Stake,
}

/// `card-sign-test <secp256k1.sk> <digest_hex>`: TEST-ONLY software stand-in for a hardware
/// card, so the prepare-tx / submit-tx path can be exercised end to end.
pub fn cmd_card_sign_test(secret_file: &str, digest_hex: &str) -> Result<(), String> {
    let sk =
        Secp256k1TestSigner::from_secret_file(Path::new(secret_file)).map_err(|e| match e {
            SecretFileError::Read(e) => format!("read {secret_file}: {e}"),
            SecretFileError::Parse(_) => "invalid secp256k1 secret".to_string(),
        })?;
    let digest: [u8; 32] = hex::decode(digest_hex)
        .ok()
        .and_then(|d| d.try_into().ok())
        .ok_or_else(|| "digest must be 32 bytes hex".to_string())?;
    println!("{}", hex::encode(sk.sign_digest_compact(digest)));
    Ok(())
}

pub fn cmd_kem_keygen(path: &str) {
    let public_key = match generate_mlkem768_secret_file(Path::new(path)) {
        Ok(public_key) => public_key,
        Err(KemSecretFileError::Write(e)) => {
            eprintln!("Failed to write ML-KEM secret to {path}: {e}");
            std::process::exit(1);
        }
        Err(KemSecretFileError::Secure(e)) => {
            eprintln!("Failed to secure ML-KEM secret file {path}: {e}");
            std::process::exit(1);
        }
    };
    println!("mlkem768_public_key_hex={}", hex::encode(&public_key));
    println!("mlkem768_secret_file={path}");
    println!("Keep the secret file offline and never send it to the domain operator.");
}

/// `keygen <mldsa44|secp256k1|dual> <dir> [card_pubkey_hex]`
/// Without `card_pubkey_hex` the secp256k1 part (modes secp256k1/dual) is generated in software
/// and is for TESTS ONLY. With it, the 33-byte compressed key read from a hardware card is used
/// and no secp256k1 secret is created.
pub fn cmd_keygen(mode: &str, dir: &str, card_pubkey_hex: Option<&str>) -> Result<(), String> {
    let scheme = SigningScheme::from_name(mode)?;
    if card_pubkey_hex.is_some() && !scheme.has_secp256k1() {
        return Err("a card public key only applies to the secp256k1 and dual modes".into());
    }
    let card_pubkey = card_pubkey_hex
        .map(|h| {
            hex::decode(h)
                .map_err(|_| "card public key is not hex".to_string())
                .and_then(|b| parse_secp256k1_public_key(&b))
        })
        .transpose()?;
    let dir = PathBuf::from(dir);
    if dir.join(ACCOUNT_PUBLIC_FILE).exists() {
        return Err(format!(
            "{} already contains an account; refusing to overwrite",
            dir.display()
        ));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("secure {}: {e}", dir.display()))?;
    }
    let key = generate_account_keys(scheme, &dir, card_pubkey)?;
    fs::write(
        dir.join(ACCOUNT_PUBLIC_FILE),
        format!("{}\n", hex::encode(key.encode())),
    )
    .map_err(|e| format!("write account.pub: {e}"))?;
    println!("mode={}", scheme.name());
    println!("address={}", key.address());
    println!("account_dir={}", dir.display());
    if let Some(pk) = &key.mldsa {
        println!("mldsa44_public_key={}", hex::encode(pk.as_bytes()));
    }
    if let Some(pk) = &key.secp {
        println!("secp256k1_public_key={}", hex::encode(pk.serialize()));
    }
    println!("quantum_safe={}", scheme.is_quantum_safe());
    if scheme == SigningScheme::Secp256k1 {
        println!("WARNING: secp256k1-only accounts are NOT quantum-safe.");
    }
    if scheme.has_secp256k1() && card_pubkey_hex.is_none() {
        println!("WARNING: the secp256k1 key was generated in software and is for TESTS ONLY; use a hardware card public key in production.");
    }
    if scheme == SigningScheme::MlDsa44 {
        println!("Validator: METHALOX_NODE_ADDRESS=<mldsa44_public_key> METHALOX_VALIDATOR_SECRET_FILE={}/{ACCOUNT_MLDSA_SECRET_FILE}", dir.display());
    }
    Ok(())
}

/// `loadgen`: sign and submit up to `count` self-transfers back to back, optionally stopping
/// after `max_secs`. Prints the accepted rate and the average serialized transaction size.
pub fn cmd_loadgen(
    rpc: &str,
    account_dir: &str,
    count: u64,
    amount: u64,
    max_secs: Option<u64>,
) -> Result<(), String> {
    let signer = load_account_dir(Path::new(account_dir))?;
    let address = signer.key.address();
    let mut nonce = fetch_xsx_nonce(rpc, &address).map_err(|e| format!("get_balance: {e}"))?;
    println!("loadgen start mode={} address={} nonce={nonce} count={count} amount={amount} max_secs={max_secs:?}", signer.key.scheme.name(), short(&address));

    let started = std::time::Instant::now();
    let mut submitted = 0u64;
    let mut rejected = 0u64;
    let mut accepted_bytes = 0u64;
    let mut consecutive_rejects = 0u32;
    const LOADGEN_MAX_CONSECUTIVE_REJECTS: u32 = 20;
    for i in 0..count {
        if max_secs.is_some_and(|limit| started.elapsed().as_secs() >= limit) {
            break;
        }
        nonce = match nonce.checked_add(1) {
            Some(next) => next,
            None => {
                eprintln!("nonce overflow; stopping loadgen");
                break;
            }
        };
        let mut tx = new_xsx_transaction(
            &signer.key,
            &address,
            amount,
            TransactionKind::Transfer,
            nonce,
        );
        sign_transaction(&mut tx, &signer, None)?;
        let size = bincode::serialized_size(&tx).map_err(|e| format!("serialize tx: {e}"))?;
        match submit_signed_tx(rpc, &tx) {
            Ok(_) => {
                submitted += 1;
                consecutive_rejects = 0;
                accepted_bytes += size;
                if i < 3 || i + 1 == count {
                    println!("submitted #{}/{} nonce={nonce}", i + 1, count);
                }
            }
            Err(e) => {
                // Back-pressure (e.g. mempool full): keep the same nonce, back off, and give up
                // after repeated consecutive rejections instead of re-submitting pending nonces.
                rejected += 1;
                consecutive_rejects += 1;
                eprintln!("reject #{}/{} nonce={nonce}: {e}", i + 1, count);
                if consecutive_rejects >= LOADGEN_MAX_CONSECUTIVE_REJECTS {
                    eprintln!("loadgen: {consecutive_rejects} consecutive rejections; stopping");
                    break;
                }
                nonce -= 1;
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let tps = if elapsed > 0.0 {
        submitted as f64 / elapsed
    } else {
        0.0
    };
    let avg = accepted_bytes.checked_div(submitted).unwrap_or(0);
    println!("loadgen done submitted={submitted} rejected={rejected} elapsed_secs={elapsed:.2} accepted_tps={tps:.2} avg_tx_bytes={avg}");
    Ok(())
}

/// `prepare-tx <rpc> <account_dir> <to> <amount> <tx_file>`: write an unsigned transfer and
/// print the 32-byte digest a hardware card must sign (secp256k1 / dual modes).
pub fn cmd_prepare_tx(
    rpc: &str,
    account_dir: &str,
    to: &str,
    amount: u64,
    tx_file: &str,
) -> Result<(), String> {
    let signer = load_account_dir(Path::new(account_dir))?;
    let tx = build_send_tx(
        rpc,
        &signer,
        SendAction::Transfer { to: to.to_string() },
        amount,
    )?;
    let raw = bincode::serialize(&tx).map_err(|e| format!("serialize tx: {e}"))?;
    fs::write(tx_file, hex::encode(raw)).map_err(|e| format!("write {tx_file}: {e}"))?;
    let signing_bytes = tx_signing_bytes(CHAIN_ID, &tx)?;
    println!("unsigned_tx_file={tx_file}");
    println!("mode={}", signer.key.scheme.name());
    if signer.key.scheme.has_secp256k1() {
        println!(
            "secp256k1_digest={}",
            hex::encode(secp256k1_tx_digest(&signing_bytes))
        );
        println!("Sign secp256k1_digest on the card (raw ECDSA over this 32-byte digest, low-S, compact r||s) and pass the 64-byte signature hex to submit-tx.");
    }
    Ok(())
}

/// `private-sign <participant mldsa44.sk> <payload_hex>`: show what is being signed, then print
/// the raw ML-DSA-44 signature hex for `private_domain_submit_transfer`.
pub fn cmd_private_sign(secret_file: &str, payload_hex: &str) -> Result<(), String> {
    let sk = MlDsaSigner::from_secret_file(Path::new(secret_file)).map_err(|e| match e {
        SecretFileError::Read(e) => format!("read {secret_file}: {e}"),
        SecretFileError::Parse(_) => "invalid ML-DSA-44 secret file".to_string(),
    })?;
    let payload = hex::decode(payload_hex.trim()).map_err(|_| "payload is not hex".to_string())?;
    let (r, signature) = private_request_signature(&sk, &payload)?;
    eprintln!("signing private transfer: domain={} from={} to={} asset={} amount={} nonce={} readers={:?}", r.1, r.2, r.3, r.4, r.5, r.6, r.9);
    println!("{}", hex::encode(signature));
    Ok(())
}

/// `transfer` / `stake`: build, sign with the account's local keys, submit.
pub fn cmd_send(
    rpc: &str,
    account_dir: &str,
    action: SendAction,
    amount: u64,
) -> Result<(), String> {
    let signer = load_account_dir(Path::new(account_dir))?;
    let mut tx = build_send_tx(rpc, &signer, action, amount)?;
    sign_transaction(&mut tx, &signer, None)?;
    submit_signed_tx(rpc, &tx).map_err(|e| format!("rejected: {e}"))?;
    println!(
        "submitted mode={} nonce={} amount={amount} from={} to={}",
        signer.key.scheme.name(),
        tx.nonce,
        short(&tx.from),
        short(&tx.to)
    );
    Ok(())
}

/// `submit-tx <rpc> <account_dir> <tx_file> [secp256k1_signature_hex]`
pub fn cmd_submit_tx(
    rpc: &str,
    account_dir: &str,
    tx_file: &str,
    secp_signature_hex: Option<&str>,
) -> Result<(), String> {
    let signer = load_account_dir(Path::new(account_dir))?;
    let raw = hex::decode(
        fs::read_to_string(tx_file)
            .map_err(|e| format!("read {tx_file}: {e}"))?
            .trim(),
    )
    .map_err(|_| "tx file is not hex".to_string())?;
    let mut tx: Transaction = bincode::deserialize(&raw).map_err(|e| format!("tx file: {e}"))?;
    let external = secp_signature_hex
        .map(|h| hex::decode(h).map_err(|_| "secp256k1 signature is not hex".to_string()))
        .transpose()?;
    sign_transaction(&mut tx, &signer, external.as_deref())?;
    submit_signed_tx(rpc, &tx).map_err(|e| format!("rejected: {e}"))?;
    println!(
        "submitted mode={} nonce={} amount={} from={} to={}",
        signer.key.scheme.name(),
        tx.nonce,
        tx.amount,
        short(&tx.from),
        short(&tx.to)
    );
    Ok(())
}

pub fn build_send_tx(
    rpc: &str,
    signer: &AccountSigner,
    action: SendAction,
    amount: u64,
) -> Result<Transaction, String> {
    let address = signer.key.address();
    let nonce = fetch_xsx_nonce(rpc, &address)
        .map_err(|e| format!("get_balance: {e}"))?
        .checked_add(1)
        .ok_or_else(|| "nonce overflow".to_string())?;
    let (to, kind) = match action {
        SendAction::Transfer { to } => (to, TransactionKind::Transfer),
        SendAction::Stake => (
            address,
            TransactionKind::Stake {
                amount,
                vrf_pubkey: Vec::new(),
            },
        ),
    };
    Ok(new_xsx_transaction(&signer.key, &to, amount, kind, nonce))
}

/// Current confirmed XSX account nonce as reported by `get_balance`.
pub fn fetch_xsx_nonce(rpc: &str, address: &str) -> Result<u64, String> {
    let bal = rpc_http_call(rpc, "get_balance", serde_json::json!([address]))?;
    Ok(bal.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0))
}

pub fn new_xsx_transaction(
    key: &AccountKey,
    to: &str,
    amount: u64,
    kind: TransactionKind,
    nonce: u64,
) -> Transaction {
    new_account_transaction(key, to, amount, kind, "XSX", nonce)
}

/// Sign a private-domain transfer payload (from `private_domain_transfer_signing_payload`) with a
/// participant ML-DSA-44 key. The payload must decode canonically as a private transfer request,
/// so this tool can never be used to sign a public transaction, block, or anything else.
pub fn private_request_signature(
    sk: &MlDsaSigner,
    payload: &[u8],
) -> Result<(PrivateRequestSigningTuple, Vec<u8>), String> {
    let request: PrivateRequestSigningTuple = bincode::deserialize(payload)
        .map_err(|_| "payload is not a private transfer signing payload".to_string())?;
    if request.0 != PRIVATE_REQUEST_PROTOCOL_VERSION {
        return Err("payload is not a methalox-private-request-v1 payload".into());
    }
    if bincode::serialize(&request).map_err(|e| e.to_string())? != payload {
        return Err("payload is not canonical (trailing or re-encoded bytes)".into());
    }
    Ok((request, sk.sign(payload)))
}

/// Submit a signed transaction through the node's `submit_tx` JSON-RPC method.
pub fn submit_signed_tx(rpc: &str, tx: &Transaction) -> Result<serde_json::Value, String> {
    let raw = bincode::serialize(tx).map_err(|e| format!("serialize tx: {e}"))?;
    // JSON-RPC params: one positional Vec<u8> as JSON array of numbers
    rpc_http_call(rpc, "submit_tx", serde_json::json!([raw]))
}

/// Signing tuple of a [`PrivateTransferRequest`] as produced by `PrivateTransferRequest::signing_bytes`.
pub type PrivateRequestSigningTuple = (
    String,
    String,
    String,
    String,
    String,
    u64,
    u64,
    u64,
    String,
    Vec<String>,
);

pub fn rpc_http_call(
    url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let body_s = body.to_string();
    // Prefer curl so we stay dependency-light (jsonrpsee is server-only here).
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            url,
            "-H",
            "content-type: application/json",
            "--data-binary",
            &body_s,
        ])
        .output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl exit {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "bad json: {e} body={}",
            String::from_utf8_lossy(&out.stdout)
        )
    })?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    Ok(v.get("result").cloned().unwrap_or(serde_json::Value::Null))
}

// יְהֹוָה יִרְאֶה
