// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! JSON-RPC: the method table served by the node. Moved from the v13.5.1 node; method names,
//! parameters, results, error codes and messages unchanged.

use jsonrpsee::server::RpcModule;
use jsonrpsee::types::ErrorCode;
use jsonrpsee::types::ErrorObjectOwned;
use libp2p::PeerId;
use methalox_consensus::*;
use methalox_crypto::mldsa44;
use methalox_crypto::*;
use methalox_ledger::*;
use methalox_net::*;
use methalox_private::*;
use methalox_types::valid_public_anchor;
use methalox_types::Block;
use methalox_types::EscrowPhase;
use methalox_types::EscrowReceipt;
use methalox_types::PrivateRelayResponse;
use methalox_types::PublicSettlementAnchor;
use methalox_types::Transaction;
use methalox_types::TransactionKind;
use methalox_types::CHAIN_ID;
use sha2::Digest;
use sha2::Sha256;
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;

/// The node's JSON-RPC method table (public chain queries and submission, private-domain and
/// escrow methods). Moved from main() unchanged; the caller binds and starts the server.
pub fn build_rpc_module(
    rpc_chain: &Arc<Mutex<MethaloxChain>>,
    tx_sender_rpc: &mpsc::UnboundedSender<Vec<u8>>,
    rpc_private_domains: &Arc<Mutex<HashMap<String, PrivateDomain>>>,
    private_relay_sender: &mpsc::UnboundedSender<PrivateRelayCommand>,
) -> RpcModule<()> {
    let mut module = RpcModule::new(());

    let c = rpc_chain.clone();
    let _ = module.register_async_method("health", move |_params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let g = lock_chain(&c);
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "ok": true,
                "version": NODE_VERSION,
                "chain_id": CHAIN_ID,
                "genesis_fp": g.genesis_fingerprint(),
                "height": g.height(),
            }))
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_status", move |_params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let g = lock_chain(&c);
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "version": NODE_VERSION,
                "chain_id": CHAIN_ID,
                "height": g.height(),
                "xsx_circulating": g.ledger.xsx_circulating,
                "supply_cap": SUPPLY_CAP,
                "validators": g.ledger.validators.len(),
                "mempool": g.mempool.tx_pool.len(),
                "total_stake": g.ledger.checked_total_stake().unwrap_or(u64::MAX),
            }))
        }
    });

    // Read-only BFT finality view (Phase 1). Existing methods and their fields are unchanged.
    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_finality", move |_params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let g = lock_chain(&c);
            let checkpoint = g.finalized_checkpoint();
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "configured": g.finality.is_configured(),
                "finalized_height": checkpoint.map(|cp| cp.height),
                "finalized_hash": checkpoint.map(|cp| cp.block_hash.clone()),
            }))
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_height", move |_params, _ctx, _ext| {
        let c = c.clone();
        async move { Ok::<u64, ErrorObjectOwned>(lock_chain(&c).height()) }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_balance", move |params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let address: String = params.one()?;
            let g = lock_chain(&c);
            let (bal, nonce) = g.ledger.balance_of(&address, "XSX");
            let stake = g.ledger.stake_of_address(&address);
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "address": address,
                "asset": "XSX",
                "balance": bal,
                "nonce": nonce,
                "staked": stake,
            }))
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_asset_balance", move |params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let (address, asset): (String, String) = params.parse()?;
            let g = lock_chain(&c);
            let (balance, nonce) = g.ledger.balance_of(&address, &asset);
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "address": address,
                "asset": asset,
                "balance": balance,
                "nonce": nonce,
            }))
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_private_anchor_status", move |params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let (token, domain_id, transaction_id): (String, String, String) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let g = lock_chain(&c);
            let anchored = g
                .ledger
                .anchored_private_txs
                .contains(&(domain_id.clone(), transaction_id.clone()));
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "domain_id": domain_id,
                "transaction_id": transaction_id,
                "anchored": anchored,
            }))
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_block", move |params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let index: u64 = params.one()?;
            let g = lock_chain(&c);
            let block = g
                .store
                .blocks
                .iter()
                .find(|b| b.index == index)
                .cloned()
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "block not found",
                        None::<()>,
                    )
                })?;
            Ok::<Block, ErrorObjectOwned>(block)
        }
    });

    let c = rpc_chain.clone();
    let _ = module.register_async_method("get_block_size", move |params, _ctx, _ext| {
        let c = c.clone();
        async move {
            let index: u64 = params.one()?;
            let g = lock_chain(&c);
            let block = g.store.blocks.iter().find(|b| b.index == index)
                .ok_or_else(|| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "block not found", None::<()>))?;
            let bytes = bincode::serialized_size(block)
                .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e.to_string(), None::<()>))?;
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "index": index, "bytes": bytes, "tx_count": block.transactions.len(), "timestamp": block.timestamp,
                "max_block_bytes": MAX_BLOCK_BYTES, "max_txs_per_block": MAX_TXS_PER_BLOCK
            }))
        }
    });

    let c = rpc_chain.clone();
    let tx_sender = tx_sender_rpc.clone();
    let _ = module.register_async_method("submit_tx", move |params, _ctx, _ext| {
        let c = c.clone();
        let tx_sender = tx_sender.clone();
        async move {
            let tx_bytes: Vec<u8> = params.one()?;
            let tx: Transaction = bincode::deserialize(&tx_bytes).map_err(|_| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    "Invalid transaction format",
                    None::<()>,
                )
            })?;
            let mut g = lock_chain(&c);
            g.push_mempool(tx).map_err(|e| {
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
            })?;
            let _ = tx_sender.send(tx_bytes);
            Ok::<String, ErrorObjectOwned>("Transaction submitted successfully".to_string())
        }
    });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_open", move |params, _ctx, _ext| {
        let domains = domains.clone();
        async move {
            let (token, domain_id): (String, String) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let path = private_domain_db_path(&domain_id);
            let mut all = domains.lock().map_err(|_| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "private domain registry lock poisoned",
                    None::<()>,
                )
            })?;
            if !all.contains_key(&domain_id) {
                let domain = if path.exists() {
                    PrivateDomain::load_persistent(&path, &domain_id)
                } else {
                    PrivateDomain::create_persistent(domain_id.clone(), &path)
                }
                .map_err(|e| {
                    ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>)
                })?;
                all.insert(domain_id.clone(), domain);
            }
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "ok": true, "domain_id": domain_id, "storage": path.display().to_string()
            }))
        }
    });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_register_participant",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, signing_key, kem_key, permissions): (
                    String,
                    String,
                    String,
                    String,
                    String,
                    HashSet<PrivatePermission>,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                domain
                    .register_participant_with_kem(
                        participant_id.clone(),
                        signing_key,
                        kem_key,
                        permissions,
                    )
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id
                }))
            }
        },
    );

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_set_initial_balance", move |params, _ctx, _ext| {
        let domains = domains.clone();
        async move {
            let (token, domain_id, administrator_id, participant_id, asset, amount):
                (String, String, String, String, String, u64) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
            let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
            domain.set_initial_balance(&administrator_id, &participant_id, &asset, amount)
                .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "ok": true, "domain_id": domain_id, "participant_id": participant_id, "asset": asset
            }))
        }
    });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_balance", move |params, _ctx, _ext| {
        let domains = domains.clone();
        async move {
            let (token, domain_id, participant_id, asset): (String, String, String, String) =
                params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let all = domains.lock().map_err(|_| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "private domain registry lock poisoned",
                    None::<()>,
                )
            })?;
            let domain = all.get(&domain_id).ok_or_else(|| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    "private domain is not open",
                    None::<()>,
                )
            })?;
            Ok::<u64, ErrorObjectOwned>(domain.balance_of(&participant_id, &asset))
        }
    });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_next_nonce", move |params, _ctx, _ext| {
        let domains = domains.clone();
        async move {
            let (token, domain_id, participant_id): (String, String, String) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let all = domains.lock().map_err(|_| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "private domain registry lock poisoned",
                    None::<()>,
                )
            })?;
            let domain = all.get(&domain_id).ok_or_else(|| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    "private domain is not open",
                    None::<()>,
                )
            })?;
            let nonce = domain.next_nonce_for(&participant_id).map_err(|e| {
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
            })?;
            Ok::<u64, ErrorObjectOwned>(nonce)
        }
    });

    let _ = module.register_async_method(
        "private_domain_transfer_signing_payload",
        move |params, _ctx, _ext| async move {
            let (
                token,
                domain_id,
                from,
                to,
                asset,
                amount,
                nonce,
                timestamp,
                memo,
                disclosure_readers,
            ): (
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
            ) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let request = PrivateTransferRequest {
                domain_id,
                from,
                to,
                asset,
                amount,
                nonce,
                timestamp,
                memo,
                disclosure_readers,
                signature: Vec::new(),
            };
            let payload = request.signing_bytes().map_err(|e| {
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
            })?;
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "algorithm": "ML-DSA-44",
                "encoding": "hex",
                "payload_hex": hex::encode(payload),
                "nonce": request.nonce,
                "disclosure_readers": request.disclosure_readers,
            }))
        },
    );

    // A private transfer is persisted first, then its public anchor is submitted
    // automatically. Anchor failure never pretends to roll back the private transfer;
    // the response explicitly reports whether it reached the local mempool and gossip.
    let domains = rpc_private_domains.clone();
    let c = rpc_chain.clone();
    let tx_sender = tx_sender_rpc.clone();
    let _ = module.register_async_method("private_domain_submit_transfer", move |params, _ctx, _ext| {
        let domains = domains.clone();
        let c = c.clone();
        let tx_sender = tx_sender.clone();
        async move {
            let (token, domain_id, request, reader_ids): (String, String, PrivateTransferRequest, Vec<String>) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;

            let (txid, anchor, proof_valid, disclosure_recipients) = {
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let txid = domain.transfer(request, &reader_ids)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                let anchor = domain.public_anchor(&txid)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                let record = domain.transactions.get(&txid).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private transaction record missing after commit", None::<()>))?;
                (
                    txid,
                    anchor,
                    verify_zk_balance_transfer(&record.zk_balance_proof),
                    record.envelopes.keys().cloned().collect::<Vec<_>>(),
                )
            };

            let (mempool_submitted, gossip_submitted, nonce, anchor_error) = {
                let mut chain = lock_chain(&c);
                let signer_pubkey = chain.node_address.clone();
                let signer_account = chain.node_account();
                if let Some(signer_secret) = chain.validator_sk.as_ref() {
                    let nonce = chain.next_mempool_nonce(&signer_account, "PRIVATE_ANCHOR");
                    match sign_private_anchor_transaction(anchor.clone(), &signer_pubkey, nonce, signer_secret) {
                        Ok(tx) => match bincode::serialize(&tx) {
                            Ok(raw) => match chain.push_mempool(tx) {
                                Ok(()) => {
                                    drop(chain);
                                    match tx_sender.send(raw) {
                                        Ok(()) => (true, true, Some(nonce), None),
                                        Err(_) => (true, false, Some(nonce), Some("anchor entered local mempool, but tx gossip channel is closed".to_string())),
                                    }
                                }
                                Err(e) => (false, false, None, Some(format!("private transfer committed; anchor mempool submission failed: {e}"))),
                            },
                            Err(e) => (false, false, None, Some(format!("private transfer committed; anchor serialization failed: {e}"))),
                        },
                        Err(e) => (false, false, None, Some(format!("private transfer committed; anchor signing failed: {e}"))),
                    }
                } else {
                    (false, false, None, Some("private transfer committed; node has no loaded ML-DSA signer key, so anchor submission is pending".to_string()))
                }
            };

            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "ok": true,
                "private_transfer_committed": true,
                "transaction_id": txid,
                "public_anchor": anchor,
                "zk_balance_proof_valid": proof_valid,
                "disclosure_recipients": disclosure_recipients,
                "public_anchor_submitted_to_mempool": mempool_submitted,
                "public_anchor_gossiped": gossip_submitted,
                "public_anchor_nonce": nonce,
                "public_anchor_error": anchor_error,
                "retry_anchor_rpc": "private_domain_submit_anchor"
            }))
        }
    });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_get_disclosure",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, transaction_id, reader_id): (
                    String,
                    String,
                    String,
                    String,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let package = domain
                    .disclosure_package_for(&transaction_id, &reader_id)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<PrivateDisclosurePackage, ErrorObjectOwned>(package)
            }
        },
    );

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_anchor", move |params, _ctx, _ext| {
        let domains = domains.clone();
        async move {
            let (token, domain_id, transaction_id): (String, String, String) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let all = domains.lock().map_err(|_| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "private domain registry lock poisoned",
                    None::<()>,
                )
            })?;
            let domain = all.get(&domain_id).ok_or_else(|| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    "private domain is not open",
                    None::<()>,
                )
            })?;
            let anchor = domain.public_anchor(&transaction_id).map_err(|e| {
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
            })?;
            Ok::<PublicSettlementAnchor, ErrorObjectOwned>(anchor)
        }
    });

    // Return the exact canonical sender-authorization bytes to sign with the sender's
    // ML-DSA key. This avoids requiring every client to duplicate Rust/bincode encoding.
    let _ = module.register_async_method(
        "private_domain_escrow_authorization_payload",
        move |params, _ctx, _ext| async move {
            let (
                token,
                source_domain,
                workflow_id,
                destination_domain,
                sender_id,
                recipient_id,
                asset,
                amount,
                expires_at,
            ): (
                String,
                String,
                String,
                String,
                String,
                String,
                String,
                u64,
                u64,
            ) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let bytes = escrow_authorization_signing_bytes(&EscrowAuthorization {
                source_domain: &source_domain,
                workflow_id: &workflow_id,
                destination_domain: &destination_domain,
                sender_id: &sender_id,
                recipient_id: &recipient_id,
                asset: &asset,
                amount,
                expires_at,
            })
            .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
            Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                "encoding": "hex", "algorithm": "ML-DSA-44",
                "payload_hex": hex::encode(bytes),
                "workflow_id": workflow_id,
            }))
        },
    );

    // Trust is an explicit operator decision. Receipt-provided signing keys are never auto-pinned.
    let domains = rpc_private_domains.clone();
    let _ =
        module.register_async_method("private_domain_trust_remote", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, local_domain, remote_domain, remote_authority_key): (
                    String,
                    String,
                    String,
                    String,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&local_domain).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                domain
                    .trust_domain(&remote_domain, &remote_authority_key)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "local_domain": local_domain, "trusted_remote_domain": remote_domain
                }))
            }
        });

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_rotate_signing_key",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, new_public_key, authorization_hex): (
                    String,
                    String,
                    String,
                    String,
                    String,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let authorization = hex::decode(&authorization_hex).map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "rotation authorization must be hex",
                        None::<()>,
                    )
                })?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                domain
                    .rotate_signing_key(&participant_id, &new_public_key, &authorization)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "signing_key_rotated": true,
                }))
            }
        },
    );

    // Participant key lifecycle controls. Rotation affects future envelopes only.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_rotate_kem_key",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, new_public_key): (
                    String,
                    String,
                    String,
                    String,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let version = domain
                    .rotate_encryption_key(&participant_id, &new_public_key)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "encryption_key_version": version
                }))
            }
        },
    );

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_revoke_kem_key",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id): (String, String, String) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                domain.revoke_encryption_key(&participant_id).map_err(|e| {
                    ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "future_encryption_disabled": true
                }))
            }
        },
    );

    // Phase 1: source locks the sender's value. The sender's ML-DSA authorization
    // signature is passed as hex over the exact escrow_authorization_signing_bytes payload.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_prepare_outgoing",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (
                    token,
                    domain_id,
                    workflow_id,
                    destination_domain,
                    sender_id,
                    recipient_id,
                    asset,
                    amount,
                    expires_at,
                    sender_signature_hex,
                ): (
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    u64,
                    u64,
                    String,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let sender_signature = hex::decode(&sender_signature_hex).map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "sender authorization signature must be hex",
                        None::<()>,
                    )
                })?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .prepare_outgoing_escrow(
                        OutgoingEscrowRequest {
                            workflow_id: &workflow_id,
                            destination_domain: &destination_domain,
                            sender_id: &sender_id,
                            recipient_id: &recipient_id,
                            asset: &asset,
                            amount,
                            expires_at,
                            sender_authorization_signature: &sender_signature,
                        },
                        &authority_public,
                        &authority_secret,
                    )
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    // Phase 2: destination authenticates a source lock receipt and reserves the credit.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_prepare_incoming",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, source_lock): (String, String, EscrowReceipt) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .prepare_incoming_escrow(&source_lock, &authority_public, &authority_secret)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    // Phase 3: source commits only after a trusted destination reservation receipt.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_commit_outgoing",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, destination_reservation): (String, String, EscrowReceipt) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .commit_outgoing_escrow(
                        &destination_reservation,
                        &authority_public,
                        &authority_secret,
                    )
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    // Phase 4: destination credits the recipient only after receiving source commit.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_finalize_incoming",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, source_commit): (String, String, EscrowReceipt) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .finalize_incoming_escrow(&source_commit, &authority_public, &authority_secret)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    // Recovery path: source chooses abort while still in SourceLocked. Expiry alone
    // never releases funds; the destination must countersign cancellation.
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_begin_abort",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, workflow_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .begin_escrow_abort(&workflow_id, &authority_public, &authority_secret)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_cancel_incoming",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, abort_intent): (String, String, EscrowReceipt) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) =
                    load_private_domain_authority_for(&domain_id)
                        .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                let receipt = domain
                    .cancel_incoming_escrow(&abort_intent, &authority_public, &authority_secret)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        },
    );

    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method(
        "private_domain_escrow_release_outgoing",
        move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, destination_cancel): (String, String, EscrowReceipt) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                domain
                    .release_outgoing_escrow(&destination_cancel)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "workflow_id": destination_cancel.workflow_id, "phase": "Released"
                }))
            }
        },
    );

    // Relay one signed receipt over the encrypted libp2p Noise connection. The
    // receiving domain independently verifies the ML-DSA domain-authority receipt.
    let relay_sender = private_relay_sender.clone();
    let _ = module.register_async_method(
        "private_domain_relay_escrow_receipt",
        move |params, _ctx, _ext| {
            let relay_sender = relay_sender.clone();
            async move {
                let (token, peer_id_text, target_domain_id, receipt): (
                    String,
                    String,
                    String,
                    EscrowReceipt,
                ) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let peer = peer_id_text.parse::<PeerId>().map_err(|e| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        format!("invalid libp2p peer id: {e}"),
                        None::<()>,
                    )
                })?;
                let response =
                    send_private_relay_request(&relay_sender, peer, target_domain_id, receipt)
                        .await
                        .map_err(|e| ErrorObjectOwned::owned(-32010, e, None::<()>))?;
                Ok::<PrivateRelayResponse, ErrorObjectOwned>(response)
            }
        },
    );

    // End-to-end happy-path RPC: source lock -> destination reserve -> source commit
    // -> destination finalize. If the final receipt delivery is uncertain, source funds
    // remain committed/locked and the response includes the signed receipt for retry.
    let relay_sender = private_relay_sender.clone();
    let domains = rpc_private_domains.clone();
    let _ = module.register_async_method("private_domain_escrow_execute", move |params, _ctx, _ext| {
        let relay_sender = relay_sender.clone();
        let domains = domains.clone();
        async move {
            let (token, source_domain, workflow_id, destination_domain, peer_id_text,
                sender_id, recipient_id, asset, amount, expires_at, sender_signature_hex):
                (String, String, String, String, String, String, String, String, u64, u64, String) = params.parse()?;
            verify_private_rpc_token(&token)
                .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
            let peer = peer_id_text.parse::<PeerId>()
                .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), format!("invalid destination peer id: {e}"), None::<()>))?;
            let sender_signature = hex::decode(&sender_signature_hex)
                .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), format!("sender signature must be hex: {e}"), None::<()>))?;
            let (authority_public, authority_secret) = load_private_domain_authority_for(&source_domain)
                .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
            let source_lock = {
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                domain.prepare_outgoing_escrow(OutgoingEscrowRequest { workflow_id: &workflow_id, destination_domain: &destination_domain, sender_id: &sender_id, recipient_id: &recipient_id, asset: &asset, amount, expires_at, sender_authorization_signature: &sender_signature }, &authority_public, &authority_secret).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?
            };

            let reservation_response = send_private_relay_request(
                &relay_sender, peer, destination_domain.clone(), source_lock.clone(),
            ).await;
            let reservation_result: Result<EscrowReceipt, String> = match reservation_response {
                Ok(response) => match response.receipt {
                    Some(receipt) if receipt.phase == EscrowPhase::DestinationReserved => Ok(receipt),
                    _ => Err(format!("destination did not return a reservation receipt: {}", response.message)),
                },
                Err(error) => Err(error),
            };
            let reservation = match reservation_result {
                Ok(receipt) => receipt,
                Err(error) => {
                    let abort = {
                        let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                            ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                        let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                            ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                        domain.begin_escrow_abort(&workflow_id, &authority_public, &authority_secret)
                            .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?
                    };
                    match send_private_relay_request(
                        &relay_sender, peer, destination_domain.clone(), abort.clone(),
                    ).await {
                        Ok(response) => {
                            if let Some(cancel_receipt) = response.receipt {
                                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                                let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                                    ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                                domain.release_outgoing_escrow(&cancel_receipt)
                                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                                return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                    "ok": false, "phase": "Released", "message": error,
                                    "funds_released": true, "cancellation_receipt": cancel_receipt
                                }));
                            }
                            return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                "ok": false, "phase": "AbortIntent", "message": error,
                                "recovery_receipt": abort, "manual_relay_required": true,
                                "funds_remain_locked": true
                            }));
                        }
                        Err(relay_error) => return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                            "ok": false, "phase": "AbortIntent", "message": error,
                            "recovery_receipt": abort, "relay_error": relay_error,
                            "manual_relay_required": true, "funds_remain_locked": true
                        })),
                    }
                }
            };

            let source_commit = {
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                domain.commit_outgoing_escrow(&reservation, &authority_public, &authority_secret)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?
            };
            match send_private_relay_request(&relay_sender, peer, destination_domain, source_commit.clone()).await {
                Ok(response) => {
                    let destination_receipt = match response.receipt {
                        Some(receipt) if receipt.phase == EscrowPhase::DestinationCommitted => receipt,
                        _ => return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                            "ok": false, "phase": "SourceCommitted", "workflow_id": workflow_id,
                            "message": "destination did not return a signed finality receipt",
                            "funds_are_not_released": true, "retry_receipt": source_commit
                        })),
                    };
                    let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                    let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                    domain.acknowledge_destination_commit(&destination_receipt)
                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                    Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "ok": true, "phase": "DestinationCommitted", "workflow_id": workflow_id,
                        "destination_receipt": destination_receipt
                    }))
                }
                Err(error) => Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": false, "phase": "SourceCommitted", "workflow_id": workflow_id,
                    "message": error, "funds_are_not_released": true,
                    "retry_receipt": source_commit
                })),
            }
        }
    });

    let domains = rpc_private_domains.clone();
    let _ =
        module.register_async_method("private_domain_escrow_status", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, workflow_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "private domain registry lock poisoned",
                        None::<()>,
                    )
                })?;
                let domain = all.get(&domain_id).ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "private domain is not open",
                        None::<()>,
                    )
                })?;
                if let Some(record) = domain.outgoing_escrows.get(&workflow_id) {
                    Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "direction": "outgoing", "workflow_id": workflow_id,
                        "phase": format!("{:?}", record.phase), "last_receipt": record.last_receipt
                    }))
                } else if let Some(record) = domain.incoming_escrows.get(&workflow_id) {
                    Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "direction": "incoming", "workflow_id": workflow_id,
                        "phase": format!("{:?}", record.phase), "last_receipt": record.last_receipt
                    }))
                } else {
                    Err(ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "unknown escrow workflow",
                        None::<()>,
                    ))
                }
            }
        });

    // End-to-end RPC path for private anchoring: validate the private record,
    // sign AnchorPrivate with this node's ML-DSA account and submit to public mempool.
    let domains = rpc_private_domains.clone();
    let c = rpc_chain.clone();
    let tx_sender = tx_sender_rpc.clone();
    let _ =
        module.register_async_method("private_domain_submit_anchor", move |params, _ctx, _ext| {
            let domains = domains.clone();
            let c = c.clone();
            let tx_sender = tx_sender.clone();
            async move {
                let (token, domain_id, transaction_id): (String, String, String) =
                    params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let anchor = {
                    let all = domains.lock().map_err(|_| {
                        ErrorObjectOwned::owned(
                            ErrorCode::InternalError.code(),
                            "private domain registry lock poisoned",
                            None::<()>,
                        )
                    })?;
                    let domain = all.get(&domain_id).ok_or_else(|| {
                        ErrorObjectOwned::owned(
                            ErrorCode::InvalidParams.code(),
                            "private domain is not open",
                            None::<()>,
                        )
                    })?;
                    domain.public_anchor(&transaction_id).map_err(|e| {
                        ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                    })?
                };
                let mut chain = lock_chain(&c);
                let signer_pubkey = chain.node_address.clone();
                let signer_account = chain.node_account();
                let signer_secret = chain.validator_sk.as_ref().ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -32002,
                        "node has no loaded ML-DSA signer key; anchor submission unavailable",
                        None::<()>,
                    )
                })?;
                let nonce = chain.next_mempool_nonce(&signer_account, "PRIVATE_ANCHOR");
                let tx = sign_private_anchor_transaction(
                    anchor.clone(),
                    &signer_pubkey,
                    nonce,
                    signer_secret,
                )
                .map_err(|e| {
                    ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>)
                })?;
                let raw = bincode::serialize(&tx).map_err(|e| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        format!("serialize anchor transaction: {e}"),
                        None::<()>,
                    )
                })?;
                chain.push_mempool(tx).map_err(|e| {
                    ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>)
                })?;
                drop(chain);
                tx_sender.send(raw).map_err(|_| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(),
                        "transaction gossip channel is closed",
                        None::<()>,
                    )
                })?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "submitted_to_mempool": true, "domain_id": domain_id,
                    "transaction_id": transaction_id, "nonce": nonce, "anchor": anchor
                }))
            }
        });
    module
}

/// Software release label (reported by the `health` / `get_status` RPCs and the libp2p identify
/// string). Not consensus-critical.
pub const NODE_VERSION: &str = "13.5.1";

pub fn private_domain_db_path(domain_id: &str) -> PathBuf {
    let root =
        std::env::var("METHALOX_PRIVATE_DATA_DIR").unwrap_or_else(|_| "private_domains".into());
    let safe_id = hex::encode(Sha256::digest(domain_id.as_bytes()));
    PathBuf::from(root).join(format!("domain-{safe_id}.redb"))
}

/// Build a zero-amount public-chain transaction that records a private settlement anchor.
/// The caller supplies the public-chain account nonce for the PRIVATE_ANCHOR asset.
pub fn sign_private_anchor_transaction(
    anchor: PublicSettlementAnchor,
    signer_pubkey_hex: &str,
    nonce: u64,
    secret_key: &MlDsaSigner,
) -> Result<Transaction, String> {
    if !valid_public_anchor(&anchor) {
        return Err("invalid private settlement anchor".into());
    }
    let pk = hex::decode(signer_pubkey_hex)
        .ok()
        .and_then(|bytes| mldsa44::PublicKey::from_bytes(&bytes).ok())
        .ok_or_else(|| "anchor signer is not an ML-DSA-44 public key".to_string())?;
    let signer = AccountSigner::from_mldsa_signer(AccountKey::mldsa44(pk), secret_key);
    let to = anchor.domain_id.clone();
    let mut tx = new_account_transaction(
        &signer.key,
        &to,
        0,
        TransactionKind::AnchorPrivate { anchor },
        "PRIVATE_ANCHOR",
        nonce,
    );
    sign_transaction(&mut tx, &signer, None)?;
    Ok(tx)
}

pub fn verify_private_rpc_token(supplied: &str) -> Result<(), String> {
    let expected = std::env::var("METHALOX_PRIVATE_RPC_TOKEN").map_err(|_| {
        "private RPC is disabled until METHALOX_PRIVATE_RPC_TOKEN is configured".to_string()
    })?;
    if expected.len() < 32 {
        return Err("METHALOX_PRIVATE_RPC_TOKEN must contain at least 32 bytes".into());
    }
    let expected_digest = Sha256::digest(expected.as_bytes());
    let supplied_digest = Sha256::digest(supplied.as_bytes());
    if expected_digest
        .as_slice()
        .ct_eq(supplied_digest.as_slice())
        .unwrap_u8()
        != 1
    {
        return Err("private RPC authentication failed".into());
    }
    Ok(())
}

pub fn new_account_transaction(
    key: &AccountKey,
    to: &str,
    amount: u64,
    kind: TransactionKind,
    asset: &str,
    nonce: u64,
) -> Transaction {
    Transaction {
        from: key.address(),
        public_key: key.encode(),
        to: to.to_string(),
        amount,
        kind,
        signature: Vec::new(),
        timestamp: now_secs(),
        nonce,
        commitment: String::new(),
        blinding_factor: 0,
        asset: asset.to_string(),
    }
}

// יְהֹוָה יִרְאֶה
