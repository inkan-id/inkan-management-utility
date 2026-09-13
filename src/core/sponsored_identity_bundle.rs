//! Optional per-leg debug inputs and **native Rust** EIP-7702 sponsor JSON.
//! Primary output is one sponsor authorization JSON file for operator handoff.
//!
//! All chain / Inkan / delegate / EIP-712 / selector metadata comes from
//! **`crate::core::defaults::Defaults`** (`src/defaults.rs`). Edit those constants when
//! deployments change (e.g. new delegate address after Anvil deploy).

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use ethers_core::abi::{Abi, Function};
use ethers_core::types::transaction::eip712::{EIP712Domain, Eip712, Eip712DomainType, TypedData};
use ethers_core::types::{Address, Signature, H256, U256};
use ethers_core::utils::{keccak256, rlp::RlpStream};
use ethers_signers::{LocalWallet, Signer};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

use crate::core::secure_write::write_secret_atomic;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::core::abi::load_abi;
use crate::core::decoder::decode_calldata_to_json;
use crate::core::defaults::Defaults;
use crate::core::encoding::{bytes16_or_random, encode_calldata, t_address, t_bool, t_bytes, t_uint};
use crate::core::key::uncompressed_pubkey_0x04;
use crate::core::key_utils::{
    normalize_0x_lower, normalize_pubkey_to_uncompressed_0x04, privkey_bytes_from_input,
};
use crate::core::build_payment_artifacts::render_op_readme;
use crate::core::identity_artifacts::{
    delegation_unpaid_filename, permanent_invalidation_unpaid_filename,
    redelegation_unpaid_filename, revocation_unpaid_filename,
    x_only_hex_from_uncompressed_0x04, DraftIdentity,
};
use crate::core::quick_kpr::derive_uncompressed_pubkey_from_priv;
use crate::core::signing::sign_message_eip191;
use crate::core::types::DecodedOne;
use crate::core::util::{bytes_to_0x, parse_addr, u256_to_be32};

/// Parity-test environment variable read, gated on the `parity-tests`
/// cargo feature. Production builds DO NOT enable this feature
/// (`scripts/release.sh` and `make release` both build without it),
/// so a malicious launcher / wrapper script setting any of the
/// `INKAN_SPONSOR_PARITY_*` / `INKAN_BUNDLE_*` / `INKAN_OFFLINE_*` env
/// vars on a release build cannot redirect bundle output to
/// attacker-chosen addresses, deadlines, or nonces. The release path
/// always falls through to `Defaults::*` constants.
#[cfg(feature = "parity-tests")]
fn parity_env(name: &str) -> std::result::Result<String, std::env::VarError> {
    std::env::var(name)
}
#[cfg(not(feature = "parity-tests"))]
fn parity_env(_name: &str) -> std::result::Result<String, std::env::VarError> {
    Err(std::env::VarError::NotPresent)
}

#[derive(Debug, Clone)]
struct NetworkConfig {
    network_name: String,
    chain_id: u64,
    inkan_address: Address,
    delegate7702: Address,
    eip712: EIP712Domain,
    selector_delegation: String,
    selector_revocation: String,
    selector_revocation_then_delegation: String,
    selector_permanent_invalidation: String,
}

fn load_network_config() -> Result<NetworkConfig> {
    let (network_name, inkan_hex, delegate_hex) = match (
        parity_env("INKAN_SPONSOR_PARITY_NETWORK_NAME").ok(),
        parity_env("INKAN_SPONSOR_PARITY_INKAN_ADDRESS").ok(),
        parity_env("INKAN_SPONSOR_PARITY_DELEGATE_ADDRESS").ok(),
    ) {
        (Some(n), Some(i), Some(d)) => (n, i, d),
        (None, None, None) => (
            Defaults::SPONSOR_BUNDLE_NETWORK_NAME.to_string(),
            Defaults::SPONSOR_INKAN_CONTRACT_ADDRESS.to_string(),
            Defaults::SPONSOR_DELEGATE_7702_ADDRESS.to_string(),
        ),
        _ => anyhow::bail!(
            "Parity env mismatch: set all three or none of INKAN_SPONSOR_PARITY_NETWORK_NAME, INKAN_SPONSOR_PARITY_INKAN_ADDRESS, INKAN_SPONSOR_PARITY_DELEGATE_ADDRESS"
        ),
    };

    let delegate7702 = parse_addr(delegate_hex.trim())?;
    if delegate7702 == Address::zero() {
        anyhow::bail!(
            "Sponsor bundle defaults: delegate address is 0x0. Set SPONSOR_DELEGATE_7702_ADDRESS in src/defaults.rs or parity env."
        );
    }
    let inkan_address = parse_addr(inkan_hex.trim())?;
    let eip712 = EIP712Domain {
        name: Some(Defaults::SPONSOR_EIP712_DOMAIN_NAME.to_string()),
        version: Some(Defaults::SPONSOR_EIP712_DOMAIN_VERSION.to_string()),
        chain_id: Some(U256::from(Defaults::SPONSOR_BUNDLE_CHAIN_ID)),
        verifying_contract: Some(delegate7702),
        salt: None,
    };
    Ok(NetworkConfig {
        network_name,
        chain_id: Defaults::SPONSOR_BUNDLE_CHAIN_ID,
        inkan_address,
        delegate7702,
        eip712,
        selector_delegation: Defaults::SPONSOR_CREATE_DELEGATION_SELECTOR
            .trim()
            .to_string(),
        selector_revocation: Defaults::SPONSOR_CREATE_REVOCATION_SELECTOR
            .trim()
            .to_string(),
        selector_revocation_then_delegation:
            Defaults::SPONSOR_CREATE_REVOCATION_THEN_DELEGATION_SELECTOR
                .trim()
                .to_string(),
        selector_permanent_invalidation: Defaults::SPONSOR_CREATE_PERMANENT_INVALIDATION_SELECTOR
            .trim()
            .to_string(),
    })
}

fn mk_wallet(priv_input: &str, chain_id: u64) -> Result<LocalWallet> {
    let mut sk_bytes = privkey_bytes_from_input(priv_input)?;
    let sk = k256::ecdsa::SigningKey::from_slice(&sk_bytes)
        .map_err(|e| anyhow!("invalid secp256k1 secret key: {e}"))?;
    sk_bytes.zeroize();
    Ok(LocalWallet::from(sk).with_chain_id(chain_id))
}

// Low-s normalization lives in `crate::signing` so every wallet-sign helper
// can apply it consistently. Re-exported here for the local 7702-auth path.
use crate::core::signing::normalize_signature_low_s;

/// `keccak256(0x05 || rlp([chain_id, address, nonce]))` per [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702).
fn hash_eip7702_authorization(chain_id: u64, address: Address, nonce: u64) -> [u8; 32] {
    let mut stream = RlpStream::new_list(3);
    stream.append(&U256::from(chain_id));
    stream.append(&address);
    stream.append(&nonce);
    let inner = stream.out();
    let mut buf = vec![0x05u8];
    buf.extend_from_slice(&inner);
    keccak256(buf)
}

fn sign_eip7702_authorization(
    wallet: &LocalWallet,
    chain_id: u64,
    address: Address,
    nonce: u64,
) -> Result<(String, String, u8)> {
    let h = hash_eip7702_authorization(chain_id, address, nonce);
    let sig = normalize_signature_low_s(wallet.sign_hash(H256::from(h))?);
    // Explicit match — same shape as `core::signing::sign_eip7702`.
    // The previous formula `(sig.v as u8).saturating_sub(27) & 1` was
    // correct for v ∈ {27, 28} (what `ethers-signers 2.0.14` returns
    // today, byte-identical output) but would map v=1 → 0 in the 0/1
    // form, defeating the low-s wrapper's defense-in-depth purpose
    // against future signer-library swaps.
    let y_parity = match sig.v {
        0 | 1 => sig.v as u8,
        27 | 28 => (sig.v - 27) as u8,
        other => {
            return Err(anyhow!(
                "sign_eip7702_authorization: unexpected signature v {other}; expected 0/1 or 27/28"
            ))
        }
    };
    let r_hex = format!("0x{:064x}", sig.r);
    let s_hex = format!("0x{:064x}", sig.s);
    Ok((r_hex, s_hex, y_parity))
}

fn signature_to_hex_65(sig: &Signature) -> String {
    let mut rb = [0u8; 32];
    let mut sb = [0u8; 32];
    sig.r.to_big_endian(&mut rb);
    sig.s.to_big_endian(&mut sb);
    format!(
        "0x{}{}{:02x}",
        hex::encode(rb),
        hex::encode(sb),
        sig.v as u8
    )
}

fn eip712_types_full() -> BTreeMap<String, Vec<Eip712DomainType>> {
    let mut m = BTreeMap::new();
    m.insert(
        "EIP712Domain".to_string(),
        vec![
            Eip712DomainType {
                name: "name".into(),
                r#type: "string".into(),
            },
            Eip712DomainType {
                name: "version".into(),
                r#type: "string".into(),
            },
            Eip712DomainType {
                name: "chainId".into(),
                r#type: "uint256".into(),
            },
            Eip712DomainType {
                name: "verifyingContract".into(),
                r#type: "address".into(),
            },
        ],
    );
    m.insert(
        "SponsoredInkanCall".to_string(),
        vec![
            eip712_field("user", "address"),
            eip712_field("nonce", "uint256"),
            eip712_field("target", "address"),
            eip712_field("value", "uint256"),
            eip712_field("callData", "bytes"),
            eip712_field("deadline", "uint256"),
        ],
    );
    m
}

fn eip712_types_bundle_output() -> Value {
    json!({
        "SponsoredInkanCall": [
            {"name": "user", "type": "address"},
            {"name": "nonce", "type": "uint256"},
            {"name": "target", "type": "address"},
            {"name": "value", "type": "uint256"},
            {"name": "callData", "type": "bytes"},
            {"name": "deadline", "type": "uint256"}
        ]
    })
}

fn eip712_field(name: &str, ty: &str) -> Eip712DomainType {
    Eip712DomainType {
        name: name.into(),
        r#type: ty.into(),
    }
}

async fn finish_sponsor_bundle_from_calldata(
    cfg: &NetworkConfig,
    user_wallet: &LocalWallet,
    data: &[u8],
    function_name: &str,
    operation: &str,
    expected_selector_cfg: &str,
    deadline_unix: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: U256,
    include_clear_auth: bool,
    decoded_val: Value,
) -> Result<Value> {
    let calldata_hex = bytes_to_0x(data);
    let selector_hex = bytes_to_0x(&data[..4.min(data.len())]);
    let cfg_sel = expected_selector_cfg.trim();
    if !cfg_sel.eq_ignore_ascii_case(&selector_hex) {
        anyhow::bail!(
            "Selector drift: calldata has {} but config has {} for {}",
            selector_hex,
            cfg_sel,
            function_name
        );
    }

    let user_addr = format!("{:#x}", user_wallet.address());
    let target_hex = format!("{:#x}", cfg.inkan_address);

    let mut msg_map: BTreeMap<String, Value> = BTreeMap::new();
    msg_map.insert("user".into(), Value::String(user_addr.clone()));
    msg_map.insert(
        "nonce".into(),
        Value::String(delegate_intent_nonce.to_string()),
    );
    msg_map.insert("target".into(), Value::String(target_hex.clone()));
    msg_map.insert("value".into(), Value::String("0".into()));
    msg_map.insert("callData".into(), Value::String(calldata_hex.clone()));
    msg_map.insert(
        "deadline".into(),
        Value::String(U256::from(deadline_unix).to_string()),
    );

    let typed = TypedData {
        domain: cfg.eip712.clone(),
        types: eip712_types_full(),
        primary_type: "SponsoredInkanCall".into(),
        message: msg_map.clone(),
    };

    let digest_arr = typed.encode_eip712()?;
    let digest_h = H256::from(digest_arr);
    let intent_sig = normalize_signature_low_s(user_wallet.sign_hash(digest_h)?);
    let intent_sig_hex = signature_to_hex_65(&intent_sig);
    let call_data_hash = keccak256(hex::decode(
        calldata_hex
            .strip_prefix("0x")
            .ok_or_else(|| anyhow!("calldata hex"))?,
    )?);

    let (install_r, install_s, install_yp) = sign_eip7702_authorization(
        user_wallet,
        cfg.chain_id,
        cfg.delegate7702,
        pending_account_nonce,
    )?;

    let clear_auth = if include_clear_auth {
        // ONE expression for the nonce that is both signed over and
        // published — `saturating_add` in one place and `+ 1` in the
        // other could diverge at u64::MAX in a release build (overflow
        // checks off): signed MAX, published 0.
        let clear_nonce = pending_account_nonce
            .checked_add(1)
            .ok_or_else(|| anyhow!("pending account nonce overflows u64"))?;
        let (r, s, yp) = sign_eip7702_authorization(
            user_wallet,
            cfg.chain_id,
            "0x0000000000000000000000000000000000000000".parse()?,
            clear_nonce,
        )?;
        Some(json!({
            "chainId": cfg.chain_id,
            "address": "0x0000000000000000000000000000000000000000",
            "nonce": clear_nonce,
            "r": r,
            "s": s,
            "yParity": yp
        }))
    } else {
        None
    };

    let domain_json = json!({
        "name": cfg.eip712.name.as_ref().ok_or_else(|| anyhow!("domain.name"))?,
        "version": cfg.eip712.version.as_ref().ok_or_else(|| anyhow!("domain.version"))?,
        "chainId": cfg.chain_id,
        "verifyingContract": format!("{:#x}", cfg.eip712.verifying_contract.ok_or_else(|| anyhow!("domain.verifyingContract"))?),
    });

    let message_strings: Map<String, Value> = msg_map
        .into_iter()
        .map(|(k, v)| {
            let s = match v {
                Value::String(s) => s,
                _ => v.to_string(),
            };
            (k, Value::String(s))
        })
        .collect();

    Ok(json!({
        "version": 1,
        "metadata": {
            "network": cfg.network_name,
            "chainId": cfg.chain_id,
            "inkanAddress": format!("{:#x}", cfg.inkan_address),
            "delegate7702ContractAddress": format!("{:#x}", cfg.delegate7702),
            "userAddress": user_addr,
            "operation": operation,
            "deadlineUnix": deadline_unix.to_string(),
            "createdAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "includeClearAuth": include_clear_auth,
            "resolvedFrom": "offline"
        },
        "authorizations": {
            "install": {
                "chainId": cfg.chain_id,
                "address": format!("{:#x}", cfg.delegate7702),
                "nonce": pending_account_nonce,
                "r": install_r,
                "s": install_s,
                "yParity": install_yp
            },
            "clear": clear_auth
        },
        "intent": {
            "domain": domain_json,
            "types": eip712_types_bundle_output(),
            "primaryType": "SponsoredInkanCall",
            "message": message_strings,
            "signature": intent_sig_hex,
            "digest": format!("0x{}", hex::encode(digest_arr)),
            "callDataHash": format!("0x{}", hex::encode(call_data_hash))
        },
        "calldata": {
            "functionName": function_name,
            "selector": selector_hex,
            "sizeBytes": data.len(),
            "raw": calldata_hex,
            "decoded": decoded_val
        }
    }))
}

#[allow(clippy::too_many_arguments)]
async fn build_delegation_sponsor_bundle(
    cfg: &NetworkConfig,
    abi: &Abi,
    delegator_priv: &str,
    delegatee_priv: &str,
    delegatee_pub: &str,
    requires_delegatee_sig: bool,
    delegation_start: u64,
    delegation_end: u64,
    deadline_unix: u64,
    include_clear_auth: bool,
    pending_account_nonce: u64,
    delegate_intent_nonce: U256,
) -> Result<Value> {
    let func: &Function = abi
        .function("createDelegationEvent")
        .map_err(|_| anyhow!("createDelegationEvent not in embedded ABI"))?;

    let wallet = mk_wallet(delegator_priv, cfg.chain_id)?;
    let delegatee_wallet = mk_wallet(delegatee_priv, cfg.chain_id)?;

    let delegatee_pubkey_0x04 = normalize_0x_lower(&uncompressed_pubkey_0x04(&delegatee_wallet));
    let provided = normalize_0x_lower(delegatee_pub.trim());
    if delegatee_pubkey_0x04 != provided {
        anyhow::bail!("delegatee pubkey does not match delegatee private key");
    }

    let delegator_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
    let uuid16 = match parity_env("INKAN_SPONSOR_PARITY_APPLICATION_NONCE_HEX") {
        Ok(h) => bytes16_or_random(Some(h.trim()))?,
        Err(_) => bytes16_or_random(None)?,
    };

    let payload = vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&delegatee_pubkey_0x04)?,
        t_uint(delegation_start),
        t_uint(delegation_end),
        t_bool(requires_delegatee_sig),
        uuid16.clone(),
        t_address(cfg.inkan_address),
    ];
    let encoded = ethers_core::abi::encode(&payload);
    let msg_hash = keccak256(&encoded);
    let sig_delegator = sign_message_eip191(&wallet, msg_hash).await?;
    let sig_delegatee = sign_message_eip191(&delegatee_wallet, msg_hash).await?;

    let tuple_tokens = ethers_core::abi::Token::Tuple(vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&delegatee_pubkey_0x04)?,
        t_uint(delegation_start),
        t_uint(delegation_end),
        t_bool(requires_delegatee_sig),
        uuid16.clone(),
        t_address(cfg.inkan_address),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegator.r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegator.s)),
        ethers_core::abi::Token::Uint(U256::from(sig_delegator.v)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegatee.r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegatee.s)),
        ethers_core::abi::Token::Uint(U256::from(sig_delegatee.v)),
    ]);
    let data = encode_calldata(func, vec![tuple_tokens])?;

    let (_fname, decoded_one, _second) = decode_calldata_to_json(abi, &data)?;
    let decoded_val = match decoded_one {
        Some(DecodedOne::Delegation(d)) => serde_json::to_value(d)?,
        _ => anyhow::bail!("internal: expected delegation decode"),
    };

    finish_sponsor_bundle_from_calldata(
        cfg,
        &wallet,
        &data,
        "createDelegationEvent",
        "delegation",
        &cfg.selector_delegation,
        deadline_unix,
        pending_account_nonce,
        delegate_intent_nonce,
        include_clear_auth,
        decoded_val,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_revocation_sponsor_bundle(
    cfg: &NetworkConfig,
    abi: &Abi,
    revoker_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    revocation_start: u64,
    revocation_end: u64,
    deadline_unix: u64,
    include_clear_auth: bool,
    pending_account_nonce: u64,
    delegate_intent_nonce: U256,
) -> Result<Value> {
    let func: &Function = abi
        .function("createRevocationEvent")
        .map_err(|_| anyhow!("createRevocationEvent not in embedded ABI"))?;

    let wallet = mk_wallet(revoker_priv, cfg.chain_id)?;

    let (revokee_pubkey_0x04, must_zero_sigs, revokee_wallet_opt) = match (
        revokee_priv.trim().is_empty(),
        revokee_pub.trim().is_empty(),
    ) {
        (false, false) => {
            let computed = normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(
                revokee_priv,
                cfg.chain_id,
            )?));
            let provided = normalize_pubkey_to_uncompressed_0x04(revokee_pub)?;
            if computed != provided {
                anyhow::bail!(
                        "Inconsistent revokee private key and public key: pubkey does not match privkey."
                    );
            }
            (
                provided,
                false,
                Some(mk_wallet(revokee_priv, cfg.chain_id)?),
            )
        }
        (false, true) => (
            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(
                revokee_priv,
                cfg.chain_id,
            )?)),
            false,
            Some(mk_wallet(revokee_priv, cfg.chain_id)?),
        ),
        (true, false) => (
            normalize_pubkey_to_uncompressed_0x04(revokee_pub)?,
            true,
            None,
        ),
        (true, true) => anyhow::bail!("Provide revokee private key and/or revokee public key"),
    };

    let revoker_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
    let uuid16 = match parity_env("INKAN_SPONSOR_PARITY_APPLICATION_NONCE_HEX") {
        Ok(h) => bytes16_or_random(Some(h.trim()))?,
        Err(_) => bytes16_or_random(None)?,
    };

    let payload = vec![
        t_bytes(&revoker_pubkey)?,
        t_bytes(&revokee_pubkey_0x04)?,
        t_uint(revocation_start),
        t_uint(revocation_end),
        uuid16.clone(),
        t_address(cfg.inkan_address),
    ];
    let encoded = ethers_core::abi::encode(&payload);
    let msg_hash = keccak256(&encoded);
    let sig_revoker = sign_message_eip191(&wallet, msg_hash).await?;
    let (r_revoker, s_revoker, v_revoker) = (sig_revoker.r, sig_revoker.s, sig_revoker.v);
    let (r_revokee, s_revokee, v_revokee) = if must_zero_sigs {
        (U256::from(0u64), U256::from(0u64), 0u64)
    } else {
        let w = revokee_wallet_opt.as_ref().unwrap();
        let sig = sign_message_eip191(w, msg_hash).await?;
        (sig.r, sig.s, sig.v)
    };

    let tuple = ethers_core::abi::Token::Tuple(vec![
        t_bytes(&revoker_pubkey)?,
        t_bytes(&revokee_pubkey_0x04)?,
        t_uint(revocation_start),
        t_uint(revocation_end),
        uuid16.clone(),
        t_address(cfg.inkan_address),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(r_revoker)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(s_revoker)),
        ethers_core::abi::Token::Uint(U256::from(v_revoker)),
        ethers_core::abi::Token::FixedBytes(if must_zero_sigs {
            vec![0u8; 32]
        } else {
            u256_to_be32(r_revokee)
        }),
        ethers_core::abi::Token::FixedBytes(if must_zero_sigs {
            vec![0u8; 32]
        } else {
            u256_to_be32(s_revokee)
        }),
        ethers_core::abi::Token::Uint(U256::from(if must_zero_sigs { 0u64 } else { v_revokee })),
    ]);
    let data = encode_calldata(func, vec![tuple])?;

    let (_fname, decoded_one, _second) = decode_calldata_to_json(abi, &data)?;
    let decoded_val = match decoded_one {
        Some(DecodedOne::Revocation(d)) => serde_json::to_value(d)?,
        _ => anyhow::bail!("internal: expected revocation decode"),
    };

    finish_sponsor_bundle_from_calldata(
        cfg,
        &wallet,
        &data,
        "createRevocationEvent",
        "revocation",
        &cfg.selector_revocation,
        deadline_unix,
        pending_account_nonce,
        delegate_intent_nonce,
        include_clear_auth,
        decoded_val,
    )
    .await
}

async fn build_permanent_invalidation_sponsor_bundle(
    cfg: &NetworkConfig,
    abi: &Abi,
    privkey_to_invalidate: &str,
    deadline_unix: u64,
    include_clear_auth: bool,
    pending_account_nonce: u64,
    delegate_intent_nonce: U256,
) -> Result<Value> {
    let func: &Function = abi
        .function("createPermanentInvalidationEvent")
        .map_err(|_| anyhow!("createPermanentInvalidationEvent not in embedded ABI"))?;

    let wallet = mk_wallet(privkey_to_invalidate, cfg.chain_id)?;
    let invalidated_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
    let uuid16 = match parity_env("INKAN_SPONSOR_PARITY_APPLICATION_NONCE_HEX") {
        Ok(h) => bytes16_or_random(Some(h.trim()))?,
        Err(_) => bytes16_or_random(None)?,
    };

    let payload = vec![
        t_bytes(&invalidated_pubkey)?,
        uuid16.clone(),
        t_address(cfg.inkan_address),
    ];
    let encoded = ethers_core::abi::encode(&payload);
    let msg_hash = keccak256(&encoded);
    let sig = sign_message_eip191(&wallet, msg_hash).await?;
    let (r, s, v) = (sig.r, sig.s, sig.v);

    let tuple = ethers_core::abi::Token::Tuple(vec![
        t_bytes(&invalidated_pubkey)?,
        uuid16.clone(),
        t_address(cfg.inkan_address),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(s)),
        ethers_core::abi::Token::Uint(U256::from(v)),
    ]);
    let data = encode_calldata(func, vec![tuple])?;

    let (_fname, decoded_one, _second) = decode_calldata_to_json(abi, &data)?;
    let decoded_val = match decoded_one {
        Some(DecodedOne::Invalidation(d)) => serde_json::to_value(d)?,
        _ => anyhow::bail!("internal: expected permanent invalidation decode"),
    };

    finish_sponsor_bundle_from_calldata(
        cfg,
        &wallet,
        &data,
        "createPermanentInvalidationEvent",
        "invalidation",
        &cfg.selector_permanent_invalidation,
        deadline_unix,
        pending_account_nonce,
        delegate_intent_nonce,
        include_clear_auth,
        decoded_val,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_key_pair_replacement_sponsor_bundle(
    cfg: &NetworkConfig,
    abi: &Abi,
    owner_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    new_delegatee_priv: &str,
    requires_delegatee_sig_for_future_revocation: bool,
    revocation_start: u64,
    revocation_end: u64,
    delegation_start: u64,
    delegation_end: u64,
    deadline_unix: u64,
    include_clear_auth: bool,
    pending_account_nonce: u64,
    delegate_intent_nonce: U256,
) -> Result<Value> {
    let func: &Function = abi
        .function("createRevocationEventFollowedByDelegationEvent")
        .map_err(|_| {
            anyhow!("createRevocationEventFollowedByDelegationEvent not in embedded ABI")
        })?;

    let wallet = mk_wallet(owner_priv, cfg.chain_id)?;
    let new_delegatee_wallet = mk_wallet(new_delegatee_priv, cfg.chain_id)?;
    let delegator_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
    let new_delegatee_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&new_delegatee_wallet));

    let (revokee_pubkey_0x04, must_zero_revokee, revokee_wallet_opt) = match (
        revokee_priv.trim().is_empty(),
        revokee_pub.trim().is_empty(),
    ) {
        (false, false) => {
            let computed = normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(
                revokee_priv,
                cfg.chain_id,
            )?));
            let provided = normalize_pubkey_to_uncompressed_0x04(revokee_pub)?;
            if computed != provided {
                anyhow::bail!(
                        "Inconsistent revokee private key and public key: pubkey does not match privkey."
                    );
            }
            (
                provided,
                false,
                Some(mk_wallet(revokee_priv, cfg.chain_id)?),
            )
        }
        (false, true) => (
            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(
                revokee_priv,
                cfg.chain_id,
            )?)),
            false,
            Some(mk_wallet(revokee_priv, cfg.chain_id)?),
        ),
        (true, false) => (
            normalize_pubkey_to_uncompressed_0x04(revokee_pub)?,
            true,
            None,
        ),
        (true, true) => anyhow::bail!("Provide revokee private key and/or revokee public key"),
    };

    let delegation_nonce = bytes16_or_random(None)?;
    let revocation_nonce = bytes16_or_random(None)?;

    let delegation_payload = vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&new_delegatee_pubkey)?,
        t_uint(delegation_start),
        t_uint(delegation_end),
        t_bool(requires_delegatee_sig_for_future_revocation),
        delegation_nonce.clone(),
        t_address(cfg.inkan_address),
    ];
    let encoded_delegation = ethers_core::abi::encode(&delegation_payload);
    let delegation_hash = keccak256(&encoded_delegation);
    let sig_delegator_for_delegation = sign_message_eip191(&wallet, delegation_hash).await?;
    let sig_new_delegatee = sign_message_eip191(&new_delegatee_wallet, delegation_hash).await?;

    let revocation_payload = vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&revokee_pubkey_0x04)?,
        t_uint(revocation_start),
        t_uint(revocation_end),
        revocation_nonce.clone(),
        t_address(cfg.inkan_address),
    ];
    let encoded_revocation = ethers_core::abi::encode(&revocation_payload);
    let revocation_hash = keccak256(&encoded_revocation);
    let sig_revoker = sign_message_eip191(&wallet, revocation_hash).await?;
    let (r_revokee, s_revokee, v_revokee) = if must_zero_revokee {
        (U256::from(0u64), U256::from(0u64), 0u64)
    } else {
        let w = revokee_wallet_opt.as_ref().unwrap();
        let sig = sign_message_eip191(w, revocation_hash).await?;
        (sig.r, sig.s, sig.v)
    };

    let revocation_tuple = ethers_core::abi::Token::Tuple(vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&revokee_pubkey_0x04)?,
        t_uint(revocation_start),
        t_uint(revocation_end),
        revocation_nonce.clone(),
        t_address(cfg.inkan_address),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_revoker.r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_revoker.s)),
        ethers_core::abi::Token::Uint(U256::from(sig_revoker.v)),
        ethers_core::abi::Token::FixedBytes(if must_zero_revokee {
            vec![0u8; 32]
        } else {
            u256_to_be32(r_revokee)
        }),
        ethers_core::abi::Token::FixedBytes(if must_zero_revokee {
            vec![0u8; 32]
        } else {
            u256_to_be32(s_revokee)
        }),
        ethers_core::abi::Token::Uint(U256::from(if must_zero_revokee { 0u64 } else { v_revokee })),
    ]);
    let delegation_tuple = ethers_core::abi::Token::Tuple(vec![
        t_bytes(&delegator_pubkey)?,
        t_bytes(&new_delegatee_pubkey)?,
        t_uint(delegation_start),
        t_uint(delegation_end),
        t_bool(requires_delegatee_sig_for_future_revocation),
        delegation_nonce.clone(),
        t_address(cfg.inkan_address),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegator_for_delegation.r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_delegator_for_delegation.s)),
        ethers_core::abi::Token::Uint(U256::from(sig_delegator_for_delegation.v)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_new_delegatee.r)),
        ethers_core::abi::Token::FixedBytes(u256_to_be32(sig_new_delegatee.s)),
        ethers_core::abi::Token::Uint(U256::from(sig_new_delegatee.v)),
    ]);

    let data = encode_calldata(func, vec![revocation_tuple, delegation_tuple])?;
    let (_fname, decoded_a, decoded_b) = decode_calldata_to_json(abi, &data)?;
    let decoded_delegation = match decoded_a {
        Some(DecodedOne::Delegation(d)) => serde_json::to_value(d)?,
        _ => anyhow::bail!("internal: expected delegation decode for key pair replacement"),
    };
    let decoded_revocation = match decoded_b {
        Some(DecodedOne::Revocation(r)) => serde_json::to_value(r)?,
        _ => anyhow::bail!("internal: expected revocation decode for key pair replacement"),
    };
    let decoded_val = json!({
        "delegation": decoded_delegation,
        "revocation": decoded_revocation,
    });

    finish_sponsor_bundle_from_calldata(
        cfg,
        &wallet,
        &data,
        "createRevocationEventFollowedByDelegationEvent",
        "revocation+delegation",
        &cfg.selector_revocation_then_delegation,
        deadline_unix,
        pending_account_nonce,
        delegate_intent_nonce,
        include_clear_auth,
        decoded_val,
    )
    .await
}

fn sponsor_deadline_and_nonces() -> Result<(u64, u64, U256)> {
    let deadline: u64 = parity_env("INKAN_BUNDLE_DEADLINE_UNIX")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4_070_908_800);
    let pending_account_nonce: u64 = parity_env("INKAN_OFFLINE_PENDING_ACCOUNT_NONCE")
        .or_else(|_| parity_env("INKAN_OFFLINE_PENDING_NONCE"))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let delegate_intent_nonce: U256 = match parity_env("INKAN_OFFLINE_INTENT_NONCE") {
        Ok(s) => {
            if let Some(x) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                U256::from_str_radix(x, 16)?
            } else {
                U256::from_dec_str(s.trim())?
            }
        }
        Err(_) => U256::zero(),
    };
    Ok((deadline, pending_account_nonce, delegate_intent_nonce))
}

fn wrap_single_step_instruction_file(
    kind: &str,
    purpose: &str,
    network: &str,
    step: Value,
) -> Value {
    json!({
        "version": 1,
        "kind": kind,
        "purpose": purpose,
        "network": network,
        "stepCount": 1,
        "steps": [step],
    })
}

/// Build delegation instruction JSON (7702 sponsor bundle) in memory.
/// Caller decides whether to persist as an unpaid intent or feed into the
/// signed sponsor tx batch builder.
pub async fn build_delegation_instruction_doc(
    delegator_priv: &str,
    delegatee_priv: &str,
    require_delegatee_sig_revocation: bool,
    delegation_start: u64,
    delegation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<Value> {
    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();
    let abi = load_abi()?;
    let (deadline, _, _) = sponsor_deadline_and_nonces()?;
    let delegatee_wallet = mk_wallet(delegatee_priv, cfg.chain_id)?;
    let delegatee_pub = normalize_0x_lower(&uncompressed_pubkey_0x04(&delegatee_wallet));
    let step = build_delegation_sponsor_bundle(
        &cfg,
        &abi,
        delegator_priv,
        delegatee_priv,
        &delegatee_pub,
        require_delegatee_sig_revocation,
        delegation_start,
        delegation_end,
        deadline,
        true,
        pending_account_nonce,
        U256::from(delegate_intent_nonce),
    )
    .await?;
    Ok(wrap_single_step_instruction_file(
        "inkan_sponsored_delegation_file_v1",
        "Use this file for sponsor-paid or self-paid on-chain delegation (EIP-7702).",
        &network,
        step,
    ))
}

/// Build delegation instruction JSON (7702 sponsor bundle) and write it with README under `out_dir`.
#[allow(clippy::too_many_arguments)]
pub async fn write_delegation_instruction_artifacts(
    out_dir: &Path,
    delegator_priv: &str,
    delegatee_priv: &str,
    require_delegatee_sig_revocation: bool,
    delegation_start: u64,
    delegation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<PathBuf> {
    crate::core::secure_write::create_secret_dir_all(out_dir)
        .with_context(|| format!("create {}", out_dir.display()))?;
    let doc = build_delegation_instruction_doc(
        delegator_priv,
        delegatee_priv,
        require_delegatee_sig_revocation,
        delegation_start,
        delegation_end,
        pending_account_nonce,
        delegate_intent_nonce,
    )
    .await?;
    let delegator_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(delegator_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let delegatee_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(delegatee_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let onchain_filename = delegation_unpaid_filename(&delegator_x, &delegatee_x);
    let path = crate::core::util::unique_path(&out_dir.join(&onchain_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = crate::core::util::unique_path(&out_dir.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(
        include_str!("../assets/README_delegation_needs_payment.txt"),
        &onchain_filename,
    );
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Build revocation instruction JSON in memory.
pub async fn build_revocation_instruction_doc(
    revoker_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    revocation_start: u64,
    revocation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<Value> {
    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();
    let abi = load_abi()?;
    let (deadline, _, _) = sponsor_deadline_and_nonces()?;
    let step = build_revocation_sponsor_bundle(
        &cfg,
        &abi,
        revoker_priv,
        revokee_priv,
        revokee_pub,
        revocation_start,
        revocation_end,
        deadline,
        true,
        pending_account_nonce,
        U256::from(delegate_intent_nonce),
    )
    .await?;
    Ok(wrap_single_step_instruction_file(
        "inkan_sponsored_revocation_file_v1",
        "Use this file for sponsor-paid or self-paid on-chain revocation (EIP-7702).",
        &network,
        step,
    ))
}

/// Build revocation instruction JSON and write it with README under `out_dir`.
#[allow(clippy::too_many_arguments)]
pub async fn write_revocation_instruction_artifacts(
    out_dir: &Path,
    revoker_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    revocation_start: u64,
    revocation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<PathBuf> {
    crate::core::secure_write::create_secret_dir_all(out_dir)
        .with_context(|| format!("create {}", out_dir.display()))?;
    let doc = build_revocation_instruction_doc(
        revoker_priv,
        revokee_priv,
        revokee_pub,
        revocation_start,
        revocation_end,
        pending_account_nonce,
        delegate_intent_nonce,
    )
    .await?;
    let revoker_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(revoker_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let revokee_uncompressed = if revokee_pub.trim().is_empty() {
        derive_uncompressed_pubkey_from_priv(revokee_priv)?
    } else {
        revokee_pub.to_string()
    };
    let revokee_x = x_only_hex_from_uncompressed_0x04(&revokee_uncompressed)
        .map_err(|e| anyhow::anyhow!(e))?;
    let onchain_filename = revocation_unpaid_filename(&revoker_x, &revokee_x);
    let path = crate::core::util::unique_path(&out_dir.join(&onchain_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = crate::core::util::unique_path(&out_dir.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(
        include_str!("../assets/README_revocation_needs_payment.txt"),
        &onchain_filename,
    );
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Re-delegation (revocation + delegation combo) instruction JSON in memory.
#[allow(clippy::too_many_arguments)]
pub async fn build_redelegation_instruction_doc(
    revoker_redelegator_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    new_delegatee_priv: &str,
    require_delegatee_sig_revocation: bool,
    revocation_start: u64,
    revocation_end: u64,
    delegation_start: u64,
    delegation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<Value> {
    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();
    let abi = load_abi()?;
    let (deadline, _, _) = sponsor_deadline_and_nonces()?;
    let step = build_key_pair_replacement_sponsor_bundle(
        &cfg,
        &abi,
        revoker_redelegator_priv,
        revokee_priv,
        revokee_pub,
        new_delegatee_priv,
        require_delegatee_sig_revocation,
        revocation_start,
        revocation_end,
        delegation_start,
        delegation_end,
        deadline,
        true,
        pending_account_nonce,
        U256::from(delegate_intent_nonce),
    )
    .await?;
    Ok(wrap_single_step_instruction_file(
        "inkan_sponsored_redelegation_file_v1",
        "Use this file for sponsor-paid or self-paid on-chain re-delegation (revocation + delegation, EIP-7702).",
        &network,
        step,
    ))
}

/// Re-delegation (revocation + delegation combo, EIP-7702 sponsor bundle), same calldata family as key-pair replacement.
#[allow(clippy::too_many_arguments)]
pub async fn write_redelegation_instruction_artifacts(
    out_dir: &Path,
    revoker_redelegator_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    new_delegatee_priv: &str,
    require_delegatee_sig_revocation: bool,
    revocation_start: u64,
    revocation_end: u64,
    delegation_start: u64,
    delegation_end: u64,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<PathBuf> {
    crate::core::secure_write::create_secret_dir_all(out_dir)
        .with_context(|| format!("create {}", out_dir.display()))?;
    let doc = build_redelegation_instruction_doc(
        revoker_redelegator_priv,
        revokee_priv,
        revokee_pub,
        new_delegatee_priv,
        require_delegatee_sig_revocation,
        revocation_start,
        revocation_end,
        delegation_start,
        delegation_end,
        pending_account_nonce,
        delegate_intent_nonce,
    )
    .await?;
    let revoker_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(revoker_redelegator_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    // `revokee_pub` may be empty when the caller has only the
    // revokee's privkey (test path); fall back to deriving from the
    // privkey if so.
    let revokee_uncompressed = if revokee_pub.trim().is_empty() {
        derive_uncompressed_pubkey_from_priv(revokee_priv)?
    } else {
        revokee_pub.to_string()
    };
    let revokee_x = x_only_hex_from_uncompressed_0x04(&revokee_uncompressed)
        .map_err(|e| anyhow::anyhow!(e))?;
    let new_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(new_delegatee_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let onchain_filename = redelegation_unpaid_filename(&revoker_x, &revokee_x, &new_x);
    let path = crate::core::util::unique_path(&out_dir.join(&onchain_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = crate::core::util::unique_path(&out_dir.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(
        include_str!("../assets/README_redelegation_needs_payment.txt"),
        &onchain_filename,
    );
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Build key-pair replacement instruction JSON in memory.
pub async fn build_key_pair_replacement_instruction_doc(
    revoker_redelegator_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    new_delegatee_priv: &str,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<Value> {
    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();
    let abi = load_abi()?;
    let (deadline, _, _) = sponsor_deadline_and_nonces()?;
    // Quick KPR keeps the contract's zero sentinels for all four
    // temporal fields; only Build Re-delegation threads custom values.
    let step = build_key_pair_replacement_sponsor_bundle(
        &cfg,
        &abi,
        revoker_redelegator_priv,
        revokee_priv,
        revokee_pub,
        new_delegatee_priv,
        false,
        0u64,
        0u64,
        0u64,
        0u64,
        deadline,
        true,
        pending_account_nonce,
        U256::from(delegate_intent_nonce),
    )
    .await?;
    // Quick KPR and Build Re-delegation produce the same on-chain transaction
    // (selector `createRevocationEventFollowedByDelegationEvent`); the JSON
    // `kind` and `purpose` both describe the transaction shape, not the
    // originating UI flow, so both flows emit identical envelope metadata.
    Ok(wrap_single_step_instruction_file(
        "inkan_sponsored_redelegation_file_v1",
        "Use this file for sponsor-paid or self-paid on-chain re-delegation (revocation + delegation, EIP-7702).",
        &network,
        step,
    ))
}

/// Build key-pair replacement instruction JSON and write it with README under `out_dir`.
pub async fn write_key_pair_replacement_instruction_artifacts(
    out_dir: &Path,
    revoker_redelegator_priv: &str,
    revokee_priv: &str,
    revokee_pub: &str,
    new_delegatee_priv: &str,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<PathBuf> {
    crate::core::secure_write::create_secret_dir_all(out_dir)
        .with_context(|| format!("create {}", out_dir.display()))?;
    let doc = build_key_pair_replacement_instruction_doc(
        revoker_redelegator_priv,
        revokee_priv,
        revokee_pub,
        new_delegatee_priv,
        pending_account_nonce,
        delegate_intent_nonce,
    )
    .await?;
    // Key-pair replacement is the same combo-shape as re-delegation
    // (revoke X, install Y); reuse the same self-describing filename.
    let revoker_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(revoker_redelegator_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    // `revokee_pub` may be empty when the caller has only privkey.
    let revokee_uncompressed = if revokee_pub.trim().is_empty() {
        derive_uncompressed_pubkey_from_priv(revokee_priv)?
    } else {
        revokee_pub.to_string()
    };
    let revokee_x = x_only_hex_from_uncompressed_0x04(&revokee_uncompressed)
        .map_err(|e| anyhow::anyhow!(e))?;
    let new_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(new_delegatee_priv)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    // Quick KPR and Build Re-delegation emit the same on-chain transaction
    // (same envelope `kind`), so this test helper reuses the redelegation
    // README rather than the legacy KPR-specific one.
    let onchain_filename = redelegation_unpaid_filename(&revoker_x, &revokee_x, &new_x);
    let path = crate::core::util::unique_path(&out_dir.join(&onchain_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = crate::core::util::unique_path(&out_dir.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(
        include_str!("../assets/README_redelegation_needs_payment.txt"),
        &onchain_filename,
    );
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Build permanent invalidation instruction JSON in memory.
pub async fn build_permanent_invalidation_instruction_doc(
    privkey_to_invalidate: &str,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<Value> {
    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();
    let abi = load_abi()?;
    let (deadline, _, _) = sponsor_deadline_and_nonces()?;
    let step = build_permanent_invalidation_sponsor_bundle(
        &cfg,
        &abi,
        privkey_to_invalidate,
        deadline,
        true,
        pending_account_nonce,
        U256::from(delegate_intent_nonce),
    )
    .await?;
    Ok(wrap_single_step_instruction_file(
        "inkan_sponsored_permanent_invalidation_file_v1",
        "Use this file for sponsor-paid or self-paid on-chain permanent invalidation (EIP-7702).",
        &network,
        step,
    ))
}

/// Build permanent invalidation instruction JSON and write it with README under `out_dir`.
pub async fn write_permanent_invalidation_instruction_artifacts(
    out_dir: &Path,
    privkey_to_invalidate: &str,
    pending_account_nonce: u64,
    delegate_intent_nonce: u64,
) -> Result<PathBuf> {
    crate::core::secure_write::create_secret_dir_all(out_dir)
        .with_context(|| format!("create {}", out_dir.display()))?;
    let doc = build_permanent_invalidation_instruction_doc(
        privkey_to_invalidate,
        pending_account_nonce,
        delegate_intent_nonce,
    )
    .await?;
    let key_x = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(privkey_to_invalidate)?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let onchain_filename = permanent_invalidation_unpaid_filename(&key_x);
    let path = crate::core::util::unique_path(&out_dir.join(&onchain_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = crate::core::util::unique_path(&out_dir.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(
        include_str!("../assets/README_permanent_invalidation_needs_payment.txt"),
        &onchain_filename,
    );
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Build one sponsor authorization JSON (Rust, no Node),
/// optional `sponsor_bundle_inputs/*.json` and optional `sponsor_bundles_out/*.json`,
/// under `draft.tx_out_dir`.
struct IdentityCreationEnvelopeBuild {
    authorization_doc: Value,
    network: String,
    sponsor_dir: Option<PathBuf>,
    bundles_dir: Option<PathBuf>,
    input_paths: Vec<PathBuf>,
    per_leg_bundle_paths: Vec<PathBuf>,
    errors: Vec<String>,
}

async fn build_identity_creation_envelope(
    draft: &DraftIdentity,
    debug_tx_dir: Option<&Path>,
) -> Result<IdentityCreationEnvelopeBuild> {
    let emit_inputs = debug_tx_dir.is_some() && Defaults::SPONSOR_EMIT_INPUT_FILES;
    let sponsor_dir = debug_tx_dir.map(|tx_dir| tx_dir.join("sponsor_bundle_inputs"));
    if let Some(sponsor_dir) = sponsor_dir.as_ref().filter(|_| emit_inputs) {
        crate::core::secure_write::create_secret_dir_all(sponsor_dir)
            .with_context(|| format!("create {}", sponsor_dir.display()))?;
    }

    let (deadline, pending_account_nonce, delegate_intent_nonce) = sponsor_deadline_and_nonces()?;

    let n = draft.key_records.len();
    if n < 2 {
        anyhow::bail!("internal error: chain length must be at least 2");
    }

    let cfg = load_network_config()?;
    let network = cfg.network_name.clone();

    let abi = load_abi()?;

    let mut input_paths: Vec<PathBuf> = Vec::new();
    let emit_per_leg = debug_tx_dir.is_some() && Defaults::SPONSOR_EMIT_PER_LEG_FILES;
    let bundles_dir = debug_tx_dir.map(|tx_dir| tx_dir.join("sponsor_bundles_out"));
    if let Some(bundles_dir) = bundles_dir.as_ref().filter(|_| emit_per_leg) {
        crate::core::secure_write::create_secret_dir_all(bundles_dir)
            .with_context(|| format!("create {}", bundles_dir.display()))?;
    }

    let mut per_leg_bundle_paths: Vec<PathBuf> = Vec::new();
    let mut all_leg_bundles: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for i in 0..(n - 1) {
        let delegator = &draft.key_records[i];
        let delegatee = &draft.key_records[i + 1];
        if emit_inputs {
            // Debug-only output. Built inside the gate so the release
            // path never clones the private keys into a non-zeroizing
            // `serde_json::Value` — those heap strings would be freed
            // unwiped.
            let input = json!({
                "_comment": format!(
                    "Auto-generated delegation leg {} for sponsored EIP-7702 bundle (delegator = chain key {}).",
                    i, i
                ),
                "network": network,
                "userPrivateKey": delegator.privateKeyHex,
                "deadlineUnix": deadline,
                "includeClearAuth": true,
                "operation": {
                    "kind": "delegation",
                    "params": {
                        "delegatee": {
                            "pubkey": delegatee.publicKeyUncompressed0x04,
                            "privateKey": delegatee.privateKeyHex
                        },
                        "doesRevocationRequireDelegateeSignature": false
                    }
                },
                "offline": {
                    "pendingAccountNonce": pending_account_nonce,
                    "delegateIntentNonce": delegate_intent_nonce.to_string()
                }
            });
            let sponsor_dir = sponsor_dir
                .as_ref()
                .ok_or_else(|| anyhow!("internal: missing sponsor input directory"))?;
            let path = sponsor_dir.join(format!("delegation_leg_{:02}_input.json", i));
            write_secret_atomic(&path, serde_json::to_string_pretty(&input)?.as_bytes())
                .with_context(|| format!("write {}", path.display()))?;
            input_paths.push(path);
        }

        // Identity-creation chain legs keep the contract's zero
        // sentinels for the avowal window (golden fixture pins this).
        match build_delegation_sponsor_bundle(
            &cfg,
            &abi,
            &delegator.privateKeyHex,
            &delegatee.privateKeyHex,
            &delegatee.publicKeyUncompressed0x04,
            false,
            0u64,
            0u64,
            deadline,
            true,
            pending_account_nonce,
            delegate_intent_nonce,
        )
        .await
        {
            Ok(bundle) => {
                if emit_per_leg {
                    let bundles_dir = bundles_dir
                        .as_ref()
                        .ok_or_else(|| anyhow!("internal: missing per-leg bundle directory"))?;
                    let out = bundles_dir.join(format!("delegation_leg_{:02}_bundle.json", i));
                    write_secret_atomic(&out, serde_json::to_string_pretty(&bundle)?.as_bytes())
                        .with_context(|| format!("write {}", out.display()))?;
                    per_leg_bundle_paths.push(out);
                }
                all_leg_bundles.push(bundle);
            }
            Err(e) => {
                errors.push(format!("leg {i}: {e:#}"));
            }
        }
    }

    let authorization_doc = json!({
        "version": 1,
        "kind": "inkan_sponsored_identity_creation_file_v1",
        "purpose": "Use this file for sponsor-paid or self-paid on-chain identity creation (EIP-7702).",
        "identityName": draft.identity_name.clone(),
        "network": network,
        "stepCount": all_leg_bundles.len(),
        "steps": all_leg_bundles,
    });

    Ok(IdentityCreationEnvelopeBuild {
        authorization_doc,
        network,
        sponsor_dir: if emit_inputs { sponsor_dir } else { None },
        bundles_dir: if emit_per_leg { bundles_dir } else { None },
        input_paths,
        per_leg_bundle_paths,
        errors,
    })
}

pub async fn build_sponsored_identity_creation_envelope(draft: &DraftIdentity) -> Result<Value> {
    let build = build_identity_creation_envelope(draft, None).await?;
    if !build.errors.is_empty() {
        anyhow::bail!("{}", build.errors.join("\n"));
    }
    Ok(build.authorization_doc)
}

pub async fn generate_sponsored_bundle_artifacts(draft: &DraftIdentity) -> Result<String> {
    let tx_dir = Path::new(&draft.tx_out_dir);
    let build = build_identity_creation_envelope(draft, Some(tx_dir)).await?;
    // Fail CLOSED on any leg error, like the in-memory sibling
    // `build_sponsored_identity_creation_envelope` above. Writing the
    // partial envelope instead (as this path once did) produced a
    // self-consistent file with fewer steps than the intended chain —
    // it verified clean, the caller discarded the summary carrying the
    // error text, and the user could pay a sponsor to put a TRUNCATED
    // identity chain on-chain with no warning shown.
    if !build.errors.is_empty() {
        anyhow::bail!(
            "identity-creation envelope incomplete — {} of {} delegation leg(s) failed:\n{}",
            build.errors.len(),
            draft.key_records.len().saturating_sub(1),
            build.errors.join("\n")
        );
    }
    let authorization_path = crate::core::util::unique_path(&tx_dir.join(
        crate::core::identity_artifacts::identity_creation_unpaid_filename(
            &draft.identity_name,
        ),
    ))?;
    write_secret_atomic(
        &authorization_path,
        serde_json::to_string_pretty(&build.authorization_doc)?.as_bytes(),
    )
    .with_context(|| format!("write {}", authorization_path.display()))?;

    finish_outputs_and_summary(
        draft,
        tx_dir,
        build.sponsor_dir.as_deref(),
        &authorization_path,
        build.bundles_dir.as_deref(),
        &build.network,
        build.input_paths,
        build.per_leg_bundle_paths,
    )
}

fn finish_outputs_and_summary(
    draft: &DraftIdentity,
    tx_dir: &Path,
    sponsor_dir: Option<&Path>,
    authorization_path: &Path,
    bundles_dir: Option<&Path>,
    network: &str,
    input_paths: Vec<PathBuf>,
    per_leg_bundle_paths: Vec<PathBuf>,
) -> Result<String> {
    let emit_per_leg = Defaults::SPONSOR_EMIT_PER_LEG_FILES;
    let _ = draft;
    let _ = tx_dir;
    let _ = network;
    let _ = input_paths;
    let _ = per_leg_bundle_paths;

    if let Some(sdir) = sponsor_dir {
        let readme_path = sdir.join("README_sponsor_bundle_inputs.txt");
        write_secret_atomic(
            &readme_path,
            br#"Per-leg JSON inputs (optional debug output) and native Rust sponsor artifacts.

Chain / Inkan / delegate / EIP-712 / selector values are read only from src/defaults.rs
(`Defaults` sponsor block). Edit those constants when your deployment changes.

Optional environment overrides:
  INKAN_BUNDLE_DEADLINE_UNIX           SponsoredInkanCall deadline (unix seconds)
  INKAN_OFFLINE_PENDING_ACCOUNT_NONCE  User EOA nonce at sponsor submit time (default 0)
  INKAN_OFFLINE_INTENT_NONCE           Intent nonce (decimal or 0x hex; default 0)

The management utility binary builds sponsor bundles in-process (no Node.js).

Outputs:
  ../onchain_identity_creation_instruction_unpaid.json
"#,
        )
        .with_context(|| format!("write {}", readme_path.display()))?;
    }

    let mut summary = String::new();
    summary.push_str("Sponsored EIP-7702 artifacts:\n");
    if let Some(sdir) = sponsor_dir {
        summary.push_str(&format!("  • Optional input JSONs: {}\n", sdir.display()));
    }
    summary.push_str(&format!(
        "  • File to submit for on-chain identity creation: {}\n",
        authorization_path.display()
    ));
    if let (true, Some(per_leg_dir)) = (emit_per_leg, bundles_dir) {
        summary.push_str(&format!(
            "  • Per-leg bundle output dir: {}\n",
            per_leg_dir.display()
        ));
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethers_core::types::Address;

    #[test]
    fn eip7702_auth_hash_matches_viem_fixture() {
        let addr: Address = "0x0000000000000000000000000000000000000001"
            .parse()
            .unwrap();
        let h = hash_eip7702_authorization(1, addr, 0);
        let expect = "2216aea7e61e80bba961c4027590211dc389f03bb7c8af05b1b77b767f7564dd";
        assert_eq!(hex::encode(h), expect);
    }
}
