use anyhow::{anyhow, Context, Result};
use ethers_core::abi::{Abi, Function};
use ethers_core::types::Address;
use ethers_core::types::U256;
use ethers_signers::{LocalWallet, Signer};
use serde_json::json;
use zeroize::Zeroize;

// NEW: for signing a native transfer locally (no helper)
use ethers_core::types::{
    transaction::eip1559::Eip1559TransactionRequest,
    transaction::eip2718::TypedTransaction,
    NameOrAddress, Bytes,
};

// ⬇️ Decoders (without DecodedTxOut) …
use crate::core::decoder::{build_decoded, build_decoded_for_combo};
// ⬇️ …and bring DecodedTxOut from types (public)
use crate::core::types::DecodedTxOut;

use crate::core::encoding::{bytes16_or_random, encode_calldata, t_address, t_bool, t_bytes, t_uint};
use crate::core::key::uncompressed_pubkey_0x04;
use crate::core::signing::{sign_eip1559, sign_message_eip191};
use crate::core::types::{BatchEntryOut, Item};
use crate::core::util::{parse_addr, u256_to_be32, parse_u256_any};

// NEW: shared key helpers factored out of this module
use crate::core::key_utils::{
    privkey_bytes_from_input,
    normalize_pubkey_to_uncompressed_0x04,
    normalize_0x_lower,
};

/// Options for the batch signer subcommand
#[derive(Clone, Debug)]
pub struct BatchOpts {
    pub gas_limit: String,
    pub max_fee_per_gas: String,
    pub max_priority_fee_per_gas: String,
}

// NOTE: privkey_bytes_from_input, normalize_pubkey_to_uncompressed_0x04,
// and normalize_0x_lower have been moved to crate::key_utils and are now
// shared with other modules (e.g., UI screens for validation).

/// Build a minimal DecodedTxOut for a **native ETH transfer** (no calldata).
fn decoded_out_for_native(
    from: Address,
    to: Address,
    chain_id: u64,
    nonce: u64,
    value_wei: U256,
    gas_limit: U256,
    max_fee: U256,
    max_prio: U256,
) -> Result<DecodedTxOut> {
    // Shape matches what build_filename_for_any_tx expects.
    let v = json!({
        "function": "ethTransfer",
        "from": format!("{:#x}", from),
        "to":   format!("{:#x}", to),
        "chainId": chain_id,
        "nonce": nonce,
        "valueWei": value_wei.to_string(),
        "gasLimit": gas_limit.to_string(),
        "maxFeePerGas": max_fee.to_string(),
        "maxPriorityFeePerGas": max_prio.to_string(),
        "data": "0x"
    });
    let out: DecodedTxOut = serde_json::from_value(v)?;
    Ok(out)
}

/// Build the struct payload, sign, and assemble calldata for each function
pub async fn process_item(abi: &Abi, opts: &BatchOpts, it: &Item) -> Result<BatchEntryOut> {
    // Normalize and canonicalize the function selector
    let func_name_raw = it.function_to_call.as_str();
    let func_key = func_name_raw.trim().to_ascii_lowercase();

    // Common params
    let chain_id = it.chain_id.unwrap_or(31337);
    let nonce_tx = it.nonce.unwrap_or(0);
    // NOTE: do not parse contract address yet; ethTransfer has no contract.
    let gas_limit = &opts.gas_limit;
    let max_fee = &opts.max_fee_per_gas;
    let max_prio = &opts.max_priority_fee_per_gas;

    // Helper to make a wallet from a hex or nsec input
    let mk_wallet = |input: &str| -> Result<LocalWallet> {
        let mut sk_bytes = privkey_bytes_from_input(input)?;
        let sk = k256::ecdsa::SigningKey::from_slice(&sk_bytes)
            .context("invalid secp256k1 secret key (out of range or zero)")?;
        sk_bytes.zeroize(); // Explicitly clear private key bytes from memory
        Ok(LocalWallet::from(sk).with_chain_id(chain_id))
    };

    // === EARLY BRANCH: plain ETH transfer (no ABI, no contract address) ===
    // Accept common variants to avoid caller mismatch.
    if matches!(func_key.as_str(), "ethtransfer" | "eth_transfer") {
        // Sender private key
        let sender_pk = it
            .type_a_privkey_x
            .as_ref()
            .ok_or_else(|| anyhow!("TYPE_A_PRIVKEY_X (sender privkey) required"))?;
        let wallet = mk_wallet(sender_pk)?;

        // Recipient (we reuse TYPE_A_PUBKEY_Y to carry 0x-address)
        let recip_str = it
            .type_a_pubkey_y
            .as_ref()
            .ok_or_else(|| anyhow!("TYPE_A_PUBKEY_Y (recipient address) required"))?;
        let recip_addr: Address = parse_addr(recip_str)?;

        // Amount (prefer AMOUNT_WEI; optionally fall back to AMOUNT_ETH; do NOT use TYPE_A_UINT_X)
        let amount_wei: U256 = if let Some(s) = it.amount_wei.as_deref() {
            // accepts decimal (e.g., "20000000000000000000") or 0x-hex via your existing parser
            parse_u256_any(s)?
        } else if let Some(s_eth) = it.amount_eth.as_deref() {
            // Convert decimal ETH string -> wei (scale by 1e18) without floating point
            // Accepts formats like "20", "0.5", "1.2345"
            let s = s_eth.trim();
            if s.is_empty() {
                return Err(anyhow!("AMOUNT_ETH cannot be empty"));
            }
            let (int_part, frac_part) = match s.split_once('.') {
                Some((i, f)) => (i, f),
                None => (s, ""),
            };

            // ensure digits only
            if !int_part.chars().all(|c| c.is_ascii_digit())
                || !frac_part.chars().all(|c| c.is_ascii_digit())
            {
                return Err(anyhow!(
                    "AMOUNT_ETH must be a decimal number (digits and at most one '.')"
                ));
            }

            // normalize fractional part to exactly 18 decimals
            if frac_part.len() > 18 {
                return Err(anyhow!("AMOUNT_ETH has more than 18 decimal places"));
            }
            let mut frac = frac_part.to_string();
            while frac.len() < 18 {
                frac.push('0');
            }

            // concatenate and parse as wei
            let wei_dec = if int_part.is_empty() {
                format!("0{}", frac)
            } else {
                format!("{}{}", int_part, frac)
            };
            parse_u256_any(&wei_dec)?
        } else {
            return Err(anyhow!(
                "Provide AMOUNT_WEI (preferred) or AMOUNT_ETH for ethTransfer; do not use TYPE_A_UINT_X"
            ));
        };

        // Parse numeric fee/gas fields (opts are strings)
        let gas_u256 = parse_u256_any(gas_limit)?;
        let max_fee_u256 = parse_u256_any(max_fee)?;
        let max_prio_u256 = parse_u256_any(max_prio)?;

        // Build EIP-1559 tx (value transfer; empty data)
        let tx = Eip1559TransactionRequest {
            from: None,
            to: Some(NameOrAddress::Address(recip_addr)),
            value: Some(amount_wei),
            data: Some(Bytes::from(Vec::<u8>::new())),
            nonce: Some(nonce_tx.into()),
            gas: Some(gas_u256),
            max_fee_per_gas: Some(max_fee_u256),
            max_priority_fee_per_gas: Some(max_prio_u256),
            access_list: Default::default(),
            chain_id: Some(chain_id.into()),
        };
        let typed: TypedTransaction = tx.into();

        // Sign locally and produce raw RLP. Pass through the low-s
        // normalization wrapper for parity with every other wallet-sign
        // call site (defense-in-depth — `k256` already produces low-s
        // by default, but we don't want to be the one site that drifts
        // if a future library swap changes that).
        let sig = crate::core::signing::normalize_signature_low_s(
            wallet.sign_transaction(&typed).await?,
        );
        let raw_bytes = typed.rlp_signed(&sig);
        let raw_hex = format!("0x{}", hex::encode(raw_bytes));

        // Build a DecodedTxOut *without* calling the contract decoder (no calldata).
        let decoded = decoded_out_for_native(
            wallet.address(),
            recip_addr,
            chain_id,
            nonce_tx,
            amount_wei,
            gas_u256,
            max_fee_u256,
            max_prio_u256,
        )?;

        return Ok(BatchEntryOut {
            signed_tx: raw_hex,
            decoded_tx: decoded,
        });
    }
    // === END ETH transfer branch ===

    // Use Abi::function() (unique names in this ABI)
    let func: &Function = abi
        .function(func_name_raw)
        .map_err(|_| anyhow!("function '{}' not in embedded ABI", func_name_raw))?;

    // Only parse contract address if we're doing a contract call
    let to_addr: Address = parse_addr(&it.contract_address)?;

    // Switch on function
    let (_data, signed_tx_hex, decoded) = match func_name_raw {
        "createDelegationEvent" => {
            let owner_pk = it
                .type_a_privkey_x
                .as_ref()
                .ok_or_else(|| anyhow!("TYPE_A_PRIVKEY_X required"))?;
            let wallet = mk_wallet(owner_pk)?;

            // delegatee (allow both privkey+pubkey, check for consistency, normalize pubkey)
            let (delegatee_pubkey_0x04, must_zero_sigs, delegatee_wallet_opt) =
                match (&it.type_a_privkey_y, &it.type_a_pubkey_y) {
                    (Some(pk), Some(pubk)) if !pk.is_empty() && !pubk.is_empty() => {
                        let computed =
                            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?));
                        let provided = normalize_pubkey_to_uncompressed_0x04(pubk)?;
                        if computed != provided {
                            return Err(anyhow!(
                                "Inconsistent DELEGATEE_PRIVKEY and DELEGATEE_PUBKEY: the provided pubkey does not match the given privkey."
                            ));
                        }
                        (provided, false, Some(mk_wallet(pk)?))
                    }
                    (Some(pk), _) if !pk.is_empty() => (
                        normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?)),
                        false,
                        Some(mk_wallet(pk)?),
                    ),
                    (_, Some(pubk)) if !pubk.is_empty() => {
                        (normalize_pubkey_to_uncompressed_0x04(pubk)?, true, None)
                    }
                    _ => return Err(anyhow!("Provide TYPE_A_PRIVKEY_Y or TYPE_A_PUBKEY_Y")),
                };

            let delegator_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
            let delegation_start = it.type_a_uint_x.unwrap_or(0);
            let delegation_end = it.type_a_uint_y.unwrap_or(0);
            let requires_delegatee_sig =
                it.type_a_boolean.as_deref().unwrap_or("false") == "true";
            let uuid16 = bytes16_or_random(it.inkan_application_nonce_hex.as_deref())?;

            // off-chain payload
            let payload = vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&delegatee_pubkey_0x04)?,
                t_uint(delegation_start),
                t_uint(delegation_end),
                t_bool(requires_delegatee_sig),
                uuid16.clone(),
                t_address(to_addr),
            ];
            let encoded = ethers_core::abi::encode(&payload);
            let msg_hash = ethers_core::utils::keccak256(encoded);
            let sig_delegator = sign_message_eip191(&wallet, msg_hash).await?;

            let (r_delegator, s_delegator, v_delegator) =
                (sig_delegator.r, sig_delegator.s, sig_delegator.v);
            let (r_delegatee, s_delegatee, v_delegatee) = if must_zero_sigs {
                (U256::from(0u64), U256::from(0u64), 0u64)
            } else {
                let w = delegatee_wallet_opt.as_ref().unwrap();
                let sig = sign_message_eip191(w, msg_hash).await?;
                (sig.r, sig.s, sig.v)
            };

            let tuple_tokens = ethers_core::abi::Token::Tuple(vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&delegatee_pubkey_0x04)?,
                t_uint(delegation_start),
                t_uint(delegation_end),
                t_bool(requires_delegatee_sig),
                uuid16.clone(),
                t_address(to_addr),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(r_delegator)),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(s_delegator)),
                ethers_core::abi::Token::Uint(U256::from(v_delegator)),
                ethers_core::abi::Token::FixedBytes(if must_zero_sigs {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(r_delegatee)
                }),
                ethers_core::abi::Token::FixedBytes(if must_zero_sigs {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(s_delegatee)
                }),
                ethers_core::abi::Token::Uint(U256::from(if must_zero_sigs {
                    0u64
                } else {
                    v_delegatee
                })),
            ]);
            let data = encode_calldata(func, vec![tuple_tokens])?;
            let (raw, _typed) = sign_eip1559(
                &wallet,
                chain_id,
                to_addr,
                nonce_tx,
                gas_limit,
                max_fee,
                max_prio,
                data.clone(),
            )
            .await?;
            let decoded = build_decoded(&raw, &to_addr, &data, abi)?;
            (data, raw, decoded)
        }

        "createRevocationEvent" => {
            let owner_pk = it
                .type_b_privkey_x
                .as_ref()
                .ok_or_else(|| anyhow!("TYPE_B_PRIVKEY_X required"))?;
            let wallet = mk_wallet(owner_pk)?;

            // revokee (allow both privkey+pubkey, check for consistency, normalize pubkey)
            let (revokee_pubkey_0x04, must_zero_sigs, revokee_wallet_opt) =
                match (&it.type_b_privkey_y, &it.type_b_pubkey_y) {
                    (Some(pk), Some(pubk)) if !pk.is_empty() && !pubk.is_empty() => {
                        let computed =
                            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?));
                        let provided = normalize_pubkey_to_uncompressed_0x04(pubk)?;
                        if computed != provided {
                            return Err(anyhow!(
                                "Inconsistent REVOKEE_PRIVKEY and REVOKEE_PUBKEY: the provided pubkey does not match the given privkey."
                            ));
                        }
                        (provided, false, Some(mk_wallet(pk)?))
                    }
                    (Some(pk), _) if !pk.is_empty() => (
                        normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?)),
                        false,
                        Some(mk_wallet(pk)?),
                    ),
                    (_, Some(pubk)) if !pubk.is_empty() => {
                        (normalize_pubkey_to_uncompressed_0x04(pubk)?, true, None)
                    }
                    _ => return Err(anyhow!("Provide TYPE_B_PRIVKEY_Y or TYPE_B_PUBKEY_Y")),
                };

            let revoker_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
            let start = it.type_b_uint_x.unwrap_or(0);
            let end = it.type_b_uint_y.unwrap_or(0);
            let uuid16 = bytes16_or_random(it.inkan_application_nonce_hex.as_deref())?;
            let payload = vec![
                t_bytes(&revoker_pubkey)?,
                t_bytes(&revokee_pubkey_0x04)?,
                t_uint(start),
                t_uint(end),
                uuid16.clone(),
                t_address(to_addr),
            ];
            let encoded = ethers_core::abi::encode(&payload);
            let msg_hash = ethers_core::utils::keccak256(encoded);
            let sig_revoker = sign_message_eip191(&wallet, msg_hash).await?;
            let (r_revoker, s_revoker, v_revoker) =
                (sig_revoker.r, sig_revoker.s, sig_revoker.v);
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
                t_uint(start),
                t_uint(end),
                uuid16.clone(),
                t_address(to_addr),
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
                ethers_core::abi::Token::Uint(U256::from(if must_zero_sigs {
                    0u64
                } else {
                    v_revokee
                })),
            ]);
            let data = encode_calldata(func, vec![tuple])?;
            let (raw, _typed) = sign_eip1559(
                &wallet,
                chain_id,
                to_addr,
                nonce_tx,
                gas_limit,
                max_fee,
                max_prio,
                data.clone(),
            )
            .await?;
            let decoded = build_decoded(&raw, &to_addr, &data, abi)?;
            (data, raw, decoded)
        }

        "createPermanentInvalidationEvent" => {
            let owner_pk = it
                .type_c_privkey_x
                .as_ref()
                .ok_or_else(|| anyhow!("TYPE_C_PRIVKEY_X required"))?;
            let wallet = mk_wallet(owner_pk)?;
            let invalidated_pubkey =
                normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
            let uuid16 = bytes16_or_random(it.inkan_application_nonce_hex.as_deref())?;
            let payload = vec![
                t_bytes(&invalidated_pubkey)?,
                uuid16.clone(),
                t_address(to_addr),
            ];
            let encoded = ethers_core::abi::encode(&payload);
            let msg_hash = ethers_core::utils::keccak256(encoded);
            let sig = sign_message_eip191(&wallet, msg_hash).await?;
            let (r, s, v) = (sig.r, sig.s, sig.v);

            let tuple = ethers_core::abi::Token::Tuple(vec![
                t_bytes(&invalidated_pubkey)?,
                uuid16.clone(),
                t_address(to_addr),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(r)),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(s)),
                ethers_core::abi::Token::Uint(U256::from(v)),
            ]);
            let data = encode_calldata(func, vec![tuple])?;
            let (raw, _typed) = sign_eip1559(
                &wallet,
                chain_id,
                to_addr,
                nonce_tx,
                gas_limit,
                max_fee,
                max_prio,
                data.clone(),
            )
            .await?;
            let decoded = build_decoded(&raw, &to_addr, &data, abi)?;
            (data, raw, decoded)
        }

        "createRevocationEventFollowedByDelegationEvent" => {
            // owner is TYPE_A_PRIVKEY_X for both sides (as in your Node code)
            let owner_pk = it
                .type_a_privkey_x
                .as_ref()
                .ok_or_else(|| anyhow!("TYPE_A_PRIVKEY_X required"))?;
            let wallet = mk_wallet(owner_pk)?;

            // A side (delegation) — allow both & check consistency; normalize pubkey
            let (delegatee_pubkey_0x04, must_zero_delegatee, delegatee_wallet_opt) =
                match (&it.type_a_privkey_y, &it.type_a_pubkey_y) {
                    (Some(pk), Some(pubk)) if !pk.is_empty() && !pubk.is_empty() => {
                        let computed =
                            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?));
                        let provided = normalize_pubkey_to_uncompressed_0x04(pubk)?;
                        if computed != provided {
                            return Err(anyhow!(
                                "Inconsistent DELEGATEE_PRIVKEY and DELEGATEE_PUBKEY: the provided pubkey does not match the given privkey."
                            ));
                        }
                        (provided, false, Some(mk_wallet(pk)?))
                    }
                    (Some(pk), _) if !pk.is_empty() => (
                        normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?)),
                        false,
                        Some(mk_wallet(pk)?),
                    ),
                    (_, Some(pubk)) if !pubk.is_empty() => {
                        (normalize_pubkey_to_uncompressed_0x04(pubk)?, true, None)
                    }
                    _ => return Err(anyhow!("Provide TYPE_A_PRIVKEY_Y or TYPE_A_PUBKEY_Y")),
                };

            // B side (revocation) — allow both & check consistency; normalize pubkey
            let (revokee_pubkey_0x04, must_zero_revokee, revokee_wallet_opt) =
                match (&it.type_b_privkey_y, &it.type_b_pubkey_y) {
                    (Some(pk), Some(pubk)) if !pk.is_empty() && !pubk.is_empty() => {
                        let computed =
                            normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?));
                        let provided = normalize_pubkey_to_uncompressed_0x04(pubk)?;
                        if computed != provided {
                            return Err(anyhow!(
                                "Inconsistent REVOKEE_PRIVKEY and REVOKEE_PUBKEY: the provided pubkey does not match the given privkey."
                            ));
                        }
                        (provided, false, Some(mk_wallet(pk)?))
                    }
                    (Some(pk), _) if !pk.is_empty() => (
                        normalize_0x_lower(&uncompressed_pubkey_0x04(&mk_wallet(pk)?)),
                        false,
                        Some(mk_wallet(pk)?),
                    ),
                    (_, Some(pubk)) if !pubk.is_empty() => {
                        (normalize_pubkey_to_uncompressed_0x04(pubk)?, true, None)
                    }
                    _ => return Err(anyhow!("Provide TYPE_B_PRIVKEY_Y or TYPE_B_PUBKEY_Y")),
                };

            let delegator_pubkey = normalize_0x_lower(&uncompressed_pubkey_0x04(&wallet));
            // A params
            let a_start = it.type_a_uint_x.unwrap_or(0);
            let a_end = it.type_a_uint_y.unwrap_or(0);
            let a_req = it.type_a_boolean.as_deref().unwrap_or("false") == "true";
            let a_nonce = bytes16_or_random(it.inkan_combo_delegation_nonce_hex.as_deref())?;
            // B params
            let b_start = it.type_b_uint_x.unwrap_or(0);
            let b_end = it.type_b_uint_y.unwrap_or(0);
            let b_nonce = bytes16_or_random(it.inkan_combo_revocation_nonce_hex.as_deref())?;

            // Type A payload/signatures
            let payload_a = vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&delegatee_pubkey_0x04)?,
                t_uint(a_start),
                t_uint(a_end),
                t_bool(a_req),
                a_nonce.clone(),
                t_address(to_addr),
            ];
            let enc_a = ethers_core::abi::encode(&payload_a);
            let hash_a = ethers_core::utils::keccak256(enc_a);
            let sig_a_delegator = sign_message_eip191(&wallet, hash_a).await?;
            let (r_a_del, s_a_del, v_a_del) =
                (sig_a_delegator.r, sig_a_delegator.s, sig_a_delegator.v);
            let (r_a_dee, s_a_dee, v_a_dee) = if must_zero_delegatee {
                (U256::from(0u64), U256::from(0u64), 0u64)
            } else {
                let w = delegatee_wallet_opt.as_ref().unwrap();
                let sig = sign_message_eip191(w, hash_a).await?;
                (sig.r, sig.s, sig.v)
            };

            // Type B payload/signatures
            let payload_b = vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&revokee_pubkey_0x04)?,
                t_uint(b_start),
                t_uint(b_end),
                b_nonce.clone(),
                t_address(to_addr),
            ];
            let enc_b = ethers_core::abi::encode(&payload_b);
            let hash_b = ethers_core::utils::keccak256(enc_b);
            let sig_b_revoker = sign_message_eip191(&wallet, hash_b).await?;
            let (r_b_rev, s_b_rev, v_b_rev) =
                (sig_b_revoker.r, sig_b_revoker.s, sig_b_revoker.v);
            let (r_b_ree, s_b_ree, v_b_ree) = if must_zero_revokee {
                (U256::from(0u64), U256::from(0u64), 0u64)
            } else {
                let w = revokee_wallet_opt.as_ref().unwrap();
                let sig = sign_message_eip191(w, hash_b).await?;
                (sig.r, sig.s, sig.v)
            };

            // Order: [revocationInputData (B), delegationInputData (A)]
            let tuple_b = ethers_core::abi::Token::Tuple(vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&revokee_pubkey_0x04)?,
                t_uint(b_start),
                t_uint(b_end),
                b_nonce.clone(),
                t_address(to_addr),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(r_b_rev)),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(s_b_rev)),
                ethers_core::abi::Token::Uint(U256::from(v_b_rev)),
                ethers_core::abi::Token::FixedBytes(if must_zero_revokee {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(r_b_ree)
                }),
                ethers_core::abi::Token::FixedBytes(if must_zero_revokee {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(s_b_ree)
                }),
                ethers_core::abi::Token::Uint(U256::from(if must_zero_revokee {
                    0u64
                } else {
                    v_b_ree
                })),
            ]);
            let tuple_a = ethers_core::abi::Token::Tuple(vec![
                t_bytes(&delegator_pubkey)?,
                t_bytes(&delegatee_pubkey_0x04)?,
                t_uint(a_start),
                t_uint(a_end),
                t_bool(a_req),
                a_nonce.clone(),
                t_address(to_addr),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(r_a_del)),
                ethers_core::abi::Token::FixedBytes(u256_to_be32(s_a_del)),
                ethers_core::abi::Token::Uint(U256::from(v_a_del)),
                ethers_core::abi::Token::FixedBytes(if must_zero_delegatee {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(r_a_dee)
                }),
                ethers_core::abi::Token::FixedBytes(if must_zero_delegatee {
                    vec![0u8; 32]
                } else {
                    u256_to_be32(s_a_dee)
                }),
                ethers_core::abi::Token::Uint(U256::from(if must_zero_delegatee {
                    0u64
                } else {
                    v_a_dee
                })),
            ]);

            let data = encode_calldata(func, vec![tuple_b, tuple_a])?;
            let (raw, _typed) = sign_eip1559(
                &wallet,
                chain_id,
                to_addr,
                nonce_tx,
                gas_limit,
                max_fee,
                max_prio,
                data.clone(),
            )
            .await?;
            let decoded = build_decoded_for_combo(&raw, &to_addr, &data, abi)?;
            (data, raw, decoded)
        }

        _ => return Err(anyhow!("Unsupported FUNCTION_TO_CALL: {}", func_name_raw)),
    };

    Ok(BatchEntryOut {
        signed_tx: signed_tx_hex,
        decoded_tx: decoded,
    })
}
