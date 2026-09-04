use anyhow::{anyhow, Context, Result};
use ethers_core::abi::{AbiParser, Token};
use ethers_core::types::{Address, U256};
use ethers_signers::{LocalWallet, Signer};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use zeroize::Zeroize;

use crate::core::defaults::Defaults;
use crate::core::key_utils::privkey_bytes_from_input;
use crate::core::signing::{sign_eip7702, Eip7702AuthorizationTuple};
use crate::core::sponsor_offline_verify::verify_instruction_envelope_offline;

#[derive(Debug, Clone)]
pub struct SponsorBuildParams {
    /// `Zeroizing` — this is the sponsor's plaintext private key; every
    /// clone of these params wipes it on drop.
    pub payer_privkey: zeroize::Zeroizing<String>,
    pub starting_nonce: u64,
    pub gas_limit_per_tx: u64,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
}

pub fn validate_sponsor_build_params_against_caps(p: &SponsorBuildParams) -> Result<()> {
    if p.gas_limit_per_tx == 0 || p.gas_limit_per_tx > Defaults::SPONSOR_GAS_LIMIT_PER_TX_CAP {
        anyhow::bail!(
            "Gas limit per transaction must be in [1, {}]",
            Defaults::SPONSOR_GAS_LIMIT_PER_TX_CAP
        );
    }
    if p.max_fee_per_gas == 0 || p.max_fee_per_gas > Defaults::SPONSOR_MAX_FEE_PER_GAS_CAP {
        anyhow::bail!(
            "maxFeePerGas must be in [1, {}]",
            Defaults::SPONSOR_MAX_FEE_PER_GAS_CAP
        );
    }
    if p.max_priority_fee_per_gas > Defaults::SPONSOR_MAX_PRIORITY_FEE_PER_GAS_CAP {
        anyhow::bail!(
            "maxPriorityFeePerGas must be <= {}",
            Defaults::SPONSOR_MAX_PRIORITY_FEE_PER_GAS_CAP
        );
    }
    if p.max_priority_fee_per_gas > p.max_fee_per_gas {
        anyhow::bail!("maxPriorityFeePerGas cannot exceed maxFeePerGas");
    }
    let mut sk = privkey_bytes_from_input(p.payer_privkey.trim())
        .with_context(|| "invalid payer private key format")?;
    let _ = SigningKey::from_slice(&sk).with_context(|| "invalid payer private key range")?;
    sk.zeroize();
    Ok(())
}

fn mk_wallet(input: &str, chain_id: u64) -> Result<LocalWallet> {
    let mut sk_bytes = privkey_bytes_from_input(input)?;
    let sk = SigningKey::from_slice(&sk_bytes)
        .context("invalid payer private key (out of range or zero)")?;
    sk_bytes.zeroize();
    Ok(LocalWallet::from(sk).with_chain_id(chain_id))
}

fn build_tx_a_data(step: &Value) -> Result<String> {
    let intent = step
        .get("intent")
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow!("missing step.intent"))?;
    let message = intent
        .get("message")
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow!("missing step.intent.message"))?;
    let sig = intent
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing step.intent.signature"))?;

    let user = message
        .get("user")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing message.user"))?
        .parse::<Address>()?;
    let nonce = message
        .get("nonce")
        .and_then(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .or_else(|| x.as_u64().map(|n| n.to_string()))
        })
        .ok_or_else(|| anyhow!("missing message.nonce"))?;
    let nonce = ethers_core::types::U256::from_dec_str(&nonce)?;
    let target = message
        .get("target")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing message.target"))?
        .parse::<Address>()?;
    let value_s = message
        .get("value")
        .and_then(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .or_else(|| x.as_u64().map(|n| n.to_string()))
        })
        .ok_or_else(|| anyhow!("missing message.value"))?;
    let value = ethers_core::types::U256::from_dec_str(&value_s)?;
    let calldata_hex = message
        .get("callData")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("missing message.callData"))?;
    let calldata_bytes = hex::decode(calldata_hex.trim_start_matches("0x"))?;
    let deadline_s = message
        .get("deadline")
        .and_then(|x| {
            x.as_str()
                .map(|s| s.to_string())
                .or_else(|| x.as_u64().map(|n| n.to_string()))
        })
        .ok_or_else(|| anyhow!("missing message.deadline"))?;
    let deadline = ethers_core::types::U256::from_dec_str(&deadline_s)?;
    let sig_bytes = hex::decode(sig.trim_start_matches("0x"))?;

    let func = AbiParser::default().parse_function(
        "executeSponsoredInkanCall(address user,uint256 nonce,address target,uint256 value,bytes callData,uint256 deadline,bytes signature)",
    )?;
    let data = func.encode_input(&[
        Token::Address(user),
        Token::Uint(nonce),
        Token::Address(target),
        Token::Uint(value),
        Token::Bytes(calldata_bytes),
        Token::Uint(deadline),
        Token::Bytes(sig_bytes),
    ])?;
    Ok(format!("0x{}", hex::encode(data)))
}

pub async fn build_signed_sponsor_tx_batch(env: &Value, p: &SponsorBuildParams) -> Result<Value> {
    validate_sponsor_build_params_against_caps(p)?;

    // Defense-in-depth: re-verify the instruction envelope here, even
    // though every current UI caller already calls
    // `load_and_verify_instruction_file` upstream. A future caller
    // (test harness, refactor, REPL, fuzzing) could otherwise hand
    // this signing function a malformed or tampered envelope and get
    // a signature on whatever it contained.
    let report = verify_instruction_envelope_offline(env);
    if !report.ok {
        let detail: Vec<String> = report
            .failures
            .iter()
            .take(8)
            .map(|f| format!("{}: {}", f.code, f.message))
            .collect();
        anyhow::bail!(
            "instruction envelope failed offline verification ({} error{}): {}",
            report.failures.len(),
            if report.failures.len() == 1 { "" } else { "s" },
            detail.join("; ")
        );
    }

    let sponsor_wallet = mk_wallet(&p.payer_privkey, Defaults::SPONSOR_BUNDLE_CHAIN_ID)?;
    let payer_address = format!("{:#x}", sponsor_wallet.address());
    let kind = env
        .get("kind")
        .and_then(|x| x.as_str())
        .unwrap_or("unknown");
    let network = env
        .get("network")
        .and_then(|x| x.as_str())
        .unwrap_or(Defaults::SPONSOR_BUNDLE_NETWORK_NAME);
    let steps = env
        .get("steps")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow!("input envelope missing steps"))?;

    let mut nonce = p.starting_nonce;
    let mut txs: Vec<Value> = Vec::new();
    let mut sum_gas: u128 = 0;

    for (i, step) in steps.iter().enumerate() {
        let intent_msg = step
            .get("intent")
            .and_then(|x| x.get("message"))
            .and_then(|x| x.as_object())
            .ok_or_else(|| anyhow!("step[{i}] missing intent.message"))?;
        let user = intent_msg
            .get("user")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("step[{i}] missing message.user"))?;
        let install = step
            .get("authorizations")
            .and_then(|x| x.get("install"))
            .ok_or_else(|| anyhow!("step[{i}] missing install auth"))?;
        let clear = step
            .get("authorizations")
            .and_then(|x| x.get("clear"))
            .ok_or_else(|| anyhow!("step[{i}] missing clear auth"))?;
        let tx_a_data = build_tx_a_data(step)?;

        let install_auth = parse_auth_tuple(install)?;
        let tx_a_signed = sign_eip7702(
            &sponsor_wallet,
            Defaults::SPONSOR_BUNDLE_CHAIN_ID,
            user.parse::<Address>()?,
            nonce,
            U256::from(p.gas_limit_per_tx),
            U256::from(p.max_fee_per_gas),
            U256::from(p.max_priority_fee_per_gas),
            U256::zero(),
            hex::decode(tx_a_data.trim_start_matches("0x"))?,
            &[install_auth],
        )
        .await?;

        txs.push(json!({
            "txLabel": format!("step_{:02}_tx_a_install_and_execute", i),
            "stepIndex": i,
            "type": 4,
            "chainId": Defaults::SPONSOR_BUNDLE_CHAIN_ID,
            "from": payer_address,
            "to": user,
            "nonce": nonce,
            "value": "0",
            "gasLimit": p.gas_limit_per_tx.to_string(),
            "maxFeePerGas": p.max_fee_per_gas.to_string(),
            "maxPriorityFeePerGas": p.max_priority_fee_per_gas.to_string(),
            "data": tx_a_data,
            "authorizationList": [install],
            "signedTx": tx_a_signed
        }));
        nonce += 1;
        sum_gas += p.gas_limit_per_tx as u128;

        let clear_auth = parse_auth_tuple(clear)?;
        let tx_b_signed = sign_eip7702(
            &sponsor_wallet,
            Defaults::SPONSOR_BUNDLE_CHAIN_ID,
            user.parse::<Address>()?,
            nonce,
            U256::from(p.gas_limit_per_tx),
            U256::from(p.max_fee_per_gas),
            U256::from(p.max_priority_fee_per_gas),
            U256::zero(),
            Vec::new(),
            &[clear_auth],
        )
        .await?;

        txs.push(json!({
            "txLabel": format!("step_{:02}_tx_b_clear", i),
            "stepIndex": i,
            "type": 4,
            "chainId": Defaults::SPONSOR_BUNDLE_CHAIN_ID,
            "from": payer_address,
            "to": user,
            "nonce": nonce,
            "value": "0",
            "gasLimit": p.gas_limit_per_tx.to_string(),
            "maxFeePerGas": p.max_fee_per_gas.to_string(),
            "maxPriorityFeePerGas": p.max_priority_fee_per_gas.to_string(),
            "data": "0x",
            "authorizationList": [clear],
            "signedTx": tx_b_signed
        }));
        nonce += 1;
        sum_gas += p.gas_limit_per_tx as u128;
    }

    Ok(json!({
        "version": 1,
        "kind": "inkan_sponsor_signed_tx_batch_v1",
        "sourceKind": kind,
        "network": network,
        "payerAddress": payer_address,
        "txCount": txs.len(),
        "sumGasLimit": sum_gas.to_string(),
        "sourceInstruction": env,
        "transactions": txs
    }))
}

fn parse_auth_tuple(v: &Value) -> Result<Eip7702AuthorizationTuple> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("authorization entry must be object"))?;
    let chain_id = obj.get("chainId").and_then(|x| x.as_u64()).unwrap_or(0);
    let addr = obj
        .get("address")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("auth.address missing"))?
        .parse::<Address>()?;
    let nonce = obj.get("nonce").and_then(|x| x.as_u64()).unwrap_or(0);
    let y_parity = obj.get("yParity").and_then(|x| x.as_u64()).unwrap_or(0);
    // The tuple is RLP-encoded with the RAW yParity (signing.rs), while
    // ECDSA recovery in the offline verifier uses `yParity & 1` — so a
    // value outside {0, 1} could verify clean yet produce a tuple that
    // clients reject or skip on-chain. Refuse it here as well
    // (defense-in-depth behind the verifier's E_*_YPARITY checks).
    if y_parity > 1 {
        return Err(anyhow!("auth.yParity must be 0 or 1 (got {y_parity})"));
    }
    let r = obj
        .get("r")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("auth.r missing"))?;
    let s = obj
        .get("s")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("auth.s missing"))?;
    Ok(Eip7702AuthorizationTuple {
        chain_id,
        address: addr,
        nonce,
        y_parity,
        r: if let Some(x) = r.strip_prefix("0x").or_else(|| r.strip_prefix("0X")) {
            U256::from_str_radix(x, 16)?
        } else {
            U256::from_dec_str(r)?
        },
        s: if let Some(x) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            U256::from_str_radix(x, 16)?
        } else {
            U256::from_dec_str(s)?
        },
    })
}
