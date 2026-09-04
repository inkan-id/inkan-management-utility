use anyhow::{anyhow, Result};
use ethers_core::types::{
     transaction::eip2718::TypedTransaction, Address,
     Eip1559TransactionRequest, H256, NameOrAddress, Signature, U256,
 };
use ethers_core::utils::{keccak256, rlp};
use ethers_signers::{LocalWallet, Signer};

use crate::core::util::{hex_to_bytes, parse_u256_any};

/// secp256k1 curve order — used for low-s normalization. Decimal form to
/// match the Ethereum yellow-paper / EIP-2 spec wording.
const SECP256K1_N_DEC: &str =
    "115792089237316195423570985008687907852837564279074904382605163141518161494337";

/// Defensive low-s normalization for ECDSA signatures.
///
/// `k256` (the underlying ECDSA implementation behind ethers-signers)
/// already produces low-s signatures by default, so calling this is a
/// no-op on canonical inputs. The reason to apply it everywhere is
/// resilience against future library changes (a k256 major revision,
/// migration to `alloy-rs`, etc.) that could re-introduce high-s.
/// Strict on-chain verifiers (OpenZeppelin `ECDSA.tryRecover`,
/// EIP-2 enforcement) reject high-s and would silently break bundles.
pub fn normalize_signature_low_s(mut sig: Signature) -> Signature {
    let n = U256::from_dec_str(SECP256K1_N_DEC).expect("const");
    let half = n / U256::from(2u64);
    if sig.s > half {
        let new_s = n - sig.s;
        // Negating s flips the recovery parity. Handle both v domains a
        // signer library might hand us (27/28 pre-EIP-155, 0/1 raw
        // parity); anything else is left untouched — downstream
        // explicit v matches reject unexpected domains loudly.
        let new_v = match sig.v {
            27 => 28,
            28 => 27,
            0 => 1,
            1 => 0,
            other => other,
        };
        sig.s = new_s;
        sig.v = new_v;
    }
    sig
}

/// EIP-191 signMessage semantics: given 32-byte hash, sign the bytes
/// (prefix added internally) and apply defensive low-s normalization.
pub async fn sign_message_eip191(wallet: &LocalWallet, hash32: [u8; 32]) -> Result<Signature> {
    let sig = wallet.sign_message(&hash32).await?; // adds prefix like ethers.js
    Ok(normalize_signature_low_s(sig))
}

/// Build + sign EIP-1559 tx with **zero value** (kept for backward compatibility).
/// For ETH transfers, prefer `sign_eip1559_with_value` so you can set a non-zero value.
pub async fn sign_eip1559(
    wallet: &LocalWallet,
    chain_id: u64,
    to: Address,
    nonce: u64,
    gas_limit: &str,
    max_fee: &str,
    max_priority: &str,
    data: Vec<u8>,
) -> Result<(String /*raw hex*/, TypedTransaction)> {
    sign_eip1559_with_value(
        wallet,
        chain_id,
        to,
        nonce,
        gas_limit,
        max_fee,
        max_priority,
        U256::from(0u64),
        data,
    ).await
}

/// Build + sign EIP-1559 tx with an explicit `value` (wei).
/// Use this for plain ETH transfers or contract calls that send ETH.
pub async fn sign_eip1559_with_value(
    wallet: &LocalWallet,
    chain_id: u64,
    to: Address,
    nonce: u64,
    gas_limit: &str,
    max_fee: &str,
    max_priority: &str,
    value: U256,
    data: Vec<u8>,
) -> Result<(String /*raw hex*/, TypedTransaction)> {
    let tx = Eip1559TransactionRequest {
        from: Some(wallet.address()),
        to: Some(NameOrAddress::Address(to)),
        value: Some(value),
        data: Some(data.clone().into()),
        nonce: Some(U256::from(nonce)),
        gas: Some(parse_u256_any(gas_limit)?),
        max_fee_per_gas: Some(parse_u256_any(max_fee)?),
        max_priority_fee_per_gas: Some(parse_u256_any(max_priority)?),
        chain_id: Some(chain_id.into()), // U64
        access_list: Default::default(),
    };
    let typed = TypedTransaction::Eip1559(tx);
    let sig = normalize_signature_low_s(wallet.sign_transaction(&typed).await?);
    let rlp_bytes = typed.rlp_signed(&sig);
    Ok((format!("0x{}", hex::encode(rlp_bytes)), typed))
}

/// Decode a raw signed EIP-1559 tx and recover sender
#[allow(clippy::type_complexity)]
pub fn decode_signed_tx_and_recover(
    raw_hex: &str,
) -> Result<(
    u64,      /*chainId*/
    u64,      /*nonce*/
    U256,     /*maxPrio*/
    U256,     /*maxFee*/
    U256,     /*gas*/
    Address,  /*to*/
    U256,     /*value*/
    Vec<u8>,  /*data*/
    Address,  /*from*/
)> {
    // Expect 0x02-prefixed typed tx
    let raw = hex_to_bytes(raw_hex)?;
    if raw.first() != Some(&0x02) {
        return Err(anyhow!("Not a type-2 (EIP-1559) tx"));
    }
    let rlp_body = &raw[1..];
    let r = rlp::Rlp::new(rlp_body);

    // Fields per spec: [chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, yParity, r, s]
    let chain_id: U256 = r.at(0)?.as_val()?;
    let nonce: U256 = r.at(1)?.as_val()?;
    let max_prio: U256 = r.at(2)?.as_val()?;
    let max_fee: U256 = r.at(3)?.as_val()?;
    let gas: U256 = r.at(4)?.as_val()?;
    let to_bytes: Vec<u8> = r.at(5)?.as_val()?;
    // `Address::from_slice` panics on wrong length — reject (this also
    // rejects contract-creation txs, whose `to` is empty; this decoder
    // only ever handles calls to a known contract).
    if to_bytes.len() != 20 {
        return Err(anyhow!(
            "tx `to` field is {} bytes; expected a 20-byte address",
            to_bytes.len()
        ));
    }
    let to = Address::from_slice(&to_bytes);
    let value: U256 = r.at(6)?.as_val()?;
    let data: Vec<u8> = r.at(7)?.as_val()?;
    // The sighash is recomputed below with an EMPTY access list. A tx
    // carrying a non-empty one would recover a wrong (garbage) sender
    // instead of erroring — refuse it instead. This app never produces
    // access lists.
    if r.at(8)?.item_count()? != 0 {
        return Err(anyhow!(
            "tx has a non-empty access list; unsupported by this decoder"
        ));
    }
    let y_parity: u8 = r.at(9)?.as_val()?;
    let r_bytes: Vec<u8> = r.at(10)?.as_val()?;
    let s_bytes: Vec<u8> = r.at(11)?.as_val()?;

    // sighash = keccak256( 0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList]) )
    let mut s = ethers_core::utils::rlp::RlpStream::new_list(9);
    s.append(&chain_id);
    s.append(&nonce);
    s.append(&max_prio);
    s.append(&max_fee);
    s.append(&gas);
    s.append(&to);
    s.append(&value);
    s.append(&data);
    s.append(&ethers_core::types::transaction::eip2930::AccessList::default());

    let mut preimage = vec![0x02u8];
    preimage.extend_from_slice(&s.out());

    let sighash = H256::from(keccak256(preimage));

    let sig = ethers_core::types::Signature {
        r: U256::from_big_endian(&r_bytes),
        s: U256::from_big_endian(&s_bytes),
        v: y_parity as u64, // 0/1 for type-2
    };

    let from_addr = sig.recover(sighash)?;

    // `U256::as_u64` panics on overflow; bounds-check first so a
    // malformed tx errors instead of crashing the app.
    let u64_max = U256::from(u64::MAX);
    if chain_id > u64_max || nonce > u64_max {
        return Err(anyhow!("tx chainId/nonce exceeds u64 range"));
    }

    Ok((
        chain_id.as_u64(),
        nonce.as_u64(),
        max_prio,
        max_fee,
        gas,
        to,
        value,
        data,
        from_addr,
    ))
}

#[derive(Debug, Clone)]
pub struct Eip7702AuthorizationTuple {
    pub chain_id: u64,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u64,
    pub r: U256,
    pub s: U256,
}

/// Build + sign EIP-7702 (type-0x04) transaction offline.
/// Encodes and signs:
///   keccak256(0x04 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, authorizationList]))
/// Then appends signer yParity/r/s as typed-tx trailer and prefixes with 0x04.
pub async fn sign_eip7702(
    wallet: &LocalWallet,
    chain_id: u64,
    to: Address,
    nonce: u64,
    gas_limit: U256,
    max_fee_per_gas: U256,
    max_priority_fee_per_gas: U256,
    value: U256,
    data: Vec<u8>,
    authorization_list: &[Eip7702AuthorizationTuple],
) -> Result<String> {
    let mut unsigned = ethers_core::utils::rlp::RlpStream::new_list(10);
    unsigned.append(&U256::from(chain_id));
    unsigned.append(&U256::from(nonce));
    unsigned.append(&max_priority_fee_per_gas);
    unsigned.append(&max_fee_per_gas);
    unsigned.append(&gas_limit);
    unsigned.append(&to);
    unsigned.append(&value);
    unsigned.append(&data);
    unsigned.append(&ethers_core::types::transaction::eip2930::AccessList::default());
    unsigned.begin_list(authorization_list.len());
    for a in authorization_list {
        unsigned.begin_list(6);
        unsigned.append(&U256::from(a.chain_id));
        unsigned.append(&a.address);
        unsigned.append(&U256::from(a.nonce));
        unsigned.append(&U256::from(a.y_parity));
        // RLP integers MUST be encoded minimally (no leading zero
        // bytes). Append U256 directly — RlpStream's U256 encoder
        // strips leading zeros. Hand-rolling [0u8; 32] +
        // to_big_endian + .as_slice() produces non-canonical RLP
        // whenever r or s happens to be < 2^248, which strict
        // clients (incl. go-ethereum) reject with
        // `rlp: non-canonical integer (leading zero bytes)`.
        unsigned.append(&a.r);
        unsigned.append(&a.s);
    }
    let unsigned_rlp = unsigned.out().to_vec();

    let mut preimage = vec![0x04u8];
    preimage.extend_from_slice(&unsigned_rlp);
    let sighash = H256::from(keccak256(preimage));
    let sig = normalize_signature_low_s(wallet.sign_hash(sighash)?);
    let y_parity = match sig.v {
        0 | 1 => sig.v,
        27 | 28 => sig.v - 27,
        other => {
            return Err(anyhow!(
                "sign_eip7702: unexpected signature v {other}; expected 0/1 or 27/28"
            ))
        }
    };

    let mut signed = ethers_core::utils::rlp::RlpStream::new_list(13);
    signed.append(&U256::from(chain_id));
    signed.append(&U256::from(nonce));
    signed.append(&max_priority_fee_per_gas);
    signed.append(&max_fee_per_gas);
    signed.append(&gas_limit);
    signed.append(&to);
    signed.append(&value);
    signed.append(&data);
    signed.append(&ethers_core::types::transaction::eip2930::AccessList::default());
    signed.begin_list(authorization_list.len());
    for a in authorization_list {
        signed.begin_list(6);
        signed.append(&U256::from(a.chain_id));
        signed.append(&a.address);
        signed.append(&U256::from(a.nonce));
        signed.append(&U256::from(a.y_parity));
        // See the comment in the unsigned-RLP build above — same
        // canonical-integer encoding requirement applies here.
        signed.append(&a.r);
        signed.append(&a.s);
    }
    signed.append(&U256::from(y_parity));
    // Transaction-level signature r/s — must be canonical
    // (leading-zero bytes stripped). Same reasoning as the
    // authorization-list r/s above.
    signed.append(&sig.r);
    signed.append(&sig.s);

    let mut out = vec![0x04u8];
    out.extend_from_slice(&signed.out());
    Ok(format!("0x{}", hex::encode(out)))
}
