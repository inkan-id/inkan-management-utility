use anyhow::{anyhow, Context, Result};
use ethers_core::types::transaction::eip712::{EIP712Domain, Eip712, Eip712DomainType, TypedData};
use ethers_core::types::{Address, Signature, H256, U256};
use ethers_core::utils::{keccak256, rlp::RlpStream};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::core::abi::load_abi;
use crate::core::decoder::decode_calldata_to_json;
use crate::core::defaults::Defaults;
use crate::core::types::DecodedOne;

#[derive(Debug, Clone)]
pub struct VerifyFailure {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub ok: bool,
    pub failures: Vec<VerifyFailure>,
    pub envelope: Option<Value>,
}

fn fail(failures: &mut Vec<VerifyFailure>, code: &str, message: impl Into<String>) {
    failures.push(VerifyFailure {
        code: code.to_string(),
        message: message.into(),
    });
}

fn get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

fn addr_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn parse_addr(s: &str) -> Result<Address> {
    s.parse::<Address>()
        .with_context(|| format!("invalid address: {s}"))
}

fn parse_u256_any(s: &str) -> Result<U256> {
    if let Some(x) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Ok(U256::from_str_radix(x, 16)?)
    } else {
        Ok(U256::from_dec_str(s.trim())?)
    }
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let ss = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| anyhow!("hex must be 0x-prefixed"))?;
    Ok(hex::decode(ss)?)
}

fn parse_u256_value(v: Option<&Value>, label: &str) -> Result<U256> {
    let v = v.ok_or_else(|| anyhow!("{label} missing"))?;
    if let Some(s) = v.as_str() {
        parse_u256_any(s).with_context(|| format!("invalid {label}"))
    } else if let Some(n) = v.as_u64() {
        Ok(U256::from(n))
    } else {
        anyhow::bail!("{label} must be string or u64")
    }
}

fn hash_eip7702_auth(chain_id: u64, addr: Address, nonce: u64) -> H256 {
    let mut stream = RlpStream::new_list(3);
    stream.append(&U256::from(chain_id));
    stream.append(&addr);
    stream.append(&U256::from(nonce));
    let mut buf = vec![0x05u8];
    buf.extend_from_slice(&stream.out());
    H256::from(keccak256(buf))
}

/// Half of the secp256k1 curve order (n/2). A canonical low-s ECDSA
/// signature has `s ≤ n/2`. We reject `s > n/2` defensively so a
/// crafted instruction file with a high-s signature can't slip past
/// the offline verifier and reach a sponsor — it would later be
/// rejected on-chain by OZ `ECDSA.tryRecover`. See EIP-2.
const SECP256K1_HALF_N_DEC: &str =
    "57896044618658097711785492504343953926418782139537452191302581570759080747168";

fn reject_high_s(sig: &Signature) -> Result<()> {
    let half_n = U256::from_dec_str(SECP256K1_HALF_N_DEC).expect("const");
    if sig.s > half_n {
        anyhow::bail!("signature has high-s (not canonical low-s)");
    }
    Ok(())
}

fn recover_intent_signer(digest: H256, signature_hex: &str) -> Result<Address> {
    let sig: Signature = signature_hex
        .parse()
        .with_context(|| "invalid intent signature format")?;
    reject_high_s(&sig).with_context(|| "intent signature is not low-s")?;
    sig.recover(digest)
        .with_context(|| "failed to recover intent signer")
}

fn eip712_field(name: &str, ty: &str) -> Eip712DomainType {
    Eip712DomainType {
        name: name.into(),
        r#type: ty.into(),
    }
}

fn eip712_types_full() -> BTreeMap<String, Vec<Eip712DomainType>> {
    let mut m = BTreeMap::new();
    m.insert(
        "EIP712Domain".to_string(),
        vec![
            eip712_field("name", "string"),
            eip712_field("version", "string"),
            eip712_field("chainId", "uint256"),
            eip712_field("verifyingContract", "address"),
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

fn recompute_intent_digest(
    domain: &serde_json::Map<String, Value>,
    message: &serde_json::Map<String, Value>,
) -> Result<H256> {
    let verifying_contract = domain
        .get("verifyingContract")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("intent.domain.verifyingContract missing"))?
        .parse::<Address>()
        .with_context(|| "invalid intent.domain.verifyingContract")?;
    let typed = TypedData {
        domain: EIP712Domain {
            name: domain
                .get("name")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            version: domain
                .get("version")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
            chain_id: Some(parse_u256_value(
                domain.get("chainId"),
                "intent.domain.chainId",
            )?),
            verifying_contract: Some(verifying_contract),
            salt: None,
        },
        types: eip712_types_full(),
        primary_type: "SponsoredInkanCall".into(),
        message: message
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<BTreeMap<_, _>>(),
    };
    Ok(H256::from(typed.encode_eip712()?))
}

fn recover_auth_signer(
    chain_id: u64,
    addr: Address,
    nonce: u64,
    r_hex: &str,
    s_hex: &str,
    y_parity: u64,
) -> Result<Address> {
    let r = parse_u256_any(r_hex)?;
    let s = parse_u256_any(s_hex)?;
    let v = 27u64 + (y_parity & 1);
    let sig = Signature { r, s, v };
    reject_high_s(&sig).with_context(|| "auth signature is not low-s")?;
    sig.recover(hash_eip7702_auth(chain_id, addr, nonce))
        .with_context(|| "failed to recover auth signer")
}

pub fn load_and_verify_instruction_file(path: &Path) -> Result<VerifyReport> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read instruction envelope {}", path.display()))?;
    let envelope: Value =
        serde_json::from_str(&raw).with_context(|| format!("parse JSON {}", path.display()))?;
    let mut report = verify_instruction_envelope_offline(&envelope);
    report.envelope = Some(envelope);
    Ok(report)
}

pub fn verify_instruction_envelope_offline(env: &Value) -> VerifyReport {
    let mut failures: Vec<VerifyFailure> = Vec::new();

    let kind = get_str(env, "kind").unwrap_or("");
    let accepted = [
        "inkan_sponsored_identity_creation_file_v1",
        "inkan_sponsored_delegation_file_v1",
        "inkan_sponsored_revocation_file_v1",
        "inkan_sponsored_redelegation_file_v1",
        "inkan_sponsored_permanent_invalidation_file_v1",
    ];
    if !accepted.contains(&kind) {
        fail(
            &mut failures,
            "E_KIND",
            format!("unsupported instruction kind: {kind}"),
        );
    }

    let steps = env
        .get("steps")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let step_count = env.get("stepCount").and_then(|x| x.as_u64()).unwrap_or(0);
    if steps.is_empty() {
        fail(
            &mut failures,
            "E_STEPS_EMPTY",
            "steps must be a non-empty array",
        );
    }
    if step_count != steps.len() as u64 {
        fail(
            &mut failures,
            "E_STEP_COUNT",
            format!(
                "stepCount={step_count} does not match steps.len()={}",
                steps.len()
            ),
        );
    }

    // ── Bind the envelope `kind` to the step SET ─────────────────────
    // Every per-step check below validates a step in isolation, and a
    // step is only ever self-signed — anyone can produce a fully valid
    // step for keys they control. What makes the verifier's "ok" a
    // statement about the WHOLE envelope is binding the kind (the label
    // the sponsor decides on, and the thing the paid artifact is named
    // after — which is derived from steps[0] only) to every step:
    //   1. the four single-operation kinds carry exactly one step, so
    //      nothing can ride behind a truthful steps[0];
    //   2. every step's calldata must decode to the function the KIND
    //      implies (per-step metadata.operation is envelope-declared
    //      and only proves internal consistency, never relevance);
    //   3. identity-creation steps must form one linear delegation
    //      chain (checked after the loop via `chain_legs`).
    // The builder only ever emits exactly these shapes (single-op
    // envelopes are built with stepCount 1; identity creation emits
    // leg i = key[i] → key[i+1], and the UI caps the chain at 16 keys
    // = 15 legs), so these bounds reject nothing the utility has ever
    // produced. MAX_STEPS also bounds the ECDSA-recovery work a
    // hostile file can demand before any signature has been checked.
    const IDENTITY_CREATION_KIND: &str = "inkan_sponsored_identity_creation_file_v1";
    const MAX_STEPS: usize = 16;
    if steps.len() > MAX_STEPS {
        fail(
            &mut failures,
            "E_STEPS_MAX",
            format!(
                "steps.len()={} exceeds the maximum of {MAX_STEPS}",
                steps.len()
            ),
        );
    }
    let expected_func_for_kind = match kind {
        IDENTITY_CREATION_KIND => Some("createDelegationEvent"),
        "inkan_sponsored_delegation_file_v1" => Some("createDelegationEvent"),
        "inkan_sponsored_revocation_file_v1" => Some("createRevocationEvent"),
        "inkan_sponsored_redelegation_file_v1" => {
            Some("createRevocationEventFollowedByDelegationEvent")
        }
        "inkan_sponsored_permanent_invalidation_file_v1" => {
            Some("createPermanentInvalidationEvent")
        }
        // Unknown kinds already failed E_KIND above.
        _ => None,
    };
    if kind != IDENTITY_CREATION_KIND && expected_func_for_kind.is_some() && steps.len() != 1 {
        fail(
            &mut failures,
            "E_KIND_STEP_COUNT",
            format!(
                "kind {kind} names a single operation but the envelope carries {} steps — \
                 a sponsor batch would fund every one of them",
                steps.len()
            ),
        );
    }
    // (delegatorPubkey, delegateePubkey) per decoded identity-creation
    // leg, for the post-loop chain-coherence check.
    let mut chain_legs: Vec<(String, String)> = Vec::new();

    let abi = load_abi().ok();
    for (i, step) in steps.iter().enumerate() {
        let md = step.get("metadata").and_then(|x| x.as_object());
        let auth = step.get("authorizations").and_then(|x| x.as_object());
        let intent = step.get("intent").and_then(|x| x.as_object());
        let calldata = step.get("calldata").and_then(|x| x.as_object());
        if md.is_none() || auth.is_none() || intent.is_none() || calldata.is_none() {
            fail(
                &mut failures,
                "E_STEP_SHAPE",
                format!("step[{i}] missing metadata/authorizations/intent/calldata"),
            );
            continue;
        }
        let md = md.unwrap();
        let auth = auth.unwrap();
        let intent = intent.unwrap();
        let calldata = calldata.unwrap();

        if md
            .get("includeClearAuth")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
            != true
        {
            fail(
                &mut failures,
                "E_CLEAR_REQUIRED",
                format!("step[{i}] metadata.includeClearAuth must be true"),
            );
        }
        match auth.get("clear") {
            None => fail(
                &mut failures,
                "E_CLEAR_REQUIRED",
                format!("step[{i}] authorizations.clear must be present and non-null"),
            ),
            Some(clear) if clear.is_null() => fail(
                &mut failures,
                "E_CLEAR_REQUIRED",
                format!("step[{i}] authorizations.clear must be present and non-null"),
            ),
            // Shape check here, not at the `as_object()` gate below:
            // that gate sits inside the install-present arm and has no
            // else, so a non-object `clear` (string, number, array,
            // bool) would otherwise skip the ENTIRE clear-authorization
            // suite — chainId, zero-address, nonce, ECDSA recovery —
            // and the envelope would verify clean.
            Some(clear) if !clear.is_object() => fail(
                &mut failures,
                "E_CLEAR_SHAPE",
                format!("step[{i}] authorizations.clear must be a JSON object"),
            ),
            Some(_) => {}
        }

        let domain = intent.get("domain").and_then(|x| x.as_object());
        let message = intent.get("message").and_then(|x| x.as_object());
        if domain.is_none() || message.is_none() {
            fail(
                &mut failures,
                "E_INTENT_SHAPE",
                format!("step[{i}] intent.domain/message missing"),
            );
            continue;
        }
        let domain = domain.unwrap();
        let message = message.unwrap();

        if domain.get("name").and_then(|x| x.as_str()) != Some(Defaults::SPONSOR_EIP712_DOMAIN_NAME)
        {
            fail(
                &mut failures,
                "E_DOMAIN_NAME",
                format!("step[{i}] domain.name mismatch"),
            );
        }
        if domain.get("version").and_then(|x| x.as_str())
            != Some(Defaults::SPONSOR_EIP712_DOMAIN_VERSION)
        {
            fail(
                &mut failures,
                "E_DOMAIN_VERSION",
                format!("step[{i}] domain.version mismatch"),
            );
        }
        if domain.get("chainId").and_then(|x| x.as_u64()) != Some(Defaults::SPONSOR_BUNDLE_CHAIN_ID)
        {
            fail(
                &mut failures,
                "E_DOMAIN_CHAIN",
                format!("step[{i}] domain.chainId mismatch"),
            );
        }
        if !domain
            .get("verifyingContract")
            .and_then(|x| x.as_str())
            .map(|s| addr_eq(s, Defaults::SPONSOR_DELEGATE_7702_ADDRESS))
            .unwrap_or(false)
        {
            fail(
                &mut failures,
                "E_DOMAIN_VERIFYING",
                format!("step[{i}] domain.verifyingContract mismatch"),
            );
        }

        let call_data = message
            .get("callData")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let raw = calldata.get("raw").and_then(|x| x.as_str()).unwrap_or("");
        if call_data != raw {
            fail(
                &mut failures,
                "E_CALLDATA_MATCH",
                format!("step[{i}] intent.message.callData must equal calldata.raw"),
            );
        }
        let call_bytes = parse_hex_bytes(call_data).unwrap_or_default();
        if call_bytes.len() < 4 || call_bytes.len() > 2048 {
            fail(
                &mut failures,
                "E_CALLDATA_SIZE",
                format!(
                    "step[{i}] calldata size {} out of range [4, 2048]",
                    call_bytes.len()
                ),
            );
        } else {
            let selector = format!("0x{}", hex::encode(&call_bytes[0..4]));
            if calldata.get("selector").and_then(|x| x.as_str()) != Some(selector.as_str()) {
                fail(
                    &mut failures,
                    "E_SELECTOR_MATCH",
                    format!("step[{i}] selector mismatch"),
                );
            }
            let allow = [
                Defaults::SPONSOR_CREATE_DELEGATION_SELECTOR,
                Defaults::SPONSOR_CREATE_REVOCATION_SELECTOR,
                Defaults::SPONSOR_CREATE_REVOCATION_THEN_DELEGATION_SELECTOR,
                Defaults::SPONSOR_CREATE_PERMANENT_INVALIDATION_SELECTOR,
            ];
            if !allow.contains(&selector.as_str()) {
                fail(
                    &mut failures,
                    "E_SELECTOR_ALLOWLIST",
                    format!("step[{i}] selector {selector} not allowlisted"),
                );
            }
        }
        let cdh = intent
            .get("callDataHash")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let recomputed = format!("0x{}", hex::encode(keccak256(&call_bytes)));
        if cdh != recomputed {
            fail(
                &mut failures,
                "E_CALLDATA_HASH",
                format!("step[{i}] callDataHash mismatch"),
            );
        }
        if !message
            .get("target")
            .and_then(|x| x.as_str())
            .map(|s| addr_eq(s, Defaults::SPONSOR_INKAN_CONTRACT_ADDRESS))
            .unwrap_or(false)
        {
            fail(
                &mut failures,
                "E_TARGET",
                format!("step[{i}] message.target mismatch"),
            );
        }
        let value_ok = message.get("value").map(|x| {
            if let Some(s) = x.as_str() {
                s == "0"
            } else {
                x.as_u64() == Some(0)
            }
        });
        if value_ok != Some(true) {
            fail(
                &mut failures,
                "E_VALUE",
                format!("step[{i}] message.value must be 0"),
            );
        }

        let user = message.get("user").and_then(|x| x.as_str()).unwrap_or("");
        let digest = intent.get("digest").and_then(|x| x.as_str()).unwrap_or("");
        let sig = intent
            .get("signature")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let recomputed_digest = match recompute_intent_digest(domain, message) {
            Ok(recomputed) => {
                match parse_hex_bytes(digest) {
                    Ok(stored) if stored.len() == 32 => {
                        if stored.as_slice() != recomputed.as_bytes() {
                            fail(
                                &mut failures,
                                "E_EIP712_DIGEST_MISMATCH",
                                format!("step[{i}] EIP-712 digest mismatch"),
                            );
                        }
                    }
                    Ok(stored) => fail(
                        &mut failures,
                        "E_EIP712_DIGEST_MISMATCH",
                        format!(
                            "step[{i}] intent.digest must be 32 bytes, got {}",
                            stored.len()
                        ),
                    ),
                    Err(e) => fail(
                        &mut failures,
                        "E_EIP712_DIGEST_MISMATCH",
                        format!("step[{i}] invalid intent.digest: {e:#}"),
                    ),
                }
                Some(recomputed)
            }
            Err(e) => {
                fail(
                    &mut failures,
                    "E_EIP712_DIGEST_MISMATCH",
                    format!("step[{i}] failed to recompute EIP-712 digest: {e:#}"),
                );
                None
            }
        };
        if let Some(recomputed_digest) = recomputed_digest {
            match recover_intent_signer(recomputed_digest, sig) {
                Ok(addr) => {
                    if !addr_eq(&format!("{:#x}", addr), user) {
                        fail(
                            &mut failures,
                            "E_INTENT_RECOVER",
                            format!(
                                "step[{i}] recovered intent signer does not match message.user"
                            ),
                        );
                    }
                }
                Err(e) => fail(
                    &mut failures,
                    "E_INTENT_RECOVER",
                    format!("step[{i}] intent recovery failed: {e:#}"),
                ),
            }
        } else {
            fail(
                &mut failures,
                "E_INTENT_RECOVER",
                format!("step[{i}] skipped intent recovery because digest could not be recomputed"),
            );
        }

        let install = auth.get("install").and_then(|x| x.as_object());
        if install.is_none() {
            fail(
                &mut failures,
                "E_INSTALL_MISSING",
                format!("step[{i}] install auth missing"),
            );
        } else {
            let install = install.unwrap();
            let chain = install.get("chainId").and_then(|x| x.as_u64()).unwrap_or(0);
            let addr_s = install
                .get("address")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let nonce = install.get("nonce").and_then(|x| x.as_u64()).unwrap_or(0);
            let r = install.get("r").and_then(|x| x.as_str()).unwrap_or("0x0");
            let s = install.get("s").and_then(|x| x.as_str()).unwrap_or("0x0");
            let yp = install.get("yParity").and_then(|x| x.as_u64()).unwrap_or(0);
            if chain != Defaults::SPONSOR_BUNDLE_CHAIN_ID {
                fail(
                    &mut failures,
                    "E_INSTALL_CHAIN",
                    format!("step[{i}] install.chainId mismatch"),
                );
            }
            if !addr_eq(addr_s, Defaults::SPONSOR_DELEGATE_7702_ADDRESS) {
                fail(
                    &mut failures,
                    "E_INSTALL_ADDR",
                    format!("step[{i}] install.address mismatch"),
                );
            }
            // The signed EIP-7702 tuple carries the RAW yParity, so a
            // value outside {0, 1} (which recovery below would silently
            // mask with `& 1`) must fail here — the builder RLP-encodes
            // it verbatim and clients treat such tuples differently.
            if yp > 1 {
                fail(
                    &mut failures,
                    "E_INSTALL_YPARITY",
                    format!("step[{i}] install.yParity must be 0 or 1"),
                );
            }
            // The parse is MANDATORY: `addr_eq` above is a
            // case-insensitive string comparison and accepts e.g. an
            // uppercase `0X` prefix that `parse_addr` rejects, so a
            // silent `if let Ok` gate here would skip ECDSA recovery
            // entirely on such input and record no failure.
            match parse_addr(addr_s) {
                Ok(addr) => match recover_auth_signer(chain, addr, nonce, r, s, yp) {
                    Ok(rec) => {
                        if !addr_eq(&format!("{:#x}", rec), user) {
                            fail(
                                &mut failures,
                                "E_INSTALL_RECOVER",
                                format!("step[{i}] install signer mismatch"),
                            );
                        }
                    }
                    Err(e) => fail(
                        &mut failures,
                        "E_INSTALL_RECOVER",
                        format!("step[{i}] install recovery failed: {e:#}"),
                    ),
                },
                Err(e) => fail(
                    &mut failures,
                    "E_INSTALL_ADDR",
                    format!("step[{i}] install.address is not a parseable address: {e:#}"),
                ),
            }

            if let Some(clear) = auth.get("clear").and_then(|x| x.as_object()) {
                let c_chain = clear.get("chainId").and_then(|x| x.as_u64()).unwrap_or(0);
                let c_addr_s = clear.get("address").and_then(|x| x.as_str()).unwrap_or("");
                let c_nonce = clear.get("nonce").and_then(|x| x.as_u64()).unwrap_or(0);
                let c_r = clear.get("r").and_then(|x| x.as_str()).unwrap_or("0x0");
                let c_s = clear.get("s").and_then(|x| x.as_str()).unwrap_or("0x0");
                let c_yp = clear.get("yParity").and_then(|x| x.as_u64()).unwrap_or(0);
                if c_chain != Defaults::SPONSOR_BUNDLE_CHAIN_ID {
                    fail(
                        &mut failures,
                        "E_CLEAR_CHAIN",
                        format!("step[{i}] clear.chainId mismatch"),
                    );
                }
                if !addr_eq(c_addr_s, "0x0000000000000000000000000000000000000000") {
                    fail(
                        &mut failures,
                        "E_CLEAR_ADDR",
                        format!("step[{i}] clear.address must be zero"),
                    );
                }
                if c_nonce != nonce + 1 {
                    fail(
                        &mut failures,
                        "E_CLEAR_NONCE",
                        format!("step[{i}] clear nonce must equal install nonce + 1"),
                    );
                }
                // Same rationale as the install-side checks above: raw
                // yParity must be 0/1, and the address parse is
                // mandatory (a silent skip here would suppress ECDSA
                // recovery on e.g. an `0X`-prefixed address).
                if c_yp > 1 {
                    fail(
                        &mut failures,
                        "E_CLEAR_YPARITY",
                        format!("step[{i}] clear.yParity must be 0 or 1"),
                    );
                }
                match parse_addr(c_addr_s) {
                    Ok(c_addr) => {
                        match recover_auth_signer(c_chain, c_addr, c_nonce, c_r, c_s, c_yp) {
                            Ok(rec) => {
                                if !addr_eq(&format!("{:#x}", rec), user) {
                                    fail(
                                        &mut failures,
                                        "E_CLEAR_RECOVER",
                                        format!("step[{i}] clear signer mismatch"),
                                    );
                                }
                            }
                            Err(e) => fail(
                                &mut failures,
                                "E_CLEAR_RECOVER",
                                format!("step[{i}] clear recovery failed: {e:#}"),
                            ),
                        }
                    }
                    Err(e) => fail(
                        &mut failures,
                        "E_CLEAR_ADDR",
                        format!("step[{i}] clear.address is not a parseable address: {e:#}"),
                    ),
                }
            }
        }

        if let Some(abi) = abi.as_ref() {
            let metadata_operation = md.get("operation").and_then(|x| x.as_str()).unwrap_or("");
            match decode_calldata_to_json(abi, &call_bytes) {
                Ok((func, first, _second)) => {
                    let expected = match metadata_operation {
                        "delegation" => "createDelegationEvent",
                        "revocation" => "createRevocationEvent",
                        "revocation+delegation" => "createRevocationEventFollowedByDelegationEvent",
                        "invalidation" => "createPermanentInvalidationEvent",
                        _ => "",
                    };
                    if expected.is_empty() || func != expected {
                        fail(
                            &mut failures,
                            "E_DECODE_PARITY",
                            format!(
                                "step[{i}] decoded function {func} does not match metadata.operation {metadata_operation}"
                            ),
                        );
                    }
                    // The check above only proves the step is internally
                    // consistent (metadata.operation is itself envelope-
                    // declared). This one binds the step to the envelope
                    // KIND via the signed raw calldata: the sponsor batch
                    // funds every step, so every step must be the
                    // operation the kind names.
                    if let Some(expected_for_kind) = expected_func_for_kind {
                        if func != expected_for_kind {
                            fail(
                                &mut failures,
                                "E_KIND_OP",
                                format!(
                                    "step[{i}] decoded function {func} is not the operation \
                                     implied by envelope kind {kind} (expected {expected_for_kind})"
                                ),
                            );
                        } else if kind == IDENTITY_CREATION_KIND {
                            if let Some(DecodedOne::Delegation(d)) = first {
                                chain_legs.push((d.delegatorPubkey, d.delegateePubkey));
                            }
                        }
                    }
                }
                Err(e) => fail(
                    &mut failures,
                    "E_DECODE_PARITY",
                    format!("step[{i}] decode parity failed: {e:#}"),
                ),
            }
        } else {
            fail(
                &mut failures,
                "E_DECODE_PARITY",
                "unable to load ABI for decode parity checks",
            );
        }
    }

    // Identity creation: the steps must form ONE linear delegation
    // chain — step i's delegatee is step i+1's delegator, exactly the
    // shape the builder emits (leg i = key[i] → key[i+1]). Combined
    // with the per-step E_KIND_OP check this makes a verified identity
    // envelope structurally incapable of carrying an operation that
    // isn't part of the chain being created. Both pubkeys come out of
    // the same decoder (0x-prefixed lowercase hex of the signed raw
    // calldata), so equality is the whole comparison. Only run when
    // every step contributed a leg — otherwise an earlier failure
    // (shape, decode, E_KIND_OP) already marks the envelope bad.
    if kind == IDENTITY_CREATION_KIND && chain_legs.len() == steps.len() {
        for i in 0..chain_legs.len().saturating_sub(1) {
            let (_, delegatee) = &chain_legs[i];
            let (next_delegator, _) = &chain_legs[i + 1];
            if !delegatee.eq_ignore_ascii_case(next_delegator) {
                fail(
                    &mut failures,
                    "E_CHAIN_COHERENCE",
                    format!(
                        "step[{i}] delegatee does not match step[{}] delegator — \
                         identity-creation steps must form one linear delegation chain",
                        i + 1
                    ),
                );
            }
        }
    }

    VerifyReport {
        ok: failures.is_empty(),
        failures,
        envelope: None,
    }
}
