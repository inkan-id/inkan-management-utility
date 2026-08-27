use serde::{Deserialize, Deserializer, Serialize};

/// Helper: accept either a JSON string or a number and store as String
fn deserialize_string_or_number<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNumber {
        S(String),
        N(u64),
        I(i64),
    }

    match StringOrNumber::deserialize(deserializer)? {
        StringOrNumber::S(s) => Ok(s),
        StringOrNumber::N(n) => Ok(n.to_string()),
        StringOrNumber::I(i) => Ok(i.to_string()),
    }
}

/// Batch input items (verbatim field names from your examples)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct Item {
    pub function_to_call: String,
    pub nonce: Option<u64>,
    pub chain_id: Option<u64>,
    pub contract_address: String,

    // A
    pub type_a_privkey_x: Option<String>,
    pub type_a_privkey_y: Option<String>,
    pub type_a_pubkey_y: Option<String>,
    pub type_a_uint_x: Option<u64>,
    pub type_a_uint_y: Option<u64>,
    pub type_a_boolean: Option<String>,

    // B
    pub type_b_privkey_x: Option<String>,
    pub type_b_privkey_y: Option<String>,
    pub type_b_pubkey_y: Option<String>,
    pub type_b_uint_x: Option<u64>,
    pub type_b_uint_y: Option<u64>,

    // C
    pub type_c_privkey_x: Option<String>,

    /// When set, use this fixed `bytes16` as Inkan’s application nonce (instead of a random UUID).
    /// Used by parity tests against `inkan-contract-sponsor-payment-system` golden vectors.
    #[serde(default)]
    pub inkan_application_nonce_hex: Option<String>,

    /// Combo only: fixed revocation tuple nonce (see `createRevocationEventFollowedByDelegationEvent`).
    #[serde(default)]
    pub inkan_combo_revocation_nonce_hex: Option<String>,

    /// Combo only: fixed delegation tuple nonce.
    #[serde(default)]
    pub inkan_combo_delegation_nonce_hex: Option<String>,

    // NEW — neutral amount fields for transfers
    /// Amount in wei as a decimal string or 0x-hex (preferred for transfers)
    pub amount_wei: Option<String>,
    /// Optional convenience: amount in ETH (decimal string, e.g., "20.5")
    pub amount_eth: Option<String>,
}

impl Default for Item {
    fn default() -> Self {
        Self {
            function_to_call: String::new(),
            nonce: None,
            chain_id: None,
            contract_address: String::new(),
            type_a_privkey_x: None,
            type_a_privkey_y: None,
            type_a_pubkey_y: None,
            type_a_uint_x: None,
            type_a_uint_y: None,
            type_a_boolean: None,
            type_b_privkey_x: None,
            type_b_privkey_y: None,
            type_b_pubkey_y: None,
            type_b_uint_x: None,
            type_b_uint_y: None,
            type_c_privkey_x: None,
            inkan_application_nonce_hex: None,
            inkan_combo_revocation_nonce_hex: None,
            inkan_combo_delegation_nonce_hex: None,
            amount_wei: None,
            amount_eth: None,
        }
    }
}

/// Output shapes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchEntryOut {
    #[serde(rename = "signedTx")]
    pub signed_tx: String,
    #[serde(rename = "decodedTx")]
    pub decoded_tx: DecodedTxOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxOut {
    // from/to are emitted as hex strings
    pub from: String,
    pub to: String,

    // Accept either "valueWei" (preferred) or legacy "value"
    #[serde(
        rename = "valueWei",
        alias = "value"
    )]
    pub value: String,

    // gas, fees as strings
    #[serde(rename = "gasLimit")]
    pub gasLimit: String,

    pub nonce: u64,

    // Accept numeric or string chainId; store as String
    #[serde(
        rename = "chainId",
        deserialize_with = "deserialize_string_or_number"
    )]
    pub chainId: String,

    #[serde(rename = "maxFeePerGas")]
    pub maxFeePerGas: String,

    #[serde(rename = "maxPriorityFeePerGas")]
    pub maxPriorityFeePerGas: String,

    // Accept either "funcName" (your legacy) or "function" (new native path)
    #[serde(rename = "funcName", alias = "function")]
    pub funcName: String,

    // Accept either "encodedData" (contract calls) or "data" (native tx)
    #[serde(rename = "encodedData", alias = "data")]
    pub encodedData: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub decodedData: Option<DecodedOne>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub decodedDataTypeA: Option<DelegationDecodedOrdered>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub decodedDataTypeB: Option<RevocationDecodedOrdered>,
}

/// Ordered decoded output structs (to guarantee field order in JSON)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationDecodedOrdered {
    pub delegatorPubkey: String,
    pub delegateePubkey: String,
    pub doesRevocationRequireDelegateeSignature: bool,
    pub delegationStartTime: String,
    pub delegationEndTime: String,
    pub nonce: String,
    pub expectedAddressOfDeployedContract: String,
    pub rDelegatorPubkeySig: String,
    pub sDelegatorPubkeySig: String,
    pub vDelegatorPubkeySig: String,
    pub rDelegateePubkeySig: String,
    pub sDelegateePubkeySig: String,
    pub vDelegateePubkeySig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationDecodedOrdered {
    pub revokerPubkey: String,
    pub revokeePubkey: String,
    pub revocationStartTime: String,
    pub revocationEndTime: String,
    pub nonce: String,
    pub expectedAddressOfDeployedContract: String,
    pub rRevokerPubkeySig: String,
    pub sRevokerPubkeySig: String,
    pub vRevokerPubkeySig: String,
    pub rRevokeePubkeySig: String,
    pub sRevokeePubkeySig: String,
    pub vRevokeePubkeySig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvalidationDecodedOrdered {
    pub invalidatedPubkey: String,
    pub nonce: String,
    pub expectedAddressOfDeployedContract: String,
    pub rInvalidatedPubkeySig: String,
    pub sInvalidatedPubkeySig: String,
    pub vInvalidatedPubkeySig: String,
}

/// Untagged enum so `decodedData` can be one of the three ordered shapes
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DecodedOne {
    Delegation(DelegationDecodedOrdered),
    Revocation(RevocationDecodedOrdered),
    Invalidation(InvalidationDecodedOrdered),
}
