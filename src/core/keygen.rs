use anyhow::{Context, Result};
use bech32::{self, ToBase32, Variant};
use ethers_core::types::Address;
use ethers_core::utils::keccak256;
use k256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::key_utils::privkey_bytes_from_input;

/// All private-key-bearing fields are wiped on Drop. The pubkey/address
/// fields are not secret but are still wiped for cleanliness; cloning
/// produces an independent allocation that is itself wiped on its own
/// Drop.
#[allow(non_snake_case)]
#[derive(Serialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyRecord {
    // Ethereum-friendly fields
    pub privateKeyHex: String,                 // 0x + 32-byte hex
    pub publicKeyUncompressed0x04: String,     // 0x04 || X || Y
    pub publicKeyCompressed: String,           // 0x02/0x03 || X (33 bytes)
    pub address: String,                       // lowercase 0x…

    // Nostr-style convenience fields (raw hex)
    pub privateKeyHexNostrFormat: String,      // 32-byte hex, no 0x
    pub publicKeyHexNostrFormat: String,       // 32-byte X-only hex

    // Nostr bech32 encodings (NIP-19)
    pub nsec: String,                          // bech32 of 32-byte privkey
    pub npub: String,                          // bech32 of 32-byte x-only pubkey
}

/// Build a [`KeyRecord`] from an existing 32-byte secp256k1 private key (hex / nsec).
/// Used for deterministic tests (e.g. sponsor-bundle parity with `user/` goldens).
pub fn key_record_from_private_key_hex(priv_input: &str) -> Result<KeyRecord> {
    let mut sk_bytes = privkey_bytes_from_input(priv_input)?;
    let sk = SigningKey::from_slice(&sk_bytes).context("invalid secp256k1 secret key")?;

    let private_hex_no0x = hex::encode(sk_bytes);
    let private_hex_0x = format!("0x{}", private_hex_no0x);

    let vk = sk.verifying_key();
    let uncompressed = vk.to_encoded_point(false);
    let pub_uncompressed_hex = format!("0x{}", hex::encode(uncompressed.as_bytes()));

    let compressed = vk.to_encoded_point(true);
    let compressed_bytes = compressed.as_bytes();
    let pub_compressed_hex = format!("0x{}", hex::encode(compressed_bytes));

    let nostr_pub_x_only = &compressed_bytes[1..];
    let nostr_pub_x_only_hex = hex::encode(nostr_pub_x_only);

    let nsec = bech32::encode("nsec", sk_bytes.to_base32(), Variant::Bech32)?;
    let npub = bech32::encode("npub", nostr_pub_x_only.to_base32(), Variant::Bech32)?;

    let xy = &uncompressed.as_bytes()[1..];
    let hash = keccak256(xy);
    let addr = Address::from_slice(&hash[12..]);
    let address_lower = format!("{:#x}", addr);

    sk_bytes.zeroize();

    Ok(KeyRecord {
        privateKeyHex: private_hex_0x,
        publicKeyUncompressed0x04: pub_uncompressed_hex,
        publicKeyCompressed: pub_compressed_hex,
        address: address_lower,
        privateKeyHexNostrFormat: private_hex_no0x,
        publicKeyHexNostrFormat: nostr_pub_x_only_hex,
        nsec,
        npub,
    })
}

pub fn generate(count: u32) -> Result<Vec<KeyRecord>> {
    let mut out: Vec<KeyRecord> = Vec::with_capacity(count as usize);

    for _ in 0..count {
        // Generate a fresh secp256k1 keypair
        let sk = SigningKey::random(&mut OsRng);

        // Private key bytes/hex (32 bytes)
        let mut sk_bytes = sk.to_bytes();
        let private_hex_no0x = hex::encode(sk_bytes);
        let private_hex_0x = format!("0x{}", private_hex_no0x);

        // Public keys
        let vk = sk.verifying_key();

        // Uncompressed (0x04 || X || Y) — 65 bytes
        let uncompressed = vk.to_encoded_point(false);
        let pub_uncompressed_hex = format!("0x{}", hex::encode(uncompressed.as_bytes()));

        // Compressed (0x02/0x03 || X) — 33 bytes
        let compressed = vk.to_encoded_point(true);
        let compressed_bytes = compressed.as_bytes();
        let pub_compressed_hex = format!("0x{}", hex::encode(compressed_bytes));

        // Nostr-style x-only pubkey: drop the first prefix byte (02/03), keep 32-byte X
        let nostr_pub_x_only = &compressed_bytes[1..]; // [1..33], 32 bytes
        let nostr_pub_x_only_hex = hex::encode(nostr_pub_x_only);

        // NIP-19 bech32 encodings
        let nsec = bech32::encode("nsec", sk_bytes.to_base32(), Variant::Bech32)?;
        let npub = bech32::encode("npub", nostr_pub_x_only.to_base32(), Variant::Bech32)?;

        // Zeroize private key bytes after all uses
        sk_bytes.zeroize();

        // Ethereum address from uncompressed pubkey: keccak256(X||Y) last 20 bytes
        let xy = &uncompressed.as_bytes()[1..]; // drop 0x04
        let hash = keccak256(xy);
        let addr = Address::from_slice(&hash[12..]);
        let address_lower = format!("{:#x}", addr); // lowercase 0x…

        out.push(KeyRecord {
            privateKeyHex: private_hex_0x,
            publicKeyUncompressed0x04: pub_uncompressed_hex,
            publicKeyCompressed: pub_compressed_hex,
            address: address_lower,
            privateKeyHexNostrFormat: private_hex_no0x,
            publicKeyHexNostrFormat: nostr_pub_x_only_hex,
            nsec,
            npub,
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_generation() {
        let keys = generate(1).expect("key generation should succeed");
        assert_eq!(keys.len(), 1);
        
        let key = &keys[0];
        
        // Verify private key format
        assert!(key.privateKeyHex.starts_with("0x"));
        assert_eq!(key.privateKeyHex.len(), 66); // 0x + 64 hex chars = 32 bytes
        
        // Verify public key formats
        assert!(key.publicKeyUncompressed0x04.starts_with("0x04"));
        assert_eq!(key.publicKeyUncompressed0x04.len(), 132); // 0x04 + 128 hex chars = 65 bytes
        
        assert!(key.publicKeyCompressed.starts_with("0x02") || key.publicKeyCompressed.starts_with("0x03"));
        assert_eq!(key.publicKeyCompressed.len(), 68); // 0x02/0x03 + 64 hex chars = 33 bytes
        
        // Verify Ethereum address format
        assert!(key.address.starts_with("0x"));
        assert_eq!(key.address.len(), 42); // 0x + 40 hex chars = 20 bytes
        
        // Verify Nostr formats
        assert!(key.nsec.starts_with("nsec1"));
        assert!(key.npub.starts_with("npub1"));
        
        // Verify hex formats match
        assert_eq!(key.privateKeyHex, format!("0x{}", key.privateKeyHexNostrFormat));
    }

    #[test]
    fn test_multiple_key_generation() {
        let keys = generate(5).expect("key generation should succeed");
        assert_eq!(keys.len(), 5);
        
        // Verify all keys are unique
        let mut addresses: Vec<&str> = keys.iter().map(|k| k.address.as_str()).collect();
        addresses.sort();
        addresses.dedup();
        assert_eq!(addresses.len(), 5, "All generated keys should have unique addresses");
    }    #[test]
    fn test_key_consistency() {
        // Generate multiple keys and verify each is internally consistent
        let keys = generate(10).expect("key generation should succeed");
        
        for key in keys {
            // Private key should be 32 bytes (64 hex chars + 0x prefix)
            let privkey_bytes = hex::decode(&key.privateKeyHex[2..])
                .expect("private key hex should be valid");
            assert_eq!(privkey_bytes.len(), 32);
            
            // Public key uncompressed should be 65 bytes (130 hex chars + 0x04 prefix)
            let pubkey_uncompressed_bytes = hex::decode(&key.publicKeyUncompressed0x04[2..])
                .expect("uncompressed public key hex should be valid");
            assert_eq!(pubkey_uncompressed_bytes.len(), 65);
            assert_eq!(pubkey_uncompressed_bytes[0], 0x04);
            
            // Public key compressed should be 33 bytes (66 hex chars + 0x02/0x03 prefix)
            let pubkey_compressed_bytes = hex::decode(&key.publicKeyCompressed[2..])
                .expect("compressed public key hex should be valid");
            assert_eq!(pubkey_compressed_bytes.len(), 33);
            assert!(pubkey_compressed_bytes[0] == 0x02 || pubkey_compressed_bytes[0] == 0x03);
        }
    }
}