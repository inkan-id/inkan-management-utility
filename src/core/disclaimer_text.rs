//! Disclaimer text constants. The hash-pinning tests below catch any
//! inadvertent edit to the legal language.

/// Full legal disclaimer, shown on the linked subscreen.
pub const FULL_DISCLAIMER_TEXT: &str = r#"This utility is experimental software, distributed for testing and demonstration of payment-sponsored Inkan identity flows. It is not a finished product, has not been audited, and may contain defects in any of its cryptographic operations — key generation, encryption, signing, or file I/O. Such defects may leak secrets, produce unsafe outputs, or cause your keys or funds to be lost.

By using this utility, you agree to the following:

You will not paste, import, or otherwise provide any private key that controls — or may in the future control — meaningful funds or other on-chain value. You will use only test keys whose complete loss is acceptable to you, and you will assume any funds or assets associated with such keys may be lost, stolen, or rendered inaccessible.

You understand that this utility does not protect against operating-system-level or malware attacks of any kind, including (without limitation) memory inspection, swap-file exposure, and core dumps. If you choose to use it at all, you should do so on an amnesic, offline, air-gapped system that is not connected to the internet or to any other networked services.

This utility is provided "AS IS" and "AS AVAILABLE," without warranties of any kind, whether express, implied, or statutory, including without limitation any warranties of correctness, security, merchantability, fitness for a particular purpose, or non-infringement.

To the maximum extent permitted by law, the authors and distributors of this utility will under no circumstances be liable for any direct, indirect, incidental, consequential, special, exemplary, or punitive damages arising out of or related to your use of, or inability to use, this utility or any output it produces — including loss of funds, loss of data, security breaches, corrupted keys, or invalid transactions.

If you do not agree to all of the foregoing, do not run this utility."#;

/// Brief disclaimer paragraphs shown on the welcome screen, in order.
/// Joined with "\n\n" for hashing / comparison purposes.
pub const BRIEF_DISCLAIMER_PARAGRAPHS: &[&str] = &[
    "A quick heads-up before you get started.",
    "This is experimental software. It has not been audited and almost certainly has bugs and rough edges. Please treat it as a sandbox for testing and exploration, not as a production tool.",
    "Two things in particular:",
    "Don't ever send cryptocurrency to keys this utility creates. They're identity keys, not wallets.",
    "For paying gas, prefer asking a sponsor. If you self-pay, use a key that holds no more than the small amount of ETH needed for the gas. Never use a key with serious value.",
    "The full disclaimer covers the rest. Please read it before you continue.",
];

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// SHA256 of the full disclaimer text, hex-encoded.
    const EXPECTED_FULL_SHA256: &str =
        "a68a21d02ab2d15b2d230904e4457ecdf6abc038d6fe8c11245185ea28dda017";

    /// SHA256 of `BRIEF_DISCLAIMER_PARAGRAPHS.join("\n\n")`, hex.
    const EXPECTED_BRIEF_SHA256: &str =
        "b5b0ab36ea1d051aa0ad2a072c20f4b54129aa9732001bd94c161f448a4c7271";

    fn sha256_hex(s: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(s);
        hex::encode(h.finalize())
    }

    #[test]
    fn full_disclaimer_text_hash_pinned() {
        assert_eq!(
            sha256_hex(FULL_DISCLAIMER_TEXT.as_bytes()),
            EXPECTED_FULL_SHA256,
            "FULL_DISCLAIMER_TEXT was edited. Update the pinned hash \
             intentionally if the new text is correct."
        );
    }

    #[test]
    fn brief_disclaimer_paragraphs_hash_pinned() {
        let joined = BRIEF_DISCLAIMER_PARAGRAPHS.join("\n\n");
        assert_eq!(
            sha256_hex(joined.as_bytes()),
            EXPECTED_BRIEF_SHA256,
            "BRIEF_DISCLAIMER_PARAGRAPHS was edited. Update the pinned \
             hash intentionally if the new text is correct."
        );
    }
}
