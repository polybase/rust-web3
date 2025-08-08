//! Signing capabilities and utilities.

use crate::types::H256;

/// Error during signing.
#[derive(Debug, derive_more::Display, PartialEq, Clone)]
pub enum SigningError {
    /// A message to sign is invalid. Has to be a non-zero 32-bytes slice.
    #[display(fmt = "Message has to be a non-zero 32-bytes slice.")]
    InvalidMessage,
}
impl std::error::Error for SigningError {}

/// Error during sender recovery.
#[derive(Debug, derive_more::Display, PartialEq, Clone)]
pub enum RecoveryError {
    /// A message to recover is invalid. Has to be a non-zero 32-bytes slice.
    #[display(fmt = "Message has to be a non-zero 32-bytes slice.")]
    InvalidMessage,
    /// A signature is invalid and the sender could not be recovered.
    #[display(fmt = "Signature is invalid (check recovery id).")]
    InvalidSignature,
}
impl std::error::Error for RecoveryError {}

#[cfg(feature = "signing")]
pub use feature_gated::*;

#[cfg(feature = "signing")]
mod feature_gated {
    use super::*;
    use crate::types::Address;
    use std::convert::TryFrom;
    use std::ops::Deref;

    // k256 (pure-Rust secp256k1) for WASM-friendly ECDSA
    use k256::ecdsa::{
        signature::hazmat::PrehashSigner as _, RecoveryId, Signature as KSignature, SigningKey as KSigningKey,
        VerifyingKey,
    };
    use k256::elliptic_curve::sec1::ToEncodedPoint;

    /// A trait representing ethereum-compatible key with signing capabilities.
    ///
    /// The purpose of this trait is to prevent leaking secret key material.
    /// Wrap raw keys in a type that doesn't copy around in memory.
    ///
    /// If it's enough to pass a reference to the secret key (lifetimes), then you can use `SecretKeyRef`.
    pub trait Key {
        /// Sign given 32-byte message hash and include chain-id replay protection.
        ///
        /// When a chain ID is provided, the `Signature`'s V-value will have chain replay
        /// protection added (as per EIP-155). Otherwise, the V-value will be in
        /// 'Electrum' notation (27/28).
        fn sign(&self, message: &[u8], chain_id: Option<u64>) -> Result<Signature, SigningError>;

        /// Sign given 32-byte message hash without manipulating V-value; used for typed transactions
        /// (AccessList and EIP-1559) where `v` is the y-parity (0/1).
        fn sign_message(&self, message: &[u8]) -> Result<Signature, SigningError>;

        /// Get public address that this key represents.
        fn address(&self) -> Address;
    }

    /// A concrete secret key wrapper (local newtype over k256::ecdsa::SigningKey).
    ///
    /// We provide this wrapper so the rest of the crate (and tests) can keep using
    /// `signing::SecretKey::from_slice(...)` and `SecretKeyRef`.
    #[derive(Debug, Clone)]
    pub struct SecretKey(pub KSigningKey);

    impl SecretKey {
        /// Initialize from raw 32-byte secret (big-endian).
        pub fn from_slice(bytes: &[u8]) -> Result<Self, k256::ecdsa::Error> {
            KSigningKey::from_bytes(bytes.into()).map(SecretKey)
        }
    }

    impl std::str::FromStr for SecretKey {
        type Err = k256::ecdsa::Error;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            let bytes = hex::decode(s).map_err(|_| k256::ecdsa::Error::new())?;
            Self::from_slice(&bytes)
        }
    }

    impl Deref for SecretKey {
        type Target = KSigningKey;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    /// A `SecretKey` reference wrapper providing `Key` capabilities.
    pub struct SecretKeyRef<'a> {
        pub(super) key: &'a KSigningKey,
    }

    impl<'a> SecretKeyRef<'a> {
        /// Wrap a reference to a signing key for use where `Key` is required.
        pub fn new(key: &'a KSigningKey) -> Self {
            Self { key }
        }
    }

    impl<'a> From<&'a SecretKey> for SecretKeyRef<'a> {
        fn from(sk: &'a SecretKey) -> Self {
            Self::new(&sk.0)
        }
    }

    impl<'a> Deref for SecretKeyRef<'a> {
        type Target = KSigningKey;
        fn deref(&self) -> &Self::Target {
            self.key
        }
    }

    // `Key` is implemented for anything that derefs to a k256 SigningKey:
    impl<T: Deref<Target = KSigningKey>> Key for T {
        fn sign(&self, message: &[u8], chain_id: Option<u64>) -> Result<Signature, SigningError> {
            let msg = require_32_nonzero(message)?;

            // Sign the *prehashed* 32-byte message (no rehashing).
            let sig: KSignature = self.sign_prehash(msg).map_err(|_| SigningError::InvalidMessage)?;

            // Compute RecoveryId deterministically from the verifying key + signature + prehash.
            let vk: VerifyingKey = *self.verifying_key();
            let recid =
                RecoveryId::trial_recovery_from_prehash(&vk, msg, &sig).map_err(|_| SigningError::InvalidMessage)?;

            // Ethereum V:
            // - legacy/EIP-155: v = 27/28 + (2*chain_id + 8?) → in practice: 35 + 2*chain_id + y_parity
            // - here we derive y-parity from the low bit of RecoveryId.
            let y_parity = (recid.to_byte() & 1) as u64;
            let v = if let Some(chain_id) = chain_id {
                35 + chain_id * 2 + y_parity
            } else {
                27 + y_parity
            };

            let (r, s) = split_rs(&sig);
            Ok(Signature { v, r, s })
        }

        fn sign_message(&self, message: &[u8]) -> Result<Signature, SigningError> {
            let msg = require_32_nonzero(message)?;

            let sig: KSignature = self.sign_prehash(msg).map_err(|_| SigningError::InvalidMessage)?;

            let vk: VerifyingKey = *self.verifying_key();
            let recid =
                RecoveryId::trial_recovery_from_prehash(&vk, msg, &sig).map_err(|_| SigningError::InvalidMessage)?;

            // For typed txs, `v` is the y-parity (0 or 1).
            let v = (recid.to_byte() & 1) as u64;

            let (r, s) = split_rs(&sig);
            Ok(Signature { v, r, s })
        }

        fn address(&self) -> Address {
            let vk: VerifyingKey = *self.verifying_key();
            public_key_address(&vk)
        }
    }

    /// Recover a sender, given 32-byte message hash and the signature + recovery id.
    ///
    /// Signature and `recovery_id` can be obtained from `types::Recovery`.
    pub fn recover(message: &[u8], signature: &[u8], recovery_id: i32) -> Result<Address, RecoveryError> {
        let msg = require_32_nonzero(message).map_err(|_| RecoveryError::InvalidMessage)?;
        let sig = KSignature::try_from(signature).map_err(|_| RecoveryError::InvalidSignature)?;
        let recid = RecoveryId::try_from(recovery_id as u8).map_err(|_| RecoveryError::InvalidSignature)?;

        let vk = VerifyingKey::recover_from_prehash(msg, &sig, recid).map_err(|_| RecoveryError::InvalidSignature)?;
        Ok(public_key_address(&vk))
    }

    /// Compute the Ethereum address from a verifying key.
    ///
    /// The address is the low 20 bytes of keccak256 of the uncompressed SEC1 public key bytes (skip 0x04 prefix).
    pub(crate) fn public_key_address(public_key: &VerifyingKey) -> Address {
        let encoded = public_key.to_encoded_point(false);
        let pubkey = encoded.as_bytes();
        debug_assert_eq!(pubkey[0], 0x04);
        let hash = keccak256(&pubkey[1..]);
        Address::from_slice(&hash[12..])
    }

    /// Gets the public address of a private key.
    pub(crate) fn secret_key_address(key: &SecretKey) -> Address {
        public_key_address(&key.0.verifying_key())
    }

    #[inline]
    fn require_32_nonzero(slice: &[u8]) -> Result<&[u8], SigningError> {
        if slice.len() != 32 || slice.iter().all(|b| *b == 0) {
            return Err(SigningError::InvalidMessage);
        }
        Ok(slice)
    }

    #[inline]
    fn split_rs(sig: &KSignature) -> (H256, H256) {
        let b = sig.to_bytes();
        let r = H256::from_slice(&b[..32]);
        let s = H256::from_slice(&b[32..]);
        (r, s)
    }
}

/// A struct that represents the components of a secp256k1 signature.
pub struct Signature {
    /// V component in electrum format or y-parity (depending on context).
    pub v: u64,
    /// R component of the signature.
    pub r: H256,
    /// S component of the signature.
    pub s: H256,
}

/// Compute the Keccak-256 hash of input bytes.
pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut output);
    output
}

/// Result of the name hash algotithm.
pub type NameHash = [u8; 32];

/// Compute the hash of a domain name using the namehash algorithm.
///
/// [Specification](https://docs.ens.domains/contract-api-reference/name-processing#hashing-names)
pub fn namehash(name: &str) -> NameHash {
    let mut node = [0u8; 32];

    if name.is_empty() {
        return node;
    }

    let mut labels: Vec<&str> = name.split('.').collect();
    labels.reverse();

    for label in labels.iter() {
        let label_hash = keccak256(label.as_bytes());
        node = keccak256(&[node, label_hash].concat());
    }

    node
}

/// Hash a message according to EIP-191.
///
/// The data is a UTF-8 encoded string and will enveloped as follows:
/// `"\x19Ethereum Signed Message:\n" + message.length + message` and hashed
/// using keccak256.
pub fn hash_message<S>(message: S) -> H256
where
    S: AsRef<[u8]>,
{
    let message = message.as_ref();
    let mut eth_message = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    eth_message.extend_from_slice(message);
    keccak256(&eth_message).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    //See -> https://eips.ethereum.org/EIPS/eip-137 for test cases

    #[test]
    fn name_hash_empty() {
        let input = "";

        let result = namehash(input);

        let expected = [0u8; 32];

        assert_eq!(expected, result);
    }

    #[test]
    fn name_hash_eth() {
        let input = "eth";

        let result = namehash(input);

        let expected = [
            0x93, 0xcd, 0xeb, 0x70, 0x8b, 0x75, 0x45, 0xdc, 0x66, 0x8e, 0xb9, 0x28, 0x01, 0x76, 0x16, 0x9d, 0x1c, 0x33,
            0xcf, 0xd8, 0xed, 0x6f, 0x04, 0x69, 0x0a, 0x0b, 0xcc, 0x88, 0xa9, 0x3f, 0xc4, 0xae,
        ];

        assert_eq!(expected, result);
    }

    #[test]
    fn name_hash_foo_eth() {
        let input = "foo.eth";

        let result = namehash(input);

        let expected = [
            0xde, 0x9b, 0x09, 0xfd, 0x7c, 0x5f, 0x90, 0x1e, 0x23, 0xa3, 0xf1, 0x9f, 0xec, 0xc5, 0x48, 0x28, 0xe9, 0xc8,
            0x48, 0x53, 0x98, 0x01, 0xe8, 0x65, 0x91, 0xbd, 0x98, 0x01, 0xb0, 0x19, 0xf8, 0x4f,
        ];

        assert_eq!(expected, result);
    }
}
