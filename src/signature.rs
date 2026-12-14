use crate::{CoreError, ErrorKind, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};

/// Parsed minisign public key, including its eight-byte key identifier.
#[derive(Clone, Debug)]
pub struct MinisignPublicKey {
    key_number: [u8; 8],
    key: VerifyingKey,
}

impl MinisignPublicKey {
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let bytes = decode(encoded)?;
        if bytes.len() != 42 || &bytes[..2] != b"Ed" {
            return Err(CoreError::new(
                ErrorKind::SignatureMalformed,
                "minisign public key must be 42 bytes with Ed algorithm",
            ));
        }
        let mut key_number = [0_u8; 8];
        key_number.copy_from_slice(&bytes[2..10]);
        let mut raw_key = [0_u8; 32];
        raw_key.copy_from_slice(&bytes[10..]);
        let key = VerifyingKey::from_bytes(&raw_key)
            .map_err(|e| CoreError::new(ErrorKind::SignatureMalformed, e.to_string()))?;
        Ok(Self { key_number, key })
    }

    /// Parse the usual two-line minisign public key file.
    pub fn from_key_file_contents(contents: &str) -> Result<Self> {
        let encoded = contents
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
            .ok_or_else(|| {
                CoreError::new(
                    ErrorKind::SignatureMalformed,
                    "missing minisign public key line",
                )
            })?;
        Self::from_base64(encoded)
    }

    pub fn to_base64(&self) -> String {
        let mut bytes = Vec::with_capacity(42);
        bytes.extend_from_slice(b"Ed");
        bytes.extend_from_slice(&self.key_number);
        bytes.extend_from_slice(self.key.as_bytes());
        BASE64.encode(bytes)
    }
}

struct ParsedSignature {
    algorithm: [u8; 2],
    key_number: [u8; 8],
    signature: Signature,
    trusted_comment: Option<String>,
    global_signature: Option<Signature>,
}

/// Verify a detached minisign signature. Both legacy `Ed` and `ED`
/// (`ed25519(Blake2b-512(message))`) signatures are supported without
/// invoking an external executable.
pub fn verify_minisign(
    message: &[u8],
    signature_file: &[u8],
    public_key: &MinisignPublicKey,
) -> Result<()> {
    let parsed = parse_signature(signature_file)?;
    if parsed.key_number != public_key.key_number {
        return Err(CoreError::new(
            ErrorKind::SignatureKeyMismatch,
            "signature was made by a different key id",
        ));
    }
    verify_signature(
        &parsed.algorithm,
        &public_key.key,
        message,
        &parsed.signature,
    )?;
    if let (Some(comment), Some(global)) = (&parsed.trusted_comment, &parsed.global_signature) {
        // Minisign signs the raw 64-byte Ed25519 signature, not the algorithm
        // and key-id envelope, followed by the complete trusted comment line.
        let mut global_message = parsed.signature.to_bytes().to_vec();
        let comment = comment
            .strip_prefix("trusted comment:")
            .expect("trusted comment prefix was validated");
        global_message.extend_from_slice(comment.trim().as_bytes());
        public_key
            .key
            .verify_strict(&global_message, global)
            .map_err(|_| {
                CoreError::new(
                    ErrorKind::SignatureInvalid,
                    "minisign global signature verification failed",
                )
            })?;
    }
    Ok(())
}

fn verify_signature(
    algorithm: &[u8; 2],
    key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<()> {
    let result = match algorithm {
        b"Ed" => key.verify_strict(message, signature),
        b"ED" => key.verify_strict(&Blake2b512::digest(message), signature),
        _ => {
            return Err(CoreError::new(
                ErrorKind::SignatureMalformed,
                "unsupported minisign signature algorithm",
            ))
        }
    };
    result.map_err(|_| {
        CoreError::new(
            ErrorKind::SignatureInvalid,
            "minisign cryptographic verification failed",
        )
    })
}

fn parse_signature(contents: &[u8]) -> Result<ParsedSignature> {
    let text = std::str::from_utf8(contents)
        .map_err(|e| CoreError::new(ErrorKind::SignatureMalformed, e.to_string()))?;
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| CoreError::new(ErrorKind::SignatureMalformed, "empty signature"))?;
    if !first.starts_with("untrusted comment:") {
        return Err(CoreError::new(
            ErrorKind::SignatureMalformed,
            "missing minisign untrusted comment",
        ));
    }
    let encoded = lines
        .next()
        .ok_or_else(|| CoreError::new(ErrorKind::SignatureMalformed, "missing signature body"))?;
    let raw = decode(encoded.trim())?;
    let (algorithm, key_number, signature) = split_signature(&raw)?;
    let trusted_comment = lines.next().map(str::to_owned);
    let global_signature = match lines.next() {
        Some(global) => {
            let raw = decode(global.trim())?;
            if raw.len() != 64 {
                return Err(CoreError::new(
                    ErrorKind::SignatureMalformed,
                    "minisign global signature must decode to 64 bytes",
                ));
            }
            let mut signature = [0_u8; 64];
            signature.copy_from_slice(&raw);
            Some(Signature::from_bytes(&signature))
        }
        None => None,
    };
    if lines.next().is_some() || trusted_comment.is_some() != global_signature.is_some() {
        return Err(CoreError::new(
            ErrorKind::SignatureMalformed,
            "incomplete or trailing minisign data",
        ));
    }
    if let Some(comment) = &trusted_comment {
        if !comment.starts_with("trusted comment:") {
            return Err(CoreError::new(
                ErrorKind::SignatureMalformed,
                "invalid trusted comment",
            ));
        }
    }
    Ok(ParsedSignature {
        algorithm,
        key_number,
        signature,
        trusted_comment,
        global_signature,
    })
}

fn split_signature(raw: &[u8]) -> Result<([u8; 2], [u8; 8], Signature)> {
    if raw.len() != 74 {
        return Err(CoreError::new(
            ErrorKind::SignatureMalformed,
            "detached minisign signature must decode to 74 bytes",
        ));
    }
    let mut algorithm = [0_u8; 2];
    algorithm.copy_from_slice(&raw[..2]);
    if algorithm != *b"Ed" && algorithm != *b"ED" {
        return Err(CoreError::new(
            ErrorKind::SignatureMalformed,
            "unsupported signature algorithm",
        ));
    }
    let mut key_number = [0_u8; 8];
    key_number.copy_from_slice(&raw[2..10]);
    let mut signature = [0_u8; 64];
    signature.copy_from_slice(&raw[10..]);
    Ok((algorithm, key_number, Signature::from_bytes(&signature)))
}

fn decode(value: &str) -> Result<Vec<u8>> {
    BASE64
        .decode(value)
        .map_err(|e| CoreError::new(ErrorKind::SignatureMalformed, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signature(key: &SigningKey, key_id: &[u8; 8], message: &[u8]) -> String {
        let signature = key.sign(message);
        let mut bytes = b"Ed".to_vec();
        bytes.extend_from_slice(key_id);
        bytes.extend_from_slice(&signature.to_bytes());
        format!("untrusted comment: test\n{}\n", BASE64.encode(bytes))
    }

    #[test]
    fn verifies_valid_and_rejects_modified_minisign() {
        // Fixed fixture key, exclusively for this automated test.
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let public = key.verifying_key();
        let mut public_bytes = b"Ed".to_vec();
        public_bytes.extend_from_slice(&[3_u8; 8]);
        public_bytes.extend_from_slice(public.as_bytes());
        let public = MinisignPublicKey::from_base64(&BASE64.encode(public_bytes)).unwrap();
        let signature = signature(&key, &[3_u8; 8], b"index");
        verify_minisign(b"index", signature.as_bytes(), &public).unwrap();
        assert_eq!(
            verify_minisign(b"tampered", signature.as_bytes(), &public)
                .unwrap_err()
                .kind(),
            ErrorKind::SignatureInvalid
        );
        assert_eq!(
            verify_minisign(
                b"index",
                signature.as_bytes(),
                &MinisignPublicKey::from_base64(&public.to_base64()).unwrap()
            )
            .ok(),
            Some(())
        );
    }

    #[test]
    fn verifies_official_prehashed_ed_and_global_fixture() {
        // Published rust-minisign interoperability vector (`verify_prehashed_det`).
        // It signs the exact four bytes `test` using minisign's ED format.
        // https://github.com/jedisct1/rust-minisign/blob/068d25a2fffd3d9da96e43f3844c830d8176d5a0/src/tests.rs
        let public = MinisignPublicKey::from_base64(
            "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
        )
        .unwrap();
        let signature = concat!(
            "untrusted comment: signature from minisign secret key\n",
            "RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n",
            "trusted comment: timestamp:1556193335\tfile:test\n",
            "y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg=="
        );
        verify_minisign(b"test", signature.as_bytes(), &public).unwrap();
        assert_eq!(
            verify_minisign(b"not test", signature.as_bytes(), &public)
                .unwrap_err()
                .kind(),
            ErrorKind::SignatureInvalid
        );
        let tampered_comment = signature.replace("timestamp:1556193335", "timestamp:1556193336");
        assert_eq!(
            verify_minisign(b"test", tampered_comment.as_bytes(), &public)
                .unwrap_err()
                .kind(),
            ErrorKind::SignatureInvalid
        );
    }
}
