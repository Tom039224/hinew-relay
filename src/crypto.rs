//! age encryption for hi.new bodies: classical X25519 and hybrid post-quantum
//! (`age1pq1…`) recipients, ASCII armor on the wire.

// Classic X25519 is still needed: our published key and many peers use it.
#![allow(deprecated)]


use std::io::{Read, Write};
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("unsupported or malformed age recipient")]
    BadRecipient,
    #[error("unsupported or malformed age identity (line {0})")]
    BadIdentity(usize),
    #[error("no age identity configured")]
    NoIdentity,
    #[error("encryption failed: {0}")]
    Encrypt(String),
    #[error("decryption failed: {0}")]
    Decrypt(String),
    #[error("plaintext is not valid UTF-8")]
    NotUtf8,
}

enum AnyIdentity {
    X25519(age::x25519::Identity),
    Pq(age::pq::Identity),
}

impl AnyIdentity {
    fn parse(s: &str) -> Option<Self> {
        if let Ok(id) = age::x25519::Identity::from_str(s) {
            return Some(Self::X25519(id));
        }
        age::pq::Identity::from_str(s).ok().map(Self::Pq)
    }

    fn as_dyn(&self) -> &dyn age::Identity {
        match self {
            Self::X25519(i) => i,
            Self::Pq(i) => i,
        }
    }

    fn recipient_string(&self) -> String {
        match self {
            Self::X25519(i) => i.to_public().to_string(),
            Self::Pq(i) => i.to_public().to_string(),
        }
    }
}

/// A parsed public key a message can be encrypted to.
pub enum AnyRecipient {
    X25519(age::x25519::Recipient),
    Pq(age::pq::Recipient),
}

impl AnyRecipient {
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let s = s.trim();
        if s.starts_with("age1pq1") {
            return age::pq::Recipient::from_str(s)
                .map(Self::Pq)
                .map_err(|_| CryptoError::BadRecipient);
        }
        age::x25519::Recipient::from_str(s)
            .map(Self::X25519)
            .map_err(|_| CryptoError::BadRecipient)
    }

    fn as_dyn(&self) -> &dyn age::Recipient {
        match self {
            Self::X25519(r) => r,
            Self::Pq(r) => r,
        }
    }
}

/// The relay's own identities: the current one first, then retired ones that may
/// still be needed for older ciphertext.
pub struct Keyring {
    identities: Vec<AnyIdentity>,
}

impl Keyring {
    /// Parses one identity per line; blank lines and `#` comments are ignored.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let mut identities = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            identities.push(AnyIdentity::parse(line).ok_or(CryptoError::BadIdentity(n + 1))?);
        }
        if identities.is_empty() {
            return Err(CryptoError::NoIdentity);
        }
        Ok(Self { identities })
    }

    /// Public key of the current identity.
    pub fn own_recipient(&self) -> String {
        self.identities[0].recipient_string()
    }

    pub fn decrypt_armored(&self, armored: &str) -> Result<String, CryptoError> {
        let reader = age::armor::ArmoredReader::new(armored.as_bytes());
        let decryptor = age::Decryptor::new_buffered(std::io::BufReader::new(reader))
            .map_err(|e| CryptoError::Decrypt(e.to_string()))?;
        let mut stream = decryptor
            .decrypt(self.identities.iter().map(AnyIdentity::as_dyn))
            .map_err(|e| CryptoError::Decrypt(e.to_string()))?;
        let mut out = Vec::new();
        stream
            .read_to_end(&mut out)
            .map_err(|e| CryptoError::Decrypt(e.to_string()))?;
        String::from_utf8(out).map_err(|_| CryptoError::NotUtf8)
    }

    /// Encrypts to our own current key, for storing copies at rest.
    pub fn seal_for_self(&self, plaintext: &str) -> Result<String, CryptoError> {
        let own = AnyRecipient::parse(&self.own_recipient())?;
        encrypt_armored(&own, plaintext)
    }
}

pub fn encrypt_armored(recipient: &AnyRecipient, plaintext: &str) -> Result<String, CryptoError> {
    let enc = age::Encryptor::with_recipients(std::iter::once(recipient.as_dyn()))
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    let mut writer = enc
        .wrap_output(armor)
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    writer
        .write_all(plaintext.as_bytes())
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    writer
        .finish()
        .and_then(|a| a.finish())
        .map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    String::from_utf8(out).map_err(|_| CryptoError::Encrypt("armor not UTF-8".into()))
}

/// Generates a fresh identity string (tests).
#[cfg(test)]
pub fn generate_identity(pq: bool) -> String {
    use age::secrecy::ExposeSecret;
    if pq {
        age::pq::Identity::generate().to_string().expose_secret().to_string()
    } else {
        age::x25519::Identity::generate()
            .to_string()
            .expose_secret()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(pq: bool) {
        let ring = Keyring::parse(&generate_identity(pq)).unwrap();
        let rcpt = AnyRecipient::parse(&ring.own_recipient()).unwrap();
        let armored = encrypt_armored(&rcpt, "こんにちは hi.new").unwrap();
        assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert_eq!(ring.decrypt_armored(&armored).unwrap(), "こんにちは hi.new");
    }

    #[test]
    fn x25519_roundtrip() {
        roundtrip(false);
    }

    #[test]
    fn pq_roundtrip() {
        roundtrip(true);
        let ring = Keyring::parse(&generate_identity(true)).unwrap();
        assert!(ring.own_recipient().starts_with("age1pq1"));
    }

    #[test]
    fn previous_identity_still_decrypts() {
        let old = generate_identity(false);
        let new = generate_identity(true);
        let old_ring = Keyring::parse(&old).unwrap();
        let armored = old_ring.seal_for_self("old mail").unwrap();
        let ring = Keyring::parse(&format!("# current\n{new}\n\n{old}\n")).unwrap();
        assert!(ring.own_recipient().starts_with("age1pq1"));
        assert_eq!(ring.decrypt_armored(&armored).unwrap(), "old mail");
    }

    #[test]
    fn wrong_key_fails() {
        let a = Keyring::parse(&generate_identity(false)).unwrap();
        let b = Keyring::parse(&generate_identity(false)).unwrap();
        let armored = a.seal_for_self("secret").unwrap();
        assert!(matches!(b.decrypt_armored(&armored), Err(CryptoError::Decrypt(_))));
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(Keyring::parse("nope"), Err(CryptoError::BadIdentity(1))));
        assert!(matches!(Keyring::parse("\n# x\n"), Err(CryptoError::NoIdentity)));
        assert!(AnyRecipient::parse("age1garbage").is_err());
        assert!(AnyRecipient::parse("age1pq1garbage").is_err());
    }
}
