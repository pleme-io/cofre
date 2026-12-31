//! Secret value generation — pure CSPRNG, plaintext lives only in
//! `Zeroizing<String>` buffers that wipe on drop.
//!
//! Hard rules:
//!   - Every plaintext-handling type is `Zeroizing` (or wraps one).
//!   - The OS CSPRNG (`getrandom`) is the sole entropy source.
//!   - Random alphabet sampling uses **rejection sampling**, so the
//!     output distribution is uniform regardless of alphabet size.
//!   - This module never logs, prints, or returns plaintext via stdout.

use cofre_types::{Charset, SecretGenPolicy, SshAlgo};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum GenerationError {
    #[error("OS CSPRNG failure")]
    GetRandom(getrandom::Error),
    #[error("policy {0:?} is not yet implemented in this build of cofre")]
    NotYetImplemented(&'static str),
    #[error("OpenSSH key encoding failure")]
    SshEncoding,
    #[error("the cluster was not asked: {0}")]
    Unreached(std::io::ErrorKind),
    #[error("the cluster did not give the Secret (exit {0:?})")]
    Refused(Option<i32>),
    #[error("the Secret holds no text under that key")]
    NoSuchKey,
}

pub struct Part {
    pub suffix: &'static str,
    pub value: Zeroizing<String>,
}

pub fn generate_parts(policy: &SecretGenPolicy) -> Result<Vec<Part>, GenerationError> {
    match policy {
        SecretGenPolicy::SshKeypair {
            algo: SshAlgo::Ed25519,
            comment,
        } => ssh_ed25519(comment),
        SecretGenPolicy::SshKeypair {
            algo: SshAlgo::Rsa4096,
            ..
        } => Err(GenerationError::NotYetImplemented("SshKeypair rsa-4096")),
        _ => Ok(vec![Part {
            suffix: "",
            value: generate(policy)?,
        }]),
    }
}

fn ssh_ed25519(comment: &str) -> Result<Vec<Part>, GenerationError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed)?;
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(pair), comment)
        .map_err(|_| GenerationError::SshEncoding)?;
    let private = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|_| GenerationError::SshEncoding)?;
    let public = Zeroizing::new(
        key.public_key()
            .to_openssh()
            .map_err(|_| GenerationError::SshEncoding)?,
    );
    let bare = Zeroizing::new(public.split(' ').take(2).collect::<Vec<&str>>().join(" "));
    Ok(vec![
        Part {
            suffix: "private",
            value: private,
        },
        Part {
            suffix: "public",
            value: public,
        },
        Part {
            suffix: "public_bare",
            value: bare,
        },
    ])
}

impl From<getrandom::Error> for GenerationError {
    fn from(e: getrandom::Error) -> Self {
        Self::GetRandom(e)
    }
}

/// Materialize a single secret value per the declared policy. Caller
/// owns the returned `Zeroizing<String>` and is responsible for wiring
/// it into a `SecretBackend::write` call without ever exposing it.
fn generate(policy: &SecretGenPolicy) -> Result<Zeroizing<String>, GenerationError> {
    match policy {
        SecretGenPolicy::PasswordRandom {
            length, charset, ..
        } => random_string(usize::from(*length), charset.alphabet()),
        SecretGenPolicy::Token { length, prefix } => {
            let body = random_string(usize::from(*length), Charset::Alphanumeric.alphabet())?;
            let mut out = Zeroizing::new(String::with_capacity(
                usize::from(*length) + prefix.as_ref().map_or(0, String::len),
            ));
            if let Some(p) = prefix {
                out.push_str(p);
            }
            out.push_str(&body);
            Ok(out)
        }
        SecretGenPolicy::PreSharedKey { length_bytes } => {
            let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; usize::from(*length_bytes)]);
            getrandom::getrandom(&mut buf)?;
            Ok(Zeroizing::new(base64_url_encode(&buf)))
        }
        SecretGenPolicy::WireguardKeypair => {
            Err(GenerationError::NotYetImplemented("WireguardKeypair"))
        }
        SecretGenPolicy::SshKeypair { .. } => Err(GenerationError::NotYetImplemented("SshKeypair")),
        SecretGenPolicy::TlsKeypair { .. } => Err(GenerationError::NotYetImplemented("TlsKeypair")),
        SecretGenPolicy::KubernetesSecret {
            reach,
            namespace,
            name,
            key,
        } => from_kubernetes(reach, namespace, name, key),
    }
}

fn from_kubernetes(
    reach: &[String],
    namespace: &str,
    name: &str,
    key: &str,
) -> Result<Zeroizing<String>, GenerationError> {
    let (program, rest) = reach
        .split_first()
        .ok_or(GenerationError::Unreached(std::io::ErrorKind::InvalidInput))?;
    let asked = std::process::Command::new(program)
        .args(rest)
        .args([
            "get",
            "secret",
            name,
            "--namespace",
            namespace,
            "--output",
            "json",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|e| GenerationError::Unreached(e.kind()))?;
    let answer = Zeroizing::new(asked.stdout);
    if !asked.status.success() {
        return Err(GenerationError::Refused(asked.status.code()));
    }
    value_under(&answer, key)
}

#[derive(serde::Deserialize)]
struct HeldSecret {
    #[serde(default)]
    data: std::collections::BTreeMap<String, HeldValue>,
}

#[derive(serde::Deserialize)]
#[serde(from = "String")]
struct HeldValue(Zeroizing<String>);

impl From<String> for HeldValue {
    fn from(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
}

fn value_under(answer: &[u8], key: &str) -> Result<Zeroizing<String>, GenerationError> {
    use base64::Engine as _;
    let mut held: HeldSecret =
        serde_json::from_slice(answer).map_err(|_| GenerationError::NoSuchKey)?;
    let HeldValue(encoded) = held.data.remove(key).ok_or(GenerationError::NoSuchKey)?;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| GenerationError::NoSuchKey)?,
    );
    match std::str::from_utf8(&bytes) {
        Ok(text) if !text.is_empty() => Ok(Zeroizing::new(text.to_owned())),
        _ => Err(GenerationError::NoSuchKey),
    }
}

/// Uniform random sampling from `alphabet` via rejection. Length must
/// fit in usize. The intermediate byte buffer is zeroized on drop.
fn random_string(length: usize, alphabet: &[u8]) -> Result<Zeroizing<String>, GenerationError> {
    assert!(!alphabet.is_empty(), "alphabet must be non-empty");
    let n = alphabet.len();
    // Largest multiple of n ≤ 256. Rejecting bytes ≥ this threshold
    // gives a uniform distribution across the alphabet.
    let threshold: u16 = (256u16 / n as u16) * n as u16;
    let threshold_u8 = u8::try_from(threshold.min(256)).unwrap_or(255);

    let mut out = Zeroizing::new(String::with_capacity(length));
    let mut byte_buf = [0u8; 1];
    let mut produced = 0usize;
    while produced < length {
        getrandom::getrandom(&mut byte_buf)?;
        if byte_buf[0] < threshold_u8 {
            let idx = usize::from(byte_buf[0]) % n;
            out.push(alphabet[idx] as char);
            produced += 1;
        }
        // else: reject and resample. No bias.
    }
    byte_buf.zeroize_explicit();
    Ok(out)
}

trait ZeroizeExplicit {
    fn zeroize_explicit(&mut self);
}

impl ZeroizeExplicit for [u8; 1] {
    fn zeroize_explicit(&mut self) {
        self[0] = 0;
    }
}

/// Minimal RFC 4648 base64 url-safe encoder (no padding) — used for
/// `PreSharedKey` material. We don't pull a `base64` crate just for
/// this 30-line helper.
fn base64_url_encode(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n: u32 =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 6) & 0x3F) as usize] as char);
        out.push(ALPHA[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n: u32 = u32::from(bytes[i]) << 16;
        out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n: u32 = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(ALPHA[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHA[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_length_matches_policy() {
        let p = SecretGenPolicy::PasswordRandom {
            length: 16,
            charset: Charset::Alphanumeric,
            max_length: Some(16),
        };
        let v = generate(&p).unwrap();
        assert_eq!(v.len(), 16);
    }

    #[test]
    fn password_chars_are_in_alphabet() {
        let p = SecretGenPolicy::PasswordRandom {
            length: 64,
            charset: Charset::Alphanumeric,
            max_length: None,
        };
        let v = generate(&p).unwrap();
        for c in v.chars() {
            assert!(c.is_ascii_alphanumeric(), "non-alphanumeric: {c:?}");
        }
    }

    #[test]
    fn hex_password_produces_only_hex_digits() {
        let p = SecretGenPolicy::PasswordRandom {
            length: 32,
            charset: Charset::Hex,
            max_length: None,
        };
        let v = generate(&p).unwrap();
        for c in v.chars() {
            assert!(c.is_ascii_hexdigit() && (c.is_ascii_digit() || c.is_ascii_lowercase()));
        }
    }

    #[test]
    fn token_with_prefix_starts_with_prefix() {
        let p = SecretGenPolicy::Token {
            length: 12,
            prefix: Some("pat_".into()),
        };
        let v = generate(&p).unwrap();
        assert!(v.starts_with("pat_"));
        assert_eq!(v.len(), 4 + 12);
    }

    #[test]
    fn psk_is_base64url_of_length_bytes() {
        let p = SecretGenPolicy::PreSharedKey { length_bytes: 32 };
        let v = generate(&p).unwrap();
        // 32 bytes → ceil(32/3)*4 = 44 chars of base64 url-safe (no padding).
        // Our encoder skips padding: 32%3=2 → 44 - 1 padding = 43 actual.
        assert_eq!(v.len(), 43);
        for c in v.chars() {
            assert!(c.is_ascii_alphanumeric() || c == '-' || c == '_');
        }
    }

    #[test]
    fn distinct_calls_produce_distinct_values() {
        let p = SecretGenPolicy::PasswordRandom {
            length: 32,
            charset: Charset::Alphanumeric,
            max_length: None,
        };
        let a = generate(&p).unwrap();
        let b = generate(&p).unwrap();
        // Astronomically unlikely to collide at 32 chars from 62-char alphabet.
        assert_ne!(*a, *b);
    }

    #[test]
    fn unimplemented_policies_return_typed_error() {
        for p in [
            SecretGenPolicy::WireguardKeypair,
            SecretGenPolicy::SshKeypair {
                algo: SshAlgo::Rsa4096,
                comment: String::new(),
            },
            SecretGenPolicy::TlsKeypair {
                algo: cofre_types::TlsAlgo::Ed25519,
                validity_days: 365,
            },
        ] {
            assert!(matches!(
                generate_parts(&p),
                Err(GenerationError::NotYetImplemented(_))
            ));
        }
    }

    fn ed25519(comment: &str) -> SecretGenPolicy {
        SecretGenPolicy::SshKeypair {
            algo: SshAlgo::Ed25519,
            comment: comment.into(),
        }
    }

    #[test]
    fn ssh_ed25519_parts_follow_the_policy_suffixes() {
        let p = ed25519("git@github.com:o/r.git");
        let parts = generate_parts(&p).unwrap();
        let suffixes: Vec<&str> = parts.iter().map(|x| x.suffix).collect();
        assert_eq!(suffixes, p.target_suffixes());
    }

    #[test]
    fn ssh_ed25519_private_half_is_openssh_and_carries_the_comment() {
        let comment = "git@github.com:o/r.git";
        let parts = generate_parts(&ed25519(comment)).unwrap();
        let key = ssh_key::PrivateKey::from_openssh(parts[0].value.as_bytes()).unwrap();
        assert_eq!(key.algorithm(), ssh_key::Algorithm::Ed25519);
        assert_eq!(key.comment(), comment);
        assert!(!key.is_encrypted());
    }

    #[test]
    fn ssh_ed25519_public_half_is_authorized_keys_line_of_the_private_half() {
        let comment = "git@github.com:o/r.git";
        let parts = generate_parts(&ed25519(comment)).unwrap();
        let key = ssh_key::PrivateKey::from_openssh(parts[0].value.as_bytes()).unwrap();
        let line: &str = &parts[1].value;
        assert!(!line.contains('\n'));
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "ssh-ed25519");
        assert_eq!(fields[2], comment);
        let public = ssh_key::PublicKey::from_openssh(line).unwrap();
        assert_eq!(public.key_data(), key.public_key().key_data());
        assert_eq!(public.comment(), comment);
    }

    #[test]
    fn ssh_ed25519_bare_public_half_is_type_and_key_without_the_comment() {
        let comment = "git@github.com:o/r.git";
        let parts = generate_parts(&ed25519(comment)).unwrap();
        let bare: &str = &parts[2].value;
        assert_eq!(parts[2].suffix, "public_bare");
        let fields: Vec<&str> = bare.split(' ').collect();
        assert_eq!(fields.len(), 2);
        assert!(!bare.contains(comment));
        assert!(!bare.ends_with(' '));
        assert!(!bare.contains('\n'));
        let line: &str = &parts[1].value;
        assert!(line.starts_with(&format!("{bare} ")));
        let public = ssh_key::PublicKey::from_openssh(bare).unwrap();
        let key = ssh_key::PrivateKey::from_openssh(parts[0].value.as_bytes()).unwrap();
        assert_eq!(public.key_data(), key.public_key().key_data());
    }

    #[test]
    fn ssh_ed25519_calls_produce_distinct_keys() {
        let a = generate_parts(&ed25519("c")).unwrap();
        let b = generate_parts(&ed25519("c")).unwrap();
        assert_ne!(*a[0].value, *b[0].value);
        assert_ne!(*a[1].value, *b[1].value);
    }

    fn copied(reach: &[&str], key: &str) -> SecretGenPolicy {
        SecretGenPolicy::KubernetesSecret {
            reach: reach.iter().map(ToString::to_string).collect(),
            namespace: "sys".into(),
            name: "machine-key".into(),
            key: key.into(),
        }
    }

    #[test]
    fn a_value_is_read_from_the_key_that_was_asked_for() {
        let answer = br#"{"kind":"Secret","data":{"id":"QUJD","secret":"eC95K3o=","empty":"","bin":"/w=="}}"#;
        assert_eq!(*value_under(answer, "id").unwrap(), "ABC");
        assert_eq!(*value_under(answer, "secret").unwrap(), "x/y+z");
        for key in ["gone", "empty", "bin"] {
            assert!(
                matches!(value_under(answer, key), Err(GenerationError::NoSuchKey)),
                "{key}"
            );
        }
        assert!(value_under(b"{}", "id").is_err());
        assert!(value_under(b"not json", "id").is_err());
    }

    #[test]
    fn a_cluster_that_refuses_or_is_not_there_gives_no_value_and_no_text() {
        let refused = generate_parts(&copied(&["/usr/bin/false"], "id"))
            .err()
            .map(|e| e.to_string());
        let gone = generate_parts(&copied(&["/no/such/kubectl"], "id"))
            .err()
            .map(|e| e.to_string());
        assert!(gone.is_some_and(|m| m.starts_with("the cluster was not asked")));
        if std::path::Path::new("/usr/bin/false").exists() {
            assert_eq!(
                refused.as_deref(),
                Some("the cluster did not give the Secret (exit Some(1))")
            );
        }
    }

    #[test]
    fn single_value_policies_yield_one_unsuffixed_part() {
        let p = SecretGenPolicy::Token {
            length: 12,
            prefix: None,
        };
        let parts = generate_parts(&p).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].suffix, "");
        assert_eq!(parts[0].value.len(), 12);
    }
}
