use base64::Engine;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};

use mtproto_core::crypto::{RsaPublicKey, SecureRandom, is_probable_prime};

const KEY_BYTES: usize = 256;
const EXPONENT: u32 = 65537;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("invalid PEM encoding")]
    InvalidPem,
    #[error("invalid DER structure")]
    InvalidDer,
    #[error("not an RSA private key")]
    NotPrivateKey,
}

pub struct ServerKey {
    public: RsaPublicKey,
    d: BigUint,
    p: BigUint,
    q: BigUint,
}

impl ServerKey {
    pub fn generate(rng: &mut impl SecureRandom) -> Self {
        loop {
            let p = generate_prime(rng);
            let q = generate_prime(rng);
            if p == q {
                continue;
            }
            let n = &p * &q;
            let phi = (&p - 1u32) * (&q - 1u32);
            let exponent = BigUint::from(EXPONENT);
            let Some(d) = mod_inverse(&exponent, &phi) else { continue };
            let public = match RsaPublicKey::from_components(&n.to_bytes_be(), &exponent.to_bytes_be()) {
                Ok(public) => public,
                Err(_) => continue,
            };
            return Self { public, d, p, q };
        }
    }

    pub fn public(&self) -> &RsaPublicKey {
        &self.public
    }

    pub fn fingerprint(&self) -> i64 {
        self.public.fingerprint()
    }

    pub fn decrypt_block(&self, encrypted: &[u8]) -> Option<[u8; KEY_BYTES]> {
        let modulus = BigUint::from_bytes_be(&self.public.modulus_be());
        let value = BigUint::from_bytes_be(encrypted);
        if value >= modulus {
            return None;
        }
        let raw = value.modpow(&self.d, &modulus).to_bytes_be();
        if raw.len() > KEY_BYTES {
            return None;
        }
        let mut block = [0u8; KEY_BYTES];
        block[KEY_BYTES - raw.len()..].copy_from_slice(&raw);
        Some(block)
    }

    pub fn to_private_pem(&self) -> String {
        let one = BigUint::one();
        let dp = &self.d % (&self.p - &one);
        let dq = &self.d % (&self.q - &one);
        let qinv = mod_inverse(&self.q, &self.p).unwrap_or_default();
        let fields = [
            BigUint::zero(),
            BigUint::from_bytes_be(&self.public.modulus_be()),
            BigUint::from_bytes_be(&self.public.exponent_be()),
            self.d.clone(),
            self.p.clone(),
            self.q.clone(),
            dp,
            dq,
            qinv,
        ];
        let mut body = Vec::new();
        for field in &fields {
            body.extend_from_slice(&der_integer(&field.to_bytes_be()));
        }
        let der = der_tlv(0x30, &body);
        wrap_pem("RSA PRIVATE KEY", &der)
    }

    pub fn to_public_pem(&self) -> String {
        let mut body = Vec::new();
        body.extend_from_slice(&der_integer(&self.public.modulus_be()));
        body.extend_from_slice(&der_integer(&self.public.exponent_be()));
        let der = der_tlv(0x30, &body);
        wrap_pem("RSA PUBLIC KEY", &der)
    }

    pub fn from_private_pem(pem: &str) -> Result<Self, KeyError> {
        if !pem.contains("BEGIN RSA PRIVATE KEY") {
            return Err(KeyError::NotPrivateKey);
        }
        let der = decode_pem(pem).ok_or(KeyError::InvalidPem)?;
        let content = der_sequence(&der).ok_or(KeyError::InvalidDer)?;
        let mut reader = DerReader::new(content);
        let mut integers = Vec::new();
        while let Some((tag, value)) = reader.read_tlv() {
            if tag != 0x02 {
                return Err(KeyError::InvalidDer);
            }
            integers.push(BigUint::from_bytes_be(value));
        }
        let [version, n, e, d, p, q, ..] = integers.as_slice() else {
            return Err(KeyError::InvalidDer);
        };
        if *version != BigUint::zero() {
            return Err(KeyError::InvalidDer);
        }
        let public = RsaPublicKey::from_components(&n.to_bytes_be(), &e.to_bytes_be())
            .map_err(|_| KeyError::InvalidDer)?;
        Ok(Self { public, d: d.clone(), p: p.clone(), q: q.clone() })
    }
}

fn generate_prime(rng: &mut impl SecureRandom) -> BigUint {
    loop {
        let mut bytes = [0u8; 128];
        rng.fill(&mut bytes);
        bytes[0] |= 0x80;
        bytes[127] |= 1;
        let mut candidate = BigUint::from_bytes_be(&bytes);
        for _ in 0..4096 {
            if passes_trial_division(&candidate) && is_probable_prime(&candidate, 16, rng) {
                return candidate;
            }
            candidate += 2u32;
        }
    }
}

fn passes_trial_division(candidate: &BigUint) -> bool {
    let mut divisor = 3u32;
    while divisor < 1000 {
        if candidate % divisor == BigUint::zero() {
            return candidate == &BigUint::from(divisor);
        }
        divisor += 2;
    }
    true
}

fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    let a = BigInt::from(value.clone());
    let m = BigInt::from(modulus.clone());
    let (mut old_r, mut r) = (a, m.clone());
    let (mut old_s, mut s) = (BigInt::one(), BigInt::zero());
    while !r.is_zero() {
        let quotient = &old_r / &r;
        let next_r = &old_r - &quotient * &r;
        old_r = std::mem::replace(&mut r, next_r);
        let next_s = &old_s - &quotient * &s;
        old_s = std::mem::replace(&mut s, next_s);
    }
    if old_r != BigInt::one() {
        return None;
    }
    let mut inverse = old_s % &m;
    if inverse.sign() == Sign::Minus {
        inverse += &m;
    }
    inverse.to_biguint()
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let mut content = bytes.to_vec();
    while content.len() > 1 && content[0] == 0 {
        content.remove(0);
    }
    if content.first().is_some_and(|first| first & 0x80 != 0) {
        content.insert(0, 0);
    }
    der_tlv(0x02, &content)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        length @ 0..=0x7f => out.push(length as u8),
        length @ 0x80..=0xff => out.extend_from_slice(&[0x81, length as u8]),
        length => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn wrap_pem(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn decode_pem(pem: &str) -> Option<Vec<u8>> {
    let body: String =
        pem.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).ok()
}

fn der_sequence(der: &[u8]) -> Option<&[u8]> {
    let mut reader = DerReader::new(der);
    match reader.read_tlv()? {
        (0x30, content) => Some(content),
        _ => None,
    }
}

struct DerReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.position)?;
        let first = *self.data.get(self.position + 1)?;
        let (length, header) = if first & 0x80 == 0 {
            (first as usize, 2)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 3 {
                return None;
            }
            let mut length = 0usize;
            for index in 0..count {
                length = (length << 8) | *self.data.get(self.position + 2 + index)? as usize;
            }
            (length, 2 + count)
        };
        let start = self.position + header;
        let end = start.checked_add(length)?;
        let content = self.data.get(start..end)?;
        self.position = end;
        Some((tag, content))
    }
}
