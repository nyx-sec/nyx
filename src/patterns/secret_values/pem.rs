//! Recognize a PKCS #1 private exponent in a PEM literal. The version,
//! modulus and public exponent alone contain no private RSA material.
use base64::{Engine as _, engine::general_purpose::STANDARD};

const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
const END: &str = "-----END RSA PRIVATE KEY-----";

pub(in crate::patterns) fn contains_private_key_material(value: &str) -> bool {
    let Some(body) = value
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|v| v.strip_suffix(END))
    else {
        return false;
    };
    if !body.starts_with(['\r', '\n']) || !body.ends_with('\n') {
        return false;
    }
    let payload: Vec<_> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    STANDARD
        .decode(payload)
        .is_ok_and(|data| rsa_private_material(&data) == Some(true))
}

/// Consume a DER tag and its definite, minimally encoded length.
fn header(bytes: &mut &[u8], tag: u8) -> Option<usize> {
    let [actual, first, rest @ ..] = *bytes else {
        return None;
    };
    if *actual != tag {
        return None;
    }
    *bytes = rest;
    if *first < 128 {
        return Some(usize::from(*first));
    }
    let count = usize::from(*first & 127);
    let (digits, rest) = bytes.split_at_checked(count)?;
    if count > size_of::<usize>() || digits.first().copied()? == 0 {
        return None;
    }
    *bytes = rest;
    let len = digits
        .iter()
        .fold(0usize, |n, b| (n << 8) | usize::from(*b));
    (len >= 128).then_some(len)
}

fn integer<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = header(data, 2)?;
    let (number, tail) = data.split_at_checked(len)?;
    *data = tail;
    if !unsigned_prefix(number) {
        return None;
    }
    Some(number)
}

/// The leading zero in a nonnegative DER integer is only needed to mask a sign bit.
fn unsigned_prefix(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|b| *b < 128) && !matches!(bytes, [0, 0..=127, ..])
}

fn other_prime_infos(mut data: &[u8]) -> Option<bool> {
    let len = header(&mut data, 0x30)?;
    if len != data.len() || data.is_empty() {
        return None;
    }
    while !data.is_empty() {
        let len = header(&mut data, 0x30)?;
        let (mut prime, rest) = data.split_at_checked(len)?;
        for _ in 0..3 {
            if integer(&mut prime)? == [0] {
                return None;
            }
        }
        if !prime.is_empty() {
            return None;
        }
        data = rest;
    }
    Some(true)
}

fn rsa_private_material(mut data: &[u8]) -> Option<bool> {
    let declared = header(&mut data, 0x30)?;
    let available = data.len();
    if available > declared {
        return None;
    }
    let version = integer(&mut data)?;
    if !matches!(version, [0] | [1]) {
        return None;
    }
    let modulus = integer(&mut data)?;
    let public_exp = integer(&mut data)?;
    if modulus == [1]
        || modulus.last()? & 1 == 0
        || public_exp == [1]
        || public_exp.last()? & 1 == 0
    {
        return None;
    }
    let private_length = header(&mut data, 2)?;
    // Five nonzero integers must follow the exponent. A multiprime key also
    // needs a sequence containing at least one sequence of three integers.
    let minimum_tail = 5 * 3 + if version == [1] { 2 + 2 + 3 * 3 } else { 0 };
    let after_header = declared.checked_sub(available - data.len())?;
    if private_length == 0 || private_length > after_header.checked_sub(minimum_tail)? {
        return None;
    }
    let accessible = &data[..private_length.min(data.len())];
    if !unsigned_prefix(accessible) || !accessible.iter().any(|&byte| byte != 0) {
        return None;
    }
    if available < declared {
        // A clipped literal may still disclose private bytes after the public fields.
        return Some(true);
    }
    data = data.get(private_length..)?;
    for _ in 0..5 {
        if integer(&mut data)? == [0] {
            return None;
        }
    }
    if version == [0] {
        Some(data.is_empty())
    } else {
        other_prime_infos(data)
    }
}
