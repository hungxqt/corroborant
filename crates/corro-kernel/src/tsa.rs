//! Pure-Rust DER RFC 3161 timestamp request builder and response verifier (P1.4, INV-49).
//!
//! Uses zero OpenSSL/C dependencies. Encodes standard ASN.1 DER `TimeStampReq`
//! with `id-sha256` (`2.16.840.1.101.3.4.2.1`) and verifies `TimeStampResp`
//! (`PKIStatusInfo` + `TSTInfo` messageImprint/nonce + optional Ed25519 signature).

use corro_model::Digest32;
use ed25519_dalek::{Signature, VerifyingKey};

/// DER OID bytes for SHA-256 (`2.16.840.1.101.3.4.2.1`).
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// DER OID bytes for `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`).
const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
/// DER OID bytes for Corroborant default TSA policy (`1.3.6.1.4.1.55555.1.1`).
const OID_POLICY: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xb2, 0x03, 0x01, 0x01];

/// Errors returned by RFC 3161 encoding or verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TsaError {
    /// Malformed DER syntax.
    #[error("malformed RFC 3161 DER: {0}")]
    MalformedDer(&'static str),
    /// TSA rejected the request (`status != 0 && status != 1`).
    #[error("RFC 3161 timestamp request rejected with status {0}")]
    RejectedStatus(u64),
    /// Response digest algorithm or hash does not match the requested digest.
    #[error("RFC 3161 messageImprint mismatch")]
    DigestMismatch,
    /// Response nonce does not match the request nonce.
    #[error("RFC 3161 nonce mismatch")]
    NonceMismatch,
    /// Response signature missing or invalid.
    #[error("RFC 3161 signature verification failed: {0}")]
    InvalidSignature(&'static str),
}

/// Verified RFC 3161 timestamp metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimestamp {
    /// Granted PKIStatus (0 = granted, 1 = grantedWithMods).
    pub status: u64,
    /// Verified SHA-256 imprint digest.
    pub digest: Digest32,
    /// Serial number bytes.
    pub serial: Vec<u8>,
    /// GeneralizedTime text (e.g. `20270101000000Z`).
    pub gen_time: String,
    /// Echoed nonce, if present.
    pub nonce: Option<u64>,
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut buf = [0_u8; 8];
        let mut n = len;
        let mut i = 8;
        while n > 0 {
            i -= 1;
            buf[i] = (n & 0xff) as u8;
            n >>= 8;
        }
        let bytes = &buf[i..];
        out.push(0x80 | (bytes.len() as u8));
        out.extend_from_slice(bytes);
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    der_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn der_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let slice = &bytes[start..];
    let mut value = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        value.push(0x00);
    }
    value.extend_from_slice(slice);
    der_tlv(0x02, &value)
}

fn der_alg_sha256() -> Vec<u8> {
    let mut inner = der_tlv(0x06, OID_SHA256);
    inner.extend_from_slice(&[0x05, 0x00]); // NULL
    der_tlv(0x30, &inner)
}

/// Builds an ASN.1 DER RFC 3161 `TimeStampReq` for a SHA-256 `digest`.
pub fn build_timestamp_request(digest: &Digest32, nonce: u64) -> Vec<u8> {
    let mut imprint = der_alg_sha256();
    imprint.extend_from_slice(&der_tlv(0x04, digest.as_bytes()));
    let mut body = der_u64(1); // version v1
    body.extend_from_slice(&der_tlv(0x30, &imprint)); // messageImprint
    body.extend_from_slice(&der_u64(nonce)); // nonce
    body.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq BOOLEAN TRUE
    der_tlv(0x30, &body)
}

/// Builds a signed DER RFC 3161 `TimeStampResp` (used by local mock TSA & tests).
/// Layout: `SEQUENCE { PKIStatusInfo, SEQUENCE { OID id-ct-TSTInfo, [0] OCTET STRING tstInfo, OCTET STRING sig } }`.
pub fn build_signed_timestamp_response(
    status: u64,
    digest: &Digest32,
    serial: u64,
    gen_time: &str,
    nonce: Option<u64>,
    sign_fn: impl FnOnce(&[u8]) -> [u8; 64],
) -> Vec<u8> {
    let status_info = der_tlv(0x30, &der_u64(status));
    let mut imprint = der_alg_sha256();
    imprint.extend_from_slice(&der_tlv(0x04, digest.as_bytes()));
    let mut tst = der_u64(1); // TSTInfo version v1
    tst.extend_from_slice(&der_tlv(0x06, OID_POLICY)); // policy
    tst.extend_from_slice(&der_tlv(0x30, &imprint)); // messageImprint
    tst.extend_from_slice(&der_u64(serial)); // serialNumber
    tst.extend_from_slice(&der_tlv(0x18, gen_time.as_bytes())); // GeneralizedTime
    if let Some(n) = nonce {
        tst.extend_from_slice(&der_u64(n)); // nonce
    }
    let tst_der = der_tlv(0x30, &tst);
    let sig = sign_fn(&tst_der);

    let mut token = der_tlv(0x06, OID_TST_INFO);
    token.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &tst_der)));
    token.extend_from_slice(&der_tlv(0x04, &sig));
    let token_seq = der_tlv(0x30, &token);

    let mut resp = status_info;
    resp.extend_from_slice(&token_seq);
    der_tlv(0x30, &resp)
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), TsaError> {
    let (&tag, rest) = input.split_first().ok_or(TsaError::MalformedDer("eof"))?;
    let (&len_byte, rest) = rest.split_first().ok_or(TsaError::MalformedDer("len"))?;
    let (len, rest) = if len_byte < 0x80 {
        (usize::from(len_byte), rest)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 8 || rest.len() < count || rest[0] == 0x00 {
            return Err(TsaError::MalformedDer("long length"));
        }
        let mut len = 0_usize;
        for &b in &rest[..count] {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(TsaError::MalformedDer("non-minimal length"));
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err(TsaError::MalformedDer("truncated value"));
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn parse_u64(bytes: &[u8]) -> Result<u64, TsaError> {
    if bytes.is_empty() || bytes.len() > 9 {
        return Err(TsaError::MalformedDer("integer size"));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(TsaError::MalformedDer("negative integer"));
    }
    let trimmed = if bytes.len() > 1 && bytes[0] == 0x00 {
        if bytes[1] & 0x80 == 0 {
            return Err(TsaError::MalformedDer("non-minimal integer"));
        }
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 8 {
        return Err(TsaError::MalformedDer("integer overflow"));
    }
    let mut v = 0_u64;
    for &b in trimmed {
        v = (v << 8) | u64::from(b);
    }
    Ok(v)
}

/// Parses a DER `TimeStampReq` and extracts `(digest, optional_nonce)`.
pub fn parse_timestamp_request(req_der: &[u8]) -> Result<(Digest32, Option<u64>), TsaError> {
    let (tag, body, tail) = read_tlv(req_der)?;
    if tag != 0x30 || !tail.is_empty() {
        return Err(TsaError::MalformedDer("outer TimeStampReq sequence"));
    }
    let (vtag, _v, rest) = read_tlv(body)?;
    if vtag != 0x02 {
        return Err(TsaError::MalformedDer("version"));
    }
    let (mtag, imprint, rest) = read_tlv(rest)?;
    if mtag != 0x30 {
        return Err(TsaError::MalformedDer("messageImprint"));
    }
    let (atag, alg, irest) = read_tlv(imprint)?;
    if atag != 0x30 {
        return Err(TsaError::MalformedDer("hashAlgorithm"));
    }
    let (otag, oid, _) = read_tlv(alg)?;
    if otag != 0x06 || oid != OID_SHA256 {
        return Err(TsaError::DigestMismatch);
    }
    let (htag, hash_bytes, _) = read_tlv(irest)?;
    if htag != 0x04 || hash_bytes.len() != 32 {
        return Err(TsaError::DigestMismatch);
    }
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(hash_bytes);
    let mut nonce = None;
    let mut cursor = rest;
    while !cursor.is_empty() {
        let (nt, nv, nrest) = read_tlv(cursor)?;
        if nt == 0x02 {
            nonce = Some(parse_u64(nv)?);
        }
        cursor = nrest;
    }
    Ok((Digest32::from_bytes(arr), nonce))
}

/// Verifies a DER RFC 3161 `TimeStampResp` against expected digest, nonce, and optional TSA Ed25519 key.
pub fn verify_timestamp_response(
    resp_der: &[u8],
    expected_digest: &Digest32,
    expected_nonce: Option<u64>,
    trusted_tsa_pubkey: Option<&[u8; 32]>,
) -> Result<VerifiedTimestamp, TsaError> {
    let (tag, body, tail) = read_tlv(resp_der)?;
    if tag != 0x30 || !tail.is_empty() {
        return Err(TsaError::MalformedDer("outer TimeStampResp"));
    }
    let (stag, status_info, rest) = read_tlv(body)?;
    if stag != 0x30 {
        return Err(TsaError::MalformedDer("PKIStatusInfo"));
    }
    let (istag, status_bytes, _) = read_tlv(status_info)?;
    if istag != 0x02 {
        return Err(TsaError::MalformedDer("PKIStatus"));
    }
    let status = parse_u64(status_bytes)?;
    if status > 1 {
        return Err(TsaError::RejectedStatus(status));
    }
    let (ttag, token_seq, _) = read_tlv(rest)?;
    if ttag != 0x30 {
        return Err(TsaError::MalformedDer("timeStampToken"));
    }
    let (oid_tag, oid, trest) = read_tlv(token_seq)?;
    if oid_tag != 0x06 || oid != OID_TST_INFO {
        return Err(TsaError::MalformedDer("contentType OID"));
    }
    let (ctag, explicit, trest) = read_tlv(trest)?;
    if ctag != 0xa0 {
        return Err(TsaError::MalformedDer("TSTInfo wrapper"));
    }
    let (oct_tag, tst_der, _) = read_tlv(explicit)?;
    if oct_tag != 0x04 {
        return Err(TsaError::MalformedDer("TSTInfo octet string"));
    }
    if let Some(pubkey) = trusted_tsa_pubkey {
        let (sig_tag, sig_bytes, _) =
            read_tlv(trest).map_err(|_| TsaError::InvalidSignature("missing signature field"))?;
        if sig_tag != 0x04 || sig_bytes.len() != 64 {
            return Err(TsaError::InvalidSignature("malformed Ed25519 signature"));
        }
        let verifying = VerifyingKey::from_bytes(pubkey)
            .map_err(|_| TsaError::InvalidSignature("malformed TSA public key"))?;
        if verifying.is_weak() {
            return Err(TsaError::InvalidSignature("weak TSA public key"));
        }
        let arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| TsaError::InvalidSignature("signature length"))?;
        verifying
            .verify_strict(tst_der, &Signature::from_bytes(&arr))
            .map_err(|_| TsaError::InvalidSignature("bad Ed25519 signature"))?;
    }

    let (tst_tag, tst_body, tst_tail) = read_tlv(tst_der)?;
    if tst_tag != 0x30 || !tst_tail.is_empty() {
        return Err(TsaError::MalformedDer("TSTInfo sequence"));
    }
    let (_, _, r) = read_tlv(tst_body)?; // version
    let (_, _, r) = read_tlv(r)?; // policy
    let (mtag, imprint, r) = read_tlv(r)?;
    if mtag != 0x30 {
        return Err(TsaError::MalformedDer("TSTInfo messageImprint"));
    }
    let (atag, alg, irest) = read_tlv(imprint)?;
    if atag != 0x30 {
        return Err(TsaError::MalformedDer("TSTInfo hashAlgorithm"));
    }
    let (aoid_tag, aoid, _) = read_tlv(alg)?;
    if aoid_tag != 0x06 || aoid != OID_SHA256 {
        return Err(TsaError::DigestMismatch);
    }
    let (htag, hash_bytes, _) = read_tlv(irest)?;
    if htag != 0x04 || hash_bytes != expected_digest.as_bytes() {
        return Err(TsaError::DigestMismatch);
    }
    let (ser_tag, serial_bytes, r) = read_tlv(r)?;
    if ser_tag != 0x02 {
        return Err(TsaError::MalformedDer("serialNumber"));
    }
    let (g_tag, g_bytes, r) = read_tlv(r)?;
    if g_tag != 0x18 {
        return Err(TsaError::MalformedDer("genTime"));
    }
    let gen_time =
        String::from_utf8(g_bytes.to_vec()).map_err(|_| TsaError::MalformedDer("genTime utf8"))?;
    let nonce = if r.is_empty() {
        None
    } else {
        let (ntag, nbytes, _) = read_tlv(r)?;
        if ntag == 0x02 {
            Some(parse_u64(nbytes)?)
        } else {
            None
        }
    };
    if let Some(expected) = expected_nonce
        && nonce != Some(expected)
    {
        return Err(TsaError::NonceMismatch);
    }
    Ok(VerifiedTimestamp {
        status,
        digest: *expected_digest,
        serial: serial_bytes.to_vec(),
        gen_time,
        nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::OperatorKey;
    use corro_model::sha256;

    #[test]
    fn rfc3161_request_and_signed_response_round_trip_and_reject_tamper() {
        let key = OperatorKey::generate().expect("tsa key");
        let digest = sha256(b"sync-head");
        let req = build_timestamp_request(&digest, 4242);
        let (parsed_digest, parsed_nonce) = parse_timestamp_request(&req).expect("parse req");
        assert_eq!(parsed_digest, digest);
        assert_eq!(parsed_nonce, Some(4242));

        let resp = build_signed_timestamp_response(
            0,
            &digest,
            7,
            "20270101000000Z",
            Some(4242),
            |bytes| key.sign_raw(bytes),
        );
        let pub_bytes = key.public_key();
        let ok = verify_timestamp_response(&resp, &digest, Some(4242), Some(&pub_bytes))
            .expect("valid tsa resp");
        assert_eq!(ok.gen_time, "20270101000000Z");
        assert_eq!(ok.nonce, Some(4242));

        assert!(matches!(
            verify_timestamp_response(&resp, &sha256(b"other"), Some(4242), Some(&pub_bytes)),
            Err(TsaError::DigestMismatch)
        ));
        assert!(matches!(
            verify_timestamp_response(&resp, &digest, Some(9999), Some(&pub_bytes)),
            Err(TsaError::NonceMismatch)
        ));
        let other_key = OperatorKey::generate().expect("other key").public_key();
        assert!(matches!(
            verify_timestamp_response(&resp, &digest, Some(4242), Some(&other_key)),
            Err(TsaError::InvalidSignature(_))
        ));
        let denied = build_signed_timestamp_response(2, &digest, 8, "20270101000000Z", None, |b| {
            key.sign_raw(b)
        });
        assert!(matches!(
            verify_timestamp_response(&denied, &digest, None, None),
            Err(TsaError::RejectedStatus(2))
        ));
    }
}
