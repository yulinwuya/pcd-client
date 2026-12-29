//! Strict, zero-unsafe DER parser extracting raw SubjectPublicKeyInfo TLV bytes
//! from an X.509 certificate (RFC 5280 Section 4.1).

#[derive(Debug, PartialEq, Eq)]
pub struct DerTlv<'a> {
    pub tag: u8,
    pub full: &'a [u8],
    pub value: &'a [u8],
}

/// Parses a single canonical DER TLV starting at the front of `input`,
/// returning the parsed element and the remaining slice.
fn read_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("DER truncated before length");
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if (first_len & 0x80) == 0 {
        (first_len as usize, 2usize)
    } else {
        let num_octets = (first_len & 0x7f) as usize;
        if num_octets == 0 {
            return Err("DER indefinite length forbidden");
        }
        if num_octets > 4 {
            return Err("DER length exceeds 4 octets");
        }
        if input.len() < 2 + num_octets {
            return Err("DER truncated in length octets");
        }
        let mut acc = 0usize;
        for &b in &input[2..2 + num_octets] {
            acc = (acc << 8) | (b as usize);
        }
        if acc < 128 {
            return Err("DER non-minimal length encoding");
        }
        if input[2] == 0 {
            return Err("DER leading zero in length encoding");
        }
        (acc, 2 + num_octets)
    };
    let total = header_len
        .checked_add(len)
        .ok_or("DER length overflow")?;
    if input.len() < total {
        return Err("DER truncated in value");
    }
    let full = &input[..total];
    let value = &input[header_len..total];
    let rest = &input[total..];
    Ok((DerTlv { tag, full, value }, rest))
}

/// Extracts the exact raw DER bytes (tag + length + value) of `SubjectPublicKeyInfo`
/// from an X.509 DER certificate.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], &'static str> {
    let (cert_seq, cert_rest) = read_tlv(cert_der)?;
    if cert_seq.tag != 0x30 {
        return Err("X.509 certificate outer element is not SEQUENCE");
    }
    if !cert_rest.is_empty() {
        return Err("X.509 certificate has trailing bytes");
    }

    let (tbs_seq, _after_tbs) = read_tlv(cert_seq.value)?;
    if tbs_seq.tag != 0x30 {
        return Err("TBSCertificate is not SEQUENCE");
    }

    let mut cursor = tbs_seq.value;
    // Optional explicit [0] version tag (0xA0).
    let (first, rest_first) = read_tlv(cursor)?;
    if first.tag == 0xA0 {
        cursor = rest_first;
    }

    // serialNumber (INTEGER)
    let (serial, r) = read_tlv(cursor)?;
    if serial.tag != 0x02 {
        return Err("TBSCertificate serialNumber is not INTEGER");
    }
    // signature (AlgorithmIdentifier SEQUENCE)
    let (sig_alg, r) = read_tlv(r)?;
    if sig_alg.tag != 0x30 {
        return Err("TBSCertificate signature is not SEQUENCE");
    }
    // issuer (Name SEQUENCE)
    let (issuer, r) = read_tlv(r)?;
    if issuer.tag != 0x30 {
        return Err("TBSCertificate issuer is not SEQUENCE");
    }
    // validity (Validity SEQUENCE)
    let (validity, r) = read_tlv(r)?;
    if validity.tag != 0x30 {
        return Err("TBSCertificate validity is not SEQUENCE");
    }
    // subject (Name SEQUENCE)
    let (subject, r) = read_tlv(r)?;
    if subject.tag != 0x30 {
        return Err("TBSCertificate subject is not SEQUENCE");
    }
    // subjectPublicKeyInfo (SEQUENCE)
    let (spki, _rest) = read_tlv(r)?;
    if spki.tag != 0x30 {
        return Err("TBSCertificate subjectPublicKeyInfo is not SEQUENCE");
    }
    Ok(spki.full)
}

/// Computes SHA-256 of the leaf certificate's SubjectPublicKeyInfo DER bytes.
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], &'static str> {
    let spki = extract_spki_der(cert_der)?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, spki);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}
