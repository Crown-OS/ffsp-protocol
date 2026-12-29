pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0F));
    }
    out
}

pub(crate) fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, &[high, low]) in out.iter_mut().zip(pairs) {
        *slot = (value(high)? << 4) | value(low)?;
    }
    Some(out)
}

const fn nibble(value: u8) -> char {
    match value {
        0..=9 => (b'0' + value) as char,
        _ => (b'a' + value - 10) as char,
    }
}

const fn value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn byte_pairs_accept_mixed_case_and_preserve_leading_zeroes() {
        assert_eq!(decode::<0>(""), Some([]));
        assert_eq!(decode("00AbC9fF"), Some([0, 0xab, 0xc9, 0xff]));
        for byte in u8::MIN..=u8::MAX {
            assert_eq!(decode(&encode(&[byte])), Some([byte]));
        }
    }

    #[test]
    fn every_pair_requires_exactly_two_ascii_digits() {
        for text in ["", "0", "ab", "123", "12345", "zz00", "12?3", "00é"] {
            assert_eq!(decode::<2>(text), None, "{text}");
        }
    }
}
