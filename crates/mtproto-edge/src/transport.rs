use mtproto_core::transport::Framing;

pub fn detect_framing(header: &[u8]) -> Option<Framing> {
    if let Some(tag) = header.get(..4) {
        match tag {
            [0xee, 0xee, 0xee, 0xee] => return Some(Framing::Intermediate),
            [0xdd, 0xdd, 0xdd, 0xdd] => return Some(Framing::PaddedIntermediate),
            _ => {}
        }
    }
    match header.first() {
        Some(0xef) => Some(Framing::Abridged),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_each_transport() {
        assert_eq!(detect_framing(&[0xef]), Some(Framing::Abridged));
        assert_eq!(detect_framing(&[0xee, 0xee, 0xee, 0xee]), Some(Framing::Intermediate));
        assert_eq!(detect_framing(&[0xdd, 0xdd, 0xdd, 0xdd]), Some(Framing::PaddedIntermediate));
    }

    #[test]
    fn waits_for_enough_bytes() {
        assert_eq!(detect_framing(&[]), None);
        assert_eq!(detect_framing(&[0xee, 0xee]), None);
        assert_eq!(detect_framing(&[0x01, 0x02, 0x03, 0x04]), None);
    }
}
