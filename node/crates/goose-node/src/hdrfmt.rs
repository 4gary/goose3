//! Where the fields sit in a header bytes, by header format (01 §5; HEADER_FORMAT 1 or 2).
//!
//! Format 1 is the 194-byte classic header (nonce u64 at 186). Format 2 is the 190-byte XMRig
//! header (nonce u32 at 39, which splits `prev`). Everything here reads or writes raw bytes; the
//! rules themselves stay in goose-rules.

use goose_rules::codec::{HEADER_XMRIG, XMRIG_NONCE_AT};

fn x(fmt: u8) -> bool {
    fmt == HEADER_XMRIG
}

/// The format of stored header bytes, by their length (190 is format 2; a node holds one network's headers).
pub fn fmt_of(raw: &[u8]) -> u8 {
    if raw.len() == goose_rules::codec::HEADER_LEN_XMRIG {
        HEADER_XMRIG
    } else {
        1
    }
}

pub fn prev_of(h: &[u8], fmt: u8) -> [u8; 32] {
    let mut p = [0u8; 32];
    if x(fmt) {
        p[..29].copy_from_slice(&h[10..39]);
        p[29..].copy_from_slice(&h[43..46]);
    } else {
        p.copy_from_slice(&h[10..42]);
    }
    p
}

pub fn time_of(h: &[u8], fmt: u8) -> [u8; 8] {
    let at = if x(fmt) { 46 } else { 42 };
    h[at..at + 8].try_into().unwrap()
}

pub fn target_of(h: &[u8], fmt: u8) -> [u8; 32] {
    let at = if x(fmt) { 54 } else { 50 };
    h[at..at + 32].try_into().unwrap()
}

pub fn state_root_of(h: &[u8], fmt: u8) -> [u8; 32] {
    let at = if x(fmt) { 150 } else { 146 };
    h[at..at + 32].try_into().unwrap()
}

/// Where the 8-byte extranonce sits.
pub fn extranonce_at(fmt: u8) -> usize {
    if x(fmt) {
        182
    } else {
        178
    }
}

/// `h` with the miner's `nonce` put in. Format 1: the u64 nonce at 186. Format 2: only 32 bits fit,
/// so the low 32 bits are the nonce at 39 and the high 32 bits are added to the extranonce (a miner
/// whose u32 range ran out rolls the extranonce, and reports both in one u64).
pub fn with_nonce(h: &[u8], fmt: u8, nonce: u64) -> Vec<u8> {
    let mut b = h.to_vec();
    if x(fmt) {
        b[XMRIG_NONCE_AT..XMRIG_NONCE_AT + 4].copy_from_slice(&(nonce as u32).to_le_bytes());
        let at = extranonce_at(fmt);
        let en = u64::from_le_bytes(b[at..at + 8].try_into().unwrap()).wrapping_add(nonce >> 32);
        b[at..at + 8].copy_from_slice(&en.to_le_bytes());
    } else {
        b[186..194].copy_from_slice(&nonce.to_le_bytes());
    }
    b
}

/// A whole block header from a template's header and a found nonce: format 1 appends the u64 nonce to the
/// 186 bytes; format 2 puts it into the 190 bytes (see [`with_nonce`]).
pub fn finish(template: &[u8], fmt: u8, nonce: u64) -> Vec<u8> {
    if x(fmt) {
        with_nonce(template, fmt, nonce)
    } else {
        let mut b = template.to_vec();
        b.extend_from_slice(&nonce.to_le_bytes());
        b
    }
}

/// The 8-byte share target XMRig is sent: `(target >> 192) + 1`, little-endian. XMRig's check is a
/// strict `<` on the top 64 bits, so the `+ 1` keeps a hash equal to the target in the top bits;
/// the pool then does the full 256-bit check. Saturates at u64::MAX.
pub fn xmrig_share_target(target: &[u8; 32]) -> [u8; 8] {
    let top = u64::from_be_bytes(target[..8].try_into().unwrap());
    top.saturating_add(1).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_target_adds_one_to_the_top_word() {
        let mut t = [0u8; 32];
        t[7] = 5;
        assert_eq!(xmrig_share_target(&t), 6u64.to_le_bytes());
        assert_eq!(xmrig_share_target(&[0xff; 32]), u64::MAX.to_le_bytes());
    }

    #[test]
    fn nonce_rolls_the_extranonce_in_format_2() {
        let h = [0u8; 190];
        let b = with_nonce(&h, 2, (3u64 << 32) | 7);
        assert_eq!(&b[39..43], &7u32.to_le_bytes());
        assert_eq!(&b[182..190], &3u64.to_le_bytes());
        let c = with_nonce(&[0u8; 194], 1, 9);
        assert_eq!(&c[186..], &9u64.to_le_bytes());
    }
}
