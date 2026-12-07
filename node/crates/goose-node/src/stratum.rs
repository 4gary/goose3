//! The Stratum shim's messages (Monero-style JSON lines, what stock XMRig speaks), without sockets.
//!
//! Part 4b of the XMRig header work (issue 159). The `goosestratum` program sits between XMRig and a
//! goose pool: it signs in to the pool with a wallet-made sign-in, turns the pool's work into jobs
//! for XMRig and XMRig's shares into pool shares. Only header format 2 (`goosecoin-3-xmrig`) has a
//! blob that XMRig can mine; the pool itself is not touched by any of this.
//!
//! * blob = the 190 header bytes (XMRig's limit is 408), nonce at byte 39 (4 bytes, little-endian).
//! * target = `(share_target >> 192) + 1` as 8 bytes little-endian (16 hex characters), because
//!   XMRig's check is a strict `<` on 64 bits; the pool then does the full 256-bit check.
//! * seed_hash = the RandomX key of the job's height (04 §1), algo `rx/0`.
//! * Each connection `k` gets its own extranonce: the blob carries `extranonce + k` and a share goes
//!   to the pool as the nonce `(k << 32) | n`, whose high half the pool adds to the session's extranonce
//!   (hdrfmt::with_nonce), so two miners behind one sign-in never search the same headers.

use serde_json::{json, Value};

use crate::hdrfmt;
use goose_rules::codec::HEADER_XMRIG;
use goose_rules::hash::Hash;
use goose_rules::params::Params;
use goose_rules::pow::epoch_key;

/// A longest line read from a miner.
pub const LINE_MAX: usize = 8192;

/// One piece of the pool's work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolJob {
    pub job: String,
    pub header: Vec<u8>,
    pub share_target: Hash,
    pub height: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Login,
    Submit { job_id: String, nonce: u32 },
    Keepalived,
}

/// What a line from the miner asks, with the `id` to answer it with; Err is the text of an error reply.
pub fn parse_request(line: &str) -> Result<(Value, Request), String> {
    let v: Value = serde_json::from_str(line).map_err(|_| "not JSON".to_string())?;
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let p = v.get("params");
    let text = |k: &str| p.and_then(|p| p.get(k)).and_then(Value::as_str);
    match v.get("method").and_then(Value::as_str) {
        Some("login") => Ok((id, Request::Login)),
        Some("keepalived") => Ok((id, Request::Keepalived)),
        Some("submit") => {
            let job_id = text("job_id").ok_or("submit without a job_id")?;
            let n = text("nonce").ok_or("submit without a nonce")?;
            if n.len() != 8 || !n.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("the nonce is 8 hex characters".into());
            }
            let b = u32::from_str_radix(n, 16).map_err(|_| "bad nonce")?;
            // the hex is the nonce's 4 bytes in blob order, so little-endian
            Ok((id, Request::Submit { job_id: job_id.to_string(), nonce: b.swap_bytes() }))
        }
        _ => Err("unknown method".into()),
    }
}

/// The nonce a pool is handed for a share of connection `k`.
pub fn pool_nonce(k: u32, nonce: u32) -> u64 {
    ((k as u64) << 32) | nonce as u64
}

/// The job object of connection `k` (XMRig's `job` of login and of the `job` push).
pub fn job_object(p: &Params, j: &PoolJob, k: u32) -> Result<Value, String> {
    if p.header_format != HEADER_XMRIG || j.header.len() != p.header_len() {
        return Err("the pool's header is not a format 2 header".into());
    }
    let blob = hdrfmt::with_nonce(&j.header, HEADER_XMRIG, (k as u64) << 32);
    Ok(json!({
        "blob": crate::hex(&blob),
        "job_id": j.job,
        "target": crate::hex(&hdrfmt::xmrig_share_target(&j.share_target)),
        "algo": "rx/0",
        "height": j.height,
        "seed_hash": crate::hex(&epoch_key(p, j.height)),
    }))
}

pub fn login_reply(id: Value, session: &str, job: Value) -> String {
    json!({"id": id, "jsonrpc": "2.0", "error": null, "result": {"id": session, "job": job, "status": "OK"}}).to_string()
}

pub fn job_push(job: Value) -> String {
    json!({"jsonrpc": "2.0", "method": "job", "params": job}).to_string()
}

pub fn ok_reply(id: Value, status: &str) -> String {
    json!({"id": id, "jsonrpc": "2.0", "error": null, "result": {"status": status}}).to_string()
}

pub fn error_reply(id: Value, message: &str) -> String {
    json!({"id": id, "jsonrpc": "2.0", "error": {"code": -1, "message": message}}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use goose_rules::params::Values;

    fn p() -> Params {
        Params::new(Values::network("goosecoin-3-xmrig").unwrap()).unwrap()
    }

    #[test]
    fn a_submit_is_read_in_blob_order() {
        let l = r#"{"id":4,"jsonrpc":"2.0","method":"submit","params":{"id":"s","job_id":"a.b","nonce":"01020304","result":"00"}}"#;
        let (id, r) = parse_request(l).unwrap();
        assert_eq!(id, json!(4));
        assert_eq!(r, Request::Submit { job_id: "a.b".into(), nonce: 0x04030201 });
        assert!(parse_request(&l.replace("01020304", "0102")).is_err());
        assert!(parse_request("{").is_err());
        assert!(parse_request(r#"{"method":"x"}"#).is_err());
        assert_eq!(parse_request(r#"{"id":1,"method":"login","params":{"login":"a"}}"#).unwrap().1, Request::Login);
    }

    #[test]
    fn a_miners_share_rolls_the_extranonce_by_its_number() {
        let pr = p();
        let mut h = vec![0u8; 190];
        h[2..10].copy_from_slice(&9u64.to_le_bytes());
        h[182..190].copy_from_slice(&100u64.to_le_bytes());
        let mut st = [0u8; 32];
        st[7] = 5;
        let j = PoolJob { job: "7.s".into(), header: h.clone(), share_target: st, height: 9 };
        let o = job_object(&pr, &j, 3).unwrap();
        let blob = hex_bytes(o["blob"].as_str().unwrap());
        assert_eq!(blob.len(), 190);
        assert_eq!(&blob[182..190], &103u64.to_le_bytes());
        assert_eq!(o["target"], "0600000000000000");
        assert_eq!(o["algo"], "rx/0");
        assert_eq!(o["seed_hash"], crate::hex(&epoch_key(&pr, 9)));
        // what the pool builds from (k, nonce) is what XMRig hashed
        let theirs = hdrfmt::with_nonce(&h, 2, pool_nonce(3, 0xaabbccdd));
        let mut mine = blob.clone();
        mine[39..43].copy_from_slice(&0xaabbccddu32.to_le_bytes());
        assert_eq!(theirs, mine);
    }

    #[test]
    fn a_format_1_header_gets_no_job() {
        let j = PoolJob { job: "j".into(), header: vec![0; 194], share_target: [0; 32], height: 1 };
        let one = Params::new(Values::network("goosecoin-3-test").unwrap()).unwrap();
        assert!(job_object(&one, &j, 0).is_err());
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }
}
