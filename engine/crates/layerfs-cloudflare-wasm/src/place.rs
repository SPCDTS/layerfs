//! Ordered place-evidence encoding, decoding, and shared-Store liveness evaluation.
use crate::abi::Cursor;
use layerfs_history::{compare_place, Liveness, PlaceOrder};

/// Encodes `(machine_incarnation, sandbox_generation)` into a `place:v1;...` evidence string.
pub fn encode_place_evidence(
    machine_incarnation: Option<&str>,
    sandbox_generation: Option<&str>,
) -> Option<String> {
    let mut parts = Vec::with_capacity(2);
    if let Some(inc) = machine_incarnation.filter(|s| !s.is_empty() && !s.contains(';')) {
        parts.push(format!("inc={inc}"));
    }
    if let Some(gen_tok) = sandbox_generation.filter(|s| !s.is_empty() && !s.contains(';')) {
        parts.push(format!("gen={gen_tok}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("place:v1;{}", parts.join(";")))
    }
}

/// Decodes a `place:v1;...` evidence string into `(machine_incarnation, sandbox_generation)`.
pub fn decode_place_tokens(evidence: &str) -> (Option<String>, Option<String>) {
    let Some(rest) = evidence.strip_prefix("place:v1;") else {
        return (None, None);
    };
    let mut inc: Option<String> = None;
    let mut gen_tok: Option<String> = None;
    for part in rest.split(';') {
        let Some((key, val)) = part.split_once('=') else {
            return (None, None);
        };
        if key.is_empty() || val.is_empty() {
            return (None, None);
        }
        match key {
            "inc" if inc.is_none() => inc = Some(val.to_owned()),
            "gen" if gen_tok.is_none() => gen_tok = Some(val.to_owned()),
            _ => return (None, None),
        }
    }
    (inc, gen_tok)
}

/// Evaluates shared-Store GC intent liveness using `layerfs_history::compare_place`.
///
/// On a shared Store (DO + R2), place evidence never auto-settles an intent as `Dead`;
/// stale or rolled-back tokens become `Uncertain`.
pub fn evaluate_shared_liveness(
    intent_inc: Option<&str>,
    intent_gen: Option<&str>,
    current_inc: Option<&str>,
    current_gen: Option<&str>,
    retired_gen: Option<&str>,
) -> Liveness {
    let mut verdict = Liveness::Live;
    if let (Some(rec_inc), Some(cur_inc)) = (intent_inc, current_inc) {
        if matches!(
            compare_place(rec_inc, cur_inc),
            PlaceOrder::RecordedOlder | PlaceOrder::RecordedNewer | PlaceOrder::Unordered
        ) {
            verdict = Liveness::Uncertain;
        }
    }
    if verdict == Liveness::Live {
        if let Some(rec_gen) = intent_gen {
            if let Some(cur_gen) = current_gen {
                match compare_place(rec_gen, cur_gen) {
                    PlaceOrder::Equal => {
                        if let Some(ret_gen) = retired_gen {
                            if matches!(
                                compare_place(rec_gen, ret_gen),
                                PlaceOrder::Equal
                                    | PlaceOrder::RecordedOlder
                                    | PlaceOrder::Unordered
                            ) {
                                verdict = Liveness::Uncertain;
                            }
                        }
                    }
                    PlaceOrder::Foreign => {}
                    PlaceOrder::RecordedOlder
                    | PlaceOrder::RecordedNewer
                    | PlaceOrder::Unordered => {
                        verdict = Liveness::Uncertain;
                    }
                }
            } else if let Some(ret_gen) = retired_gen {
                if compare_place(rec_gen, ret_gen) != PlaceOrder::Foreign {
                    verdict = Liveness::Uncertain;
                }
            }
        }
    }
    verdict
}

pub(crate) fn decode_place_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let text = std::str::from_utf8(input).map_err(|_| -1)?;
    let (inc, gen_tok) = decode_place_tokens(text);
    match inc {
        Some(s) => {
            out.push(1);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        None => out.push(0),
    }
    match gen_tok {
        Some(s) => {
            out.push(1);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        None => out.push(0),
    }
    Ok(())
}

pub(crate) fn evaluate_liveness_frame(input: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let mut cur = Cursor::new(input);
    let intent_inc = cur.opt_str_u32()?;
    let intent_gen = cur.opt_str_u32()?;
    let current_inc = cur.opt_str_u32()?;
    let current_gen = cur.opt_str_u32()?;
    let retired_gen = cur.opt_str_u32()?;
    if !cur.is_empty() {
        return Err(-1);
    }
    let verdict = evaluate_shared_liveness(
        intent_inc,
        intent_gen,
        current_inc,
        current_gen,
        retired_gen,
    );
    out.push(match verdict {
        Liveness::Live => 0,
        Liveness::Uncertain => 1,
        Liveness::Dead => 2,
    });
    Ok(())
}
