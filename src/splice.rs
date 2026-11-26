//! Insert an advisory note at the tail of `messages` without reserializing
//! the prefix. The bytes before the array's closing bracket are copied as-is,
//! which is what the worker's KV cache is keyed on.

use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub enum SpliceSkip {
    NotJson,
    NoMessages,
    /// Last message is an assistant tool call (or an unknown role). A user
    /// note there would sit in the middle of a tool exchange.
    Unsafe,
}

pub fn splice_note(body: &[u8], note: &str) -> Result<Vec<u8>, SpliceSkip> {
    let value: Value = serde_json::from_slice(body).map_err(|_| SpliceSkip::NotJson)?;
    let messages = value
        .get("messages")
        .and_then(|m| m.as_array())
        .ok_or(SpliceSkip::NoMessages)?;
    let last = messages.last().ok_or(SpliceSkip::Unsafe)?;
    if !tail_accepts_user_note(last) {
        return Err(SpliceSkip::Unsafe);
    }
    let end = messages_array_end(body).ok_or(SpliceSkip::NoMessages)?;
    let note_json = serde_json::json!({
        "role": "user",
        "content": note,
    });
    let rendered = serde_json::to_vec(&note_json).map_err(|_| SpliceSkip::NotJson)?;
    let mut out = Vec::with_capacity(body.len() + rendered.len() + 1);
    out.extend_from_slice(&body[..end]);
    out.push(b',');
    out.extend_from_slice(&rendered);
    out.extend_from_slice(&body[end..]);
    Ok(out)
}

fn tail_accepts_user_note(msg: &Value) -> bool {
    match msg.get("role").and_then(|r| r.as_str()) {
        Some("user" | "tool") => true,
        Some("assistant") => !has_tool_call(msg),
        _ => false,
    }
}

fn has_tool_call(msg: &Value) -> bool {
    if msg
        .get("tool_calls")
        .and_then(|v| v.as_array())
        .is_some_and(|calls| !calls.is_empty())
    {
        return true;
    }
    msg.get("content")
        .and_then(|c| c.as_array())
        .is_some_and(|parts| {
            parts.iter().any(|part| {
                matches!(
                    part.get("type").and_then(|t| t.as_str()),
                    Some("tool_use" | "tool_call")
                )
            })
        })
}

fn messages_array_end(body: &[u8]) -> Option<usize> {
    let mut i = skip_ws(body, 0)?;
    if *body.get(i)? != b'{' {
        return None;
    }
    i += 1;
    loop {
        i = skip_ws(body, i)?;
        if *body.get(i)? == b'}' {
            return None;
        }
        let (key, next) = parse_string(body, i)?;
        i = skip_ws(body, next)?;
        if *body.get(i)? != b':' {
            return None;
        }
        i = skip_ws(body, i + 1)?;
        if key == "messages" && *body.get(i)? == b'[' {
            return array_end(body, i);
        }
        i = skip_value(body, i)?;
        i = skip_ws(body, i)?;
        match *body.get(i)? {
            b',' => i += 1,
            b'}' => return None,
            _ => return None,
        }
    }
}

fn array_end(body: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        i = skip_ws(body, i)?;
        if *body.get(i)? == b']' {
            return Some(i);
        }
        i = skip_value(body, i)?;
        i = skip_ws(body, i)?;
        match *body.get(i)? {
            b',' => i += 1,
            b']' => return Some(i),
            _ => return None,
        }
    }
}

fn skip_value(body: &[u8], i: usize) -> Option<usize> {
    let i = skip_ws(body, i)?;
    match *body.get(i)? {
        b'"' => parse_string(body, i).map(|(_, n)| n),
        b'{' => skip_container(body, i, b'{', b'}'),
        b'[' => skip_container(body, i, b'[', b']'),
        b't' => literal(body, i, b"true"),
        b'f' => literal(body, i, b"false"),
        b'n' => literal(body, i, b"null"),
        b'-' | b'0'..=b'9' => skip_number(body, i),
        _ => None,
    }
}

fn skip_container(body: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut i = start + 1;
    let mut depth = 1;
    while i < body.len() {
        let b = body[i];
        if b == b'"' {
            i = parse_string(body, i)?.1;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn parse_string(body: &[u8], start: usize) -> Option<(String, usize)> {
    if *body.get(start)? != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < body.len() {
        match body[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *body.get(i + 1)?;
                match esc {
                    b'"' | b'\\' | b'/' => out.push(esc as char),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = body.get(i + 2..i + 6)?;
                        let s = std::str::from_utf8(hex).ok()?;
                        let code = u32::from_str_radix(s, 16).ok()?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        i += 6;
                        continue;
                    }
                    _ => return None,
                }
                i += 2;
            }
            other => {
                out.push(other as char);
                i += 1;
            }
        }
    }
    None
}

fn literal(body: &[u8], i: usize, lit: &[u8]) -> Option<usize> {
    if body.get(i..i + lit.len()) == Some(lit) {
        Some(i + lit.len())
    } else {
        None
    }
}

fn skip_number(body: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    while j < body.len() && matches!(body[j], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
        j += 1;
    }
    if j == i {
        None
    } else {
        Some(j)
    }
}

fn skip_ws(body: &[u8], mut i: usize) -> Option<usize> {
    while i < body.len() && matches!(body[i], b' ' | b'\n' | b'\r' | b'\t') {
        i += 1;
    }
    if i < body.len() {
        Some(i)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_bytes_survive_and_the_note_is_last() {
        let body =
            br#"{"model":"m","messages":[{"role":"user","content":"keep"}],"temperature":0}"#;
        let out = splice_note(body, "note \"quoted\"").unwrap();
        let end = messages_array_end(body).unwrap();
        assert_eq!(&out[..end], &body[..end]);
        assert!(out.ends_with(br#","temperature":0}"#));
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        let messages = parsed["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["content"], "keep");
        assert_eq!(messages[1]["role"], "user");
        assert_eq!(messages[1]["content"], "note \"quoted\"");
    }

    #[test]
    fn assistant_tool_call_keeps_the_note_pending() {
        let body = br#"{"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"bash","arguments":"{}"}}]}]}"#;
        assert_eq!(splice_note(body, "later").unwrap_err(), SpliceSkip::Unsafe);
    }

    #[test]
    fn tool_result_accepts_a_note() {
        let body = br#"{"messages":[{"role":"tool","tool_call_id":"1","content":"ok"}]}"#;
        assert!(splice_note(body, "n").is_ok());
    }
}
