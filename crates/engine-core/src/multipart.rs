//! Changes one part of a `multipart/form-data` body and leaves every other byte as it was.

use bytes::Bytes;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::EngineError;

/// What a payload replaces in a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultipartTarget {
    #[default]
    Value,
    /// Of the `Content-Disposition` header. A part without one gets one, which makes it a file.
    Filename,
    ContentType,
    Name,
}

type Span = std::ops::Range<usize>;

struct Part {
    /// From its delimiter line to just before the next one.
    whole: Span,
    headers: Span,
    content: Span,
}

fn fail(message: impl Into<String>) -> EngineError {
    EngineError::Insertion(message.into())
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

/// The boundary of a `Content-Type` value.
pub fn boundary_of(content_type: &[u8]) -> Option<Vec<u8>> {
    let re = Regex::new(r#"(?i)^\s*multipart/[^;]+;(?:.*;)?\s*boundary=(?:"([^"]+)"|([^;\s]+))"#).unwrap();
    let found = re.captures(content_type)?;
    Some(found.get(1).or(found.get(2))?.as_bytes().to_vec())
}

fn parts(body: &[u8], boundary: &[u8]) -> Result<Vec<Part>, EngineError> {
    let delimiter = [b"--", boundary].concat();
    let line = [b"\r\n".as_slice(), &delimiter].concat();
    let mut at = match body.starts_with(&delimiter) {
        true => 0,
        false => find(body, &line, 0).map(|i| i + 2).ok_or_else(|| fail("the multipart body doesn't have its boundary"))?,
    };
    let mut out = Vec::new();
    loop {
        let after = at + delimiter.len();
        if body[after..].starts_with(b"--") {
            return Ok(out);
        }
        let headers = find(body, b"\r\n", after).ok_or_else(|| fail("the multipart body ends too early"))? + 2;
        // Without headers, the empty line comes right after the delimiter.
        let content = match body[headers..].starts_with(b"\r\n") {
            true => headers + 2,
            false => find(body, b"\r\n\r\n", headers).ok_or_else(|| fail("a multipart part has no end of its headers"))? + 4,
        };
        let end = find(body, &line, content.saturating_sub(2)).ok_or_else(|| fail("the multipart body has no closing boundary"))?;
        let end_of_content = end.max(content);
        out.push(Part { whole: at..end + 2, headers: headers..content.saturating_sub(2).max(headers), content: content..end_of_content });
        at = end + 2;
    }
}

/// The parameter of a part's `Content-Disposition`: where its value is, and where the whole `; name="value"` is.
fn parameter(head: &[u8], name: &str) -> Option<(Span, Span)> {
    let re = Regex::new(&format!(r#"(?i-u)(?:^|\r\n)content-disposition:[^\r\n]*?(;\s*{name}=(?:"((?:\\.|[^"\\\r\n])*)"|([^;\s]*)))"#)).unwrap();
    let found = re.captures(head)?;
    Some((found.get(2).or(found.get(3))?.range(), found.get(1)?.range()))
}

/// As browsers write a name or a file name between the quotes.
fn quoted(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &b in value {
        match b {
            b'"' => out.extend_from_slice(b"%22"),
            b'\r' => out.extend_from_slice(b"%0D"),
            b'\n' => out.extend_from_slice(b"%0A"),
            b => out.push(b),
        }
    }
    out
}

/// What is done to the bytes that were found. `None` removes them.
pub(crate) type Change<'a> = &'a dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, EngineError>;

/// Changes the part with this name. `copy` keeps it, and puts the changed one after it.
pub(crate) fn change_part(
    body: &[u8],
    boundary: &[u8],
    name: &str,
    occurrence: usize,
    target: MultipartTarget,
    copy: bool,
    change: Change<'_>,
) -> Result<Bytes, EngineError> {
    let wanted = quoted(name.as_bytes());
    let part = parts(body, boundary)?
        .into_iter()
        .filter(|p| parameter(&body[p.headers.clone()], "name").is_some_and(|(v, _)| body[p.headers.clone()][v] == wanted[..]))
        .nth(occurrence)
        .ok_or_else(|| fail(format!("multipart field '{name}' not found")))?;

    let head = &body[part.headers.clone()];
    let shifted = |s: Span| s.start + part.headers.start..s.end + part.headers.start;
    // Where the new bytes go, and the bytes.
    let (place, new): (Span, Vec<u8>) = match target {
        MultipartTarget::Value => match change(&body[part.content.clone()])? {
            Some(new) => (part.content.clone(), new),
            None => (part.whole.clone(), Vec::new()),
        },
        MultipartTarget::Name => {
            let (value, whole) = parameter(head, "name").expect("the part was found by it");
            match change(&head[value.clone()])? {
                Some(new) => (shifted(value), quoted(&new)),
                None => (shifted(whole), Vec::new()),
            }
        }
        MultipartTarget::Filename => match (parameter(head, "filename"), parameter(head, "name")) {
            (Some((value, whole)), _) => match change(&head[value.clone()])? {
                Some(new) => (shifted(value), quoted(&new)),
                None => (shifted(whole), Vec::new()),
            },
            (None, Some((_, name))) => {
                let new = change(b"")?.map_or_else(Vec::new, |v| [b"; filename=\"".as_slice(), &quoted(&v), b"\""].concat());
                (shifted(name.end..name.end), new)
            }
            (None, None) => unreachable!("the part was found by its name"),
        },
        MultipartTarget::ContentType => {
            let line = Regex::new(r"(?i-u)(?:^|\r\n)(content-type:[ \t]*([^\r\n]*)\r\n)").unwrap();
            let clean = |new: Option<Vec<u8>>| match new {
                Some(new) if new.iter().any(|b| matches!(b, b'\r' | b'\n')) => Err(fail("a part's content type can't contain a line break")),
                new => Ok(new),
            };
            match line.captures(head) {
                Some(found) => {
                    let value = found.get(2).expect("it is part of the line");
                    match clean(change(value.as_bytes())?)? {
                        Some(new) => (shifted(value.range()), new),
                        None => (shifted(found.get(1).expect("it is part of the line").range()), Vec::new()),
                    }
                }
                None => {
                    let new = clean(change(b"")?)?.map_or_else(Vec::new, |v| [b"Content-Type: ".as_slice(), &v, b"\r\n"].concat());
                    (part.headers.end..part.headers.end, new)
                }
            }
        }
    };
    // With the boundary in it, the payload would end the part, and the server would read something else.
    if find(&new, &[b"--", boundary].concat(), 0).is_some() {
        return Err(fail("the payload contains the boundary of the multipart body"));
    }

    let mut out = Vec::with_capacity(body.len() + new.len() + if copy { part.whole.len() } else { 0 });
    if copy {
        out.extend_from_slice(&body[..part.whole.end]);
        out.extend_from_slice(&body[part.whole.start..place.start]);
    } else {
        out.extend_from_slice(&body[..place.start]);
    }
    out.extend_from_slice(&new);
    out.extend_from_slice(&body[place.end..]);
    Ok(Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InsertionOp, InsertionPoint, LocatorStep, WireRequest};

    const BODY: &[u8] = b"preamble\r\n--b0\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nold\r\n--b0\r\nContent-Disposition: form-data; filename=\"a.png\"; name=\"file\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\xff--b\r\n--b0\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n\r\n--b0--\r\nepilogue";

    fn insert(step: LocatorStep, payload: &[u8], operation: InsertionOp) -> Result<Vec<u8>, String> {
        let request = WireRequest::method("POST", "/upload")
            .with_header("Content-Type", "multipart/form-data; boundary=b0")
            .with_body(Bytes::from_static(BODY));
        let mut point = InsertionPoint::simple("p", step);
        point.operation = operation;
        match request.apply_insertions(&[(&point, payload)]).map_err(|e| e.to_string())? {
            WireRequest::Structured { body, .. } => Ok(body.to_vec()),
            _ => unreachable!(),
        }
    }
    fn field(name: &str, part: MultipartTarget, occurrence: Option<usize>) -> LocatorStep {
        LocatorStep::MultipartField { name: name.into(), part, occurrence }
    }
    fn replaced(old: &[u8], new: &[u8]) -> Vec<u8> {
        let at = find(BODY, old, 0).unwrap();
        [&BODY[..at], new, &BODY[at + old.len()..]].concat()
    }

    #[test]
    fn a_payload_replaces_each_piece_of_a_part_and_nothing_else() {
        use MultipartTarget::*;
        let r = InsertionOp::Replace;
        assert_eq!(insert(field("title", Value, None), b"n\xffw", r).unwrap(), replaced(b"old", b"n\xffw"));
        assert_eq!(insert(field("file", Value, None), b"<?php", r).unwrap(), replaced(b"\x89PNG\r\n\x1a\n\x00\xff--b", b"<?php"));
        assert_eq!(insert(field("file", Filename, None), b"../x\".php", r).unwrap(), replaced(b"a.png", b"../x%22.php"));
        assert_eq!(insert(field("file", ContentType, None), b"text/html", r).unwrap(), replaced(b"image/png", b"text/html"));
        assert_eq!(insert(field("title", Name, None), b"role", r).unwrap(), replaced(b"title", b"role"));
        assert_eq!(insert(field("title", Value, None), b"er", InsertionOp::Append).unwrap(), replaced(b"old", b"older"));
    }

    #[test]
    fn a_part_gets_what_it_did_not_have() {
        use MultipartTarget::*;
        let r = InsertionOp::Replace;
        assert_eq!(insert(field("title", Filename, None), b"a.txt", r).unwrap(), replaced(b"name=\"title\"", b"name=\"title\"; filename=\"a.txt\""));
        assert_eq!(insert(field("title", ContentType, None), b"text/html", r).unwrap(), replaced(b"name=\"title\"\r\n", b"name=\"title\"\r\nContent-Type: text/html\r\n"));
        // The second of two with the same name, which is empty.
        assert_eq!(insert(field("file", Value, Some(1)), b"2", r).unwrap(), replaced(b"\r\n\r\n\r\n--b0--", b"\r\n\r\n2\r\n--b0--"));
    }

    #[test]
    fn a_part_can_be_deleted_and_repeated() {
        let title: &[u8] = b"--b0\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nold\r\n";
        let value = || field("title", MultipartTarget::Value, None);
        assert_eq!(insert(value(), b"", InsertionOp::Delete).unwrap(), replaced(title, b""));
        let new = [title, &title[..title.len() - 5], b"new\r\n"].concat();
        assert_eq!(insert(value(), b"new", InsertionOp::Duplicate).unwrap(), replaced(title, &new));
    }

    #[test]
    fn what_would_break_the_body_is_refused() {
        use MultipartTarget::*;
        let r = InsertionOp::Replace;
        assert!(insert(field("nope", Value, None), b"x", r).unwrap_err().contains("'nope' not found"));
        assert!(insert(field("file", Value, Some(2)), b"x", r).is_err());
        assert!(insert(field("title", Value, None), b"x\r\n--b0--", r).unwrap_err().contains("boundary"));
        assert!(insert(field("file", ContentType, None), b"a\r\nX: y", r).unwrap_err().contains("line break"));
        let form = WireRequest::method("POST", "/").with_header("Content-Type", "application/json").with_body("{}");
        assert!(form.apply_insertions(&[(&InsertionPoint::simple("p", field("a", Value, None)), b"x")]).is_err());
    }

    #[test]
    fn the_boundary_is_read_with_and_without_quotes() {
        assert_eq!(boundary_of(b"multipart/form-data; charset=utf-8; boundary=\"a b\"").unwrap(), b"a b");
        assert_eq!(boundary_of(b"Multipart/Form-Data;boundary=x-1; charset=utf-8").unwrap(), b"x-1");
        assert!(boundary_of(b"application/json; boundary=x").is_none());
    }

    #[test]
    fn a_locator_without_the_new_fields_means_the_value() {
        let step: LocatorStep = serde_json::from_str(r#"{"kind":"multipart_field","name":"title"}"#).unwrap();
        assert_eq!(step, field("title", MultipartTarget::Value, None));
    }
}
