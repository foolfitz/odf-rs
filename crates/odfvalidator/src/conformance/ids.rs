//! ID uniqueness in a single ODF document part. The schema supplies the
//! types. The table includes only ID uses confirmed by JAR fixture pairs.
//! The foreign-content filter for the same parts is here too, because it
//! must not stop at a repeated ID.

use super::{ConformanceDiagnostic, Region, in_namespace, new_diagnostic};
use odf_package::diagnostic::PackageError;
use odf_package::limits::ExecutionControl;
use odf_relaxng::OdfVersion;
use odf_validation::foreign_content::filter_foreign_content;
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::{NsReader, Reader};
use std::collections::BTreeMap;

mod table;

const XML_ID: &str = "xml:id";

enum Rule {
    Id(&'static [u8]),
    // Even a familiar element inside this subtree may match anyName.
    Wildcard,
}

pub(super) fn check(
    xml: &str,
    version: OdfVersion,
    name: &str,
    filter: bool,
    rewritten: bool,
    control: &ExecutionControl,
    diagnostics: &mut Vec<ConformanceDiagnostic>,
) -> Result<(), PackageError> {
    // No eligible attribute in any of the four grammars can lack a prefix.
    if !xml.contains(":id") {
        return Ok(());
    }
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut seen = BTreeMap::new();
    let mut reader = NsReader::from_str(xml);
    let mut skip_depth = 0;
    let (mut previous, mut line, mut column) = (0, 1, 1);
    loop {
        control.check()?;
        let offset = reader.buffer_position() as usize;
        // Preflight and validation have already read this XML. If we
        // cannot identify a name or value unambiguously, do not infer ID.
        let Ok((namespace, event)) = reader.read_resolved_event() else {
            break;
        };
        let opens = matches!(event, Event::Start(_));
        let start = match event {
            Event::Eof => break,
            Event::End(_) if skip_depth > 0 => {
                skip_depth -= 1;
                continue;
            }
            Event::Start(_) if skip_depth > 0 => {
                skip_depth += 1;
                continue;
            }
            Event::Start(start) | Event::Empty(start) if skip_depth == 0 => start,
            _ => continue,
        };
        let ResolveResult::Bound(Namespace(uri)) = namespace else {
            continue;
        };
        let attr_ns = match table::rule(version, uri, start.local_name().as_ref(), filter) {
            Some(Rule::Id(ns)) => ns,
            Some(Rule::Wildcard) => {
                skip_depth = usize::from(opens);
                continue;
            }
            None => continue,
        };
        for attr in start.attributes().flatten() {
            let (ns, local) = reader.resolver().resolve_attribute(attr.key);
            if local.as_ref() != b"id" || !in_namespace(&ns, attr_ns) {
                continue;
            }
            let Ok(value) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) else {
                continue;
            };
            let id = value.trim_matches([' ', '\t', '\r', '\n']);
            if id.is_empty() || id.contains([' ', '\t', '\r', '\n']) {
                continue;
            }
            // Report the second occurrence only, in document order.
            let count = seen.entry(id.to_owned()).or_insert(0_u32);
            *count += 1;
            if *count != 2 {
                continue;
            }
            let mut finding = new_diagnostic("ODF_DUPLICATE_ID", Region::Other, Some(name));
            if !rewritten {
                let mut chars = xml[previous..offset].chars().peekable();
                while let Some(ch) = chars.next() {
                    if matches!(ch, '\r' | '\n') {
                        if ch == '\r' {
                            chars.next_if_eq(&'\n');
                        }
                        line += 1;
                        column = 1;
                    } else {
                        column += 1;
                    }
                }
                previous = offset;
                finding.line = Some(line);
                finding.column = Some(column);
            }
            diagnostics.push(finding);
        }
    }
    Ok(())
}

/// The shared foreign-content filter, for a part that may repeat an
/// `xml:id` and, in ODF 1.1, without that attribute.
///
/// Xot refuses a repeated `xml:id` while it parses, before the filter can
/// drop foreign content. If that parse fails, filter a copy in which the
/// attribute has a name Xot gives no meaning, then restore the name.
/// Uniqueness is left to `check`, which sees only what the filter kept.
/// The preflight has already refused one element with the attribute twice.
///
/// The JAR treats `xml:id` as an extension attribute in ODF 1.1, so there
/// it is removed after the filter succeeds.
pub(super) fn filter(
    xml: &str,
    version: OdfVersion,
    control: &ExecutionControl,
) -> Result<Option<String>, PackageError> {
    let (text, alias) = match filter_foreign_content(xml, control) {
        Ok(filtered) => (filtered.xml, None),
        Err(error) => {
            if error.diagnostic().code != "XML_TREE_PARSE_FAILED" {
                return Err(error);
            }
            let alias = unused_name(xml, control)?;
            let Some(masked) = replace_attribute(xml, XML_ID, &alias, control)? else {
                return Err(error);
            };
            (filter_foreign_content(&masked, control)?.xml, Some(alias))
        }
    };
    // If nothing was filtered, the caller's own text keeps its names.
    let id = match (&text, &alias) {
        (Some(_), Some(alias)) => alias,
        _ => XML_ID,
    };
    let rename = if version == OdfVersion::V1_1 {
        ""
    } else {
        XML_ID
    };
    if id == rename {
        return Ok(text);
    }
    Ok(replace_attribute(text.as_deref().unwrap_or(xml), id, rename, control)?.or(text))
}

/// A short attribute name that starts like `xml:id` and does not occur in
/// `xml`. It takes linear time, however many such names the text holds.
pub(super) fn unused_name(xml: &str, control: &ExecutionControl) -> Result<String, PackageError> {
    let prefix = format!("{XML_ID}_");
    // Each occurrence takes at most one number, so one more number than
    // there are occurrences leaves one free.
    let mut taken = vec![false; xml.matches(&prefix).count() + 1];
    for (at, _) in xml.match_indices(&prefix) {
        control.check()?;
        let rest = &xml[at + prefix.len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number = rest[..digits].parse::<usize>().ok();
        if let Some(slot) = number.and_then(|number| taken.get_mut(number)) {
            *slot = true;
        }
    }
    let free = taken.iter().position(|taken| !taken).unwrap_or_default();
    Ok(format!("{prefix}{free}"))
}

/// `xml` with every attribute named `name` renamed, or removed if `rename`
/// is empty; `None` if there is none. All other bytes are unchanged.
fn replace_attribute(
    xml: &str,
    name: &str,
    rename: &str,
    control: &ExecutionControl,
) -> Result<Option<String>, PackageError> {
    if !xml.contains(name) {
        return Ok(None);
    }
    let failed = || PackageError::code("XML_TREE_PARSE_FAILED");
    let mut reader = Reader::from_str(xml);
    let mut out = String::new();
    let mut cursor = 0;
    loop {
        control.check()?;
        let start = match reader.read_event().map_err(|_| failed())? {
            Event::Eof => break,
            Event::Start(start) | Event::Empty(start) => start,
            _ => continue,
        };
        let Some(id) = start.try_get_attribute(name).map_err(|_| failed())? else {
            continue;
        };
        // The slice reader borrows both slices from xml.
        let offset = |ptr: *const u8| {
            ptr.addr()
                .checked_sub(xml.as_ptr().addr())
                .ok_or_else(failed)
        };
        let key = id.key.as_ref().as_ptr_range();
        out.push_str(xml.get(cursor..offset(key.start)?).ok_or_else(failed)?);
        out.push_str(rename);
        cursor = if rename.is_empty() {
            // Skip through the closing quote, leaving surrounding space.
            offset(id.value.as_ptr_range().end)? + 1
        } else {
            offset(key.end)?
        };
    }
    if cursor == 0 {
        return Ok(None);
    }
    out.push_str(xml.get(cursor..).ok_or_else(failed)?);
    Ok(Some(out))
}
