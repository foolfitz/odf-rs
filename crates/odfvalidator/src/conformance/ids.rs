//! ID uniqueness in a single ODF document part. The schema supplies the
//! types. The table includes only ID uses confirmed by JAR fixture pairs.

use super::{ConformanceDiagnostic, Region, in_namespace, new_diagnostic};
use odf_package::diagnostic::PackageError;
use odf_package::limits::ExecutionControl;
use odf_relaxng::OdfVersion;
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::{NsReader, Reader};
use std::collections::BTreeMap;

mod table;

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

// The JAR filters xml:id as an extension attribute in ODF 1.1. Do this
// only after the shared filter succeeds, so Xot parse failures still stop
// validation. Use the original bytes for all other names and values.
pub(super) fn without_legacy_xml_ids(
    xml: &str,
    control: &ExecutionControl,
) -> Result<Option<String>, PackageError> {
    if !xml.contains("xml:id") {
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
        let Some(id) = start.try_get_attribute("xml:id").map_err(|_| failed())? else {
            continue;
        };
        // The slice reader borrows both slices from xml. Skip from the
        // name through the closing quote, leaving surrounding space intact.
        let offset = |ptr: *const u8| {
            ptr.addr()
                .checked_sub(xml.as_ptr().addr())
                .ok_or_else(failed)
        };
        let from = offset(id.key.as_ref().as_ptr())?;
        let quote = offset(id.value.as_ptr_range().end)?;
        out.push_str(xml.get(cursor..from).ok_or_else(failed)?);
        cursor = quote + 1;
    }
    if cursor == 0 {
        return Ok(None);
    }
    out.push_str(xml.get(cursor..).ok_or_else(failed)?);
    Ok(Some(out))
}
