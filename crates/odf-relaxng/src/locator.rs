use crate::SourcePosition;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocatorKind {
    UnexpectedElement,
    UnexpectedAttribute,
    UnexpectedText,
    IncompleteContent,
    NotWellFormed,
}

/// Extracts a diagnostic subject from an engine message; does not depend on
/// whether the source event is unique.
pub(crate) fn subject_of(kind: LocatorKind, engine_message: &str) -> Option<String> {
    if kind == LocatorKind::NotWellFormed {
        return None;
    }
    let names = backtick_values(engine_message);
    match kind {
        LocatorKind::UnexpectedAttribute
            if engine_message.starts_with("attribute `") && names.len() >= 2 =>
        {
            Some(names[0].to_owned())
        }
        LocatorKind::UnexpectedElement
        | LocatorKind::UnexpectedAttribute
        | LocatorKind::UnexpectedText
        | LocatorKind::IncompleteContent => names.first().map(|name| (*name).to_owned()),
        LocatorKind::NotWellFormed => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndexError {
    pub position: Option<SourcePosition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttributeOccurrence {
    expanded_name: String,
    offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ElementOccurrence {
    expanded_name: String,
    start_offset: usize,
    attributes: Vec<AttributeOccurrence>,
}

#[derive(Debug, Default)]
struct ElementOffsets {
    starts: Vec<usize>,
    ends: Vec<usize>,
    attributes: HashMap<String, Vec<usize>>,
    texts: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LineStart {
    lookup_offset: usize,
    content_offset: usize,
}

#[derive(Debug)]
struct LineIndex {
    starts: Vec<LineStart>,
}

/// A read-only index of source events, kept separate from the engine's verdict.
#[derive(Debug)]
pub(crate) struct SourceIndex<'a> {
    xml: &'a str,
    offsets: HashMap<String, ElementOffsets>,
    lines: LineIndex,
}

impl<'a> SourceIndex<'a> {
    pub(crate) fn parse(xml: &'a str) -> Result<Self, IndexError> {
        let lines = LineIndex::new(xml);
        let mut reader = NsReader::from_str(xml);
        reader.config_mut().check_end_names = true;
        reader.config_mut().allow_unmatched_ends = false;
        let mut offsets = HashMap::<String, ElementOffsets>::new();
        let mut stack = Vec::<String>::new();

        loop {
            let event_offset = usize::try_from(reader.buffer_position())
                .map_err(|_| IndexError { position: None })?;
            let event = reader.read_event().map_err(|_| IndexError {
                position: position_at(xml, &lines, reader.error_position() as usize),
            })?;
            let event_end = usize::try_from(reader.buffer_position())
                .map_err(|_| IndexError { position: None })?;
            match event {
                Event::Start(start) => {
                    let occurrence =
                        index_start(&reader, &start, xml, &lines, event_offset, event_end)?;
                    stack.push(occurrence.expanded_name.clone());
                    insert_start(&mut offsets, occurrence);
                }
                Event::Empty(start) => {
                    let occurrence =
                        index_start(&reader, &start, xml, &lines, event_offset, event_end)?;
                    let name = occurrence.expanded_name.clone();
                    insert_start(&mut offsets, occurrence);
                    offsets.entry(name).or_default().ends.push(event_offset);
                }
                Event::End(_) => {
                    let name = stack.pop().ok_or_else(|| IndexError {
                        position: position_at(xml, &lines, event_offset),
                    })?;
                    offsets.entry(name).or_default().ends.push(event_offset);
                }
                Event::Text(_) => {
                    if let Some(name) = stack.last()
                        && let Some(offset) = first_plain_text_offset(xml, event_offset, event_end)
                    {
                        offsets.entry(name.clone()).or_default().texts.push(offset);
                    }
                }
                Event::CData(_) => {
                    if let Some(name) = stack.last()
                        && let Some(offset) = first_cdata_text_offset(xml, event_offset, event_end)
                    {
                        offsets.entry(name.clone()).or_default().texts.push(offset);
                    }
                }
                Event::DocType(_) => {
                    return Err(IndexError {
                        position: position_at(xml, &lines, event_offset),
                    });
                }
                Event::GeneralRef(reference) => {
                    let name = std::str::from_utf8(reference.as_ref()).map_err(|_| IndexError {
                        position: position_at(xml, &lines, event_offset),
                    })?;
                    if !matches!(name, "lt" | "gt" | "amp" | "apos" | "quot")
                        && !name.starts_with('#')
                    {
                        return Err(IndexError {
                            position: position_at(xml, &lines, event_offset),
                        });
                    }
                }
                Event::Eof => break,
                _ => {}
            }
        }
        if !stack.is_empty() {
            return Err(IndexError { position: None });
        }
        Ok(Self {
            xml,
            offsets,
            lines,
        })
    }

    /// Returns a position only when exactly one candidate source event matches.
    pub(crate) fn locate(&self, kind: LocatorKind, engine_message: &str) -> Option<SourcePosition> {
        if kind == LocatorKind::NotWellFormed {
            return None;
        }
        let names = backtick_values(engine_message);
        let offsets = match kind {
            LocatorKind::UnexpectedElement => names.first().map_or(&[][..], |name| {
                self.element_offsets(name, ElementPoint::Start)
            }),
            LocatorKind::UnexpectedAttribute => {
                if engine_message.starts_with("attribute `") && names.len() >= 2 {
                    self.attribute_offsets(names[1], names[0])
                } else {
                    names.first().map_or(&[][..], |name| {
                        self.element_offsets(name, ElementPoint::Start)
                    })
                }
            }
            LocatorKind::UnexpectedText => names
                .first()
                .map_or(&[][..], |name| self.text_offsets(name)),
            LocatorKind::IncompleteContent => names.first().map_or(&[][..], |name| {
                self.element_offsets(name, ElementPoint::End)
            }),
            LocatorKind::NotWellFormed => &[],
        };
        if offsets.len() != 1 {
            return None;
        }
        position_at(self.xml, &self.lines, offsets[0])
    }

    fn element_offsets(&self, name: &str, point: ElementPoint) -> &[usize] {
        self.offsets.get(name).map_or(&[], |offsets| match point {
            ElementPoint::Start => &offsets.starts,
            ElementPoint::End => &offsets.ends,
        })
    }

    fn attribute_offsets(&self, element_name: &str, attribute_name: &str) -> &[usize] {
        self.offsets
            .get(element_name)
            .and_then(|offsets| offsets.attributes.get(attribute_name))
            .map_or(&[], Vec::as_slice)
    }

    fn text_offsets(&self, element_name: &str) -> &[usize] {
        self.offsets
            .get(element_name)
            .map_or(&[], |offsets| offsets.texts.as_slice())
    }
}

impl LineIndex {
    fn new(xml: &str) -> Self {
        let bytes = xml.as_bytes();
        let mut starts = vec![LineStart {
            lookup_offset: 0,
            content_offset: 0,
        }];
        let mut cursor = 0;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\r' if bytes.get(cursor + 1) == Some(&b'\n') => {
                    starts.push(LineStart {
                        lookup_offset: cursor + 1,
                        content_offset: cursor + 2,
                    });
                    cursor += 2;
                }
                b'\r' | b'\n' => {
                    cursor += 1;
                    starts.push(LineStart {
                        lookup_offset: cursor,
                        content_offset: cursor,
                    });
                }
                _ => cursor += 1,
            }
        }
        Self { starts }
    }
}

fn insert_start(offsets: &mut HashMap<String, ElementOffsets>, occurrence: ElementOccurrence) {
    let element = offsets.entry(occurrence.expanded_name).or_default();
    element.starts.push(occurrence.start_offset);
    for attribute in occurrence.attributes {
        element
            .attributes
            .entry(attribute.expanded_name)
            .or_default()
            .push(attribute.offset);
    }
}

#[derive(Debug, Clone, Copy)]
enum ElementPoint {
    Start,
    End,
}

fn index_start(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    xml: &str,
    lines: &LineIndex,
    event_offset: usize,
    event_end: usize,
) -> Result<ElementOccurrence, IndexError> {
    let (namespace, local) = reader.resolver().resolve_element(start.name());
    let element_name = expanded_name(namespace, local.as_ref()).ok_or_else(|| IndexError {
        position: position_at(xml, lines, event_offset),
    })?;
    let raw_offsets =
        attribute_key_offsets(xml.as_bytes(), event_offset, event_end).ok_or_else(|| {
            IndexError {
                position: position_at(xml, lines, event_offset),
            }
        })?;
    let mut attributes = Vec::new();
    let mut expanded_attributes = BTreeSet::new();
    for attribute in start.attributes().with_checks(true) {
        let attribute = attribute.map_err(|_| IndexError {
            position: position_at(xml, lines, event_offset),
        })?;
        let raw_name = attribute.key.as_ref();
        if raw_name == b"xmlns" || raw_name.starts_with(b"xmlns:") {
            continue;
        }
        let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
        let expanded = expanded_name(namespace, local.as_ref()).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
        })?;
        if !expanded_attributes.insert(expanded.clone()) {
            return Err(IndexError {
                position: raw_offsets
                    .get(raw_name)
                    .and_then(|offset| position_at(xml, lines, *offset)),
            });
        }
        let offset = *raw_offsets.get(raw_name).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
        })?;
        attributes.push(AttributeOccurrence {
            expanded_name: expanded,
            offset,
        });
    }
    Ok(ElementOccurrence {
        expanded_name: element_name,
        start_offset: event_offset,
        attributes,
    })
}

fn expanded_name(namespace: ResolveResult<'_>, local: &[u8]) -> Option<String> {
    let local = std::str::from_utf8(local).ok()?;
    match namespace {
        ResolveResult::Unbound => Some(local.to_owned()),
        ResolveResult::Bound(namespace) => Some(format!(
            "{{{}}}{local}",
            std::str::from_utf8(namespace.as_ref()).ok()?
        )),
        ResolveResult::Unknown(_) => None,
    }
}

fn attribute_key_offsets(
    xml: &[u8],
    event_offset: usize,
    event_end: usize,
) -> Option<BTreeMap<Vec<u8>, usize>> {
    let tag = xml.get(event_offset..event_end)?;
    if tag.first().copied()? != b'<' {
        return None;
    }
    let mut offsets = BTreeMap::new();
    let mut cursor = 1;
    while cursor < tag.len() && !is_xml_space(tag[cursor]) && !matches!(tag[cursor], b'/' | b'>') {
        cursor += 1;
    }
    loop {
        while cursor < tag.len() && is_xml_space(tag[cursor]) {
            cursor += 1;
        }
        if cursor >= tag.len() || matches!(tag[cursor], b'/' | b'>') {
            break;
        }
        let key_start = cursor;
        while cursor < tag.len()
            && !is_xml_space(tag[cursor])
            && !matches!(tag[cursor], b'=' | b'/' | b'>')
        {
            cursor += 1;
        }
        let key = tag.get(key_start..cursor)?.to_vec();
        while cursor < tag.len() && is_xml_space(tag[cursor]) {
            cursor += 1;
        }
        if tag.get(cursor).copied()? != b'=' {
            return None;
        }
        cursor += 1;
        while cursor < tag.len() && is_xml_space(tag[cursor]) {
            cursor += 1;
        }
        let quote = tag.get(cursor).copied()?;
        if !matches!(quote, b'\'' | b'"') {
            return None;
        }
        cursor += 1;
        while cursor < tag.len() && tag[cursor] != quote {
            cursor += 1;
        }
        if cursor >= tag.len() {
            return None;
        }
        cursor += 1;
        if offsets.insert(key, event_offset + key_start).is_some() {
            return None;
        }
    }
    Some(offsets)
}

fn first_plain_text_offset(xml: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = xml.as_bytes().get(start..end)?;
    if bytes.contains(&b'&') {
        return None;
    }
    bytes
        .iter()
        .position(|byte| !is_xml_space(*byte))
        .map(|offset| start + offset)
}

fn first_cdata_text_offset(xml: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = xml.as_bytes().get(start..end)?;
    let content = bytes.strip_prefix(b"<![CDATA[")?.strip_suffix(b"]]>")?;
    content
        .iter()
        .position(|byte| !is_xml_space(*byte))
        .map(|offset| start + 9 + offset)
}

fn is_xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn backtick_values(message: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut rest = message;
    while let Some(open) = rest.find('`') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('`') else {
            break;
        };
        values.push(&after_open[..close]);
        rest = &after_open[close + 1..];
    }
    values
}

#[cfg(test)]
thread_local! {
    static POSITION_AT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Computes a line and column from a byte offset.
///
/// The line number is found by binary search over a pre-built table of line
/// starts, and the column is computed by scanning only that line's Unicode
/// scalars. This is evaluated only inside `ok_or_else`/`map_err` error
/// closures during indexing; `successful_indexing_does_not_compute_positions`
/// pins that property down, so a successful event never pays for a wasted
/// line/column computation.
fn position_at(xml: &str, lines: &LineIndex, offset: usize) -> Option<SourcePosition> {
    #[cfg(test)]
    POSITION_AT_CALLS.with(|calls| calls.set(calls.get() + 1));
    if offset > xml.len() || !xml.is_char_boundary(offset) {
        return None;
    }
    let index = lines
        .starts
        .partition_point(|start| start.lookup_offset <= offset)
        .checked_sub(1)?;
    let start = lines.starts.get(index)?;
    let line = u32::try_from(index).ok()?.checked_add(1)?;
    let column_offset = offset.max(start.content_offset);
    let column = u32::try_from(
        xml.get(start.content_offset..column_offset)?
            .chars()
            .count(),
    )
    .ok()?
    .checked_add(1)?;
    SourcePosition::new(line, column)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIQUE_ELEMENT: &str = include_str!(
        "../../../fixtures/relaxng-readiness/unexpected-element-unique.xml"
    );
    const UNIQUE_ATTRIBUTE: &str = include_str!(
        "../../../fixtures/relaxng-readiness/unexpected-attribute-unique.xml"
    );
    const UNIQUE_TEXT: &str = include_str!(
        "../../../fixtures/relaxng-readiness/unexpected-text-unique.xml"
    );
    const UNIQUE_INCOMPLETE: &str = include_str!(
        "../../../fixtures/relaxng-readiness/incomplete-content-unique.xml"
    );
    const AMBIGUOUS_ELEMENT: &str = include_str!(
        "../../../fixtures/relaxng-readiness/unexpected-element-ambiguous.xml"
    );

    #[test]
    fn unexpected_element_message_extracts_the_element_subject() {
        assert_eq!(
            subject_of(
                LocatorKind::UnexpectedElement,
                "element `{urn:test}unexpected` is not allowed here"
            ),
            Some("{urn:test}unexpected".to_owned())
        );
    }

    #[test]
    fn unexpected_attribute_two_name_message_extracts_the_attribute_subject() {
        assert_eq!(
            subject_of(
                LocatorKind::UnexpectedAttribute,
                "attribute `{urn:test}forbidden` is not allowed on element `{urn:test}root`"
            ),
            Some("{urn:test}forbidden".to_owned())
        );
    }

    #[test]
    fn unexpected_text_message_extracts_the_element_subject() {
        assert_eq!(
            subject_of(
                LocatorKind::UnexpectedText,
                "character data is not allowed in element `{urn:test}root`"
            ),
            Some("{urn:test}root".to_owned())
        );
    }

    #[test]
    fn incomplete_content_message_extracts_the_element_subject() {
        assert_eq!(
            subject_of(
                LocatorKind::IncompleteContent,
                "the content of element `{urn:test}root` is incomplete"
            ),
            Some("{urn:test}root".to_owned())
        );
    }

    #[test]
    fn not_well_formed_message_has_no_reliable_subject() {
        assert_eq!(
            subject_of(LocatorKind::NotWellFormed, "unexpected token at byte 4"),
            None
        );
    }

    #[test]
    fn all_four_kinds_resolve_to_a_fixed_position_when_unique() {
        let element = SourceIndex::parse(UNIQUE_ELEMENT).unwrap();
        assert_eq!(
            element.locate(
                LocatorKind::UnexpectedElement,
                "element `unexpected` is not allowed here (in /root)"
            ),
            SourcePosition::new(3, 3)
        );

        let attribute = SourceIndex::parse(UNIQUE_ATTRIBUTE).unwrap();
        assert_eq!(
            attribute.locate(
                LocatorKind::UnexpectedAttribute,
                "attribute `forbidden` is not allowed on element `root`, or its value does not match"
            ),
            SourcePosition::new(2, 3)
        );

        let text = SourceIndex::parse(UNIQUE_TEXT).unwrap();
        assert_eq!(
            text.locate(
                LocatorKind::UnexpectedText,
                "character data is not allowed in element `root`"
            ),
            SourcePosition::new(2, 3)
        );

        let incomplete = SourceIndex::parse(UNIQUE_INCOMPLETE).unwrap();
        assert_eq!(
            incomplete.locate(
                LocatorKind::IncompleteContent,
                "the content of element `root` is incomplete"
            ),
            SourcePosition::new(2, 1)
        );
    }

    #[test]
    fn ambiguous_same_name_candidates_yield_no_position() {
        let index = SourceIndex::parse(AMBIGUOUS_ELEMENT).unwrap();
        let message = "element `bad` is not allowed here (in /root)";
        assert_eq!(index.locate(LocatorKind::UnexpectedElement, message), None);
        assert_eq!(
            subject_of(LocatorKind::UnexpectedElement, message),
            Some("bad".to_owned()),
            "the message subject must still be kept even when the position is dropped because the element name is not unique"
        );
    }

    #[test]
    fn undeclared_prefix_and_duplicate_expanded_attribute_are_rejected_while_indexing() {
        let unbound = SourceIndex::parse("<ghost:root/>").unwrap_err();
        assert_eq!(unbound.position, SourcePosition::new(1, 1));

        let duplicate =
            SourceIndex::parse(r#"<root xmlns:a="urn:x" xmlns:b="urn:x" a:id="1" b:id="2"/>"#)
                .unwrap_err();
        assert_eq!(duplicate.position, SourcePosition::new(1, 48));
    }

    #[test]
    fn successful_indexing_does_not_compute_positions() {
        let mut xml = String::from(r#"<root xmlns:a="urn:x">"#);
        for index in 0..64 {
            xml.push_str(&format!(r#"<a:p a:id="{index}">x</a:p>"#));
        }
        xml.push_str("</root>");

        POSITION_AT_CALLS.with(|calls| calls.set(0));
        let index = SourceIndex::parse(&xml).unwrap();
        assert_eq!(
            index
                .offsets
                .values()
                .map(|offsets| offsets.starts.len())
                .sum::<usize>(),
            65
        );

        // A successful index needs no line/column data; only the error or
        // locate reporting paths should compute it.
        assert_eq!(POSITION_AT_CALLS.with(std::cell::Cell::get), 0);
    }

    #[test]
    fn utf8_columns_count_unicode_scalars_and_crlf_counts_as_one_line() {
        let xml = "甲\r\n乙x";
        let lines = LineIndex::new(xml);
        assert_eq!(
            position_at(xml, &lines, "甲\r\n乙".len()),
            SourcePosition::new(2, 2)
        );
        assert_eq!(
            position_at(xml, &lines, "甲\r".len()),
            SourcePosition::new(2, 1)
        );
        assert_eq!(
            position_at(xml, &lines, "甲\r\n".len()),
            SourcePosition::new(2, 1)
        );
    }
}
