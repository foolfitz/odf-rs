use crate::SourcePosition;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndexError {
    pub position: Option<SourcePosition>,
}

/// The element or attribute a diagnostic is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Subject {
    /// `{namespace}local`, or `local` with no namespace.
    pub(crate) expanded: String,
    /// The name as written in the part, with its prefix if any.
    pub(crate) written: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttributeOccurrence {
    name: Subject,
    /// Offset of the attribute's key.
    offset: usize,
    /// Offset just past the closing quote of its value.
    end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ElementOccurrence {
    name: Subject,
    start_offset: usize,
    attributes: Vec<AttributeOccurrence>,
}

impl ElementOccurrence {
    fn into_span(self, tag_end: usize, end: usize) -> ElementSpan {
        ElementSpan {
            start: self.start_offset,
            tag_end,
            end_tag_start: self.start_offset,
            end,
            name: self.name,
            attributes: self.attributes,
        }
    }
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
    spans: Vec<ElementSpan>,
    lines: LineIndex,
}

/// One element occurrence, in document order of its start tag.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ElementSpan {
    /// Offset of the start tag's `<`.
    start: usize,
    /// Offset just past the start tag's `>`.
    tag_end: usize,
    /// Offset of the end tag's `<`, or `start` for an empty-element tag.
    end_tag_start: usize,
    /// Offset just past the end tag, or `tag_end` for an empty-element tag.
    end: usize,
    name: Subject,
    /// Attribute key offsets and names, in source order.
    attributes: Vec<AttributeOccurrence>,
}

impl<'a> SourceIndex<'a> {
    pub(crate) fn parse(xml: &'a str) -> Result<Self, IndexError> {
        let lines = LineIndex::new(xml);
        let mut reader = NsReader::from_str(xml);
        reader.config_mut().check_end_names = true;
        reader.config_mut().allow_unmatched_ends = false;
        let mut spans = Vec::<ElementSpan>::new();
        let mut open = Vec::<usize>::new();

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
                    open.push(spans.len());
                    spans.push(occurrence.into_span(event_end, usize::MAX));
                }
                Event::Empty(start) => {
                    let occurrence =
                        index_start(&reader, &start, xml, &lines, event_offset, event_end)?;
                    spans.push(occurrence.into_span(event_end, event_end));
                }
                Event::End(_) => {
                    let index = open.pop().ok_or_else(|| IndexError {
                        position: position_at(xml, &lines, event_offset),
                    })?;
                    spans[index].end_tag_start = event_offset;
                    spans[index].end = event_end;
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
        if !open.is_empty() {
            return Err(IndexError { position: None });
        }
        Ok(Self { xml, spans, lines })
    }

    /// Resolves a byte offset the engine reported to the diagnostic subject
    /// and the position this crate reports for it: an attribute at its key,
    /// an element at the `<` of its start tag (or of its end tag, when the
    /// offset falls there), and character data at its first non-space
    /// character. The subject is the attribute whose key or value covers the
    /// offset inside a start tag, otherwise the innermost element containing it.
    pub(crate) fn locate_offset(&self, offset: usize) -> (Option<Subject>, Option<SourcePosition>) {
        let candidates = self.spans.partition_point(|span| span.start <= offset);
        let Some(span) = self.spans[..candidates]
            .iter()
            .rev()
            .find(|span| offset < span.end)
        else {
            return (None, self.position_of(offset));
        };
        if offset < span.tag_end {
            if let Some(attribute) = span
                .attributes
                .iter()
                .find(|attribute| attribute.offset <= offset && offset < attribute.end)
            {
                return (
                    Some(attribute.name.clone()),
                    self.position_of(attribute.offset),
                );
            }
            return (Some(span.name.clone()), self.position_of(span.start));
        }
        if offset >= span.end_tag_start && span.end_tag_start > span.start {
            return (
                Some(span.name.clone()),
                self.position_of(span.end_tag_start),
            );
        }
        let text = self.xml.as_bytes();
        let mut anchor = offset;
        while anchor < text.len() && is_xml_space(text[anchor]) {
            anchor += 1;
        }
        if text.get(anchor) == Some(&b'<') {
            anchor = offset;
        }
        (Some(span.name.clone()), self.position_of(anchor))
    }

    /// The line and column of a byte offset in the indexed source.
    pub(crate) fn position_of(&self, offset: usize) -> Option<SourcePosition> {
        position_at(self.xml, &self.lines, offset)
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

fn index_start(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    xml: &str,
    lines: &LineIndex,
    event_offset: usize,
    event_end: usize,
) -> Result<ElementOccurrence, IndexError> {
    let (namespace, local) = reader.resolver().resolve_element(start.name());
    let element_name = Subject {
        expanded: expanded_name(namespace, local.as_ref()).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
        })?,
        written: written_name(start.name().as_ref()).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
        })?,
    };
    let raw_offsets =
        attribute_spans(xml.as_bytes(), event_offset, event_end).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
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
                    .and_then(|&(offset, _)| position_at(xml, lines, offset)),
            });
        }
        let (offset, end) = *raw_offsets.get(raw_name).ok_or_else(|| IndexError {
            position: position_at(xml, lines, event_offset),
        })?;
        attributes.push(AttributeOccurrence {
            name: Subject {
                expanded,
                written: written_name(raw_name).ok_or_else(|| IndexError {
                    position: position_at(xml, lines, event_offset),
                })?,
            },
            offset,
            end,
        });
    }
    Ok(ElementOccurrence {
        name: element_name,
        start_offset: event_offset,
        attributes,
    })
}

fn written_name(name: &[u8]) -> Option<String> {
    std::str::from_utf8(name).ok().map(str::to_owned)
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

/// Each attribute's raw name in a start tag, with the offsets of its key and
/// of the byte just past its value's closing quote.
fn attribute_spans(
    xml: &[u8],
    event_offset: usize,
    event_end: usize,
) -> Option<BTreeMap<Vec<u8>, (usize, usize)>> {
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
        if offsets
            .insert(key, (event_offset + key_start, event_offset + cursor))
            .is_some()
        {
            return None;
        }
    }
    Some(offsets)
}

fn is_xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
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

    #[test]
    fn subject_at_names_the_element_attribute_or_enclosing_element() {
        let xml = r#"<root xmlns="urn:t" xmlns:a="urn:a"><child a:k="v" b="w" >text<leaf/></child></root>"#;
        let index = SourceIndex::parse(xml).unwrap();
        let at = |needle: &str| xml.find(needle).unwrap();
        let names = |offset: usize| {
            index
                .locate_offset(offset)
                .0
                .map(|subject| (subject.expanded, subject.written))
        };
        let both = |expanded: &str, written: &str| Some((expanded.to_owned(), written.to_owned()));
        assert_eq!(names(at("child")), both("{urn:t}child", "child"));
        assert_eq!(names(at("a:k")), both("{urn:a}k", "a:k"));
        assert_eq!(names(at("\"v\"")), both("{urn:a}k", "a:k"));
        assert_eq!(names(at("b=")), both("b", "b"));
        // Past the last attribute's value, before the tag ends: the element.
        assert_eq!(names(at("\" >") + 1), both("{urn:t}child", "child"));
        assert_eq!(names(at(" >text") + 1), both("{urn:t}child", "child"));
        assert_eq!(names(at("text")), both("{urn:t}child", "child"));
        assert_eq!(names(at("leaf")), both("{urn:t}leaf", "leaf"));
        assert_eq!(names(at("</child>")), both("{urn:t}child", "child"));
        assert_eq!(names(at("</root>")), both("{urn:t}root", "root"));
        assert_eq!(names(xml.len()), None);
        let column = |needle: &str| SourcePosition::new(1, u32::try_from(at(needle) + 1).unwrap());
        assert_eq!(index.locate_offset(at("child")).1, column("<child"));
        assert_eq!(index.locate_offset(at("\"v\"")).1, column("a:k"));
        assert_eq!(index.locate_offset(at(" >text") + 1).1, column("<child"));
        assert_eq!(
            index.locate_offset(at("</child>") + 2).1,
            column("</child>")
        );
    }

    #[test]
    fn a_later_sibling_does_not_capture_text_after_an_earlier_one() {
        let xml = "<root><a/><b></b>tail</root>";
        let index = SourceIndex::parse(xml).unwrap();
        assert_eq!(
            index
                .locate_offset(xml.find("tail").unwrap())
                .0
                .map(|subject| subject.written),
            Some("root".to_owned())
        );
    }

    #[test]
    fn position_of_reports_the_line_and_column_of_an_offset() {
        let xml = "<root>\n  <bad/>\n</root>";
        let index = SourceIndex::parse(xml).unwrap();
        assert_eq!(
            index.position_of(xml.find("bad").unwrap()),
            SourcePosition::new(2, 4)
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
        assert_eq!(index.spans.len(), 65);

        // A successful index needs no line/column data; only the error
        // reporting paths should compute it.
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
