use std::io::{BufReader, Cursor, Read, Seek};

use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use zip::ZipArchive;

const MAX_XML_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHEETS_OR_SLIDES: usize = 32;

pub fn extract_ooxml_sections(bytes: &[u8], ext: &str) -> Vec<(String, String)> {
    extract_ooxml_reader(Cursor::new(bytes), ext)
}

pub fn extract_ooxml_reader<R: Read + Seek>(reader: R, ext: &str) -> Vec<(String, String)> {
    let Ok(mut archive) = ZipArchive::new(reader) else {
        return Vec::new();
    };
    extract_ooxml_archive(&mut archive, ext)
}

pub fn extract_ooxml_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    ext: &str,
) -> Vec<(String, String)> {
    match ext {
        "xlsx" => extract_xlsx(archive),
        "docx" => extract_docx(archive),
        "pptx" => extract_pptx(archive),
        "hwpx" => extract_hwpx(archive),
        _ => Vec::new(),
    }
}

fn collect_zip_entry_names<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    predicate: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut names = Vec::new();
    for i in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(i)
            && let Ok(name) = raw.name()
            && predicate(name.as_ref())
        {
            names.push(name.into_owned());
        }
    }
    names.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    names
}

fn extract_xlsx<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Vec<(String, String)> {
    let shared_strings = if let Ok(entry) = archive.by_name("xl/sharedStrings.xml") {
        parse_xlsx_shared_strings(entry.take(MAX_XML_ENTRY_BYTES))
    } else {
        Vec::new()
    };

    let mut sheet_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml")
    });
    sheet_names.truncate(MAX_SHEETS_OR_SLIDES);

    let mut out = Vec::new();
    for name in sheet_names {
        if let Ok(entry) = archive.by_name(&name) {
            let text = parse_xlsx_sheet(entry.take(MAX_XML_ENTRY_BYTES), &shared_strings);
            if !text.trim().is_empty() {
                let short = name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&name)
                    .trim_end_matches(".xml");
                out.push((format!("Excel({short})"), text));
            }
        }
    }
    out
}

fn parse_xlsx_shared_strings<R: Read>(reader: R) -> Vec<String> {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut strings = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut current = String::new();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "si" {
                    in_si = true;
                    in_rph = false;
                    current.clear();
                } else if local == "rPh" {
                    in_rph = true;
                } else if in_si && !in_rph && local == "t" {
                    in_t = true;
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "si" {
                    strings.push(String::new());
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "rPh" {
                    in_rph = false;
                } else if local == "t" {
                    in_t = false;
                } else if local == "si" {
                    in_si = false;
                    in_rph = false;
                    strings.push(std::mem::take(&mut current));
                }
            }
            Ok(Event::Text(e)) if in_si && in_t && !in_rph => {
                current.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_si && in_t && !in_rph => {
                push_general_ref(&e, &mut current);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    strings
}

fn parse_xlsx_sheet<R: Read>(reader: R, shared: &[String]) -> String {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut out = String::new();

    let mut in_row = false;
    let mut cell_is_shared = false;
    let mut in_val = false;
    let mut cell_buf = String::new();
    let mut row_cells: Vec<String> = Vec::new();

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "row" {
                    in_row = true;
                    row_cells.clear();
                } else if in_row && local == "c" {
                    cell_is_shared = e
                        .attributes()
                        .flatten()
                        .any(|a| a.key.as_ref() == "t" && a.value.as_ref() == "s");
                    cell_buf.clear();
                } else if in_row && (local == "v" || local == "t") {
                    in_val = true;
                    cell_buf.clear();
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "v" || local == "t" {
                    in_val = false;
                    if cell_is_shared {
                        if let Ok(idx) = cell_buf.trim().parse::<usize>()
                            && let Some(s) = shared.get(idx)
                        {
                            row_cells.push(s.replace(['\r', '\n'], " "));
                        }
                    } else if !cell_buf.trim().is_empty() {
                        row_cells.push(cell_buf.trim().replace(['\r', '\n'], " "));
                    }
                    cell_buf.clear();
                } else if local == "c" {
                    cell_is_shared = false;
                } else if local == "row" {
                    in_row = false;
                    if !row_cells.is_empty() {
                        out.push_str(&row_cells.join("\t"));
                        out.push('\n');
                    }
                }
            }
            Ok(Event::Text(e)) if in_val => {
                cell_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_val => {
                push_general_ref(&e, &mut cell_buf);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

fn extract_docx<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Vec<(String, String)> {
    let xml_names = collect_zip_entry_names(archive, |name| {
        name == "word/document.xml"
            || (name.starts_with("word/header") && name.ends_with(".xml"))
            || (name.starts_with("word/footer") && name.ends_with(".xml"))
    });

    let mut out = Vec::new();
    for name in xml_names {
        if let Ok(entry) = archive.by_name(&name) {
            let text = parse_text_nodes(entry.take(MAX_XML_ENTRY_BYTES), "t", &["p", "tr"], &["tc"]);
            if !text.trim().is_empty() {
                let label = if name == "word/document.xml" {
                    "Word 본문".to_string()
                } else {
                    format!("Word({})", name.rsplit('/').next().unwrap_or(&name))
                };
                out.push((label, text));
            }
        }
    }
    out
}

fn extract_pptx<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Vec<(String, String)> {
    let mut slide_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("ppt/slides/slide") && name.ends_with(".xml")
    });
    slide_names.truncate(MAX_SHEETS_OR_SLIDES);

    let mut note_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("ppt/notesSlides/notesSlide") && name.ends_with(".xml")
    });
    note_names.truncate(MAX_SHEETS_OR_SLIDES);

    let mut out = Vec::new();
    for (prefix, list) in [("PowerPoint", slide_names), ("PowerPoint노트", note_names)] {
        for name in list {
            if let Ok(entry) = archive.by_name(&name) {
                let text = parse_text_nodes(entry.take(MAX_XML_ENTRY_BYTES), "t", &["p", "tr"], &["tc"]);
                if !text.trim().is_empty() {
                    let short = name
                        .rsplit('/')
                        .next()
                        .unwrap_or(&name)
                        .trim_end_matches(".xml");
                    out.push((format!("{prefix}({short})"), text));
                }
            }
        }
    }
    out
}

fn extract_hwpx<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Vec<(String, String)> {
    let mut sec_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("Contents/section") && name.ends_with(".xml")
    });
    sec_names.truncate(MAX_SHEETS_OR_SLIDES);

    let mut out = Vec::new();
    for name in sec_names {
        if let Ok(entry) = archive.by_name(&name) {
            let text = parse_text_nodes(entry.take(MAX_XML_ENTRY_BYTES), "t", &["p", "tr"], &["tc"]);
            if !text.trim().is_empty() {
                let short = name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&name)
                    .trim_end_matches(".xml");
                out.push((format!("HWPX({short})"), text));
            }
        }
    }
    out
}

fn parse_text_nodes<R: Read>(
    reader: R,
    text_tag: &str,
    newline_tags: &[&str],
    tab_tags: &[&str],
) -> String {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut out = String::new();
    let mut in_text = false;

    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == text_tag {
                    in_text = true;
                } else if local == "tab" && !out.ends_with('\t') && !out.ends_with('\n') {
                    out.push('\t');
                } else if matches!(local, "br" | "lineBreak" | "cr") && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "tab" && !out.ends_with('\t') && !out.ends_with('\n') {
                    out.push('\t');
                } else if matches!(local, "br" | "lineBreak" | "cr") && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == text_tag {
                    in_text = false;
                } else if tab_tags.contains(&local) && !out.ends_with('\t') && !out.ends_with('\n') {
                    out.push('\t');
                } else if newline_tags.contains(&local) && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Ok(Event::Text(e)) if in_text => {
                out.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_text => {
                push_general_ref(&e, &mut out);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

fn local_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

fn push_general_ref(e: &quick_xml::events::BytesRef<'_>, out: &mut String) {
    if let Ok(Some(ch)) = e.resolve_char_ref() {
        out.push(ch);
        return;
    }
    if let Some(resolved) = resolve_xml_entity(e) {
        out.push_str(resolved);
    }
}
