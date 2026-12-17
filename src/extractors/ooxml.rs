use std::io::{BufReader, Cursor, Read, Seek};

use quick_xml::Reader;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event;
use zeroize::Zeroizing;
use zip::ZipArchive;

const MAX_XML_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHEETS_OR_SLIDES: usize = 32;
const MAX_SHARED_STRINGS_COUNT: usize = 50_000;
const MAX_SHARED_STRING_TOTAL_BYTES: usize = 2 * 1024 * 1024;
const MAX_SECTION_TEXT_BYTES: usize = 512 * 1024;
const MAX_OOXML_TOTAL_BYTES: usize = 4 * 1024 * 1024;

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
    let mut out = Vec::new();
    for_each_ooxml_archive_section(archive, ext, |label, mut sec| {
        let plain = std::mem::take(&mut *sec);
        out.push((label, plain));
        true
    });
    out
}

pub fn for_each_ooxml_section(
    bytes: &[u8],
    ext: &str,
    on_section: impl FnMut(String, Zeroizing<String>) -> bool,
) {
    if let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) {
        for_each_ooxml_archive_section(&mut archive, ext, on_section);
    }
}

pub fn for_each_ooxml_archive_section<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    ext: &str,
    mut on_section: impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let mut total_budget = MAX_OOXML_TOTAL_BYTES;
    match ext {
        "xlsx" => for_each_xlsx(archive, &mut total_budget, &mut on_section),
        "docx" => for_each_docx(archive, &mut total_budget, &mut on_section),
        "pptx" => for_each_pptx(archive, &mut total_budget, &mut on_section),
        "hwpx" => for_each_hwpx(archive, &mut total_budget, &mut on_section),
        _ => {}
    }
}

fn collect_zip_entry_names<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    predicate: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut names: Vec<String> = archive
        .file_names()
        .filter_map(|res| {
            let name = res.ok()?;
            predicate(name.as_ref()).then(|| name.into_owned())
        })
        .collect();
    names.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    names
}

fn for_each_xlsx<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    total_budget: &mut usize,
    on_section: &mut impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let shared_strings = if let Ok(entry) = archive.by_name("xl/sharedStrings.xml") {
        parse_xlsx_shared_strings(entry.take(MAX_XML_ENTRY_BYTES))
    } else {
        Vec::new()
    };

    let mut sheet_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml")
    });
    sheet_names.truncate(MAX_SHEETS_OR_SLIDES);

    for name in sheet_names {
        if *total_budget == 0 {
            break;
        }
        if let Ok(entry) = archive.by_name(&name) {
            let cap = (*total_budget).min(MAX_SECTION_TEXT_BYTES);
            let text = Zeroizing::new(parse_xlsx_sheet(
                entry.take(MAX_XML_ENTRY_BYTES),
                &shared_strings,
                cap,
            ));
            *total_budget = total_budget.saturating_sub(text.len());
            if !text.trim().is_empty() {
                let short = name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&name)
                    .trim_end_matches(".xml");
                if !on_section(format!("Excel({short})"), text) {
                    break;
                }
            }
        }
    }
}

fn parse_xlsx_shared_strings<R: Read>(reader: R) -> Vec<String> {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut strings = Vec::new();
    let mut total_bytes = 0usize;
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut current = String::new();

    loop {
        if strings.len() >= MAX_SHARED_STRINGS_COUNT || total_bytes >= MAX_SHARED_STRING_TOTAL_BYTES
        {
            break;
        }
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
                    total_bytes += current.len();
                    strings.push(std::mem::take(&mut current));
                }
            }
            Ok(Event::Text(e)) if in_si && in_t && !in_rph && current.len() < 8192 => {
                current.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_si && in_t && !in_rph && current.len() < 8192 => {
                push_general_ref(&e, &mut current);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    strings
}

fn parse_cell_col_index(cell_ref: &[u8]) -> Option<usize> {
    let mut idx = 0usize;
    let mut saw_letter = false;
    for &b in cell_ref {
        if b.is_ascii_alphabetic() {
            saw_letter = true;
            let val = usize::from(b.to_ascii_uppercase() - b'A') + 1;
            idx = idx.saturating_mul(26).saturating_add(val);
        } else {
            break;
        }
    }
    saw_letter.then(|| idx.saturating_sub(1).min(255))
}

fn finish_xlsx_cell(
    cell_buf: &str,
    cell_is_shared: bool,
    cell_col_idx: Option<usize>,
    shared: &[String],
    row_cells: &mut Vec<String>,
) {
    let resolved = if cell_is_shared {
        cell_buf
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|idx| shared.get(idx))
            .map(|s| s.trim().replace(['\r', '\n'], " "))
    } else {
        let trimmed = cell_buf.trim();
        (!trimmed.is_empty()).then(|| trimmed.replace(['\r', '\n'], " "))
    };
    if let Some(val) = resolved
        && !val.is_empty()
    {
        let target_col = cell_col_idx.unwrap_or(row_cells.len()).min(255);
        while row_cells.len() < target_col {
            row_cells.push(String::new());
        }
        if target_col < row_cells.len() {
            row_cells[target_col] = val;
        } else {
            row_cells.push(val);
        }
    }
}

fn parse_xlsx_sheet<R: Read>(reader: R, shared: &[String], max_bytes: usize) -> String {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut out = String::new();

    let mut in_row = false;
    let mut cell_is_shared = false;
    let mut cell_col_idx: Option<usize> = None;
    let mut in_rph = false;
    let mut in_val = false;
    let mut cell_buf = String::new();
    let mut row_cells: Vec<String> = Vec::new();

    loop {
        if out.len() >= max_bytes {
            break;
        }
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "row" {
                    in_row = true;
                    row_cells.clear();
                } else if in_row && local == "c" {
                    cell_is_shared = false;
                    cell_col_idx = None;
                    in_rph = false;
                    in_val = false;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "t" && attr.value.as_ref() == "s" {
                            cell_is_shared = true;
                        } else if attr.key.as_ref() == "r" {
                            cell_col_idx = parse_cell_col_index(attr.value.as_ref().as_bytes());
                        }
                    }
                    cell_buf.clear();
                } else if in_row && local == "rPh" {
                    in_rph = true;
                } else if in_row && (local == "v" || (!in_rph && local == "t")) {
                    in_val = true;
                }
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == "rPh" {
                    in_rph = false;
                } else if local == "v" || local == "t" {
                    in_val = false;
                } else if local == "c" {
                    in_val = false;
                    in_rph = false;
                    finish_xlsx_cell(&cell_buf, cell_is_shared, cell_col_idx, shared, &mut row_cells);
                    cell_buf.clear();
                    cell_is_shared = false;
                    cell_col_idx = None;
                } else if local == "row" {
                    in_row = false;
                    while row_cells.last().is_some_and(String::is_empty) {
                        row_cells.pop();
                    }
                    if row_cells.iter().any(|c| !c.is_empty()) {
                        out.push_str(&row_cells.join("\t"));
                        out.push('\n');
                    }
                }
            }
            Ok(Event::Text(e)) if in_val && cell_buf.len() < 8192 => {
                cell_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_val && cell_buf.len() < 8192 => {
                push_general_ref(&e, &mut cell_buf);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

fn for_each_docx<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    total_budget: &mut usize,
    on_section: &mut impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let mut xml_names = collect_zip_entry_names(archive, |name| {
        name == "word/document.xml"
            || (name.starts_with("word/header") && name.ends_with(".xml"))
            || (name.starts_with("word/footer") && name.ends_with(".xml"))
    });
    xml_names.truncate(MAX_SHEETS_OR_SLIDES);

    for name in xml_names {
        if *total_budget == 0 {
            break;
        }
        if let Ok(entry) = archive.by_name(&name) {
            let cap = (*total_budget).min(MAX_SECTION_TEXT_BYTES);
            let text = Zeroizing::new(parse_text_nodes(
                entry.take(MAX_XML_ENTRY_BYTES),
                "t",
                &["p", "tr"],
                &["tc"],
                cap,
            ));
            *total_budget = total_budget.saturating_sub(text.len());
            if !text.trim().is_empty() {
                let label = if name == "word/document.xml" {
                    "Word 본문".to_string()
                } else {
                    format!("Word({})", name.rsplit('/').next().unwrap_or(&name))
                };
                if !on_section(label, text) {
                    break;
                }
            }
        }
    }
}

fn for_each_pptx<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    total_budget: &mut usize,
    on_section: &mut impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let mut slide_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("ppt/slides/slide") && name.ends_with(".xml")
    });
    slide_names.truncate(MAX_SHEETS_OR_SLIDES);

    let mut note_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("ppt/notesSlides/notesSlide") && name.ends_with(".xml")
    });
    note_names.truncate(MAX_SHEETS_OR_SLIDES);

    for (prefix, list) in [("PowerPoint", slide_names), ("PowerPoint노트", note_names)] {
        for name in list {
            if *total_budget == 0 {
                return;
            }
            if let Ok(entry) = archive.by_name(&name) {
                let cap = (*total_budget).min(MAX_SECTION_TEXT_BYTES);
                let text = Zeroizing::new(parse_text_nodes(
                    entry.take(MAX_XML_ENTRY_BYTES),
                    "t",
                    &["p", "tr"],
                    &["tc"],
                    cap,
                ));
                *total_budget = total_budget.saturating_sub(text.len());
                if !text.trim().is_empty() {
                    let short = name
                        .rsplit('/')
                        .next()
                        .unwrap_or(&name)
                        .trim_end_matches(".xml");
                    if !on_section(format!("{prefix}({short})"), text) {
                        return;
                    }
                }
            }
        }
    }
}

fn for_each_hwpx<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    total_budget: &mut usize,
    on_section: &mut impl FnMut(String, Zeroizing<String>) -> bool,
) {
    let mut sec_names = collect_zip_entry_names(archive, |name| {
        name.starts_with("Contents/section") && name.ends_with(".xml")
    });
    sec_names.truncate(MAX_SHEETS_OR_SLIDES);

    for name in sec_names {
        if *total_budget == 0 {
            break;
        }
        if let Ok(entry) = archive.by_name(&name) {
            let cap = (*total_budget).min(MAX_SECTION_TEXT_BYTES);
            let text = Zeroizing::new(parse_text_nodes(
                entry.take(MAX_XML_ENTRY_BYTES),
                "t",
                &["p", "tr"],
                &["tc"],
                cap,
            ));
            *total_budget = total_budget.saturating_sub(text.len());
            if !text.trim().is_empty() {
                let short = name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&name)
                    .trim_end_matches(".xml");
                if !on_section(format!("HWPX({short})"), text) {
                    break;
                }
            }
        }
    }
}

fn push_inline_control(local: &str, tc_depth: usize, out: &mut String) {
    if local == "tab" && !out.ends_with('\t') && !out.ends_with('\n') {
        out.push('\t');
    } else if matches!(local, "br" | "lineBreak" | "cr") {
        if tc_depth == 0 {
            if !out.ends_with('\n') {
                out.push('\n');
            }
        } else if !out.is_empty() && !out.ends_with([' ', '\t', '\n']) {
            out.push(' ');
        }
    }
}

fn parse_text_nodes<R: Read>(
    reader: R,
    text_tag: &str,
    newline_tags: &[&str],
    tab_tags: &[&str],
    max_bytes: usize,
) -> String {
    let mut xml = Reader::from_reader(BufReader::new(reader));
    xml.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut out = String::new();
    let mut in_text = false;
    let mut tc_depth: usize = 0;

    loop {
        if out.len() >= max_bytes {
            break;
        }
        match xml.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == text_tag {
                    in_text = true;
                } else if tab_tags.contains(&local) {
                    tc_depth = tc_depth.saturating_add(1);
                } else {
                    push_inline_control(local, tc_depth, &mut out);
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                push_inline_control(local, tc_depth, &mut out);
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                if local == text_tag {
                    in_text = false;
                } else if tab_tags.contains(&local) {
                    tc_depth = tc_depth.saturating_sub(1);
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    if !out.ends_with('\n') {
                        out.push('\t');
                    }
                } else if newline_tags.contains(&local) {
                    if tc_depth > 0 && local != "tr" {
                        if !out.is_empty() && !out.ends_with([' ', '\t', '\n']) {
                            out.push(' ');
                        }
                    } else {
                        while out.ends_with([' ', '\t']) {
                            out.pop();
                        }
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                    }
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
