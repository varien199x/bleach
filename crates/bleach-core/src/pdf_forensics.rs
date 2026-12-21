use crate::{
    BleachError, DecompressBudget, DecodedPayload, FileFormat, FileReport, Finding,
    MAX_DECOMPRESSED_BYTES, ScrubOptions, Severity, finalize_report, hex_excerpt,
    sanitize_display_string,
};
use flate2::read::ZlibDecoder;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
struct PdfObject {
    num: u32,
    gen_num: u16,
    offset: usize,
    body: Vec<u8>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_all_bytes(haystack: &[u8], needle: &[u8], max_hits: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return hits;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            hits.push(i);
            if hits.len() >= max_hits {
                break;
            }
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}

fn is_pdf_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\0' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn skip_ws(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\0') {
        i += 1;
    }
    i
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalize ISO 32000-1 `#XX` hex escapes inside PDF `/Name` tokens ONLY in the dictionary
/// portion (before `stream`), preventing `/#4A#53` or `/#55#52#49` obfuscation bypasses.
fn normalize_pdf_name_escapes(body: &[u8]) -> Vec<u8> {
    let dict_limit = find_bytes(body, b"stream").unwrap_or(body.len());
    let dict = &body[..dict_limit];
    let tail = &body[dict_limit..];

    let mut out = Vec::with_capacity(body.len());
    let mut i = 0usize;
    while i < dict.len() {
        if dict[i] == b'(' {
            // Copy literal string verbatim so `#XX` inside text strings isn't altered
            let start = i;
            let end = skip_pdf_value(dict, i);
            out.extend_from_slice(&dict[start..end]);
            i = end;
            continue;
        }
        if dict[i] == b'/' {
            out.push(b'/');
            i += 1;
            while i < dict.len() && !is_pdf_delim(dict[i]) {
                if dict[i] == b'#' && i + 2 < dict.len()
                    && let (Some(hi), Some(lo)) = (hex_val(dict[i + 1]), hex_val(dict[i + 2])) {
                        let decoded = (hi << 4) | lo;
                        // Only unescape printable non-delimiter ASCII name bytes
                        if (0x21..=0x7E).contains(&decoded) && !is_pdf_delim(decoded) {
                            out.push(decoded);
                            i += 3;
                            continue;
                        }
                    }
                out.push(dict[i]);
                i += 1;
            }
            continue;
        }
        out.push(dict[i]);
        i += 1;
    }

    out.extend_from_slice(tail);
    out
}

/// Decode a PDF literal string `(...)` or hex string `<...>` starting at `pos`.
fn parse_pdf_string_value(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let i = skip_ws(data, pos);
    if i >= data.len() {
        return None;
    }
    if data[i] == b'(' {
        let mut depth = 1usize;
        let mut cur = i + 1;
        let mut raw = Vec::new();
        while cur < data.len() && depth > 0 && raw.len() < 512 {
            let b = data[cur];
            if b == b'\\' && cur + 1 < data.len() {
                cur += 1;
                match data[cur] {
                    b'n' => raw.push(b'\n'),
                    b'r' => raw.push(b'\r'),
                    b't' => raw.push(b'\t'),
                    b'(' | b')' | b'\\' => raw.push(data[cur]),
                    other => raw.push(other),
                }
                cur += 1;
                continue;
            }
            if b == b'(' {
                depth += 1;
                raw.push(b);
            } else if b == b')' {
                depth -= 1;
                if depth > 0 {
                    raw.push(b);
                }
            } else {
                raw.push(b);
            }
            cur += 1;
        }
        let decoded = decode_pdf_text_bytes(&raw);
        return Some((sanitize_display_string(&decoded, 220), cur));
    }
    if data[i] == b'<' && data.get(i + 1) != Some(&b'<') {
        let mut cur = i + 1;
        let mut hex_chars = Vec::new();
        while cur < data.len() && data[cur] != b'>' && hex_chars.len() < 1024 {
            if data[cur].is_ascii_hexdigit() {
                hex_chars.push(data[cur]);
            }
            cur += 1;
        }
        if hex_chars.len() % 2 == 1 {
            hex_chars.push(b'0');
        }
        let mut raw = Vec::with_capacity(hex_chars.len() / 2);
        for pair in hex_chars.as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(pair)
                && let Ok(byte) = u8::from_str_radix(s, 16) {
                    raw.push(byte);
                }
        }
        let decoded = decode_pdf_text_bytes(&raw);
        return Some((sanitize_display_string(&decoded, 220), cur.saturating_add(1)));
    }
    None
}

fn decode_pdf_text_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>().0.iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(raw).to_string()
    }
}

/// Find a `/Key` token in a PDF slice ensuring exact name boundary.
fn find_pdf_key(data: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + key.len() <= data.len() {
        if &data[i..i + key.len()] == key {
            let next_ok = match data.get(i + key.len()) {
                None => true,
                Some(&b) => is_pdf_delim(b),
            };
            if next_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_direct_u64_after(data: &[u8], after_key: usize) -> Option<usize> {
    let mut i = skip_ws(data, after_key);
    let start = i;
    while i < data.len() && data[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    // Ensure this isn't an indirect ref `N G R`
    let after_n = skip_ws(data, i);
    if after_n < data.len() && data[after_n].is_ascii_digit() {
        let mut j = after_n;
        while j < data.len() && data[j].is_ascii_digit() {
            j += 1;
        }
        let k = skip_ws(data, j);
        if data.get(k) == Some(&b'R') {
            return None;
        }
    }
    std::str::from_utf8(&data[start..i]).ok()?.parse::<usize>().ok()
}

/// Parse indirect objects `N G obj ... endobj` in order of appearance, skipping over
/// binary `stream ... endstream` payloads using `/Length` so embedded `endobj` bytes
/// inside streams cannot prematurely split objects.
fn parse_indirect_objects(data: &[u8]) -> Vec<PdfObject> {
    let mut objects = Vec::new();
    let mut pos = 0usize;
    let max_objs = 20_000usize;

    while pos < data.len() && objects.len() < max_objs {
        let Some(rel_obj) = find_bytes(&data[pos..], b" obj") else {
            break;
        };
        let obj_kw = pos + rel_obj;
        let after_kw = obj_kw + 4;
        if after_kw < data.len()
            && !matches!(
                data[after_kw],
                b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'[' | b'/' | b'(' | b'%'
            )
        {
            pos = after_kw;
            continue;
        }

        let line_start = data[..obj_kw]
            .iter()
            .rposition(|&b| b == b'\n' || b == b'\r')
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let header = std::str::from_utf8(&data[line_start..obj_kw]).unwrap_or("").trim();
        let mut parts = header.split_ascii_whitespace();
        let parsed_header = match (parts.next(), parts.next(), parts.next()) {
            (Some(n_str), Some(g_str), None) => {
                match (n_str.parse::<u32>(), g_str.parse::<u16>()) {
                    (Ok(num), Ok(gen_num)) => Some((num, gen_num)),
                    _ => None,
                }
            }
            _ => None,
        };

        if let Some((num, gen_num)) = parsed_header {
            let body_start = skip_ws(data, after_kw);
            let mut search_endobj_from = body_start;

            // Check if a stream begins before the next `endobj`
            let next_endobj = find_bytes(&data[body_start..], b"endobj");
            let next_stream = find_bytes(&data[body_start..], b"stream");
            if let Some(s_rel) = next_stream {
                let before_endobj = next_endobj.map(|e| s_rel < e).unwrap_or(true);
                if before_endobj {
                    let dict_slice = &data[body_start..body_start + s_rel];
                    let mut stream_data_start = body_start + s_rel + 6;
                    if data.get(stream_data_start) == Some(&b'\r') {
                        stream_data_start += 1;
                    }
                    if data.get(stream_data_start) == Some(&b'\n') {
                        stream_data_start += 1;
                    }
                    // Use direct /Length if available and in bounds to skip past binary stream bytes
                    let endstream_search_start = find_pdf_key(dict_slice, b"/Length")
                        .and_then(|lpos| parse_direct_u64_after(dict_slice, lpos + 7))
                        .and_then(|len| stream_data_start.checked_add(len))
                        .filter(|&end| end <= data.len())
                        .unwrap_or(stream_data_start);

                    if let Some(es_rel) = find_bytes(&data[endstream_search_start..], b"endstream") {
                        search_endobj_from = endstream_search_start + es_rel + 9;
                    }
                }
            }

            if let Some(rel_end) = find_bytes(&data[search_endobj_from..], b"endobj") {
                let body_end = search_endobj_from + rel_end;
                objects.push(PdfObject {
                    num,
                    gen_num,
                    offset: line_start,
                    body: normalize_pdf_name_escapes(&data[body_start..body_end]),
                });
                pos = body_end + 6;
                continue;
            }
        }
        pos = after_kw;
    }

    objects
}

/// Resolve stream `/Length` either directly or via a one-hop indirect reference (`N G R`)
/// looked up in the pre-parsed top-level object map.
fn resolve_stream_length(
    dict_slice: &[u8],
    obj_map: &BTreeMap<u32, PdfObject>,
) -> Option<usize> {
    let lpos = find_pdf_key(dict_slice, b"/Length")?;
    if let Some(direct) = parse_direct_u64_after(dict_slice, lpos + 7) {
        return Some(direct);
    }
    let ref_num = extract_indirect_ref(dict_slice, lpos + 7)?;
    let len_obj = obj_map.get(&ref_num)?;
    let trimmed = std::str::from_utf8(&len_obj.body).ok()?.trim();
    trimmed.parse::<usize>().ok()
}

/// Structurally locate real top-level `%%EOF` markers by skipping over binary
/// `stream ... endstream` payloads (resolving both direct and one-hop indirect `/Length`)
/// so `%%EOF` bytes inside compressed streams cannot inflate incremental revision counts.
/// Returns `(eof_offsets, malformed_nesting)`.
fn find_structural_eof_markers(
    data: &[u8],
    obj_map: &BTreeMap<u32, PdfObject>,
) -> (Vec<usize>, bool) {
    let mut hits = Vec::new();
    let mut malformed_nesting = false;
    let mut pos = 0usize;
    while pos < data.len() && hits.len() < 128 {
        let prev_pos = pos;
        let next_eof = find_bytes(&data[pos..], b"%%EOF");
        let next_stream = find_bytes(&data[pos..], b"stream");

        match (next_eof, next_stream) {
            (None, _) => break,
            (Some(e_rel), Some(s_rel)) if s_rel < e_rel => {
                let s_abs = pos + s_rel;
                // Require strict preceding delimiter (LF/CR/SP/>) — rejects `endstream` suffix match!
                let prev_ok = s_abs == 0
                    || matches!(data[s_abs - 1], b'\n' | b'\r' | b' ' | b'>');
                let after = s_abs + 6;
                let nl_start = if data.get(after) == Some(&b'\r') && data.get(after + 1) == Some(&b'\n') {
                    Some(after + 2)
                } else if data.get(after) == Some(&b'\n') {
                    Some(after + 1)
                } else {
                    None
                };
                let dict_lookback = s_abs.saturating_sub(512);
                let dict_slice = &data[dict_lookback..s_abs];
                let looks_like_stream_dict = find_pdf_key(dict_slice, b"/Length").is_some()
                    || find_pdf_key(dict_slice, b"/Filter").is_some();

                if prev_ok
                    && looks_like_stream_dict
                    && let Some(stream_start) = nl_start
                {
                    let resolved_end = resolve_stream_length(dict_slice, obj_map)
                        .and_then(|len| stream_start.checked_add(len))
                        .filter(|&end| end <= data.len());
                    let search_from = resolved_end.unwrap_or(stream_start);
                    if let Some(es_rel) = find_bytes(&data[search_from..], b"endstream") {
                        let candidate = search_from + es_rel + 9;
                        if candidate > pos {
                            pos = candidate;
                        } else {
                            malformed_nesting = true;
                            break;
                        }
                    } else {
                        malformed_nesting = true;
                        break;
                    }
                } else {
                    // Non-stream match: advance by at least 1 byte past candidate
                    pos = s_abs + 1;
                }
            }
            (Some(e_rel), _) => {
                let e_abs = pos + e_rel;
                hits.push(e_abs);
                pos = e_abs + 5;
            }
        }
        debug_assert!(
            pos > prev_pos,
            "find_structural_eof_markers must make strict monotonic progress"
        );
        if pos <= prev_pos {
            malformed_nesting = true;
            break;
        }
    }
    (hits, malformed_nesting)
}

fn extract_stream_bytes(body: &[u8], budget: &mut DecompressBudget) -> Option<Vec<u8>> {
    let stream_pos = find_bytes(body, b"stream")?;
    let mut start = stream_pos + 6;
    if body.get(start) == Some(&b'\r') {
        start += 1;
    }
    if body.get(start) == Some(&b'\n') {
        start += 1;
    }
    let dict = &body[..stream_pos];
    let search_from = find_pdf_key(dict, b"/Length")
        .and_then(|lpos| parse_direct_u64_after(dict, lpos + 7))
        .and_then(|len| start.checked_add(len))
        .filter(|&end| end <= body.len())
        .unwrap_or(start);

    let end_rel = find_bytes(&body[search_from..], b"endstream")?;
    let raw_stream = &body[start..search_from + end_rel];
    if find_pdf_key(dict, b"/FlateDecode").is_some() {
        let out = budget.read_bounded(ZlibDecoder::new(raw_stream), MAX_DECOMPRESSED_BYTES);
        if !out.is_empty() {
            return Some(out);
        }
    }
    Some(raw_stream.to_vec())
}

fn unpack_objstm_objects(obj: &PdfObject, budget: &mut DecompressBudget) -> Vec<PdfObject> {
    let dict_limit = find_bytes(&obj.body, b"stream").unwrap_or(obj.body.len());
    let dict = &obj.body[..dict_limit];
    if find_pdf_key(dict, b"/ObjStm").is_none() {
        return Vec::new();
    }
    let Some(n_objs) = find_pdf_key(dict, b"/N").and_then(|p| parse_direct_u64_after(dict, p + 2)) else {
        return Vec::new();
    };
    let Some(first) = find_pdf_key(dict, b"/First").and_then(|p| parse_direct_u64_after(dict, p + 6)) else {
        return Vec::new();
    };
    let Some(stream) = extract_stream_bytes(&obj.body, budget) else {
        return Vec::new();
    };
    if first > stream.len() || n_objs == 0 || n_objs > 2048 {
        return Vec::new();
    }

    let header_str = std::str::from_utf8(&stream[..first]).unwrap_or("");
    let nums: Vec<usize> = header_str
        .split_ascii_whitespace()
        .filter_map(|t| t.parse::<usize>().ok())
        .collect();

    let mut unpacked = Vec::new();
    let pairs = (nums.len() / 2).min(n_objs);
    for idx in 0..pairs {
        let obj_num = nums[idx * 2] as u32;
        let rel_off = nums[idx * 2 + 1];
        let start = first.saturating_add(rel_off);
        let end = if idx + 1 < pairs {
            first.saturating_add(nums[(idx + 1) * 2 + 1]).min(stream.len())
        } else {
            stream.len()
        };
        if start < end && end <= stream.len() {
            unpacked.push(PdfObject {
                num: obj_num,
                gen_num: 0,
                offset: obj.offset,
                body: normalize_pdf_name_escapes(&stream[start..end]),
            });
        }
    }
    unpacked
}

fn extract_indirect_ref(data: &[u8], after_key: usize) -> Option<u32> {
    let mut i = skip_ws(data, after_key);
    let num_start = i;
    while i < data.len() && data[i].is_ascii_digit() {
        i += 1;
    }
    if i == num_start {
        return None;
    }
    let num = std::str::from_utf8(&data[num_start..i]).ok()?.parse::<u32>().ok()?;
    let i = skip_ws(data, i);
    let mut j = i;
    while j < data.len() && data[j].is_ascii_digit() {
        j += 1;
    }
    if j == i {
        return None;
    }
    let k = skip_ws(data, j);
    if data.get(k) == Some(&b'R') {
        Some(num)
    } else {
        None
    }
}

fn has_pdf_encryption(data: &[u8], objects: &[PdfObject]) -> bool {
    if find_pdf_key(data, b"/Encrypt").is_some() {
        return true;
    }
    objects.iter().any(|o| {
        let dict = &o.body[..find_bytes(&o.body, b"stream").unwrap_or(o.body.len())];
        find_pdf_key(dict, b"/Encrypt").is_some()
    })
}

/// Locate the catalog object number: last trailer `/Root N G R` wins (incremental
/// revisions), falling back to any object declaring `/Catalog`.
fn find_root_object_num(data: &[u8], objects: &BTreeMap<u32, PdfObject>) -> Option<u32> {
    let mut root_num = None;
    for pos in find_all_bytes(data, b"/Root", 64) {
        if let Some(num) = extract_indirect_ref(data, pos + 5) {
            root_num = Some(num);
        }
    }
    if root_num.is_none() {
        for (num, obj) in objects {
            if find_pdf_key(&obj.body, b"/Catalog").is_some() {
                root_num = Some(*num);
                break;
            }
        }
    }
    root_num
}

/// Extract indirect references from a `/Kids [...]` array in a dictionary body.
/// Inline page dictionaries (`/Kids [<< /Type /Page ... >>]`) are legal PDF but
/// are not indirect objects the rebuild can reference, so they are reported as
/// an unsupported structure instead of being misread as references (the
/// `/Parent N G R` inside one otherwise looks like a page-tree cycle).
fn extract_kids_refs(body: &[u8]) -> Result<Option<Vec<u32>>, String> {
    let Some(kids_pos) = find_pdf_key(body, b"/Kids") else {
        return Ok(None);
    };
    let Some(open) = find_bytes(&body[kids_pos..], b"[").map(|p| p + kids_pos) else {
        return Ok(None);
    };
    let mut depth = 0usize;
    let mut close = None;
    for (i, &b) in body.iter().enumerate().skip(open) {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            b'<' if depth == 1 && body.get(i + 1) == Some(&b'<') => {
                return Err(
                    "page tree uses inline page dictionaries in /Kids, which are not supported"
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Ok(None);
    };
    let inner = String::from_utf8_lossy(&body[open + 1..close]);
    let tokens: Vec<&str> = inner
        .split(|c: char| c.is_ascii_whitespace() || c == '[' || c == ']')
        .filter(|t| !t.is_empty())
        .collect();
    let mut refs = Vec::new();
    let mut i = 0;
    while i + 2 < tokens.len() {
        if tokens[i + 2] == "R"
            && let Ok(num) = tokens[i].parse::<u32>()
            && tokens[i + 1].parse::<u16>().is_ok()
        {
            refs.push(num);
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(Some(refs))
}

/// Validate that a PDF object set contains a complete page tree reachable from the
/// catalog: catalog -> /Pages -> /Kids (recursing into nested /Pages nodes), every
/// referenced object present, and at least one leaf page. Returns the page count.
/// A truncated PDF whose page objects were cut off fails here instead of being
/// rebuilt into a malformed document that still claims `verified_clean`.
fn validate_pdf_page_tree(
    bodies: &BTreeMap<u32, Vec<u8>>,
    root_num: u32,
) -> Result<usize, String> {
    let root_body = bodies
        .get(&root_num)
        .ok_or_else(|| format!("catalog object {root_num} is missing"))?;
    let pages_pos = find_pdf_key(root_body, b"/Pages")
        .ok_or_else(|| "catalog has no /Pages entry".to_string())?;
    // /Pages is normally an indirect reference. An inline dictionary is also
    // legal PDF, but the structural rebuild emits indirect objects only and
    // produced a malformed catalog for such input, so refuse it loudly
    // instead of exporting a broken document that claims verified_clean.
    let mut stack: Vec<(u32, Vec<u8>)> = Vec::new();
    if let Some(pages_num) = extract_indirect_ref(root_body, pages_pos + 6) {
        let pages_body = bodies
            .get(&pages_num)
            .ok_or_else(|| format!("page tree references missing object {pages_num}"))?;
        stack.push((pages_num, pages_body.clone()));
    } else {
        return Err(
            "catalog uses an inline /Pages dictionary, which is not supported".to_string(),
        );
    }

    let mut page_count = 0usize;
    let mut visited_pages_nodes: BTreeSet<u32> = BTreeSet::new();
    while let Some((node_num, node_body)) = stack.pop() {
        if !visited_pages_nodes.insert(node_num) {
            return Err("page tree contains a cycle".to_string());
        }
        let kids = extract_kids_refs(&node_body)?
            .ok_or_else(|| "page tree node has no /Kids array".to_string())?;
        for kid_num in kids {
            let kid_body = bodies
                .get(&kid_num)
                .ok_or_else(|| format!("page tree references missing object {kid_num}"))?;
            if find_pdf_key(kid_body, b"/Kids").is_some() {
                stack.push((kid_num, kid_body.clone()));
            } else {
                page_count += 1;
            }
        }
        if visited_pages_nodes.len() > bodies.len() + 1 {
            return Err("page tree contains a cycle".to_string());
        }
    }
    if page_count == 0 {
        return Err("page tree contains no pages".to_string());
    }
    Ok(page_count)
}

pub fn inspect_pdf(data: &[u8]) -> Result<FileReport, BleachError> {
    let mut findings = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut summary_tags = Vec::new();
    let mut seq = 0usize;

    let pdf_start = find_bytes(&data[..data.len().min(1024)], b"%PDF-")
        .ok_or_else(|| BleachError::MalformedContainer("missing %PDF- header".to_string()))?;

    if pdf_start > 0 {
        seq += 1;
        findings.push(Finding {
            id: format!("pdf-{seq:04}"),
            category: "POLYGLOT".to_string(),
            title: "Leading Preamble Bytes Before %PDF- Header".to_string(),
            detail: format!("{pdf_start} bytes prepended before PDF header (possible polyglot wrapper)"),
            severity: Severity::Warning,
            offset: 0,
            length: pdf_start,
            hex_excerpt: hex_excerpt(data, 0, pdf_start.min(24)),
            removable: true,
        });
    }

    // Pre-parse top-level indirect objects once so structural %%EOF scanning can resolve
    // one-hop indirect /Length N G R references without re-scanning the PDF.
    let top_objects = parse_indirect_objects(data);
    let mut top_obj_map: BTreeMap<u32, PdfObject> = BTreeMap::new();
    for obj in &top_objects {
        top_obj_map.insert(obj.num, obj.clone());
    }

    // 1. Structural Incremental Revision Detection (lexer-aware %%EOF skipping stream payloads)
    let (eof_offsets, malformed_nesting) = find_structural_eof_markers(data, &top_obj_map);
    let mut budget = DecompressBudget::default();
    if malformed_nesting {
        seq += 1;
        findings.push(Finding {
            id: format!("pdf-{seq:04}"),
            category: "CONTAINER".to_string(),
            title: "Malformed Stream Nesting Detected".to_string(),
            detail: "malformed stream nesting; revision count may be approximate".to_string(),
            severity: Severity::Info,
            offset: 0,
            length: data.len().min(64),
            hex_excerpt: hex_excerpt(data, 0, 24),
            removable: true,
        });
    }
    if eof_offsets.len() > 1 {
        seq += 1;
        summary_tags.push(format!("{} REVISIONS", eof_offsets.len()));
        findings.push(Finding {
            id: format!("pdf-{seq:04}"),
            category: "INCREMENTAL HISTORY".to_string(),
            title: format!("Incremental Revision History ({} %%EOF Markers)", eof_offsets.len()),
            detail: format!(
                "PDF contains {} stacked revisions at offsets {:?}. Prior deleted edits or unredacted text may still exist in earlier revisions.",
                eof_offsets.len(),
                eof_offsets
            ),
            severity: Severity::Critical,
            offset: eof_offsets[0],
            length: eof_offsets.last().copied().unwrap_or(0).saturating_sub(eof_offsets[0]) + 5,
            hex_excerpt: hex_excerpt(data, eof_offsets[0], 24),
            removable: true,
        });
    }

    // 2. Trailing bytes after final %%EOF
    if let Some(&last_eof) = eof_offsets.last() {
        let mut end = last_eof + 5;
        while end < data.len() && matches!(data[end], b'\r' | b'\n' | b' ' | b'\t') {
            end += 1;
        }
        if end < data.len() {
            let trail = &data[end..];
            seq += 1;
            summary_tags.push("TRAILING PAYLOAD".to_string());
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "STEGANOGRAPHY".to_string(),
                title: "Trailing Data Appended After Final %%EOF".to_string(),
                detail: format!("{} unexpected bytes after final %%EOF marker", trail.len()),
                severity: Severity::Critical,
                offset: end,
                length: trail.len(),
                hex_excerpt: hex_excerpt(data, end, 32),
                removable: true,
            });
            if let Ok(txt) = std::str::from_utf8(&trail[..trail.len().min(512)]) {
                let clean = sanitize_display_string(txt, 220);
                if clean.len() >= 4 {
                    decoded_payloads.push(DecodedPayload {
                        scheme: "PDF Post-%%EOF Appended Payload".to_string(),
                        decoded_text: clean,
                        hex_bytes: hex::encode(&trail[..trail.len().min(64)]),
                        byte_len: trail.len(),
                        offset: end,
                        confidence: "EXACT".to_string(),
                    });
                }
            }
        }
    }

    // 3. Trailer /ID fingerprint
    if let Some(id_pos) = find_pdf_key(data, b"/ID") {
        seq += 1;
        findings.push(Finding {
            id: format!("pdf-{seq:04}"),
            category: "FINGERPRINT".to_string(),
            title: "PDF Trailer /ID Document Fingerprint".to_string(),
            detail: "Persistent file creation & modification identifier pair in trailer".to_string(),
            severity: Severity::Warning,
            offset: id_pos,
            length: 40.min(data.len().saturating_sub(id_pos)),
            hex_excerpt: hex_excerpt(data, id_pos, 28),
            removable: true,
        });
    }

    // 4. Unpack PDF 1.5+ /ObjStm streams from pre-parsed top-level objects
    let mut objects = Vec::with_capacity(top_objects.len());
    for obj in top_objects {
        let unpacked = unpack_objstm_objects(&obj, &mut budget);
        if !unpacked.is_empty() {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "OBJSTM") {
                summary_tags.push("OBJSTM".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "CONTAINER".to_string(),
                title: format!("PDF Compressed Object Stream (/ObjStm Obj {}, {} objects)", obj.num, unpacked.len()),
                detail: "Unpacked compressed object stream for deep forensic inspection".to_string(),
                severity: Severity::Info,
                offset: obj.offset,
                length: obj.body.len(),
                hex_excerpt: hex_excerpt(&obj.body, 0, 24),
                removable: true,
            });
            objects.extend(unpacked);
        }
        objects.push(obj);
    }

    // Detect encrypted PDFs clearly
    if has_pdf_encryption(data, &objects) {
        seq += 1;
        summary_tags.push("ENCRYPTED".to_string());
        findings.push(Finding {
            id: format!("pdf-{seq:04}"),
            category: "ENCRYPTION".to_string(),
            title: "Encrypted PDF (/Encrypt Dictionary)".to_string(),
            detail: "Document is encrypted; decrypt with owner/user password before structural sanitization (BLEACH fails closed on encrypted PDFs).".to_string(),
            severity: Severity::Critical,
            offset: find_pdf_key(data, b"/Encrypt").unwrap_or(0),
            length: 16,
            hex_excerpt: hex_excerpt(data, find_pdf_key(data, b"/Encrypt").unwrap_or(0), 24),
            removable: false,
        });
    }

    // Incomplete page tree (truncated/malformed input): report it plainly instead of
    // letting inspect look like a normal document. Non-removable: scrub refuses these
    // inputs outright rather than exporting a malformed "sterile" rebuild.
    {
        let mut bodies: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut by_num: BTreeMap<u32, PdfObject> = BTreeMap::new();
        for obj in &objects {
            bodies.insert(obj.num, obj.body.clone());
            by_num.insert(obj.num, obj.clone());
        }
        let tree_check = match find_root_object_num(data, &by_num) {
            Some(root_num) => validate_pdf_page_tree(&bodies, root_num).map(|_| ()),
            None => Err("no /Catalog object found".to_string()),
        };
        if let Err(reason) = tree_check {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "TRUNCATED") {
                summary_tags.push("TRUNCATED".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "CONTAINER".to_string(),
                title: "Incomplete or Unsupported Page Tree".to_string(),
                detail: format!(
                    "{reason}; the document structure is incomplete or unsupported, so scrub refuses it instead of exporting a malformed rebuild"
                ),
                severity: Severity::Critical,
                offset: 0,
                length: data.len().min(64),
                hex_excerpt: hex_excerpt(data, 0, 24),
                removable: false,
            });
        }
    }

    let info_keys: &[(&[u8], &str, Severity)] = &[
        (b"/Author", "PDF /Info Author", Severity::Critical),
        (b"/Creator", "PDF /Info Creator Application", Severity::Warning),
        (b"/Producer", "PDF /Info Producer Toolchain", Severity::Warning),
        (b"/Title", "PDF /Info Title", Severity::Info),
        (b"/Subject", "PDF /Info Subject", Severity::Info),
        (b"/Keywords", "PDF /Info Keywords", Severity::Info),
        (b"/CreationDate", "PDF /Info Creation Timestamp", Severity::Warning),
        (b"/ModDate", "PDF /Info Modification Timestamp", Severity::Warning),
    ];

    let mut seen_fonts: BTreeSet<String> = BTreeSet::new();

    for obj in &objects {
        // /Info fields
        for &(key, title, sev) in info_keys {
            if let Some(rel) = find_pdf_key(&obj.body, key)
                && let Some((val, _)) = parse_pdf_string_value(&obj.body, rel + key.len())
                    && !val.is_empty() {
                        seq += 1;
                        if !summary_tags.iter().any(|t| t == "PDF /INFO") {
                            summary_tags.push("PDF /INFO".to_string());
                        }
                        findings.push(Finding {
                            id: format!("pdf-{seq:04}"),
                            category: "PDF /INFO".to_string(),
                            title: title.to_string(),
                            detail: val,
                            severity: sev,
                            offset: obj.offset + rel,
                            length: key.len() + 16,
                            hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                            removable: true,
                        });
                    }
        }

        // XMP Metadata streams
        if find_pdf_key(&obj.body, b"/XML").is_some()
            || find_bytes(&obj.body, b"x:xmpmeta").is_some()
            || find_bytes(&obj.body, b"rdf:RDF").is_some()
            || (find_pdf_key(&obj.body, b"/Type").is_some()
                && find_pdf_key(&obj.body, b"/Metadata").is_some()
                && find_bytes(&obj.body, b"stream").is_some())
        {
            let content = extract_stream_bytes(&obj.body, &mut budget).unwrap_or_else(|| obj.body.clone());
            let xml = String::from_utf8_lossy(&content);
            if xml.contains("xmp") || xml.contains("rdf:RDF") || xml.contains("adobe.com") {
                seq += 1;
                if !summary_tags.iter().any(|t| t == "XMP METADATA") {
                    summary_tags.push("XMP METADATA".to_string());
                }
                findings.push(Finding {
                    id: format!("pdf-{seq:04}"),
                    category: "XMP".to_string(),
                    title: format!("PDF Embedded XMP Metadata Stream (Object {} {})", obj.num, obj.gen_num),
                    detail: sanitize_display_string(&xml, 200),
                    severity: Severity::Critical,
                    offset: obj.offset,
                    length: obj.body.len(),
                    hex_excerpt: hex_excerpt(&content, 0, 28),
                    removable: true,
                });
            }
        }

        // Active / Tracking Actions (normalized #XX escapes already resolved!)
        if let Some(rel) = find_pdf_key(&obj.body, b"/JS").or_else(|| find_pdf_key(&obj.body, b"/JavaScript")) {
            let js_snippet = find_pdf_key(&obj.body, b"/JS")
                .and_then(|js_pos| parse_pdf_string_value(&obj.body, js_pos + 3))
                .map(|(s, _)| s)
                .unwrap_or_else(|| "Embedded JavaScript action dictionary".to_string());
            seq += 1;
            if !summary_tags.iter().any(|t| t == "JAVASCRIPT") {
                summary_tags.push("JAVASCRIPT".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "ACTIVE SCRIPT".to_string(),
                title: format!("Embedded PDF JavaScript (Object {} {})", obj.num, obj.gen_num),
                detail: js_snippet,
                severity: Severity::Critical,
                offset: obj.offset + rel,
                length: 32.min(obj.body.len().saturating_sub(rel)),
                hex_excerpt: hex_excerpt(&obj.body, rel, 28),
                removable: true,
            });
        }

        if let Some(rel) = find_pdf_key(&obj.body, b"/OpenAction").or_else(|| find_pdf_key(&obj.body, b"/AA")) {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "AUTO ACTION") {
                summary_tags.push("AUTO ACTION".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "ACTIVE ACTION".to_string(),
                title: format!("Automatic Execution Trigger (/OpenAction or /AA in Obj {})", obj.num),
                detail: "Executes action automatically when PDF is opened or page is viewed".to_string(),
                severity: Severity::Critical,
                offset: obj.offset + rel,
                length: 24,
                hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                removable: true,
            });
        }

        if let Some(rel) = find_pdf_key(&obj.body, b"/Launch") {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "LAUNCH ACTION") {
                summary_tags.push("LAUNCH ACTION".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "ACTIVE ACTION".to_string(),
                title: format!("PDF /Launch External Execution Action (Obj {})", obj.num),
                detail: "Attempts to launch external application or file on host".to_string(),
                severity: Severity::Critical,
                offset: obj.offset + rel,
                length: 24,
                hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                removable: true,
            });
        }

        let mut uri_search = 0usize;
        while uri_search < obj.body.len() {
            let Some(rel_off) = find_pdf_key(&obj.body[uri_search..], b"/URI") else {
                break;
            };
            let rel = uri_search + rel_off;
            if let Some((uri, next_pos)) = parse_pdf_string_value(&obj.body, rel + 4) {
                seq += 1;
                if !summary_tags.iter().any(|t| t == "TRACKING URI") {
                    summary_tags.push("TRACKING URI".to_string());
                }
                findings.push(Finding {
                    id: format!("pdf-{seq:04}"),
                    category: "TRACKING BEACON".to_string(),
                    title: format!("External /URI Action / Potential Beacon (Obj {})", obj.num),
                    detail: uri,
                    severity: Severity::Critical,
                    offset: obj.offset + rel,
                    length: 32,
                    hex_excerpt: hex_excerpt(&obj.body, rel, 28),
                    removable: true,
                });
                uri_search = next_pos;
            } else {
                uri_search = rel + 4;
            }
        }

        if let Some(rel) = find_pdf_key(&obj.body, b"/SubmitForm")
            .or_else(|| find_pdf_key(&obj.body, b"/GoToR"))
            .or_else(|| find_pdf_key(&obj.body, b"/GoToE"))
            .or_else(|| find_pdf_key(&obj.body, b"/XFA"))
        {
            seq += 1;
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "TRACKING BEACON".to_string(),
                title: format!("Remote Form / XFA / External Action (Obj {})", obj.num),
                detail: "Can transmit data, execute XFA scripts, or open remote resources over the network".to_string(),
                severity: Severity::Critical,
                offset: obj.offset + rel,
                length: 24,
                hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                removable: true,
            });
        }

        if let Some(rel) = find_pdf_key(&obj.body, b"/Annots") {
            seq += 1;
            if !summary_tags.iter().any(|t| t == "ANNOTATIONS") {
                summary_tags.push("ANNOTATIONS".to_string());
            }
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "ANNOTATIONS".to_string(),
                title: format!("PDF Annotations / Comments Array (Obj {})", obj.num),
                detail: "Annotations can leak reviewer identities, timestamps, and external link targets".to_string(),
                severity: Severity::Warning,
                offset: obj.offset + rel,
                length: 24,
                hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                removable: true,
            });
        }

        if let Some(rel) = find_pdf_key(&obj.body, b"/EmbeddedFile") {
            seq += 1;
            findings.push(Finding {
                id: format!("pdf-{seq:04}"),
                category: "ATTACHMENT".to_string(),
                title: format!("Embedded File Stream (Obj {})", obj.num),
                detail: "Hidden embedded file attachment inside PDF container".to_string(),
                severity: Severity::Warning,
                offset: obj.offset + rel,
                length: 24,
                hex_excerpt: hex_excerpt(&obj.body, rel, 24),
                removable: true,
            });
        }

        // Font subset prefix fingerprint: /BaseFont /ABCDEF+FontName
        if let Some(rel) = find_pdf_key(&obj.body, b"/BaseFont") {
            let mut cur = skip_ws(&obj.body, rel + 9);
            if obj.body.get(cur) == Some(&b'/') {
                cur += 1;
                let start = cur;
                while cur < obj.body.len() && !is_pdf_delim(obj.body[cur]) {
                    cur += 1;
                }
                let font_name = String::from_utf8_lossy(&obj.body[start..cur]).to_string();
                let bytes = font_name.as_bytes();
                if bytes.len() > 7
                    && bytes[6] == b'+'
                    && bytes[0..6].iter().all(|b| b.is_ascii_uppercase())
                    && seen_fonts.insert(font_name.clone())
                {
                    seq += 1;
                    if !summary_tags.iter().any(|t| t == "FONT SUBSET") {
                        summary_tags.push("FONT SUBSET".to_string());
                    }
                    findings.push(Finding {
                        id: format!("pdf-{seq:04}"),
                        category: "FINGERPRINT".to_string(),
                        title: "Font Subset Tag Fingerprint".to_string(),
                        detail: format!(
                            "Subset prefix '{}' identifies unique PDF export session & authoring toolchain",
                            sanitize_display_string(&font_name, 80)
                        ),
                        severity: Severity::Info,
                        offset: obj.offset + rel,
                        length: font_name.len() + 10,
                        hex_excerpt: hex_excerpt(&obj.body, rel, 28),
                        removable: true,
                    });
                }
            }
        }
    }

    Ok(finalize_report(
        FileFormat::Pdf,
        data,
        findings,
        decoded_payloads,
        None,
        summary_tags,
    ))
}

fn strip_pdf_dict_key(body: &[u8], key: &[u8]) -> Vec<u8> {
    let dict_limit = find_bytes(body, b"stream").unwrap_or(body.len());
    let mut dict = body[..dict_limit].to_vec();
    let tail = &body[dict_limit..];

    while let Some(pos) = find_pdf_key(&dict, key) {
        let mut cur = skip_ws(&dict, pos + key.len());
        if cur >= dict.len() {
            dict.drain(pos..);
            break;
        }
        cur = skip_pdf_value(&dict, cur);
        dict.drain(pos..cur);
    }

    let mut out = dict;
    out.extend_from_slice(tail);
    out
}

fn skip_pdf_value(data: &[u8], start: usize) -> usize {
    let mut i = skip_ws(data, start);
    if i >= data.len() {
        return i;
    }
    match data[i] {
        b'(' => {
            let mut depth = 1usize;
            i += 1;
            while i < data.len() && depth > 0 {
                if data[i] == b'\\' {
                    i = (i + 2).min(data.len());
                    continue;
                }
                if data[i] == b'(' {
                    depth += 1;
                } else if data[i] == b')' {
                    depth -= 1;
                }
                i += 1;
            }
            i
        }
        b'<' if data.get(i + 1) == Some(&b'<') => {
            let mut depth = 1usize;
            i += 2;
            while i + 1 < data.len() && depth > 0 {
                if data[i] == b'<' && data[i + 1] == b'<' {
                    depth += 1;
                    i += 2;
                } else if data[i] == b'>' && data[i + 1] == b'>' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            i.min(data.len())
        }
        b'<' => {
            while i < data.len() && data[i] != b'>' {
                i += 1;
            }
            (i + 1).min(data.len())
        }
        b'[' => {
            let mut depth = 1usize;
            i += 1;
            while i < data.len() && depth > 0 {
                if data[i] == b'(' {
                    i = skip_pdf_value(data, i);
                    continue;
                }
                if data[i] == b'[' {
                    depth += 1;
                } else if data[i] == b']' {
                    depth -= 1;
                }
                i += 1;
            }
            i
        }
        b'/' => {
            i += 1;
            while i < data.len() && !is_pdf_delim(data[i]) {
                i += 1;
            }
            i
        }
        _ => {
            let tok1_start = i;
            while i < data.len() && !is_pdf_delim(data[i]) {
                i += 1;
            }
            let tok1_digits = i > tok1_start && data[tok1_start..i].iter().all(|b| b.is_ascii_digit());
            if tok1_digits {
                let s2 = skip_ws(data, i);
                let mut e2 = s2;
                while e2 < data.len() && data[e2].is_ascii_digit() {
                    e2 += 1;
                }
                if e2 > s2 {
                    let s3 = skip_ws(data, e2);
                    if data.get(s3) == Some(&b'R')
                        && data.get(s3 + 1).map(|&b| is_pdf_delim(b)).unwrap_or(true)
                    {
                        return s3 + 1;
                    }
                }
            }
            i
        }
    }
}

fn strip_font_subset_prefix(body: &[u8]) -> Vec<u8> {
    let dict_limit = find_bytes(body, b"stream").unwrap_or(body.len());
    let mut dict = body[..dict_limit].to_vec();
    let tail = &body[dict_limit..];

    for key in [b"/BaseFont".as_slice(), b"/FontName".as_slice()] {
        if let Some(rel) = find_pdf_key(&dict, key) {
            let cur = skip_ws(&dict, rel + key.len());
            if dict.get(cur) == Some(&b'/') && cur + 8 < dict.len() {
                let candidate = &dict[cur + 1..cur + 8];
                if candidate[6] == b'+' && candidate[0..6].iter().all(|b| b.is_ascii_uppercase()) {
                    dict.drain(cur + 1..cur + 8);
                }
            }
        }
    }

    let mut out = dict;
    out.extend_from_slice(tail);
    out
}

fn is_dangerous_object(body: &[u8]) -> bool {
    let dict = &body[..find_bytes(body, b"stream").unwrap_or(body.len())];
    let is_objstm = find_pdf_key(dict, b"/ObjStm").is_some() || find_pdf_key(dict, b"/XRef").is_some();
    let has_xmp = (find_pdf_key(dict, b"/Metadata").is_some() && find_pdf_key(dict, b"/XML").is_some())
        || find_bytes(body, b"x:xmpmeta").is_some()
        || find_bytes(body, b"rdf:RDF").is_some();
    let has_embedded_eof = find_bytes(body, b"%%EOF").is_some();
    let is_annot = find_pdf_key(dict, b"/Annot").is_some();
    let is_action = find_pdf_key(dict, b"/JavaScript").is_some()
        || find_pdf_key(dict, b"/JS").is_some()
        || find_pdf_key(dict, b"/Launch").is_some()
        || find_pdf_key(dict, b"/SubmitForm").is_some()
        || find_pdf_key(dict, b"/GoToR").is_some()
        || find_pdf_key(dict, b"/GoToE").is_some()
        || find_pdf_key(dict, b"/XFA").is_some()
        || find_pdf_key(dict, b"/URI").is_some()
        || find_pdf_key(dict, b"/EmbeddedFile").is_some();
    let is_pure_info = find_pdf_key(dict, b"/Type").is_none()
        && (find_pdf_key(dict, b"/Author").is_some()
            || find_pdf_key(dict, b"/Producer").is_some()
            || find_pdf_key(dict, b"/Creator").is_some());
    is_objstm || has_xmp || has_embedded_eof || is_annot || is_action || is_pure_info
}

fn extract_visible_text_lines_raw(objects: &[PdfObject], budget: &mut DecompressBudget) -> Vec<String> {
    let mut lines = Vec::new();
    for obj in objects {
        if is_dangerous_object(&obj.body) {
            continue;
        }
        let Some(stream) = extract_stream_bytes(&obj.body, budget) else {
            continue;
        };
        if find_bytes(&stream, b"BT").is_none()
            && find_bytes(&stream, b"Tj").is_none()
            && find_bytes(&stream, b"TJ").is_none()
        {
            continue;
        }
        let mut i = 0usize;
        let mut cur_line = String::new();
        while i < stream.len() {
            if stream[i] == b'('
                && let Some((txt, next)) = parse_pdf_string_value(&stream, i) {
                    if !txt.is_empty() {
                        if !cur_line.is_empty() {
                            cur_line.push(' ');
                        }
                        cur_line.push_str(&txt);
                    }
                    i = next;
                    continue;
                }
            if stream[i..].starts_with(b"ET") && !cur_line.is_empty() {
                lines.push(std::mem::take(&mut cur_line));
            }
            i += 1;
        }
        if !cur_line.is_empty() {
            lines.push(cur_line);
        }
    }
    lines
}

fn extract_visible_text_lines(objects: &[PdfObject], budget: &mut DecompressBudget) -> Vec<String> {
    let mut lines = extract_visible_text_lines_raw(objects, budget);
    if lines.is_empty() {
        lines.push("Flattened sterile document (all metadata, scripts, fonts, and incremental revisions purged).".to_string());
    }
    lines
}

fn encode_pdf_hex_string(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() && (' '..='~').contains(&ch) {
            bytes.push(ch as u8);
        }
    }
    hex::encode_upper(&bytes)
}

fn build_nuclear_flattened_pdf(lines: &[String]) -> Vec<u8> {
    // Emit PDF hex strings (`<HEX> Tj`) so extracted source text can never smuggle raw PDF
    // syntax tokens (`/Annots`, `/JS`, `/URI`, `%%EOF`, `stream`, `endstream`, `endobj`)
    // into the synthesized page content stream.
    let mut content = String::from("BT\n/F1 11 Tf\n54 740 Td\n15 TL\n");
    for (idx, line) in lines.iter().take(44).enumerate() {
        let hex_line = encode_pdf_hex_string(&sanitize_display_string(line, 92));
        if idx == 0 {
            content.push_str(&format!("<{hex_line}> Tj\n"));
        } else {
            content.push_str(&format!("T* <{hex_line}> Tj\n"));
        }
    }
    content.push_str("ET\n");
    let content_bytes = content.as_bytes();

    let objs: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
        ),
        (
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ),
        (
            5,
            format!(
                "<< /Length {} >>\nstream\n{}\nendstream",
                content_bytes.len(),
                content
            )
            .into_bytes(),
        ),
    ];

    emit_clean_pdf(&objs, 1)
}

fn emit_clean_pdf(objects: &[(u32, Vec<u8>)], root_obj: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let max_num = objects.iter().map(|(n, _)| *n).max().unwrap_or(0);
    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();

    for (num, body) in objects {
        offsets.insert(*num, out.len());
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(b"endobj\n");
    }

    let xref_offset = out.len();
    let size = max_num + 1;
    out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for num in 1..size {
        if let Some(&off) = offsets.get(&num) {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        } else {
            out.extend_from_slice(b"0000000000 65535 f \n");
        }
    }

    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {root_obj} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

pub fn scrub_pdf(data: &[u8], options: ScrubOptions) -> Result<(Vec<u8>, FileFormat, Vec<String>), BleachError> {
    if find_bytes(&data[..data.len().min(1024)], b"%PDF-").is_none() {
        return Err(BleachError::MalformedContainer("missing %PDF- header".to_string()));
    }

    let top_objects = parse_indirect_objects(data);
    let mut budget = DecompressBudget::default();
    let mut latest: BTreeMap<u32, PdfObject> = BTreeMap::new();
    for obj in top_objects {
        let unpacked = unpack_objstm_objects(&obj, &mut budget);
        if !unpacked.is_empty() {
            for inner in unpacked {
                latest.insert(inner.num, inner);
            }
        } else {
            latest.insert(obj.num, obj);
        }
    }

    let all_latest: Vec<PdfObject> = latest.values().cloned().collect();
    if has_pdf_encryption(data, &all_latest) {
        return Err(BleachError::MalformedContainer(
            "encrypted PDF (/Encrypt) cannot be safely sanitized without decrypting first".to_string(),
        ));
    }

    if options.pdf_nuclear_flatten {
        let lines = extract_visible_text_lines(&all_latest, &mut budget);
        let flat = build_nuclear_flattened_pdf(&lines);
        return Ok((
            flat,
            FileFormat::Pdf,
            vec![
                "Nuclear flatten synthesized a brand-new single-revision PDF 1.4 with standard built-in Helvetica.".to_string(),
                "Zero incremental revisions, zero /ObjStm, zero /Info, zero XMP, zero scripts/URIs, zero font-subset fingerprints.".to_string(),
            ],
        ));
    }

    let root_num = find_root_object_num(data, &latest);

    let mut info_nums: BTreeSet<u32> = BTreeSet::new();
    for pos in find_all_bytes(data, b"/Info", 64) {
        if let Some(num) = extract_indirect_ref(data, pos + 5) {
            info_nums.insert(num);
        }
    }

    let Some(root_obj_num) = root_num else {
        // No catalog/page tree could be located. Salvage via flatten only when real
        // visible text can be extracted; otherwise this is truncated or malformed
        // input and fabricating a placeholder "sterile" document would be a false
        // success claim, so fail closed like the other format scrubbers.
        let lines = extract_visible_text_lines_raw(&all_latest, &mut budget);
        if lines.is_empty() {
            return Err(BleachError::MalformedContainer(
                "truncated or malformed PDF: no /Catalog page tree and no extractable text; refusing to export a fabricated document".to_string(),
            ));
        }
        let flat = build_nuclear_flattened_pdf(&lines);
        return Ok((
            flat,
            FileFormat::Pdf,
            vec!["Source PDF lacked classic /Catalog; rebuilt via clean single-revision flatten.".to_string()],
        ));
    };

    let keys_to_strip: &[&[u8]] = &[
        b"/Metadata",
        b"/OpenAction",
        b"/AA",
        b"/JavaScript",
        b"/JS",
        b"/Launch",
        b"/URI",
        b"/SubmitForm",
        b"/GoToR",
        b"/GoToE",
        b"/XFA",
        b"/RichMedia",
        b"/Annots",
        b"/Names",
        b"/PieceInfo",
        b"/EmbeddedFile",
        b"/Author",
        b"/Creator",
        b"/Producer",
        b"/CreationDate",
        b"/ModDate",
        b"/Title",
        b"/Subject",
        b"/Keywords",
    ];

    let mut clean_objects: Vec<(u32, Vec<u8>)> = Vec::new();
    for (num, obj) in &latest {
        if info_nums.contains(num) {
            continue;
        }
        if *num != root_obj_num && is_dangerous_object(&obj.body) {
            continue;
        }
        let mut sanitized = obj.body.clone();
        for key in keys_to_strip {
            sanitized = strip_pdf_dict_key(&sanitized, key);
        }
        sanitized = strip_font_subset_prefix(&sanitized);
        clean_objects.push((*num, sanitized));
    }

    // Fail closed on truncated/malformed input: if the rebuilt object set does not
    // contain a complete page tree (catalog -> /Pages -> existing page objects),
    // the export would be a malformed document still claiming verified_clean.
    // Refuse loudly and export nothing, matching truncated-JPEG/OOXML behaviour.
    let clean_bodies: BTreeMap<u32, Vec<u8>> = clean_objects.iter().cloned().collect();
    if let Err(reason) = validate_pdf_page_tree(&clean_bodies, root_obj_num) {
        return Err(BleachError::MalformedContainer(format!(
            "{reason}; refusing to export a document with an incomplete or unsupported page tree"
        )));
    }

    let rebuilt = emit_clean_pdf(&clean_objects, root_obj_num);
    // Fail-safe verification: if a malformed/mutated PDF still retains any removable finding
    // after structural rewrite, automatically escalate to clean Nuclear Flatten so 0 findings survive.
    if let Ok(check) = inspect_pdf(&rebuilt)
        && check.findings.iter().any(|f| f.removable) {
            let lines = extract_visible_text_lines(&all_latest, &mut budget);
            let flat = build_nuclear_flattened_pdf(&lines);
            return Ok((
                flat,
                FileFormat::Pdf,
                vec![
                    "Structural rewrite detected residual malformed metadata; escalated to clean single-revision Nuclear Flatten (0 surviving findings).".to_string(),
                ],
            ));
        }
    Ok((
        rebuilt,
        FileFormat::Pdf,
        vec![
            "Rebuilt single-revision PDF (%%EOF count = 1) with normalized /Name escapes, unpacked /ObjStm, and freshly calculated xref table.".to_string(),
            "Purged /Info, XMP /Metadata, /ID trailer fingerprint, scripts, URIs, annotations, font-subset prefixes, and trailing bytes.".to_string(),
        ],
    ))
}
