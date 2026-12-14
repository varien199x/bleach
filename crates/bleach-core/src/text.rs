use crate::{
    BleachError, DecodedPayload, EntropyProfile, MAX_FINDINGS, MAX_TEXT_BYTES, Severity,
    compute_entropy_profile, sha256_hex,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextTrapKind {
    ZeroWidth,
    VariationSelector,
    UnicodeTag,
    BidiOverride,
    ExoticWhitespace,
    Homoglyph,
    ControlChar,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextFinding {
    pub id: String,
    pub kind: TextTrapKind,
    pub severity: Severity,
    pub codepoint: String,
    pub name: String,
    pub byte_offset: usize,
    pub char_index: usize,
    pub utf8_hex: String,
    pub replacement: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextToken {
    pub text: String,
    pub kind: Option<TextTrapKind>,
    pub severity: Option<Severity>,
    pub label: Option<String>,
    pub codepoint: Option<String>,
    pub replacement: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextScrubStats {
    pub original_chars: usize,
    pub sterile_chars: usize,
    pub original_bytes: usize,
    pub sterile_bytes: usize,
    pub invisible_removed: usize,
    pub variation_selectors_removed: usize,
    pub unicode_tags_removed: usize,
    pub bidi_removed: usize,
    pub exotic_whitespace_normalized: usize,
    pub homoglyphs_normalized: usize,
    pub control_removed: usize,
    pub total_artifacts: usize,
    pub original_sha256: String,
    pub sterile_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextReport {
    pub findings: Vec<TextFinding>,
    pub decoded_payloads: Vec<DecodedPayload>,
    pub tokens: Vec<TextToken>,
    pub sterile_text: String,
    pub stats: TextScrubStats,
    pub entropy: EntropyProfile,
    pub critical_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
}

struct ClassifiedChar {
    kind: TextTrapKind,
    severity: Severity,
    name: &'static str,
    replacement: Option<char>,
    detail: String,
}

/// Map Fullwidth ASCII (U+FF01..=U+FF5E) and Mathematical Alphanumeric Symbols (U+1D400..=U+1D7FF)
/// lookalikes back to canonical ASCII Latin/digits.
fn stylized_latin_to_ascii(ch: char) -> Option<(char, &'static str)> {
    let cp = ch as u32;
    if (0xFF01..=0xFF5E).contains(&cp) {
        let ascii = (cp - 0xFF00 + 0x20) as u8 as char;
        return Some((ascii, "Fullwidth ASCII lookalike normalized to standard ASCII"));
    }
    // Mathematical Alphanumeric Symbols: 26-letter uppercase/lowercase blocks
    let math_upper_starts: &[u32] = &[
        0x1D400, 0x1D434, 0x1D468, 0x1D49C, 0x1D4D0, 0x1D504, 0x1D538, 0x1D56C, 0x1D5A0, 0x1D5D4,
        0x1D608, 0x1D63C, 0x1D670,
    ];
    for &base in math_upper_starts {
        if (base..base + 26).contains(&cp) {
            let ascii = (b'A' + (cp - base) as u8) as char;
            return Some((ascii, "Mathematical Alphanumeric uppercase lookalike normalized to ASCII"));
        }
        let lower_base = base + 26;
        if (lower_base..lower_base + 26).contains(&cp) {
            let ascii = (b'a' + (cp - lower_base) as u8) as char;
            return Some((ascii, "Mathematical Alphanumeric lowercase lookalike normalized to ASCII"));
        }
    }
    let math_digit_starts: &[u32] = &[0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6];
    for &base in math_digit_starts {
        if (base..base + 10).contains(&cp) {
            let ascii = (b'0' + (cp - base) as u8) as char;
            return Some((ascii, "Mathematical Alphanumeric digit lookalike normalized to ASCII"));
        }
    }
    None
}

/// Curated Cyrillic and Greek confusable mapping to canonical ASCII Latin equivalents.
fn confusable_to_latin(ch: char) -> Option<(char, &'static str)> {
    match ch {
        // Cyrillic lowercase
        '\u{0430}' => Some(('a', "Cyrillic Small Letter A (U+0430 -> 'a')")),
        '\u{0435}' => Some(('e', "Cyrillic Small Letter Ie (U+0435 -> 'e')")),
        '\u{043E}' => Some(('o', "Cyrillic Small Letter O (U+043E -> 'o')")),
        '\u{0440}' => Some(('p', "Cyrillic Small Letter Er (U+0440 -> 'p')")),
        '\u{0441}' => Some(('c', "Cyrillic Small Letter Es (U+0441 -> 'c')")),
        '\u{0443}' => Some(('y', "Cyrillic Small Letter U (U+0443 -> 'y')")),
        '\u{0445}' => Some(('x', "Cyrillic Small Letter Ha (U+0445 -> 'x')")),
        '\u{0456}' => Some(('i', "Cyrillic Small Letter Byelorussian-Ukrainian I (U+0456 -> 'i')")),
        '\u{0458}' => Some(('j', "Cyrillic Small Letter Je (U+0458 -> 'j')")),
        '\u{0455}' => Some(('s', "Cyrillic Small Letter Dze (U+0455 -> 's')")),
        '\u{04BB}' => Some(('h', "Cyrillic Small Letter Shha (U+04BB -> 'h')")),
        '\u{0501}' => Some(('d', "Cyrillic Small Letter Komi De (U+0501 -> 'd')")),
        '\u{051B}' => Some(('q', "Cyrillic Small Letter Qa (U+051B -> 'q')")),
        '\u{051D}' => Some(('w', "Cyrillic Small Letter We (U+051D -> 'w')")),
        // Cyrillic uppercase
        '\u{0410}' => Some(('A', "Cyrillic Capital Letter A (U+0410 -> 'A')")),
        '\u{0412}' => Some(('B', "Cyrillic Capital Letter Ve (U+0412 -> 'B')")),
        '\u{0415}' => Some(('E', "Cyrillic Capital Letter Ie (U+0415 -> 'E')")),
        '\u{041A}' => Some(('K', "Cyrillic Capital Letter Ka (U+041A -> 'K')")),
        '\u{041C}' => Some(('M', "Cyrillic Capital Letter Em (U+041C -> 'M')")),
        '\u{041D}' => Some(('H', "Cyrillic Capital Letter En (U+041D -> 'H')")),
        '\u{041E}' => Some(('O', "Cyrillic Capital Letter O (U+041E -> 'O')")),
        '\u{0420}' => Some(('P', "Cyrillic Capital Letter Er (U+0420 -> 'P')")),
        '\u{0421}' => Some(('C', "Cyrillic Capital Letter Es (U+0421 -> 'C')")),
        '\u{0422}' => Some(('T', "Cyrillic Capital Letter Te (U+0422 -> 'T')")),
        '\u{0425}' => Some(('X', "Cyrillic Capital Letter Ha (U+0425 -> 'X')")),
        '\u{0406}' => Some(('I', "Cyrillic Capital Letter I (U+0406 -> 'I')")),
        '\u{0408}' => Some(('J', "Cyrillic Capital Letter Je (U+0408 -> 'J')")),
        '\u{0405}' => Some(('S', "Cyrillic Capital Letter Dze (U+0405 -> 'S')")),
        // Greek uppercase
        '\u{0391}' => Some(('A', "Greek Capital Letter Alpha (U+0391 -> 'A')")),
        '\u{0392}' => Some(('B', "Greek Capital Letter Beta (U+0392 -> 'B')")),
        '\u{0395}' => Some(('E', "Greek Capital Letter Epsilon (U+0395 -> 'E')")),
        '\u{0396}' => Some(('Z', "Greek Capital Letter Zeta (U+0396 -> 'Z')")),
        '\u{0397}' => Some(('H', "Greek Capital Letter Eta (U+0397 -> 'H')")),
        '\u{0399}' => Some(('I', "Greek Capital Letter Iota (U+0399 -> 'I')")),
        '\u{039A}' => Some(('K', "Greek Capital Letter Kappa (U+039A -> 'K')")),
        '\u{039C}' => Some(('M', "Greek Capital Letter Mu (U+039C -> 'M')")),
        '\u{039D}' => Some(('N', "Greek Capital Letter Nu (U+039D -> 'N')")),
        '\u{039F}' => Some(('O', "Greek Capital Letter Omicron (U+039F -> 'O')")),
        '\u{03A1}' => Some(('P', "Greek Capital Letter Rho (U+03A1 -> 'P')")),
        '\u{03A4}' => Some(('T', "Greek Capital Letter Tau (U+03A4 -> 'T')")),
        '\u{03A5}' => Some(('Y', "Greek Capital Letter Upsilon (U+03A5 -> 'Y')")),
        '\u{03A7}' => Some(('X', "Greek Capital Letter Chi (U+03A7 -> 'X')")),
        // Greek lowercase
        '\u{03BF}' => Some(('o', "Greek Small Letter Omicron (U+03BF -> 'o')")),
        '\u{03BD}' => Some(('v', "Greek Small Letter Nu (U+03BD -> 'v')")),
        '\u{03C1}' => Some(('p', "Greek Small Letter Rho (U+03C1 -> 'p')")),
        '\u{03B9}' => Some(('i', "Greek Small Letter Iota (U+03B9 -> 'i')")),
        '\u{03B1}' => Some(('a', "Greek Small Letter Alpha (U+03B1 -> 'a')")),
        '\u{03BA}' => Some(('k', "Greek Small Letter Kappa (U+03BA -> 'k')")),
        _ => None,
    }
}

/// Compose common Latin NFD base + combining diacritic pairs into canonical NFC to neutralize
/// NFC-vs-NFD Unicode normalization canary watermarks (e.g. `e + U+0301` -> `é`).
fn compose_latin_nfc(base: char, mark: char) -> Option<char> {
    match (base, mark) {
        ('a', '\u{0300}') => Some('\u{00E0}'),
        ('a', '\u{0301}') => Some('\u{00E1}'),
        ('a', '\u{0302}') => Some('\u{00E2}'),
        ('a', '\u{0303}') => Some('\u{00E3}'),
        ('a', '\u{0308}') => Some('\u{00E4}'),
        ('e', '\u{0300}') => Some('\u{00E8}'),
        ('e', '\u{0301}') => Some('\u{00E9}'),
        ('e', '\u{0302}') => Some('\u{00EA}'),
        ('e', '\u{0308}') => Some('\u{00EB}'),
        ('i', '\u{0300}') => Some('\u{00EC}'),
        ('i', '\u{0301}') => Some('\u{00ED}'),
        ('i', '\u{0302}') => Some('\u{00EE}'),
        ('i', '\u{0308}') => Some('\u{00EF}'),
        ('n', '\u{0303}') => Some('\u{00F1}'),
        ('o', '\u{0300}') => Some('\u{00F2}'),
        ('o', '\u{0301}') => Some('\u{00F3}'),
        ('o', '\u{0302}') => Some('\u{00F4}'),
        ('o', '\u{0303}') => Some('\u{00F5}'),
        ('o', '\u{0308}') => Some('\u{00F6}'),
        ('u', '\u{0300}') => Some('\u{00F9}'),
        ('u', '\u{0301}') => Some('\u{00FA}'),
        ('u', '\u{0302}') => Some('\u{00FB}'),
        ('u', '\u{0308}') => Some('\u{00FC}'),
        ('c', '\u{0327}') => Some('\u{00E7}'),
        ('A', '\u{0300}') => Some('\u{00C0}'),
        ('A', '\u{0301}') => Some('\u{00C1}'),
        ('A', '\u{0302}') => Some('\u{00C2}'),
        ('A', '\u{0303}') => Some('\u{00C3}'),
        ('A', '\u{0308}') => Some('\u{00C4}'),
        ('E', '\u{0300}') => Some('\u{00C8}'),
        ('E', '\u{0301}') => Some('\u{00C9}'),
        ('E', '\u{0302}') => Some('\u{00CA}'),
        ('E', '\u{0308}') => Some('\u{00CB}'),
        ('N', '\u{0303}') => Some('\u{00D1}'),
        ('O', '\u{0301}') => Some('\u{00D3}'),
        ('O', '\u{0308}') => Some('\u{00D6}'),
        ('U', '\u{0301}') => Some('\u{00DA}'),
        ('U', '\u{0308}') => Some('\u{00DC}'),
        ('C', '\u{0327}') => Some('\u{00C7}'),
        _ => None,
    }
}

fn is_cyrillic_or_greek(ch: char) -> bool {
    let cp = ch as u32;
    (0x0370..=0x03FF).contains(&cp) || (0x0400..=0x052F).contains(&cp)
}

/// Fixed-point O(N) precomputation identifying every character belonging to a mixed-script
/// or Latin-context confusable word. Skips stripped invisible/control characters as transparent
/// word glue and runs at most 2 linear passes so `scrub(scrub(x)) == scrub(x)` is guaranteed
/// even when normalizing mixed-script words flips document-level Latin dominance.
fn compute_homoglyph_mask(chars: &[char]) -> Vec<bool> {
    let n = chars.len();
    let mut mask = vec![false; n];

    // Build surviving-character view: skip characters that are unconditionally stripped to empty,
    // and treat unconditional ASCII replacements (fullwidth/math-alphanumeric) as their ASCII char
    // so word boundaries & script dominance match the post-scrub sterile output identically.
    let mut surviving: Vec<(usize, char)> = Vec::with_capacity(n);
    for (idx, &ch) in chars.iter().enumerate() {
        if let Some(c) = classify_char(ch, false) {
            match c.replacement {
                None => continue, // stripped invisible/control char -> transparent glue
                Some(rep) => surviving.push((idx, rep)),
            }
        } else {
            surviving.push((idx, ch));
        }
    }

    let mut latin_count = surviving
        .iter()
        .filter(|(_, c)| c.is_ascii_alphabetic())
        .count();
    let mut cyr_grk_count = surviving
        .iter()
        .filter(|(_, c)| is_cyrillic_or_greek(*c))
        .count();

    for _pass in 0..2 {
        let latin_dominant = latin_count >= cyr_grk_count && latin_count > 0;
        let mut newly_marked = 0usize;
        let m = surviving.len();
        let mut i = 0usize;
        while i < m {
            if !surviving[i].1.is_alphabetic() {
                i += 1;
                continue;
            }
            let start = i;
            let mut has_ascii_latin = false;
            let mut all_confusable = true;
            while i < m && surviving[i].1.is_alphabetic() {
                let (orig_idx, c) = surviving[i];
                if c.is_ascii_alphabetic() || mask[orig_idx] {
                    has_ascii_latin = true;
                    all_confusable = false;
                } else if confusable_to_latin(c).is_none() {
                    all_confusable = false;
                }
                i += 1;
            }
            if has_ascii_latin || (latin_dominant && all_confusable) {
                for &(orig_idx, c) in &surviving[start..i] {
                    if !mask[orig_idx] && confusable_to_latin(c).is_some() {
                        mask[orig_idx] = true;
                        newly_marked += 1;
                        latin_count += 1;
                        if is_cyrillic_or_greek(c) {
                            cyr_grk_count = cyr_grk_count.saturating_sub(1);
                        }
                    }
                }
            }
        }
        if newly_marked == 0 {
            break;
        }
    }
    mask
}

fn classify_char(ch: char, is_homoglyph: bool) -> Option<ClassifiedChar> {
    let cp = ch as u32;

    // 1. Unicode Tag Block (U+E0000..=U+E007F)
    if (0xE0000..=0xE007F).contains(&cp) {
        let ascii_hint = if (0xE0020..=0xE007E).contains(&cp) {
            let ascii = (cp - 0xE0000) as u8 as char;
            format!("Invisible Unicode Tag encoding ASCII '{ascii}'")
        } else if cp == 0xE0001 {
            "Language Tag start marker (U+E0001)".to_string()
        } else if cp == 0xE007F {
            "Cancel Tag terminator (U+E007F)".to_string()
        } else {
            format!("Invisible Unicode Tag codepoint U+{cp:04X}")
        };
        return Some(ClassifiedChar {
            kind: TextTrapKind::UnicodeTag,
            severity: Severity::Critical,
            name: "Unicode Tag Watermark",
            replacement: None,
            detail: ascii_hint,
        });
    }

    // 2. Variation Selectors (U+FE00..=U+FE0F and U+E0100..=U+E01EF)
    if (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp) {
        return Some(ClassifiedChar {
            kind: TextTrapKind::VariationSelector,
            severity: Severity::Critical,
            name: "Variation Selector",
            replacement: None,
            detail: format!(
                "Invisible Variation Selector U+{cp:04X} (frequently used for byte steganography)"
            ),
        });
    }

    // 3. BiDi Overrides & Isolates
    let bidi_name = match cp {
        0x061C => Some("Arabic Letter Mark (ALM)"),
        0x200E => Some("Left-to-Right Mark (LRM)"),
        0x200F => Some("Right-to-Left Mark (RLM)"),
        0x202A => Some("Left-to-Right Embedding (LRE)"),
        0x202B => Some("Right-to-Left Embedding (RLE)"),
        0x202C => Some("Pop Directional Formatting (PDF)"),
        0x202D => Some("Left-to-Right Override (LRO)"),
        0x202E => Some("Right-to-Left Override (RLO)"),
        0x2066 => Some("Left-to-Right Isolate (LRI)"),
        0x2067 => Some("Right-to-Left Isolate (RLI)"),
        0x2068 => Some("First Strong Isolate (FSI)"),
        0x2069 => Some("Pop Directional Isolate (PDI)"),
        _ => None,
    };
    if let Some(name) = bidi_name {
        return Some(ClassifiedChar {
            kind: TextTrapKind::BidiOverride,
            severity: Severity::Critical,
            name,
            replacement: None,
            detail: format!("Bidirectional control character {name} can spoof visible text/filenames"),
        });
    }

    // 4. Zero-width & invisible format steganography
    let zw_name = match cp {
        0x200B => Some("Zero-Width Space (ZWSP)"),
        0x200C => Some("Zero-Width Non-Joiner (ZWNJ)"),
        0x200D => Some("Zero-Width Joiner (ZWJ)"),
        0x2060 => Some("Word Joiner (WJ)"),
        0x2061 => Some("Function Application"),
        0x2062 => Some("Invisible Times"),
        0x2063 => Some("Invisible Separator"),
        0x2064 => Some("Invisible Plus"),
        0xFEFF => Some("Zero-Width No-Break Space / BOM"),
        0x00AD => Some("Soft Hyphen (SHY)"),
        0x034F => Some("Combining Grapheme Joiner (CGJ)"),
        0x180E => Some("Mongolian Vowel Separator"),
        _ => None,
    };
    if let Some(name) = zw_name {
        return Some(ClassifiedChar {
            kind: TextTrapKind::ZeroWidth,
            severity: Severity::Critical,
            name,
            replacement: None,
            detail: format!("Zero-width tracking/steganography marker {name}"),
        });
    }

    // 5. Exotic whitespace + exotic hyphen canary variants
    let ws_info: Option<(&'static str, char)> = match cp {
        0x00A0 => Some(("No-Break Space (NBSP)", ' ')),
        0x1680 => Some(("Ogham Space Mark", ' ')),
        0x2000 => Some(("En Quad", ' ')),
        0x2001 => Some(("Em Quad", ' ')),
        0x2002 => Some(("En Space", ' ')),
        0x2003 => Some(("Em Space", ' ')),
        0x2004 => Some(("Three-Per-Em Space", ' ')),
        0x2005 => Some(("Four-Per-Em Space", ' ')),
        0x2006 => Some(("Six-Per-Em Space", ' ')),
        0x2007 => Some(("Figure Space", ' ')),
        0x2008 => Some(("Punctuation Space", ' ')),
        0x2009 => Some(("Thin Space", ' ')),
        0x200A => Some(("Hair Space", ' ')),
        0x2028 => Some(("Line Separator", '\n')),
        0x2029 => Some(("Paragraph Separator", '\n')),
        0x202F => Some(("Narrow No-Break Space (NNBSP)", ' ')),
        0x205F => Some(("Medium Mathematical Space", ' ')),
        0x3000 => Some(("Ideographic Space", ' ')),
        // Canary-trap hyphen lookalikes (indistinguishable from ASCII '-')
        0x2010 => Some(("Unicode Hyphen Canary (U+2010 -> '-')", '-')),
        0x2011 => Some(("Non-Breaking Hyphen Canary (U+2011 -> '-')", '-')),
        0x2212 => Some(("Mathematical Minus Canary (U+2212 -> '-')", '-')),
        _ => None,
    };
    if let Some((name, repl)) = ws_info {
        return Some(ClassifiedChar {
            kind: TextTrapKind::ExoticWhitespace,
            severity: Severity::Warning,
            name,
            replacement: Some(repl),
            detail: format!("Non-standard spacing/punctuation {name} (U+{cp:04X}) normalized to standard ASCII"),
        });
    }

    // 6. Fullwidth & Mathematical Alphanumeric homoglyphs
    if let Some((ascii, desc)) = stylized_latin_to_ascii(ch) {
        return Some(ClassifiedChar {
            kind: TextTrapKind::Homoglyph,
            severity: Severity::Warning,
            name: "Stylized Latin Homoglyph",
            replacement: Some(ascii),
            detail: format!("{desc} (U+{cp:04X} -> '{ascii}')"),
        });
    }

    // 7. Mixed-script Cyrillic/Greek homoglyph substitutions (O(1) lookup from O(N) mask)
    if is_homoglyph
        && let Some((latin, desc)) = confusable_to_latin(ch) {
            return Some(ClassifiedChar {
                kind: TextTrapKind::Homoglyph,
                severity: Severity::Warning,
                name: "Mixed-Script Homoglyph",
                replacement: Some(latin),
                detail: desc.to_string(),
            });
        }

    // 8. Non-printable ASCII/C1 control chars (excluding \n, \r, \t)
    if ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t' {
        return Some(ClassifiedChar {
            kind: TextTrapKind::ControlChar,
            severity: Severity::Warning,
            name: "Hidden Control Character",
            replacement: None,
            detail: format!("Non-printable control character U+{cp:04X}"),
        });
    }

    None
}

fn is_printable_utf8_payload(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let printable = s
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ' || *c == '\t' || *c == '\n')
        .count();
    let total = s.chars().count();
    if total >= 2 && printable * 100 >= total * 85 {
        Some(s.to_string())
    } else {
        None
    }
}

fn decode_hidden_payloads(input: &str) -> Vec<DecodedPayload> {
    let mut payloads = Vec::new();

    // Scheme 1: Unicode Tag blocks
    {
        let mut tag_bytes = Vec::new();
        let mut first_offset = None;
        for (byte_idx, ch) in input.char_indices() {
            let cp = ch as u32;
            if (0xE0020..=0xE007E).contains(&cp) {
                if first_offset.is_none() {
                    first_offset = Some(byte_idx);
                }
                tag_bytes.push((cp - 0xE0000) as u8);
            }
        }
        if !tag_bytes.is_empty() {
            let decoded_text = String::from_utf8_lossy(&tag_bytes).to_string();
            payloads.push(DecodedPayload {
                scheme: "Unicode Tag Block (U+E0020–U+E007E)".to_string(),
                decoded_text,
                hex_bytes: hex::encode(&tag_bytes),
                byte_len: tag_bytes.len(),
                offset: first_offset.unwrap_or(0),
                confidence: "EXACT".to_string(),
            });
        }
    }

    // Scheme 2: Variation Selector Byte Steganography
    {
        let mut vs_bytes = Vec::new();
        let mut first_offset = None;
        for (byte_idx, ch) in input.char_indices() {
            let cp = ch as u32;
            if (0xFE00..=0xFE0F).contains(&cp) {
                if first_offset.is_none() {
                    first_offset = Some(byte_idx);
                }
                vs_bytes.push((cp - 0xFE00) as u8);
            } else if (0xE0100..=0xE01EF).contains(&cp) {
                if first_offset.is_none() {
                    first_offset = Some(byte_idx);
                }
                vs_bytes.push(((cp - 0xE0100) + 16) as u8);
            }
        }
        if let Some(decoded) = is_printable_utf8_payload(&vs_bytes) {
            payloads.push(DecodedPayload {
                scheme: "Variation Selector Byte Steganography (U+FE00/U+E0100)".to_string(),
                decoded_text: decoded,
                hex_bytes: hex::encode(&vs_bytes),
                byte_len: vs_bytes.len(),
                offset: first_offset.unwrap_or(0),
                confidence: "HIGH".to_string(),
            });
        }
    }

    // Scheme 3: Zero-width binary encodings (including ZWJ-delimited bytes!)
    let zw_chars: Vec<(usize, char)> = input
        .char_indices()
        .filter(|&(_, c)| {
            matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
            )
        })
        .collect();

    if zw_chars.len() >= 14 {
        let first_offset = zw_chars[0].0;
        let mut decoded_zw = false;

        // 3a. Delimiter-framed ZWC binary (U+200D separating 7/8-bit chunks of U+200B/U+200C)
        if zw_chars.iter().any(|&(_, c)| c == '\u{200D}') {
            let mut groups: Vec<Vec<char>> = vec![Vec::new()];
            for &(_, c) in &zw_chars {
                if c == '\u{200D}' {
                    if !groups.last().map(|g| g.is_empty()).unwrap_or(true) {
                        groups.push(Vec::new());
                    }
                } else if (c == '\u{200B}' || c == '\u{200C}')
                    && let Some(last) = groups.last_mut() {
                        last.push(c);
                    }
            }
            let non_empty: Vec<&Vec<char>> = groups
                .iter()
                .filter(|g| (6..=8).contains(&g.len()))
                .collect();
            if non_empty.len() >= 2 {
                for &(label, one_ch) in &[
                    ("ZWJ-delimited (U+200B=0, U+200C=1)", '\u{200C}'),
                    ("ZWJ-delimited (U+200C=0, U+200B=1)", '\u{200B}'),
                ] {
                    let bytes: Vec<u8> = non_empty
                        .iter()
                        .map(|g| {
                            let mut b = 0u8;
                            for &c in *g {
                                b = (b << 1) | u8::from(c == one_ch);
                            }
                            b
                        })
                        .collect();
                    if let Some(decoded) = is_printable_utf8_payload(&bytes) {
                        payloads.push(DecodedPayload {
                            scheme: format!("Zero-Width Binary: {label}"),
                            decoded_text: decoded,
                            hex_bytes: hex::encode(&bytes),
                            byte_len: bytes.len(),
                            offset: first_offset,
                            confidence: "HIGH".to_string(),
                        });
                        decoded_zw = true;
                        break;
                    }
                }
            }
        }

        // 3b. Contiguous 2-symbol 8-bit & 7-bit MSB bitstreams
        if !decoded_zw && zw_chars.len() >= 16 {
            let bit_pairs: &[(&str, char, char)] = &[
                ("ZWSP/ZWNJ (U+200B=0, U+200C=1)", '\u{200B}', '\u{200C}'),
                ("ZWNJ/ZWSP (U+200C=0, U+200B=1)", '\u{200C}', '\u{200B}'),
                ("ZWNJ/ZWJ (U+200C=0, U+200D=1)", '\u{200C}', '\u{200D}'),
                ("ZWJ/ZWNJ (U+200D=0, U+200C=1)", '\u{200D}', '\u{200C}'),
                ("ZWSP/ZWJ (U+200B=0, U+200D=1)", '\u{200B}', '\u{200D}'),
                ("ZWSP/WJ (U+200B=0, U+2060=1)", '\u{200B}', '\u{2060}'),
            ];

            for &(label, zero_ch, one_ch) in bit_pairs {
                let bits: Vec<u8> = zw_chars
                    .iter()
                    .filter_map(|&(_, c)| {
                        if c == zero_ch {
                            Some(0u8)
                        } else if c == one_ch {
                            Some(1u8)
                        } else {
                            None
                        }
                    })
                    .collect();

                if bits.len() < 16 {
                    continue;
                }
                let mut bytes_msb = Vec::with_capacity(bits.len() / 8);
                for chunk in bits.as_chunks::<8>().0 {
                    let mut b = 0u8;
                    for &bit in chunk {
                        b = (b << 1) | bit;
                    }
                    bytes_msb.push(b);
                }
                if let Some(decoded) = is_printable_utf8_payload(&bytes_msb) {
                    payloads.push(DecodedPayload {
                        scheme: format!("Zero-Width 8-bit MSB: {label}"),
                        decoded_text: decoded,
                        hex_bytes: hex::encode(&bytes_msb),
                        byte_len: bytes_msb.len(),
                        offset: first_offset,
                        confidence: "HIGH".to_string(),
                    });
                    decoded_zw = true;
                    break;
                }
                let mut bytes_7 = Vec::with_capacity(bits.len() / 7);
                for chunk in bits.as_chunks::<7>().0 {
                    let mut b = 0u8;
                    for &bit in chunk {
                        b = (b << 1) | bit;
                    }
                    bytes_7.push(b);
                }
                if let Some(decoded) = is_printable_utf8_payload(&bytes_7) {
                    payloads.push(DecodedPayload {
                        scheme: format!("Zero-Width 7-bit ASCII: {label}"),
                        decoded_text: decoded,
                        hex_bytes: hex::encode(&bytes_7),
                        byte_len: bytes_7.len(),
                        offset: first_offset,
                        confidence: "MEDIUM".to_string(),
                    });
                    decoded_zw = true;
                    break;
                }
            }
        }

        // 3c. 4-symbol 2-bit quaternary encoding
        if !decoded_zw {
            let crumbs: Vec<u8> = zw_chars
                .iter()
                .filter_map(|&(_, c)| match c {
                    '\u{200B}' => Some(0u8),
                    '\u{200C}' => Some(1u8),
                    '\u{200D}' => Some(2u8),
                    '\u{2060}' => Some(3u8),
                    _ => None,
                })
                .collect();
            if crumbs.len() >= 8 {
                let mut bytes = Vec::with_capacity(crumbs.len() / 4);
                for chunk in crumbs.as_chunks::<4>().0 {
                    bytes.push((chunk[0] << 6) | (chunk[1] << 4) | (chunk[2] << 2) | chunk[3]);
                }
                if let Some(decoded) = is_printable_utf8_payload(&bytes) {
                    payloads.push(DecodedPayload {
                        scheme: "Zero-Width 2-bit Quaternary (ZWSP/ZWNJ/ZWJ/WJ)".to_string(),
                        decoded_text: decoded,
                        hex_bytes: hex::encode(&bytes),
                        byte_len: bytes.len(),
                        offset: first_offset,
                        confidence: "HIGH".to_string(),
                    });
                }
            }
        }
    }

    payloads
}

pub fn encode_unicode_tag_watermark(payload: &str) -> String {
    let mut out = String::new();
    out.push('\u{E0001}');
    for b in payload.bytes() {
        if (0x20..=0x7E).contains(&b)
            && let Some(ch) = char::from_u32(0xE0000 + b as u32) {
                out.push(ch);
            }
    }
    out.push('\u{E007F}');
    out
}

pub fn encode_zero_width_binary(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 8 * 3);
    for b in payload.bytes() {
        for shift in (0..8).rev() {
            if (b >> shift) & 1 == 0 {
                out.push('\u{200B}');
            } else {
                out.push('\u{200C}');
            }
        }
    }
    out
}

pub fn inspect_and_scrub_text(input: &str) -> Result<TextReport, BleachError> {
    if input.len() > MAX_TEXT_BYTES {
        return Err(BleachError::InputTooLarge {
            actual: input.len(),
            limit: MAX_TEXT_BYTES,
        });
    }

    let chars: Vec<char> = input.chars().collect();
    let homoglyph_mask = compute_homoglyph_mask(&chars);

    let mut findings = Vec::new();
    let mut tokens: Vec<TextToken> = Vec::new();
    let mut sterile = String::with_capacity(input.len());

    let mut plain_buf = String::new();
    let mut invisible_removed = 0usize;
    let mut variation_selectors_removed = 0usize;
    let mut unicode_tags_removed = 0usize;
    let mut bidi_removed = 0usize;
    let mut exotic_whitespace_normalized = 0usize;
    let mut homoglyphs_normalized = 0usize;
    let mut control_removed = 0usize;

    let mut byte_offset = 0usize;
    let mut finding_seq = 0usize;

    for (idx, &ch) in chars.iter().enumerate() {
        let ch_len = ch.len_utf8();

        // Check for NFD decomposed combining mark canary (e.g. 'e' + U+0301 -> canonical NFC 'é')
        if (0x0300..=0x036F).contains(&(ch as u32))
            && let Some(prev) = sterile.chars().last()
                && let Some(composed) = compose_latin_nfc(prev, ch) {
                    sterile.pop();
                    sterile.push(composed);
                    if !plain_buf.is_empty() {
                        tokens.push(TextToken {
                            text: std::mem::take(&mut plain_buf),
                            kind: None,
                            severity: None,
                            label: None,
                            codepoint: None,
                            replacement: None,
                        });
                    }
                    homoglyphs_normalized += 1;
                    let codepoint = format!("U+{:04X}", ch as u32);
                    let mut utf8_buf = [0u8; 4];
                    let utf8_hex = hex::encode(ch.encode_utf8(&mut utf8_buf).as_bytes());
                    if tokens.len() < 4000 {
                        tokens.push(TextToken {
                            text: format!("[NFD:{codepoint}]"),
                            kind: Some(TextTrapKind::Homoglyph),
                            severity: Some(Severity::Warning),
                            label: Some("NFD Normalization Canary".to_string()),
                            codepoint: Some(codepoint.clone()),
                            replacement: Some(composed.to_string()),
                        });
                    }
                    finding_seq += 1;
                    if findings.len() < MAX_FINDINGS {
                        findings.push(TextFinding {
                            id: format!("txt-{finding_seq:04}"),
                            kind: TextTrapKind::Homoglyph,
                            severity: Severity::Warning,
                            codepoint,
                            name: "NFD Combining Diacritic Canary".to_string(),
                            byte_offset,
                            char_index: idx,
                            utf8_hex,
                            replacement: Some(composed.to_string()),
                            detail: format!("Decomposed NFD combining mark normalized to canonical NFC '{composed}'"),
                        });
                    }
                    byte_offset += ch_len;
                    continue;
                }

        if let Some(classified) = classify_char(ch, homoglyph_mask[idx]) {
            if !plain_buf.is_empty() {
                tokens.push(TextToken {
                    text: std::mem::take(&mut plain_buf),
                    kind: None,
                    severity: None,
                    label: None,
                    codepoint: None,
                    replacement: None,
                });
            }

            let cp = ch as u32;
            let codepoint = format!("U+{cp:04X}");
            let mut utf8_buf = [0u8; 4];
            let utf8_bytes = ch.encode_utf8(&mut utf8_buf).as_bytes();
            let utf8_hex = hex::encode(utf8_bytes);

            match classified.kind {
                TextTrapKind::ZeroWidth => invisible_removed += 1,
                TextTrapKind::VariationSelector => variation_selectors_removed += 1,
                TextTrapKind::UnicodeTag => unicode_tags_removed += 1,
                TextTrapKind::BidiOverride => bidi_removed += 1,
                TextTrapKind::ExoticWhitespace => exotic_whitespace_normalized += 1,
                TextTrapKind::Homoglyph => homoglyphs_normalized += 1,
                TextTrapKind::ControlChar => control_removed += 1,
            }

            if let Some(repl) = classified.replacement {
                sterile.push(repl);
            }

            let visible_glyph = match classified.kind {
                TextTrapKind::Homoglyph => ch.to_string(),
                TextTrapKind::ExoticWhitespace => format!("[{codepoint}]"),
                TextTrapKind::UnicodeTag => {
                    if (0xE0020..=0xE007E).contains(&cp) {
                        format!("[TAG:{}]", (cp - 0xE0000) as u8 as char)
                    } else {
                        format!("[{codepoint}]")
                    }
                }
                _ => format!("[{codepoint}]"),
            };

            if tokens.len() < 4000 {
                tokens.push(TextToken {
                    text: visible_glyph,
                    kind: Some(classified.kind),
                    severity: Some(classified.severity),
                    label: Some(classified.name.to_string()),
                    codepoint: Some(codepoint.clone()),
                    replacement: classified.replacement.map(|c| c.to_string()),
                });
            }

            finding_seq += 1;
            if findings.len() < MAX_FINDINGS {
                findings.push(TextFinding {
                    id: format!("txt-{finding_seq:04}"),
                    kind: classified.kind,
                    severity: classified.severity,
                    codepoint,
                    name: classified.name.to_string(),
                    byte_offset,
                    char_index: idx,
                    utf8_hex,
                    replacement: classified.replacement.map(|c| c.to_string()),
                    detail: classified.detail,
                });
            }
        } else {
            sterile.push(ch);
            if tokens.len() < 4000 {
                plain_buf.push(ch);
            }
        }
        byte_offset += ch_len;
    }

    if !plain_buf.is_empty() {
        tokens.push(TextToken {
            text: plain_buf,
            kind: None,
            severity: None,
            label: None,
            codepoint: None,
            replacement: None,
        });
    }

    let decoded_payloads = decode_hidden_payloads(input);
    let total_artifacts = invisible_removed
        + variation_selectors_removed
        + unicode_tags_removed
        + bidi_removed
        + exotic_whitespace_normalized
        + homoglyphs_normalized
        + control_removed;

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    let stats = TextScrubStats {
        original_chars: chars.len(),
        sterile_chars: sterile.chars().count(),
        original_bytes: input.len(),
        sterile_bytes: sterile.len(),
        invisible_removed,
        variation_selectors_removed,
        unicode_tags_removed,
        bidi_removed,
        exotic_whitespace_normalized,
        homoglyphs_normalized,
        control_removed,
        total_artifacts,
        original_sha256: sha256_hex(input.as_bytes()),
        sterile_sha256: sha256_hex(sterile.as_bytes()),
    };

    Ok(TextReport {
        findings,
        decoded_payloads,
        tokens,
        sterile_text: sterile,
        stats,
        entropy: compute_entropy_profile(input.as_bytes()),
        critical_count,
        warning_count,
        info_count,
    })
}
