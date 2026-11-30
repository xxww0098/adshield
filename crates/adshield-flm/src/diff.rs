//! Header directive parsing (`! Title:`, `! Expires:`, `! Diff-Path:`, `! Checksum:`)
//! and RCS-style differential update patch application for BYOL filter lists.

use thiserror::Error;

/// Parsed metadata directives extracted from the leading header lines of a filter list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterListDirectives {
    pub title: Option<String>,
    pub expires_secs: Option<u64>,
    pub diff_path: Option<String>,
    pub checksum: Option<String>,
    pub homepage: Option<String>,
    pub version: Option<String>,
}

/// Errors encountered while applying an RCS differential update patch.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DiffPatchError {
    #[error("malformed diff directive at line {line}: {detail}")]
    MalformedDirective { line: usize, detail: &'static str },
    #[error("diff line range out of bounds: line {target} exceeds base length {base_len}")]
    OutOfBounds { target: usize, base_len: usize },
    #[error("diff patch truncated before finishing added lines")]
    TruncatedAddition,
}

/// Parses standard AdGuard/uBO metadata directives from the top of a filter list.
#[must_use]
pub fn parse_list_directives(raw_body: &str) -> FilterListDirectives {
    let mut out = FilterListDirectives::default();
    for line in raw_body.lines().take(64) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some(rest) = trimmed
            .strip_prefix('!')
            .or_else(|| trimmed.strip_prefix('#'))
            .map(str::trim)
        else {
            // Stop scanning directives once actual rules begin.
            break;
        };
        let Some((key, val)) = rest.split_once(':') else {
            continue;
        };
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "title" if out.title.is_none() => out.title = Some(val.to_owned()),
            "expires" if out.expires_secs.is_none() => {
                out.expires_secs = parse_expires_seconds(val);
            }
            "diff-path" if out.diff_path.is_none() => out.diff_path = Some(val.to_owned()),
            "checksum" if out.checksum.is_none() => out.checksum = Some(val.to_owned()),
            "homepage" if out.homepage.is_none() => out.homepage = Some(val.to_owned()),
            "version" if out.version.is_none() => out.version = Some(val.to_owned()),
            _ => {}
        }
    }
    out
}

fn parse_expires_seconds(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let num_token = parts.next()?;
    let unit_token = parts.next().unwrap_or("");
    let (digits, inline_unit) = match num_token.find(|c: char| !c.is_ascii_digit()) {
        Some(idx) => (&num_token[..idx], &num_token[idx..]),
        None => (num_token, unit_token),
    };
    let value = digits.parse::<u64>().ok()?;
    let unit = inline_unit.trim().to_ascii_lowercase();
    let multiplier = if unit.starts_with('d') {
        86_400
    } else if unit.starts_with('h') {
        3_600
    } else if unit.starts_with('m') {
        60
    } else if unit.starts_with('s') {
        1
    } else {
        // Default bare number to hours, matching Adblock Plus conventions.
        3_600
    };
    Some(value.saturating_mul(multiplier))
}

/// Applies an RCS-format diff patch (`d<line> <count>` / `a<line> <count>`) to `base_text`.
///
/// Supports optional `diff ...` header lines emitted by AdGuard/uBO differential patch files.
///
/// # Errors
///
/// Returns [`DiffPatchError`] if a directive is malformed or references out-of-bounds line numbers.
pub fn apply_rcs_patch(base_text: &str, patch_text: &str) -> Result<String, DiffPatchError> {
    let base_lines: Vec<&str> = base_text.lines().collect();
    let patch_lines: Vec<&str> = patch_text.lines().collect();

    let mut out: Vec<&str> = Vec::with_capacity(base_lines.len());
    let mut base_cursor: usize = 0; // 0-based index into base_lines
    let mut i: usize = 0;

    while i < patch_lines.len() {
        let line = patch_lines[i];
        let line_no = i + 1;
        if line.is_empty() || line.starts_with("diff ") {
            i += 1;
            continue;
        }
        let op = line.as_bytes()[0];
        if op != b'd' && op != b'a' {
            return Err(DiffPatchError::MalformedDirective {
                line: line_no,
                detail: "expected 'd' or 'a' RCS command",
            });
        }
        let rest = &line[1..];
        let Some((pos_str, count_str)) = rest.split_once(' ') else {
            return Err(DiffPatchError::MalformedDirective {
                line: line_no,
                detail: "missing line/count separator",
            });
        };
        let pos: usize =
            pos_str
                .trim()
                .parse()
                .map_err(|_| DiffPatchError::MalformedDirective {
                    line: line_no,
                    detail: "invalid line number",
                })?;
        let count: usize =
            count_str
                .trim()
                .parse()
                .map_err(|_| DiffPatchError::MalformedDirective {
                    line: line_no,
                    detail: "invalid line count",
                })?;
        i += 1;

        if op == b'd' {
            // `d<pos> <count>` deletes `count` lines starting at 1-based line `pos`.
            if pos == 0 || pos - 1 < base_cursor {
                return Err(DiffPatchError::MalformedDirective {
                    line: line_no,
                    detail: "delete position out of order",
                });
            }
            let del_start = pos - 1;
            let del_end = del_start
                .checked_add(count)
                .ok_or(DiffPatchError::OutOfBounds {
                    target: usize::MAX,
                    base_len: base_lines.len(),
                })?;
            if del_end > base_lines.len() {
                return Err(DiffPatchError::OutOfBounds {
                    target: del_end,
                    base_len: base_lines.len(),
                });
            }
            out.extend_from_slice(&base_lines[base_cursor..del_start]);
            base_cursor = del_end;
        } else {
            // `a<pos> <count>` appends `count` lines AFTER 1-based line `pos` (`pos == 0` prepends).
            if pos < base_cursor || pos > base_lines.len() {
                return Err(DiffPatchError::OutOfBounds {
                    target: pos,
                    base_len: base_lines.len(),
                });
            }
            out.extend_from_slice(&base_lines[base_cursor..pos]);
            base_cursor = pos;
            if i + count > patch_lines.len() {
                return Err(DiffPatchError::TruncatedAddition);
            }
            out.extend_from_slice(&patch_lines[i..i + count]);
            i += count;
        }
    }

    if base_cursor < base_lines.len() {
        out.extend_from_slice(&base_lines[base_cursor..]);
    }

    let mut result = out.join("\n");
    if !result.is_empty() && base_text.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_directives_cleanly() {
        let raw = "\
[Adblock Plus 2.0]
! Title: My Custom Privacy List
! Expires: 12 hours (update frequency)
! Diff-Path: patches/2026-11-28.patch
! Checksum: abcdef123456
! Version: 2026.11.28
||tracker.example.invalid^
";
        let d = parse_list_directives(raw);
        assert_eq!(d.title.as_deref(), Some("My Custom Privacy List"));
        assert_eq!(d.expires_secs, Some(12 * 3600));
        assert_eq!(d.diff_path.as_deref(), Some("patches/2026-11-28.patch"));
        assert_eq!(d.checksum.as_deref(), Some("abcdef123456"));
        assert_eq!(d.version.as_deref(), Some("2026.11.28"));
    }

    #[test]
    fn applies_rcs_diff_patch_accurately() {
        let base = "line1\nline2\nline3\nline4\n";
        let patch = "diff name:test lines:4\nd2 1\na2 2\nline2-new-a\nline2-new-b\nd4 1\n";
        let updated = apply_rcs_patch(base, patch).expect("apply patch");
        assert_eq!(updated, "line1\nline2-new-a\nline2-new-b\nline3\n");
    }
}
