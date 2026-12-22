pub const FIELD_MAX: usize = 80;

/// Strips control characters and bidi override/isolate marks, collapses
/// whitespace runs to a single space, and caps at `max` Unicode scalar values.
pub fn clip_n(s: &str, max: usize) -> String {
    let mut buf = String::with_capacity(s.len().min(max.saturating_mul(4)));
    let mut space = false;
    for r in s.chars() {
        if r.is_whitespace() || r == '\u{00A0}' {
            space = true;
            continue;
        }
        if r.is_control()
            || ('\u{202A}'..='\u{202E}').contains(&r)
            || ('\u{2066}'..='\u{2069}').contains(&r)
            || matches!(
                r,
                '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{FEFF}' | '\u{FFFD}'
            )
        {
            continue;
        }
        if space && !buf.is_empty() {
            buf.push(' ');
        }
        space = false;
        buf.push(r);
    }
    let count = buf.chars().count();
    if count > max {
        if max == 0 {
            return String::new();
        }
        let mut out: String = buf.chars().take(max - 1).collect();
        out.push('…');
        return out;
    }
    buf
}

pub fn clip(s: &str) -> String {
    clip_n(s, FIELD_MAX)
}

/// Truncates by byte length (matching Go's `shorten` in `cgroup.go`),
/// keeping valid UTF-8 boundaries.
pub fn shorten(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max.saturating_sub(1);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s[..cut].to_string();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_strips_bidi_and_collapses_spaces() {
        assert_eq!(clip_n("  hello \t\n\u{202E}world  ", 20), "hello world");
        assert_eq!(clip_n("abcdef", 4), "abc…");
        assert_eq!(clip_n("abcd", 4), "abcd");
    }
}
