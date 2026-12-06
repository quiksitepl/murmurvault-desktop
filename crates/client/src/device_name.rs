//! The device token's name, shown in the new-device email and the web's
//! Settings → Devices. The server accepts `^[\pL\pN][\pL\pN \-_.,()'+]*$`,
//! at most 100 characters (IssueTokenRequest).

/// Map a computer name onto the characters the server accepts: typographic
/// apostrophes become `'`, anything else outside the set becomes a space,
/// runs of spaces collapse, and leading punctuation is dropped.
pub fn sanitize(raw: &str, fallback: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' | '\u{02BC}' | '`' => '\'',
            c if c.is_alphanumeric() => c,
            ' ' | '-' | '_' | '.' | ',' | '(' | ')' | '\'' | '+' => c,
            _ => ' ',
        })
        .collect();
    let collapsed = mapped.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_start_matches(|c: char| !c.is_alphanumeric());
    let limited: String = trimmed.chars().take(100).collect();
    let out = limited.trim_end().to_string();
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_model_names() {
        assert_eq!(sanitize("Patryk’s MacBook Pro", "x"), "Patryk's MacBook Pro");
        assert_eq!(sanitize("DESKTOP-FKEETK2", "x"), "DESKTOP-FKEETK2");
        assert_eq!(sanitize("Łukasz (biuro)", "x"), "Łukasz (biuro)");
    }

    #[test]
    fn strips_markup_and_leading_punctuation() {
        assert_eq!(sanitize("  [evil](http://x) <b>", "x"), "evil (http x) b");
        assert_eq!(sanitize("--__..", "Mac"), "Mac");
        assert_eq!(sanitize("", "Mac"), "Mac");
    }

    #[test]
    fn caps_length() {
        let long = "a".repeat(300);
        assert_eq!(sanitize(&long, "x").chars().count(), 100);
    }
}
