//! The device token's name, shown in the new-device email and the web's
//! Settings → Devices. The server accepts `^[\pL\pN][\pL\pN \-_.,()'+]*$`,
//! at most 100 characters (IssueTokenRequest).

/// Letters and digits we know the server's `\pL\pN` accepts. Rust's
/// `is_alphanumeric` also admits combining marks with the Alphabetic
/// property (e.g. Devanagari vowel signs), which PCRE rejects, and a failed
/// redeem burns the single-use code. So outside ASCII only the Latin, Greek
/// and Cyrillic letter blocks pass (Polish, German and the like keep their
/// letters); anything else becomes a space.
fn server_letter(c: char) -> bool {
    if c.is_ascii_alphanumeric() {
        return true;
    }
    let block = matches!(c,
        '\u{00C0}'..='\u{024F}'   // Latin-1 letters, Latin Extended-A/B
        | '\u{0386}'..='\u{03FF}' // Greek (after the combining block)
        | '\u{0400}'..='\u{0481}' // Cyrillic letters
        | '\u{048A}'..='\u{04FF}' // (skips the 0483–0489 marks)
        | '\u{1E00}'..='\u{1EFF}' // Latin Extended Additional
    );
    block && c.is_alphabetic()
}

/// Map a computer name onto the characters the server accepts: typographic
/// apostrophes become `'`, anything else outside the set becomes a space,
/// runs of spaces collapse, and leading punctuation is dropped.
pub fn sanitize(raw: &str, fallback: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' | '\u{02BC}' | '`' => '\'',
            c if server_letter(c) => c,
            ' ' | '-' | '_' | '.' | ',' | '(' | ')' | '\'' | '+' => c,
            _ => ' ',
        })
        .collect();
    let collapsed = mapped.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_start_matches(|c: char| !server_letter(c));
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
    fn marks_and_other_scripts_are_replaced() {
        // U+093F DEVANAGARI VOWEL SIGN I is Alphabetic but not \pL.
        assert_eq!(sanitize("PC\u{093F}X", "x"), "PC X");
        assert_eq!(sanitize("e\u{0301}tude", "x"), "e tude");
        assert_eq!(sanitize("Grüße Μάκης Иван", "x"), "Grüße Μάκης Иван");
        assert_eq!(sanitize("电脑", "Mac"), "Mac");
    }

    #[test]
    fn caps_length() {
        let long = "a".repeat(300);
        assert_eq!(sanitize(&long, "x").chars().count(), 100);
    }
}
