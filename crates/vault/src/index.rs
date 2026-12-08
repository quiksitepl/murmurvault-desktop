//! The decrypted metadata of an unlocked vault (plan Q11): name, type, and
//! for logins the username and the URL's host, so the list, search, the
//! palette and auto-type matching work without decrypting again. RAM only,
//! never on disk; it lives inside the vault's keyring slot, so a lock drops
//! it together with the key. Field values (passwords, notes, codes) are not
//! kept: they are decrypted on demand when an entry is opened or copied.

use murmurvault_client::types::{ApiSecret, SecretPayload, VaultRef, VaultState};
use murmurvault_core::keys::Key32;
use murmurvault_core::record::{RecordDoc, SecretString, SoftRecord, TopMeta};
use murmurvault_core::team::{self, EntryKeys, MemberScope, TeamKeyContext};
use murmurvault_core::{private, Cipher, CryptoError};
use serde::Serialize;

/// The secret types the web knows. Rows of any other type are skipped
/// (like the web and mobile).
pub const SECRET_TYPES: [&str; 4] = ["api_key", "login", "recovery_codes", "secure_note"];

/// The fields of each secret type, in the web's order (murmurvault
/// `resources/js/vault/secretTypes.ts`), and whether the web masks them.
pub fn fields_of(kind: &str) -> &'static [(&'static str, bool)] {
    match kind {
        "api_key" => &[("value", true), ("notes", false)],
        "login" => &[
            ("username", false),
            ("password", true),
            ("url", false),
            ("notes", false),
        ],
        "recovery_codes" => &[("codes", true)],
        "secure_note" => &[("body", true)],
        _ => &[],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Soft,
    Top,
}

/// One decrypted list entry.
#[derive(Debug, Clone)]
pub struct Item {
    pub id: u64,
    pub uid: String,
    pub tier: Tier,
    pub kind: String,
    pub name: SecretString,
    /// Logins only (soft tier: top values stay sealed until a reveal).
    pub username: Option<SecretString>,
    pub url_host: Option<SecretString>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    /// Opaque revision of the encrypted row ([`row_revision`]).
    pub revision: String,
    /// Folded name and username for search, computed once (and wiped with
    /// the item): searching never leaves folded copies on the heap.
    folded: SecretString,
    folded_username: Option<SecretString>,
}

/// A vault's decrypted list.
#[derive(Debug, Default)]
pub struct VaultIndex {
    pub items: Vec<Item>,
    /// Rows that did not decrypt or have an unknown type (not shown, like
    /// the web).
    pub skipped: usize,
}

/// The member's keys for a team vault, on the heap. Not inlined: the
/// temporaries it leaves are below the caller's frame, for
/// [`crate::locked::wipe_stack`].
#[inline(never)]
fn open_team(
    key: &Key32,
    r: VaultRef,
    t: &murmurvault_client::types::TeamDetails,
) -> Result<Box<TeamKeyContext>, CryptoError> {
    let scope = if t.member.scope == "vault" {
        MemberScope::Vault
    } else {
        MemberScope::Selected
    };
    let seed = t.member.identity_seed_wrapped.as_deref().ok_or(CryptoError::NoKey)?;
    Ok(Box::new(team::open_team_keys(
        key,
        r.id,
        t.key_version,
        scope,
        seed,
        t.member.vault_key_sealed.as_deref(),
    )?))
}

/// Opens rows of one vault with its resident key (borrowed, never copied).
/// Its keys are zeroed when it drops, and so is the stack below the frame
/// that holds it: the copies that moves and the crypto calls (team key
/// opening, data keys, decrypted records) left there.
pub enum Opener<'a> {
    Private(&'a Key32),
    Team(Box<TeamKeyContext>),
}

impl Drop for Opener<'_> {
    fn drop(&mut self) {
        crate::locked::wipe_stack();
    }
}

impl<'a> Opener<'a> {
    /// Private: the MK itself. Team: the member's keys derived from the
    /// member key and the membership in `state` (zeroed on drop).
    pub fn new(key: &'a Key32, r: VaultRef, state: &VaultState) -> Result<Self, CryptoError> {
        match &state.team {
            None => Ok(Self::Private(key)),
            Some(t) => {
                let opened = open_team(key, r, t);
                // The context moved through `open_team`'s frame on its way
                // to the heap: wipe what it left there (also on failure).
                crate::locked::wipe_stack();
                Ok(Self::Team(opened?))
            }
        }
    }

    /// A team opener that borrows nothing (its keys are derived and owned),
    /// for keeping beyond the key it was derived from.
    pub fn team_owned(
        key: &Key32,
        r: VaultRef,
        t: &murmurvault_client::types::TeamDetails,
    ) -> Result<Opener<'static>, CryptoError> {
        let opened = open_team(key, r, t);
        crate::locked::wipe_stack();
        Ok(Opener::Team(opened?))
    }

    pub(crate) fn cipher(c: &murmurvault_client::types::CipherDto) -> Cipher {
        Cipher {
            ct: c.ct.clone(),
            nonce: c.nonce.clone(),
        }
    }

    pub(crate) fn data_key(ctx: &TeamKeyContext, row: &ApiSecret) -> Result<Key32, CryptoError> {
        team::secret_key_for(
            ctx,
            EntryKeys {
                uid: &row.uid,
                key_version: row.team.key_version,
                key_wrapped: row.team.key_wrapped.as_deref(),
                key_sealed: row.team.key_sealed.as_deref(),
            },
        )
    }

    /// A soft row's whole record (detail, copy).
    pub fn open_soft(&self, row: &ApiSecret) -> Result<SoftRecord, CryptoError> {
        let SecretPayload::Soft(c) = &row.payload else {
            return Err(CryptoError::Record);
        };
        match self {
            Self::Private(k) => private::open_soft(k, &row.uid, &Self::cipher(c)),
            Self::Team(ctx) => {
                let dek = Self::data_key(ctx, row)?;
                team::open_soft(&dek, ctx.vault_id, &row.uid, &Self::cipher(c))
            }
        }
    }

    fn open_top_meta(&self, row: &ApiSecret) -> Result<TopMeta, CryptoError> {
        let SecretPayload::Top { meta, .. } = &row.payload else {
            return Err(CryptoError::Record);
        };
        match self {
            Self::Private(k) => private::open_top_meta(k, &row.uid, &Self::cipher(meta)),
            Self::Team(ctx) => {
                let dek = Self::data_key(ctx, row)?;
                team::open_top_meta(&dek, ctx.vault_id, &row.uid, &Self::cipher(meta))
            }
        }
    }

    /// A row's record as an edit reads it (soft: the whole record; top:
    /// the meta), every key kept and nothing repaired
    /// ([`murmurvault_core::record::parse_doc`]).
    pub fn open_doc(&self, row: &ApiSecret) -> Result<RecordDoc, CryptoError> {
        match (&row.payload, self) {
            (SecretPayload::Soft(c), Self::Private(k)) if row.tier == "soft" => {
                private::open_soft_doc(k, &row.uid, &Self::cipher(c))
            }
            (SecretPayload::Soft(c), Self::Team(ctx)) if row.tier == "soft" => {
                let dek = Self::data_key(ctx, row)?;
                team::open_soft_doc(&dek, ctx.vault_id, &row.uid, &Self::cipher(c))
            }
            (SecretPayload::Top { meta, .. }, Self::Private(k)) if row.tier == "top" => {
                private::open_top_meta_doc(k, &row.uid, &Self::cipher(meta))
            }
            (SecretPayload::Top { meta, .. }, Self::Team(ctx)) if row.tier == "top" => {
                let dek = Self::data_key(ctx, row)?;
                team::open_top_meta_doc(&dek, ctx.vault_id, &row.uid, &Self::cipher(meta))
            }
            _ => Err(CryptoError::Record),
        }
    }

    pub fn item(&self, row: &ApiSecret) -> Result<Item, CryptoError> {
        let (tier, name, kind, username, url_host) = match row.tier.as_str() {
            "soft" => {
                let rec = self.open_soft(row)?;
                let login = rec.kind == "login";
                let field = |k: &str| {
                    login
                        .then(|| rec.fields.get(k))
                        .flatten()
                        .filter(|v| !v.expose().is_empty())
                };
                let username = field("username").cloned();
                let url_host = field("url").and_then(|u| host_of(u.expose()));
                (Tier::Soft, rec.name, rec.kind, username, url_host)
            }
            "top" => {
                let meta = self.open_top_meta(row)?;
                (Tier::Top, meta.name, meta.kind, None, None)
            }
            _ => return Err(CryptoError::Record),
        };
        if !SECRET_TYPES.contains(&kind.as_str()) {
            return Err(CryptoError::Record);
        }
        Ok(Item {
            id: row.id,
            uid: row.uid.clone(),
            tier,
            folded: SecretString::new(fold(name.expose())),
            folded_username: username.as_ref().map(|u| SecretString::new(fold(u.expose()))),
            kind,
            name,
            username,
            url_host,
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
            revision: row_revision(row),
        })
    }
}

/// An opaque revision of an encrypted row: changes whenever anything in it
/// does (ciphertext, keys, timestamps). `updatedAt` alone has one-second
/// resolution, so two edits within a second would share it.
pub fn row_revision(row: &ApiSecret) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(row).unwrap_or_default();
    Sha256::digest(&bytes)[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An opaque revision of a row's content only (tier and ciphertext), not
/// its keys: an edit checks this, so a key or grant change made meanwhile
/// (a rekey, access given or removed) doesn't refuse it; the edit is built
/// over the row's current keys.
pub fn content_revision(row: &ApiSecret) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(&(&row.tier, &row.payload)).unwrap_or_default();
    Sha256::digest(&bytes)[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Decrypt `rows` (newest first, as the cache returns them).
pub fn build(opener: &Opener<'_>, rows: &[ApiSecret]) -> VaultIndex {
    let mut index = VaultIndex::default();
    for row in rows {
        index.add(opener.item(row));
    }
    index
}

impl VaultIndex {
    /// One row's outcome: listed, or counted as skipped.
    pub fn add(&mut self, item: Result<Item, CryptoError>) {
        match item {
            Ok(item) => self.items.push(item),
            Err(_) => self.skipped += 1,
        }
    }
}

/// The host of a login URL (`https://Example.com:8443/x` → `example.com`),
/// also for bare `example.com/path`. Used for auto-type matching only.
pub fn host_of(url: &str) -> Option<SecretString> {
    let trimmed = url.trim();
    let rest = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    let host = host.trim_end_matches('.').to_lowercase();
    (!host.is_empty()).then(|| SecretString::new(host))
}

/// Case- and diacritic-insensitive folding (web `foldForSearch`): lower
/// case, Latin letters with diacritics to their base letter (ł → l, ß → ss).
pub fn fold(value: &str) -> String {
    // Room for the longest expansion up front: a reallocation would leave
    // a partial copy of a secret behind.
    let mut out = String::with_capacity(value.len() * 3);
    for c in value.chars().flat_map(char::to_lowercase) {
        match fold_char(c) {
            Some(s) => out.push_str(s),
            None if is_combining_mark(c) => {}
            None => out.push(c),
        }
    }
    out
}

fn is_combining_mark(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}')
}

/// Lower-case Latin-1 Supplement and Latin Extended-A letters → base.
fn fold_char(c: char) -> Option<&'static str> {
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' => "s",
        'ß' => "ss",
        'ţ' | 'ť' | 'ŧ' => "t",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

/// Shortest entry name that auto-type matches against a window title: a
/// one- or two-letter name would match nearly every window.
pub const MIN_TITLE_MATCH_CHARS: usize = 3;

/// The registrable domain (eTLD+1) of a host: `accounts.google.com` →
/// `google.com`, `www.bbc.co.uk` → `bbc.co.uk`. Hosts the public suffix
/// list has no domain for (`localhost`, an IP address) stand for
/// themselves.
pub fn registrable_domain(host: &str) -> Option<SecretString> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    // An address has no registrable part ("1.10" is not a domain).
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(SecretString::new(host.to_string()));
    }
    let domain = psl::domain_str(host).unwrap_or(host);
    Some(SecretString::new(domain.to_string()))
}

/// How a match may touch the text around it.
#[derive(Clone, Copy)]
enum Whole {
    /// A word: no letter or digit next to it, nor a dot or hyphen that
    /// joins it to one (`github.com`, `my-github`); a sentence's full stop
    /// is fine (`… to GitHub.`).
    Word,
    /// A domain: nothing joined after it (`github.com.evil.example`,
    /// `github.com-x`), no letter, digit or hyphen before it
    /// (`notgithub.com`, `my-github.com`), but a subdomain is fine
    /// (`login.github.com`: same registrable domain).
    Domain,
}

/// Whether `needle` occurs whole in `hay` (see [`Whole`]).
fn contains_whole(hay: &str, needle: &str, whole: Whole) -> bool {
    if needle.is_empty() {
        return false;
    }
    hay.match_indices(needle).any(|(at, _)| {
        let mut before = hay[..at].chars().rev();
        let mut after = hay[at + needle.len()..].chars();
        let (b1, b2) = (before.next(), before.next());
        let (a1, a2) = (after.next(), after.next());
        let alnum = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        // Dots (the ideographic ones too: IDNA reads them as dots), hyphens
        // and underscores join labels.
        let joiner = |c: Option<char>| matches!(c, Some('.' | '-' | '_' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}'));
        let hyphen = |c: Option<char>| matches!(c, Some('-' | '_'));
        match whole {
            Whole::Word => !alnum(b1) && !alnum(a1) && !(joiner(b1) && alnum(b2)) && !(joiner(a1) && alnum(a2)),
            Whole::Domain => !alnum(b1) && !hyphen(b1) && !alnum(a1) && !(joiner(a1) && alnum(a2)),
        }
    })
}

impl Item {
    /// Auto-type matching (plan Q12): a login whose name, or whose URL's
    /// registrable domain, appears in the window title. Case- and
    /// diacritic-insensitive; `folded_title` is [`fold`]ed. Other types
    /// never match: the global sequence types a username and a password.
    pub fn matches_title(&self, folded_title: &str) -> bool {
        if self.kind != "login" || folded_title.trim().is_empty() {
            return false;
        }
        let name = self.folded.expose().trim();
        // Whole words and whole domains: no letter, digit, dot or hyphen
        // may touch them, so `notgithub.com` and `github.com.evil.example`
        // name neither `GitHub` nor `github.com`. A bare host (`nas`) needs
        // the minimum length too.
        if name.chars().count() >= MIN_TITLE_MATCH_CHARS && contains_whole(folded_title, name, Whole::Word) {
            return true;
        }
        self.url_host
            .as_ref()
            .and_then(|h| registrable_domain(h.expose()))
            .is_some_and(|d| {
                let domain = zeroize::Zeroizing::new(fold(d.expose()));
                // An address or a bare host has no subdomains: whole word.
                let named = domain.contains('.') && domain.parse::<std::net::IpAddr>().is_err();
                let whole = if named { Whole::Domain } else { Whole::Word };
                domain.chars().count() >= MIN_TITLE_MATCH_CHARS && contains_whole(folded_title, &domain, whole)
            })
    }

    /// Auto-type matching by site, for a browser page whose address could
    /// be read: a login whose URL's registrable domain is `page_domain`
    /// (the page's, from [`registrable_domain`]), so any subdomain of the
    /// same site matches (`accounts.google.com` on `mail.google.com`).
    /// Case-insensitive. The name is not used: the page sets its title,
    /// and a login named "GitHub" says nothing about where it may be typed.
    /// Other types never match.
    pub fn matches_site(&self, page_domain: &str) -> bool {
        let page_domain = page_domain.trim().trim_end_matches('.');
        if self.kind != "login" || page_domain.is_empty() {
            return false;
        }
        self.url_host
            .as_ref()
            .and_then(|h| registrable_domain(h.expose()))
            .is_some_and(|d| d.expose().eq_ignore_ascii_case(page_domain))
    }

    /// Search over the name, the username and the URL host.
    pub fn matches(&self, folded_query: &str) -> bool {
        if folded_query.is_empty() {
            return true;
        }
        self.folded.expose().contains(folded_query)
            || self
                .folded_username
                .as_ref()
                .is_some_and(|u| u.expose().contains(folded_query))
            || self
                .url_host
                .as_ref()
                .is_some_and(|h| h.expose().contains(folded_query))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_like_the_web() {
        assert_eq!(fold("Łóżko"), "lozko");
        assert_eq!(fold("Straße"), "strasse");
        assert_eq!(fold("CAFE\u{0301}"), "cafe");
        assert_eq!(fold("Ærø"), "aero");
    }

    fn login(name: &str, url_host: Option<&str>, kind: &str) -> Item {
        Item {
            id: 1,
            uid: "u".into(),
            tier: Tier::Soft,
            kind: kind.into(),
            folded: SecretString::new(fold(name)),
            folded_username: None,
            name: SecretString::new(name.into()),
            username: None,
            url_host: url_host.map(|h| SecretString::new(h.into())),
            created_at: None,
            updated_at: None,
            revision: "r".into(),
        }
    }

    #[test]
    fn registrable_domains() {
        let d = |h: &str| registrable_domain(h).map(|s| s.expose().to_string());
        assert_eq!(d("accounts.google.com").as_deref(), Some("google.com"));
        assert_eq!(d("www.bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(d("github.com").as_deref(), Some("github.com"));
        assert_eq!(d("localhost").as_deref(), Some("localhost"));
        assert_eq!(d("192.168.1.10").as_deref(), Some("192.168.1.10"));
        assert_eq!(d("::1").as_deref(), Some("::1"));
        assert_eq!(d(" ").as_deref(), None);
    }

    #[test]
    fn titles_match_by_name_or_registrable_domain() {
        let title = |t: &str| fold(t);
        let gh = login("GitHub", Some("github.com"), "login");
        assert!(gh.matches_title(&title("Sign in to GitHub · GitHub - Google Chrome")));
        let google = login("Work mail", Some("accounts.google.com"), "login");
        assert!(google.matches_title(&title("Sign in – Google Accounts — google.com")));
        assert!(!google.matches_title(&title("Inbox — Fastmail")));
        // Case and diacritics don't matter.
        let bank = login("Bank Śląski", None, "login");
        assert!(bank.matches_title(&title("BANK SLASKI – logowanie")));
        // Too short to match on its name alone.
        assert!(!login("Me", None, "login").matches_title(&title("Messages")));
        // Only logins: the sequence types a username and a password.
        assert!(!login("GitHub", None, "api_key").matches_title(&title("GitHub")));
        // An empty title matches nothing.
        assert!(!gh.matches_title(""));
        // Whole words and whole domains only.
        assert!(!gh.matches_title(&title("notgithub.com - Sign in")));
        assert!(!gh.matches_title(&title("github.com.evil.example - Sign in")));
        assert!(!gh.matches_title(&title("my-github.com")));
        assert!(gh.matches_title(&title("https://github.com/login")));
        // A subdomain names the same site; a sentence may end after a name.
        assert!(gh.matches_title(&title("login.github.com - Sign in")));
        assert!(login("Work", Some("mail.google.com"), "login").matches_title(&title("mail.google.com - Inbox")));
        assert!(login("GitHub", None, "login").matches_title(&title("Sign in to GitHub.")));
        assert!(!login("GitHub", None, "login").matches_title(&title("github.company.example")));
        assert!(!gh.matches_title(&title("github.com_login.evil.example")));
        assert!(!gh.matches_title(&title("github.com\u{3002}evil.example")));
        assert!(!login("Box", Some("10.0.0.1"), "login").matches_title(&title("1.10.0.0.1")));
        assert!(!login("Box", Some("10.0.0.1"), "login").matches_title(&title("v2.10.0.0.1")));
        assert!(!login("Git", None, "login").matches_title(&title("Digital Ocean")));
        assert!(!login("Mail", None, "login").matches_title(&title("Gmail")));
        assert!(login("Mail", None, "login").matches_title(&title("Mail — Inbox")));
        let mail = login("Work", Some("mail.google.com"), "login");
        assert!(mail.matches_title(&title("Inbox - me@google.com - Gmail")));
        // Short bare hosts and longer addresses don't match.
        assert!(!login("Router", Some("pi"), "login").matches_title(&title("pi - Raspberry")));
        assert!(login("Storage", Some("nas"), "login").matches_title(&title("NAS - Synology")));
        assert!(!login("Box", Some("10.0.0.1"), "login").matches_title(&title("10.0.0.11 admin")));
        assert!(login("Box", Some("10.0.0.1"), "login").matches_title(&title("10.0.0.1 admin")));
    }

    #[test]
    fn sites_match_by_registrable_domain_only() {
        let site = |host: &str| registrable_domain(host).unwrap().expose().to_string();
        let google = login("Work mail", Some("accounts.google.com"), "login");
        assert!(
            google.matches_site(&site("mail.google.com")),
            "a subdomain of the same site"
        );
        assert!(google.matches_site(&site("google.com")));
        assert!(google.matches_site("GOOGLE.COM"));
        assert!(!google.matches_site(&site("google.co.uk")), "another site");
        assert!(!google.matches_site(&site("google.com.evil.example")));
        assert!(!google.matches_site(""));
        // The name says nothing about where a login may be typed.
        assert!(!login("github.com", None, "login").matches_site("github.com"));
        // Not on the public suffix list: whole hosts.
        let bbc = login("BBC", Some("www.bbc.co.uk"), "login");
        assert!(bbc.matches_site(&site("account.bbc.co.uk")));
        assert!(!bbc.matches_site(&site("co.uk")));
        // Addresses and bare hosts stand for themselves.
        let router = login("Router", Some("192.168.1.1"), "login");
        assert!(router.matches_site(&site("192.168.1.1")));
        assert!(!router.matches_site(&site("192.168.1.10")));
        let dev = login("Dev", Some("localhost"), "login");
        assert!(dev.matches_site(&site("localhost")));
        assert!(!dev.matches_site(&site("example.com")));
        assert!(!router.matches_site(&site("localhost")));
        // Only logins.
        assert!(!login("Key", Some("github.com"), "api_key").matches_site("github.com"));
        assert!(!login("Note", Some("github.com"), "secure_note").matches_site("github.com"));
    }

    #[test]
    fn hosts() {
        let h = |u: &str| host_of(u).map(|s| s.expose().to_string());
        assert_eq!(h("https://Example.com:8443/login?x").as_deref(), Some("example.com"));
        assert_eq!(h("example.com/path").as_deref(), Some("example.com"));
        assert_eq!(
            h("https://user:pw@sub.example.org./").as_deref(),
            Some("sub.example.org")
        );
        assert_eq!(h("https://[::1]:3000/").as_deref(), Some("::1"));
        assert_eq!(h("  ").as_deref(), None);
    }

    /// The web's team golden vectors (vendored in crates/core): both access
    /// paths (vault key, own sealed key) open the same entries.
    #[test]
    fn team_entries_open_through_either_access_path() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../core/tests/fixtures/team-crypto-vectors.json")).unwrap();
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let member_key = Key32::from_slice(&hex(v["keys"]["member_key_hex"].as_str().unwrap())).unwrap();
        let m = &v["membership"];
        let vault_id = v["vault_id"].as_u64().unwrap();
        let state_for = |scope: &str| -> VaultState {
            serde_json::from_value(serde_json::json!({
                "id": vault_id, "kind": "team", "name": "T", "position": 0, "topEnabled": true, "topSecretsTotal": 1,
                "autoLockMinutes": 5, "topWindowSeconds": 180, "topWindowExpiresAt": null,
                "mkWrappedByPassphrase": m["mk_wrapped_by_passphrase"], "verifier": m["verifier"],
                "kdf": {"salt": m["kdf_salt"], "params": m["kdf_params"]}, "wrappers": [],
                "team": {"keyVersion": 1, "rekeyRequired": false, "ownerName": "O",
                  "member": {"id": v["member_id"], "role": "member", "scope": scope, "permission": "edit",
                    "status": "active", "identitySeedWrapped": m["identity_seed_wrapped"],
                    "boxPublicKey": m["box_public_key"], "signPublicKey": m["sign_public_key"],
                    "topPublicKey": null, "topPublicKeySignature": null,
                    "vaultKeySealed": if scope == "vault" { m["vault_key_sealed"].clone() } else { serde_json::Value::Null },
                    "vaultTopKeySealed": null},
                  "can": {"create": true, "edit": true, "delete": true, "manageAccess": false}}
            }))
            .unwrap()
        };
        let rows_for = |sealed: bool| -> Vec<ApiSecret> {
            v["secrets"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let payload = if s["tier"] == "soft" {
                        s["payload"].clone()
                    } else {
                        serde_json::json!({"meta": s["payload"]["meta"], "hasValue": true})
                    };
                    serde_json::from_value(serde_json::json!({
                        "id": i + 1, "uid": s["uid"], "tier": s["tier"], "payload": payload,
                        "createdAt": null, "updatedAt": null, "keyVersion": s["key_version"],
                        "keyWrapped": if sealed { serde_json::Value::Null } else { s["key_wrapped"].clone() },
                        "keySealed": if sealed { s["key_sealed"].clone() } else { serde_json::Value::Null },
                        "grantees": []
                    }))
                    .unwrap()
                })
                .collect()
        };
        let r = VaultRef::team(vault_id);
        for (scope, sealed) in [("vault", false), ("selected", true)] {
            let state = state_for(scope);
            murmurvault_core::private::check_verifier(&member_key, &state.verifier).unwrap();
            let opener = Opener::new(&member_key, r, &state).unwrap();
            let idx = build(&opener, &rows_for(sealed));
            assert_eq!(idx.skipped, 0, "{scope}");
            let names: Vec<&str> = idx.items.iter().map(|i| i.name.expose()).collect();
            assert_eq!(names, vec!["Shared deploy key", "Root AWS account"], "{scope}");
            assert_eq!(idx.items[1].tier, Tier::Top);
            assert!(idx.items[1].username.is_none(), "top values stay sealed");
        }
        // A selected member without its own sealed key can't open entries.
        let opener = Opener::new(&member_key, r, &state_for("selected")).unwrap();
        assert_eq!(build(&opener, &rows_for(false)).skipped, 2);
    }

    #[test]
    fn a_row_revision_moves_with_the_ciphertext_not_just_the_timestamp() {
        let row: ApiSecret = serde_json::from_value(serde_json::json!({
            "id": 1, "uid": "u1", "tier": "soft", "payload": {"ct": "a", "nonce": "n"},
            "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z"
        }))
        .unwrap();
        let mut edited = row.clone();
        edited.payload = serde_json::from_value(serde_json::json!({"ct": "b", "nonce": "n"})).unwrap();
        assert_eq!(row_revision(&row), row_revision(&row.clone()));
        assert_ne!(row_revision(&row), row_revision(&edited), "same second, new ciphertext");
    }
}
