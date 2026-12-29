use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE: &str = "glicc_session";

pub fn sign_session(username: &str, secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(username.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{username}.{sig}")
}

pub fn verify_session(token: &str, expected_user: &str, secret: &str) -> bool {
    let expected = sign_session(expected_user, secret);
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_cookie(cookie_header: Option<&str>, name: &str) -> Option<String> {
    let header = cookie_header?;
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let tok = sign_session("kur", "super-secret");
        assert!(verify_session(&tok, "kur", "super-secret"));
        assert!(!verify_session(&tok, "other", "super-secret"));
        assert!(!verify_session(&tok, "kur", "wrong-secret"));
        assert!(!verify_session(&format!("{tok}x"), "kur", "super-secret"));
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn extract_cookie_parses_header() {
        let hdr = Some("foo=bar; glicc_session=tok.123; baz=qux");
        assert_eq!(extract_cookie(hdr, SESSION_COOKIE).as_deref(), Some("tok.123"));
        assert_eq!(extract_cookie(hdr, "missing"), None);
        assert_eq!(extract_cookie(None, SESSION_COOKIE), None);
    }
}
