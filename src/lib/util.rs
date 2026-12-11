use sha2::Digest;

// SECURITY: plain percent-decoding of a URL path. The previous implementation
// used application/x-www-form-urlencoded parsing, which silently dropped '='
// and '&' and turned '+' into ' ', so e.g. "/.=./" decoded to "/../" and
// slipped past the literal ".." filter on the raw request.
pub fn url_decode(url: &[u8]) -> String {
    percent_encoding::percent_decode(url)
        .decode_utf8_lossy()
        .into_owned()
}

// True if the decoded path contains a ".." component (after splitting on '/').
pub fn has_parent_component(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..")
}

pub fn fingerhex(x509: &[u8]) -> String {
    let mut finger = sha2::Sha256::new();
    finger.update(&x509);
    let finger = finger.finalize();
    let mut hex: String = String::from("SHA256:");
    for f in finger {
        hex.push_str(&format!("{:02X}", f));
    }
    hex
}
