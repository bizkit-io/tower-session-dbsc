//! Header names and formats of the DBSC draft (W3C Editor's Draft, 14 December 2026). The draft
//! is still changing, so everything that depends on its wording is kept here.

use serde::Serialize;

pub const REGISTRATION: &str = "secure-session-registration";
pub const CHALLENGE: &str = "secure-session-challenge";
pub const RESPONSE: &str = "secure-session-response";
pub const SESSION_ID: &str = "sec-secure-session-id";
pub const SKIPPED: &str = "secure-session-skipped";
pub const JWT_TYPE: &str = "dbsc+jwt";

/// Only these are allowed to appear in the registration header. `none` is never offered.
pub const ALGORITHMS: [&str; 3] = ["ES256", "ES384", "RS256"];

/// Serializes an sf-string. The values are base64url tokens and paths, but quotes and
/// backslashes are escaped anyway.
pub fn sf_string(value: &str) -> String {
  let mut quoted = String::with_capacity(value.len() + 2);
  quoted.push('"');
  for character in value.chars() {
    if character == '"' || character == '\\' {
      quoted.push('\\');
    }
    quoted.push(character);
  }
  quoted.push('"');
  quoted
}

/// Parses a header value that is a single sf-string, without parameters.
pub fn parse_sf_string(value: &str) -> Option<String> {
  let inner = value.trim().strip_prefix('"')?.strip_suffix('"')?;
  let mut parsed = String::with_capacity(inner.len());
  let mut characters = inner.chars();
  while let Some(character) = characters.next() {
    match character {
      '\\' => match characters.next()? {
        escaped @ ('"' | '\\') => parsed.push(escaped),
        _ => return None,
      },
      '"' => return None,
      ' '..='~' => parsed.push(character),
      _ => return None,
    }
  }
  Some(parsed)
}

/// `Secure-Session-Registration: (ES256 ES384 RS256);path="...";challenge="...";authorization="..."`
pub fn registration_header(path: &str, challenge: &str, authorization: &str) -> String {
  format!(
    "({});path={};challenge={};authorization={}",
    ALGORITHMS.join(" "),
    sf_string(path),
    sf_string(challenge),
    sf_string(authorization)
  )
}

/// The reasons in `Secure-Session-Skipped: unreachable;session_identifier="...", server_error`,
/// with unknown ones as `other`, so that metric labels stay few.
pub fn skipped_reasons(value: &str) -> impl Iterator<Item = &'static str> + '_ {
  value.split(',').map(
    |item| match item.split(';').next().unwrap_or_default().trim() {
      "unreachable" => "unreachable",
      "server_error" => "server_error",
      "quota_exceeded" => "quota_exceeded",
      _ => "other",
    },
  )
}

/// `Secure-Session-Challenge: "...";id="..."`
pub fn challenge_header(challenge: &str, session_id: &str) -> String {
  format!("{};id={}", sf_string(challenge), sf_string(session_id))
}

/// The JSON that registration returns, and that ends a session when `continue` is false.
#[derive(Serialize)]
pub struct SessionInstructions<'a> {
  pub session_identifier: &'a str,
  pub refresh_url: &'a str,
  pub scope: Scope<'a>,
  pub credentials: [Credential<'a>; 1],
}

#[derive(Clone, Serialize)]
pub struct Scope<'a> {
  pub origin: &'a str,
  pub include_site: bool,
  pub scope_specification: &'a [ScopeRule],
}

#[derive(Clone, Debug, Serialize)]
pub struct ScopeRule {
  /// `include` or `exclude`.
  #[serde(rename = "type")]
  pub kind: &'static str,
  pub domain: String,
  pub path: String,
}

#[derive(Serialize)]
pub struct Credential<'a> {
  #[serde(rename = "type")]
  pub kind: &'static str,
  pub name: &'a str,
  pub attributes: &'a str,
}

pub const END_SESSION: &str = r#"{"continue":false}"#;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn round_trips_sf_strings() {
    for value in ["", "abc-_09", "with \"quotes\" and \\"] {
      assert_eq!(parse_sf_string(&sf_string(value)).as_deref(), Some(value));
    }
    assert_eq!(parse_sf_string(" \"padded\" ").as_deref(), Some("padded"));
    for invalid in [
      "unquoted",
      "\"open",
      "\"a\"b\"",
      "\"bad \\n escape\"",
      "\"tab\t\"",
    ] {
      assert_eq!(parse_sf_string(invalid), None, "{invalid}");
    }
  }

  #[test]
  fn formats_the_headers_like_the_draft() {
    assert_eq!(
      registration_header("/api/dbsc/register", "c1", "a1"),
      r#"(ES256 ES384 RS256);path="/api/dbsc/register";challenge="c1";authorization="a1""#
    );
    assert_eq!(challenge_header("c2", "s1"), r#""c2";id="s1""#);
  }

  #[test]
  fn reads_the_skipped_reasons() {
    let reasons: Vec<_> = skipped_reasons(
      r#"unreachable;session_identifier="1", server_error ,quota_exceeded, made_up;x=1"#,
    )
    .collect();
    assert_eq!(
      reasons,
      ["unreachable", "server_error", "quota_exceeded", "other"]
    );
  }
}
