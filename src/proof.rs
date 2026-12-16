//! Checks the proof JWT that the browser signs with the session key.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;

use crate::protocol::JWT_TYPE;

const MIN_RSA_BITS: usize = 2048;

#[derive(Debug, PartialEq)]
pub enum ProofError {
  Malformed(String),
  WrongType,
  UnsupportedAlgorithm,
  /// The registration proof has no key, or a refresh proof brings one.
  WrongKeyPresence,
  /// The key does not match the algorithm, or it is too weak.
  UnsuitableKey,
  BadSignature,
  /// The registration proof does not carry the authorization of the registration header.
  MissingAuthorization,
}

impl std::fmt::Display for ProofError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      ProofError::Malformed(reason) => write!(f, "malformed proof: {reason}"),
      ProofError::WrongType => write!(f, "the proof is not a {JWT_TYPE}"),
      ProofError::UnsupportedAlgorithm => write!(f, "unsupported algorithm"),
      ProofError::WrongKeyPresence => write!(f, "the key is missing or not allowed here"),
      ProofError::UnsuitableKey => write!(f, "the key does not fit the algorithm"),
      ProofError::BadSignature => write!(f, "the signature does not verify"),
      ProofError::MissingAuthorization => write!(f, "the proof has no authorization"),
    }
  }
}

#[derive(Deserialize)]
struct Claims {
  jti: String,
  authorization: Option<String>,
}

/// A proof whose signature verified.
#[derive(Debug)]
pub struct Proof {
  pub algorithm: Algorithm,
  /// The challenge that was signed.
  pub challenge: String,
  /// The session key, from the registration proof.
  pub key: Option<Jwk>,
}

/// A registration proof carries its key and the authorization of the registration header. The
/// browser sends the authorization only in the signed claims, not in a request header.
pub fn verify_registration(token: &str) -> Result<(Proof, String), ProofError> {
  let header = checked_header(token)?;
  let key = header.jwk.ok_or(ProofError::WrongKeyPresence)?;
  let (algorithm, claims) = verify(token, header.alg, &key)?;
  let authorization = claims
    .authorization
    .ok_or(ProofError::MissingAuthorization)?;
  let proof = Proof {
    algorithm,
    challenge: claims.jti,
    key: Some(key),
  };
  Ok((proof, authorization))
}

/// A refresh proof is signed with the key of the registration, and must not carry a key.
pub fn verify_refresh(token: &str, key: &Jwk, algorithm: Algorithm) -> Result<Proof, ProofError> {
  let header = checked_header(token)?;
  if header.jwk.is_some() {
    return Err(ProofError::WrongKeyPresence);
  }
  if header.alg != algorithm {
    return Err(ProofError::UnsupportedAlgorithm);
  }
  let (algorithm, claims) = verify(token, header.alg, key)?;
  Ok(Proof {
    algorithm,
    challenge: claims.jti,
    key: None,
  })
}

fn checked_header(token: &str) -> Result<jsonwebtoken::Header, ProofError> {
  // `none` and other algorithms jsonwebtoken does not know fail here.
  let header = decode_header(token).map_err(|e| ProofError::Malformed(e.to_string()))?;
  if header.typ.as_deref() != Some(JWT_TYPE) {
    return Err(ProofError::WrongType);
  }
  if !matches!(
    header.alg,
    Algorithm::ES256 | Algorithm::ES384 | Algorithm::RS256
  ) {
    return Err(ProofError::UnsupportedAlgorithm);
  }
  Ok(header)
}

fn verify(token: &str, algorithm: Algorithm, key: &Jwk) -> Result<(Algorithm, Claims), ProofError> {
  check_key(key, algorithm)?;
  let decoding_key = DecodingKey::from_jwk(key).map_err(|_| ProofError::UnsuitableKey)?;
  let mut validation = Validation::new(algorithm);
  // The draft defines neither an expiry nor an audience. The single-use challenge limits replay.
  validation.required_spec_claims.clear();
  validation.validate_exp = false;
  validation.validate_aud = false;
  let data = decode::<Claims>(token, &decoding_key, &validation).map_err(|e| match e.kind() {
    jsonwebtoken::errors::ErrorKind::InvalidSignature => ProofError::BadSignature,
    _ => ProofError::Malformed(e.to_string()),
  })?;
  Ok((algorithm, data.claims))
}

fn check_key(key: &Jwk, algorithm: Algorithm) -> Result<(), ProofError> {
  let suitable = match (&key.algorithm, algorithm) {
    (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => ec.curve == EllipticCurve::P256,
    (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES384) => ec.curve == EllipticCurve::P384,
    (AlgorithmParameters::RSA(rsa), Algorithm::RS256) => URL_SAFE_NO_PAD
      .decode(&rsa.n)
      .is_ok_and(|modulus| modulus.len() * 8 >= MIN_RSA_BITS),
    _ => false,
  };
  if suitable {
    Ok(())
  } else {
    Err(ProofError::UnsuitableKey)
  }
}
