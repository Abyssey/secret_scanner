use std::borrow::Cow;

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JwtValidity {
    NotJwt,
    InactiveOrNonAuth,
    ActiveShortLived,
    ActiveLongLivedOrPermanent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JwtTypKind {
    None,
    Other,
    NonAuthProfile,
    IdToken,
}

struct BorrowedKey<'de>(Cow<'de, str>);

impl<'de> serde::Deserialize<'de> for BorrowedKey<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = BorrowedKey<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key string")
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Borrowed(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(BorrowedKey(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(KeyVisitor)
    }
}

const JWT_AUTH_CLAIM_KEYS: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "nbf",
    "jti",
    "client_id",
    "clientid",
    "azp",
    "email",
    "uid",
    "user_id",
    "userid",
    "account_id",
    "accountid",
    "tenant",
    "tenant_id",
    "tenantid",
    "org",
    "org_id",
    "orgid",
    "member_id",
    "memberid",
    "app_id",
    "appid",
    "user",
    "username",
    "admin",
    "is_admin",
    "isadmin",
    "service",
    "groups",
    "authorities",
    "claims",
    "acct",
    "cid",
];

fn is_jwt_auth_claim_key(key: &str) -> bool {
    let k = key.trim();
    JWT_AUTH_CLAIM_KEYS
        .iter()
        .any(|known| k.eq_ignore_ascii_case(known))
        || k.ends_with("/claims")
        || k.ends_with("/auth")
}

struct OptAlgVal(Option<bool>);

impl<'de> serde::Deserialize<'de> for OptAlgVal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptAlgVal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("alg string or ignored JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.is_empty() {
                    Ok(OptAlgVal(None))
                } else {
                    Ok(OptAlgVal(Some(v.eq_ignore_ascii_case("none"))))
                }
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptAlgVal(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptAlgVal(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptAlgVal(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct OptTypVal(JwtTypKind);

impl<'de> serde::Deserialize<'de> for OptTypVal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptTypVal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("typ string or ignored JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.is_empty() {
                    return Ok(OptTypVal(JwtTypKind::None));
                }
                let norm =
                    if v.len() >= 12 && v.as_bytes()[..12].eq_ignore_ascii_case(b"application/") {
                        &v[12..]
                    } else {
                        v
                    };
                let kind = if norm.eq_ignore_ascii_case("userinfo+jwt")
                    || norm.eq_ignore_ascii_case("secevent+jwt")
                    || norm.eq_ignore_ascii_case("logout+jwt")
                {
                    JwtTypKind::NonAuthProfile
                } else if norm.eq_ignore_ascii_case("id_token+jwt") {
                    JwtTypKind::IdToken
                } else {
                    JwtTypKind::Other
                };
                Ok(OptTypVal(kind))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptTypVal(JwtTypKind::None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptTypVal(JwtTypKind::None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct JwtHeaderClaims {
    has_alg: bool,
    alg_is_none: bool,
    typ_kind: JwtTypKind,
}

impl<'de> serde::Deserialize<'de> for JwtHeaderClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HeaderVisitor;
        impl<'de> serde::de::Visitor<'de> for HeaderVisitor {
            type Value = JwtHeaderClaims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JWT JSON header object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = JwtHeaderClaims {
                    has_alg: false,
                    alg_is_none: false,
                    typ_kind: JwtTypKind::None,
                };
                while let Some(BorrowedKey(key)) = map.next_key::<BorrowedKey<'de>>()? {
                    match key.as_ref() {
                        "alg" => {
                            if let Some(is_none) = map.next_value::<OptAlgVal>()?.0 {
                                out.has_alg = true;
                                out.alg_is_none = is_none;
                            }
                        }
                        "typ" => {
                            out.typ_kind = map.next_value::<OptTypVal>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(HeaderVisitor)
    }
}

struct OptEpochSecs(Option<u64>);

impl<'de> serde::Deserialize<'de> for OptEpochSecs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EpochVisitor;
        impl<'de> serde::de::Visitor<'de> for EpochVisitor {
            type Value = OptEpochSecs;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("numeric epoch timestamp or ignored value")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(normalize_jwt_epoch_i64(v)))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(
                    i64::try_from(v).ok().and_then(normalize_jwt_epoch_i64),
                ))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if v.is_finite() && v > 0.0 && v < (i64::MAX as f64) {
                    Ok(OptEpochSecs(normalize_jwt_epoch_i64(v as i64)))
                } else {
                    Ok(OptEpochSecs(None))
                }
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptEpochSecs(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptEpochSecs(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptEpochSecs(None))
            }
        }
        deserializer.deserialize_any(EpochVisitor)
    }
}

fn normalize_jwt_epoch_i64(raw: i64) -> Option<u64> {
    if raw <= 0 {
        return None;
    }
    if raw > 100_000_000_000 {
        Some((raw / 1000) as u64)
    } else {
        Some(raw as u64)
    }
}

struct JwtPayloadClaims {
    exp_secs: Option<u64>,
    iat_secs: Option<u64>,
    has_auth_claim: bool,
    has_at_hash: bool,
    has_role_or_scope: bool,
}

impl<'de> serde::Deserialize<'de> for JwtPayloadClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PayloadVisitor;
        impl<'de> serde::de::Visitor<'de> for PayloadVisitor {
            type Value = JwtPayloadClaims;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JWT JSON payload object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = JwtPayloadClaims {
                    exp_secs: None,
                    iat_secs: None,
                    has_auth_claim: false,
                    has_at_hash: false,
                    has_role_or_scope: false,
                };
                while let Some(BorrowedKey(key)) = map.next_key::<BorrowedKey<'de>>()? {
                    match key.as_ref() {
                        "exp" => {
                            out.has_auth_claim = true;
                            out.exp_secs = map.next_value::<OptEpochSecs>()?.0;
                        }
                        "iat" => {
                            out.has_auth_claim = true;
                            out.iat_secs = map.next_value::<OptEpochSecs>()?.0;
                        }
                        "at_hash" => {
                            out.has_auth_claim = true;
                            out.has_at_hash = true;
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        "role" | "roles" | "scope" | "scp" | "permissions" | "perms" => {
                            out.has_auth_claim = true;
                            out.has_role_or_scope = true;
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                        other => {
                            if is_jwt_auth_claim_key(other) {
                                out.has_auth_claim = true;
                            }
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(PayloadVisitor)
    }
}

fn is_valid_jwt_sig_segment(sig_b64: &str) -> bool {
    let pad_len = sig_b64.bytes().rev().take_while(|&b| b == b'=').count();
    if pad_len > 2 || (pad_len > 0 && !sig_b64.len().is_multiple_of(4)) {
        return false;
    }
    let body = &sig_b64[..sig_b64.len() - pad_len];
    body.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn classify_jwt(token: &str, now_secs: u64) -> JwtValidity {
    if !token.starts_with("eyJ") {
        return JwtValidity::NotJwt;
    }
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return JwtValidity::NotJwt;
    };
    if hdr_b64.len() < 8
        || pay_b64.len() < 8
        || hdr_b64.len() > 4096
        || pay_b64.len() > 16384
        || !is_valid_jwt_sig_segment(sig_b64)
    {
        return JwtValidity::NotJwt;
    }
    let Some(hdr_bytes) = decode_jwt_base64url(hdr_b64) else {
        return JwtValidity::NotJwt;
    };
    let Ok(hdr) = serde_json::from_slice::<JwtHeaderClaims>(&hdr_bytes) else {
        return JwtValidity::NotJwt;
    };
    if !hdr.has_alg && hdr.typ_kind == JwtTypKind::None {
        return JwtValidity::NotJwt;
    }
    let sig_min_len = if hdr.alg_is_none && sig_b64.is_empty() {
        0
    } else {
        10
    };
    if sig_b64.len() < sig_min_len {
        return JwtValidity::NotJwt;
    }

    // Validate payload JSON object BEFORE classifying as InactiveOrNonAuth.
    let Some(pay_bytes) = decode_jwt_base64url(pay_b64) else {
        return JwtValidity::NotJwt;
    };
    let Ok(pay) = serde_json::from_slice::<JwtPayloadClaims>(&pay_bytes) else {
        return JwtValidity::NotJwt;
    };

    if hdr.alg_is_none
        || hdr.typ_kind == JwtTypKind::NonAuthProfile
        || (hdr.typ_kind == JwtTypKind::None && !pay.has_auth_claim)
    {
        return JwtValidity::InactiveOrNonAuth;
    }

    if let Some(validity) = classify_jwt_lifetime(&pay, now_secs) {
        return validity;
    }

    if hdr.typ_kind == JwtTypKind::IdToken || (pay.has_at_hash && !pay.has_role_or_scope) {
        return JwtValidity::ActiveShortLived;
    }

    JwtValidity::ActiveLongLivedOrPermanent
}

fn classify_jwt_lifetime(pay: &JwtPayloadClaims, now_secs: u64) -> Option<JwtValidity> {
    if now_secs < 1_700_000_000 {
        return None;
    }
    let exp_secs = pay.exp_secs?;
    if exp_secs.saturating_add(86_400) < now_secs {
        return Some(JwtValidity::InactiveOrNonAuth);
    }
    if exp_secs < now_secs {
        return Some(JwtValidity::ActiveShortLived);
    }
    let seven_days = 7 * 86_400;
    if exp_secs <= now_secs.saturating_add(seven_days)
        && pay
            .iat_secs
            .is_none_or(|iat| exp_secs.saturating_sub(iat) <= seven_days)
    {
        return Some(JwtValidity::ActiveShortLived);
    }
    None
}

pub(crate) fn decode_jwt_base64url(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let pad_len = input.bytes().rev().take_while(|&b| b == b'=').count();
    if pad_len > 2 || (pad_len > 0 && !input.len().is_multiple_of(4)) {
        return None;
    }
    let body = &input[..input.len() - pad_len];
    if body.is_empty() || body.len() % 4 == 1 {
        return None;
    }
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() * 3 / 4));
    for b in body.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}
