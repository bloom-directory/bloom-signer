//! Agent-visible handles for saved records and exact private release terms.
use crate::Token;
use serde::{Deserialize, Serialize};

/// What a saved value means. A fill needs the meaning to find its form field,
/// and Signer needs it to know which values are secret.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordField {
    GivenName,
    FamilyName,
    BornOn,
    Gender,
    Nationality,
    Email,
    Phone,
    DocumentKind,
    DocumentNumber,
    DocumentCountry,
    DocumentExpiry,
    AddressLine1,
    AddressLine2,
    City,
    Region,
    PostalCode,
    Country,
}

impl RecordField {
    /// Identity-document fields.
    pub fn is_document(self) -> bool {
        matches!(
            self,
            Self::DocumentKind
                | Self::DocumentNumber
                | Self::DocumentCountry
                | Self::DocumentExpiry
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPublic {
    pub record_id: Token,
    pub label: String,
    pub fields: Vec<RecordField>,
    /// Random token regenerated on every save so callers detect replacement.
    pub revision: String,
}

/// An `https` origin exactly as the browser serializes it: no path, query,
/// fragment or credentials.
pub fn is_https_origin(value: &str) -> bool {
    value.len() <= 256
        && url::Url::parse(value).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.origin().ascii_serialization() == value
        })
}
