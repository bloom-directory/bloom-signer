//! Agent-visible handles for saved records and exact private release terms.
use crate::{Digest32, ProtocolError, ProtocolErrorCode, Token};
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
    Username,
    Password,
    /// The one value of an item.
    Value,
}

impl RecordField {
    /// Identity-document fields. Only the document number may be typed on a
    /// page the agent reads, where Checkout hides it; the rest are released
    /// only into the private view.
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// Who a person is and where they live.
    Person,
    /// A username and password for one site.
    Login,
    /// One named value the person chose to keep, such as a tax ID. Checkout
    /// hides it from the agent wherever it types it.
    Item,
}

impl RecordKind {
    pub fn allows(self, field: RecordField) -> bool {
        use RecordField::*;
        match self {
            Self::Person => !matches!(field, Username | Password | Value),
            Self::Login => matches!(field, Username | Password),
            Self::Item => field == Value,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPublic {
    pub record_id: Token,
    pub kind: RecordKind,
    pub label: String,
    /// The only site a login is ever released to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub fields: Vec<RecordField>,
    /// Random token regenerated on every save so callers detect replacement.
    pub revision: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FillScope {
    pub origin: String,
    pub frame_origins: Vec<String>,
    /// Fresh private-browser document/mapping binding, not an agent URL.
    pub document_binding: Digest32,
    pub fields: Vec<RecordField>,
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

impl FillScope {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let fields: std::collections::BTreeSet<_> = self.fields.iter().collect();
        let frames: std::collections::BTreeSet<_> = self.frame_origins.iter().collect();
        if !is_https_origin(&self.origin)
            || self.frame_origins.is_empty()
            || self.frame_origins.len() > 8
            || frames.len() != self.frame_origins.len()
            || self.frame_origins.iter().any(|s| !is_https_origin(s))
            || self.fields.is_empty()
            || self.fields.len() > 17
            || fields.len() != self.fields.len()
        {
            return Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "invalid record fill scope",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_rejects_duplicate_fields_and_non_origin_urls() {
        let base = FillScope {
            origin: "https://airline.example".into(),
            frame_origins: vec!["https://airline.example".into()],
            document_binding: Digest32::from_bytes([1; 32]),
            fields: vec![RecordField::GivenName],
        };
        assert!(base.validate().is_ok());
        for origin in [
            "http://airline.example",
            "https://airline.example/path",
            "https://user@airline.example",
            "https://airline.example?token=private",
        ] {
            let mut s = base.clone();
            s.origin = origin.into();
            assert!(s.validate().is_err());
        }
        let mut s = base.clone();
        s.fields.push(RecordField::GivenName);
        assert!(s.validate().is_err());
        let mut s = base.clone();
        s.frame_origins.clear();
        assert!(s.validate().is_err());
        let mut s = base;
        s.frame_origins.push("https://airline.example".into());
        assert!(s.validate().is_err());
    }
    #[test]
    fn each_kind_allows_only_its_own_fields() {
        assert!(RecordKind::Person.allows(RecordField::PostalCode));
        assert!(!RecordKind::Person.allows(RecordField::Password));
        assert!(RecordKind::Login.allows(RecordField::Password));
        assert!(!RecordKind::Login.allows(RecordField::Email));
    }
}
