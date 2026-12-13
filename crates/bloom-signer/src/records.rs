//! Record plaintext exists only inside custody or encrypted browser output.
use bloom_signer_api::{ProtocolError, ProtocolErrorCode, RecordField, RecordKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A saved record's private values, by field.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct RecordDetails(pub BTreeMap<RecordField, Zeroizing<String>>);

fn valid_date(s: &str) -> bool {
    bloom_signer_api::is_calendar_date(s)
        && s.get(..4)
            .and_then(|year| year.parse::<u32>().ok())
            .is_some_and(|year| year >= 1900)
}

impl RecordDetails {
    pub fn value(&self, field: RecordField) -> Option<&str> {
        self.0.get(&field).map(|v| v.as_str())
    }
    pub fn fields(&self) -> Vec<RecordField> {
        self.0.keys().copied().collect()
    }
    pub fn validate(&self, kind: RecordKind) -> Result<(), ProtocolError> {
        use RecordField::*;
        let country = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase());
        let has = |f| self.0.contains_key(&f);
        let check = |f, ok: fn(&str) -> bool| self.value(f).is_none_or(ok);
        let required: &[RecordField] = match kind {
            RecordKind::Person => &[GivenName, FamilyName],
            RecordKind::Login => &[Username, Password],
            RecordKind::Item => &[Value],
        };
        if required.iter().any(|f| !has(*f))
            || self.0.iter().any(|(field, value)| {
                !kind.allows(*field)
                    || value.trim().is_empty()
                    || value.chars().count() > if *field == Password { 1024 } else { 320 }
                    || value.chars().any(char::is_control)
            })
            || !check(GivenName, |s| s.chars().count() <= 128)
            || !check(FamilyName, |s| s.chars().count() <= 128)
            || !check(BornOn, valid_date)
            || !check(DocumentExpiry, valid_date)
            || !check(Nationality, country)
            || !check(DocumentCountry, country)
            || !check(Country, country)
            || !check(Gender, |s| matches!(s, "female" | "male" | "unspecified"))
            || !check(DocumentKind, |s| matches!(s, "passport" | "national_id"))
            || !check(DocumentNumber, |s| s.chars().count() <= 64)
            || (has(DocumentNumber) && !has(DocumentKind))
            || (has(AddressLine2) && !has(AddressLine1))
            || !check(Email, |s| s.contains('@'))
            || !check(Phone, |s| s.chars().count() <= 48)
            // Checkout hides the letters and digits of a value from the agent,
            // whatever separators the page writes between them. It cannot
            // hide fewer than six.
            || !check(Value, |s| s.chars().filter(|c| c.is_alphanumeric()).count() >= 6)
        {
            return Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "invalid private record details",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn details(pairs: &[(RecordField, &str)]) -> RecordDetails {
        RecordDetails(
            pairs
                .iter()
                .map(|(f, v)| (*f, Zeroizing::new((*v).to_owned())))
                .collect(),
        )
    }
    #[test]
    fn date_validation_rejects_normalized_impossible_dates() {
        assert!(valid_date("1992-02-29"));
        for value in [
            "1993-02-29",
            "2000-04-31",
            "2000-00-01",
            "2000-01-00",
            "2000-1-01",
        ] {
            assert!(!valid_date(value));
        }
    }
    #[test]
    fn each_kind_validates_its_own_fields() {
        use RecordField::*;
        let person = [(GivenName, "Ana"), (FamilyName, "Ruiz")];
        assert!(details(&person).validate(RecordKind::Person).is_ok());
        assert!(details(&person).validate(RecordKind::Login).is_err());
        let with = |extra: (RecordField, &'static str)| {
            let mut pairs = person.to_vec();
            pairs.push(extra);
            details(&pairs).validate(RecordKind::Person)
        };
        assert!(with((Country, "AR")).is_ok());
        assert!(with((Country, "ar")).is_err());
        assert!(with((AddressLine2, "Piso 3")).is_err());
        assert!(with((Password, "secret")).is_err());
        let login = [(Username, "ana@example.com"), (Password, "p")];
        assert!(details(&login).validate(RecordKind::Login).is_ok());
        assert!(details(&login[..1]).validate(RecordKind::Login).is_err());
        // An item counts letters and digits, as Checkout does when it hides it.
        assert!(
            details(&[(Value, "20-30405060-7")])
                .validate(RecordKind::Item)
                .is_ok()
        );
        assert!(
            details(&[(Value, "12-345")])
                .validate(RecordKind::Item)
                .is_err()
        );
        let long = "x".repeat(1024);
        assert!(
            details(&[(Username, "ana"), (Password, &long)])
                .validate(RecordKind::Login)
                .is_ok()
        );
        assert!(
            details(&[(Username, &long), (Password, "p")])
                .validate(RecordKind::Login)
                .is_err()
        );
        // Length limits count Unicode scalar values, not UTF-8 bytes.
        let multibyte = "é".repeat(128);
        assert!(multibyte.len() > 128);
        assert!(
            details(&[(GivenName, &multibyte), (FamilyName, "Ruiz")])
                .validate(RecordKind::Person)
                .is_ok()
        );
        let too_many_chars = "é".repeat(129);
        assert!(
            details(&[(GivenName, &too_many_chars), (FamilyName, "Ruiz")])
                .validate(RecordKind::Person)
                .is_err()
        );
    }
}
