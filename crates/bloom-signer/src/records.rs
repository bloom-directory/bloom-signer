//! Record plaintext exists only inside custody or encrypted browser output.
use bloom_signer_api::{ProtocolError, ProtocolErrorCode, RecordField};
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
    pub fn validate(&self) -> Result<(), ProtocolError> {
        use RecordField::*;
        let has = |f| self.0.contains_key(&f);
        let check = |f, ok: fn(&str) -> bool| self.value(f).is_none_or(ok);
        if !has(GivenName)
            || !has(FamilyName)
            || self.0.values().any(|value| {
                value.trim().is_empty()
                    || value.chars().count() > 320
                    || value.chars().any(char::is_control)
            })
            || !check(GivenName, |s| s.chars().count() <= 128)
            || !check(FamilyName, |s| s.chars().count() <= 128)
            || !check(BornOn, valid_date)
            || !check(DocumentExpiry, valid_date)
            || !check(DocumentNumber, |s| s.chars().count() <= 64)
            || !check(Email, |s| s.contains('@'))
            || !check(Phone, |s| s.chars().count() <= 48)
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
    fn person_fields_validate_length_and_control_char_bounds() {
        use RecordField::*;
        let person = [(GivenName, "Ana"), (FamilyName, "Ruiz")];
        assert!(details(&person).validate().is_ok());
        let with = |extra: (RecordField, &'static str)| {
            let mut pairs = person.to_vec();
            pairs.push(extra);
            details(&pairs).validate()
        };
        assert!(with((Country, "AR")).is_ok());
        assert!(with((Country, "Argentina")).is_ok());
        assert!(with((Gender, "non-binary")).is_ok());
        assert!(with((DocumentKind, "driver_license")).is_ok());
        assert!(with((AddressLine2, "Piso 3")).is_ok());
        assert!(with((Country, "AR\n")).is_err());
        assert!(with((City, "   ")).is_err());
        // Length limits count Unicode scalar values, not UTF-8 bytes.
        let multibyte = "é".repeat(128);
        assert!(multibyte.len() > 128);
        assert!(
            details(&[(GivenName, &multibyte), (FamilyName, "Ruiz")])
                .validate()
                .is_ok()
        );
        let too_many_chars = "é".repeat(129);
        assert!(
            details(&[(GivenName, &too_many_chars), (FamilyName, "Ruiz")])
                .validate()
                .is_err()
        );
    }
}
