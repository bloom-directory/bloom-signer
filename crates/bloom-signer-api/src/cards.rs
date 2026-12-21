//! Public card metadata and typed ceremony terms. No card plaintext on RPC.
use crate::{
    Base64UrlBytes, CeremonyKind, Digest32, OperationId, ProtocolError, ProtocolErrorCode,
    SurfaceRef, Token,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardPublic {
    pub card_id: Token,
    pub label: String,
    pub brand: String,
    pub last4: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CardOperationState {
    Prepared,
    Consumed,
    Succeeded,
    Failed,
    Cancelled,
    Expired,
    Missing,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardOperationStatus {
    pub operation_id: OperationId,
    pub state: CardOperationState,
    /// A succeeded operation's signed result, kept for an hour so a caller
    /// that lost the completion response can still deliver it. Any private
    /// output inside is sealed to the checkout's recipient key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Box<crate::CustodyResult>>,
    /// The AAD that opens `receipt`'s private output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_aad: Option<crate::CustodyOutputHpkeAad>,
}

/// Supplied by the authenticated checkout principal, then independently bound
/// in Signer's contribution and WebAuthn challenges. Amounts are optional
/// minor units: screenshot approval only requires a valid HTTPS origin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutFacts {
    pub origin: String,
    #[serde(default)]
    pub payment_frame_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installments: Option<u16>,
    #[serde(default)]
    pub recurring: bool,
    /// Optional renewal price when known, in minor units of `currency`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_period: Option<RenewalPeriod>,
    /// Optional first date that renewal price applies, `YYYY-MM-DD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_starts_on: Option<String>,
}

/// How often a subscription renews.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RenewalPeriod {
    Day,
    Week,
    Month,
    Year,
}

impl CheckoutFacts {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let valid_currency = |c: &str| c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase());
        if !crate::is_https_origin(&self.origin)
            || self.payment_frame_origins.len() > 8
            || self
                .payment_frame_origins
                .iter()
                .any(|s| !crate::is_https_origin(s))
            || self
                .currency
                .as_deref()
                .is_some_and(|c| !valid_currency(c))
            || self
                .installments
                .is_some_and(|i| i == 0 || i > 60)
            // Broker receives JSON numbers; every minor unit must survive
            // JavaScript parsing exactly.
            || self
                .total_minor
                .is_some_and(|minor| minor > 9_007_199_254_740_991)
            || self
                .renewal_minor
                .is_some_and(|minor| minor == 0 || minor > 9_007_199_254_740_991)
            || self
                .renewal_starts_on
                .as_ref()
                .is_some_and(|date| !is_calendar_date(date))
        {
            return Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "invalid checkout facts",
            ));
        }
        Ok(())
    }
}

/// `YYYY-MM-DD`, and a date that exists. The review shows this to the person
/// as the day the renewal price starts, so "2026-02-31" must not reach it.
pub fn is_calendar_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        value
            .get(range)
            .filter(|part| part.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|part| part.parse().ok())
    };
    let (Some(year), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=length).contains(&day)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CardEffect {
    SaveRecord {
        record_id: Token,
        record_kind: crate::RecordKind,
        label: String,
        /// Required for a login: the only site it is ever released to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<String>,
    },
    DeleteRecord {
        record_id: Token,
    },
    FillRecord {
        record_id: Token,
        scope: crate::FillScope,
        recipient_key: Base64UrlBytes,
        /// The agent may read the filled values on the page afterwards.
        agent_visible: bool,
        agent_description: String,
    },
    Add {
        card_id: Token,
        label: String,
    },
    Delete {
        card_id: Token,
    },
    Checkout {
        card_id: Token,
        facts: CheckoutFacts,
        recipient_key: Base64UrlBytes,
        agent_description: String,
    },
    /// Authorize one shopping purchase in a single passkey tap: release the
    /// named person/item records and saved card (with stored CVC) for
    /// `shop_origin`, optionally capped at `max_total_minor` in `currency`.
    CheckoutBundle {
        card_id: Token,
        record_ids: Vec<Token>,
        shop_origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_total_minor: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        currency: Option<String>,
        recipient_key: Base64UrlBytes,
        agent_description: String,
    },
    /// Authorize the private human view only. Never release a saved card.
    /// Without a card, the human takes over the browser for a step such as a
    /// login or a verification code.
    ManualCheckout {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        card_id: Option<Token>,
        agent_description: String,
    },
    /// Click the merchant's pay button once; the merchant charges the payment
    /// method saved in the buyer's account there. No saved card is released.
    SiteCheckout {
        facts: CheckoutFacts,
        agent_description: String,
    },
}
impl CardEffect {
    pub fn ceremony_kind(&self) -> CeremonyKind {
        match self {
            Self::SaveRecord { .. } => CeremonyKind::CardAdd,
            Self::DeleteRecord { .. } => CeremonyKind::CardDelete,
            Self::FillRecord { .. } => CeremonyKind::CardCheckout,
            Self::Add { .. } => CeremonyKind::CardAdd,
            Self::Delete { .. } => CeremonyKind::CardDelete,
            Self::Checkout { .. }
            | Self::CheckoutBundle { .. }
            | Self::ManualCheckout { .. }
            | Self::SiteCheckout { .. } => CeremonyKind::CardCheckout,
        }
    }
    pub fn card_id(&self) -> Option<&Token> {
        match self {
            Self::Add { card_id, .. }
            | Self::Delete { card_id }
            | Self::Checkout { card_id, .. }
            | Self::CheckoutBundle { card_id, .. } => Some(card_id),
            Self::ManualCheckout { card_id, .. } => card_id.as_ref(),
            Self::SiteCheckout { .. }
            | Self::SaveRecord { .. }
            | Self::DeleteRecord { .. }
            | Self::FillRecord { .. } => None,
        }
    }
    pub fn record_id(&self) -> Option<&Token> {
        match self {
            Self::SaveRecord { record_id, .. }
            | Self::DeleteRecord { record_id }
            | Self::FillRecord { record_id, .. } => Some(record_id),
            _ => None,
        }
    }
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::SaveRecord {
                record_kind,
                label,
                origin,
                ..
            } => {
                let origin_ok = match record_kind {
                    crate::RecordKind::Login => {
                        origin.as_deref().is_some_and(crate::is_https_origin)
                    }
                    crate::RecordKind::Person | crate::RecordKind::Item => origin.is_none(),
                };
                if label.is_empty()
                    || label.len() > 64
                    || label.chars().any(char::is_control)
                    || !origin_ok
                {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid record label or origin",
                    ));
                }
                Ok(())
            }
            Self::FillRecord {
                scope,
                recipient_key,
                agent_description,
                ..
            } => {
                scope.validate()?;
                if recipient_key.decode().len() != 32 || agent_description.len() > 1024 {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid record fill binding",
                    ));
                }
                Ok(())
            }
            Self::Add { label, .. }
                if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) =>
            {
                Err(ProtocolError::new(
                    ProtocolErrorCode::MalformedFrame,
                    "invalid card label",
                ))
            }
            Self::Checkout {
                facts,
                recipient_key,
                agent_description,
                ..
            } => {
                facts.validate()?;
                if recipient_key.decode().len() != 32 || agent_description.len() > 1024 {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid checkout binding",
                    ));
                }
                Ok(())
            }
            Self::CheckoutBundle {
                record_ids,
                shop_origin,
                max_total_minor,
                currency,
                recipient_key,
                agent_description,
                ..
            } => {
                let unique: std::collections::BTreeSet<&str> =
                    record_ids.iter().map(Token::as_str).collect();
                let valid_currency =
                    |c: &str| c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase());
                if record_ids.is_empty()
                    || record_ids.len() > 8
                    || unique.len() != record_ids.len()
                    || !crate::is_https_origin(shop_origin)
                    || max_total_minor.is_some_and(|m| m == 0 || m > 9_007_199_254_740_991)
                    || (max_total_minor.is_some() && currency.is_none())
                    || currency.as_deref().is_some_and(|c| !valid_currency(c))
                    || recipient_key.decode().len() != 32
                    || agent_description.len() > 1024
                {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid checkout bundle binding",
                    ));
                }
                Ok(())
            }
            Self::SiteCheckout {
                facts,
                agent_description,
            } => {
                facts.validate()?;
                if !facts.payment_frame_origins.is_empty() || agent_description.len() > 1024 {
                    return Err(ProtocolError::new(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid site checkout binding",
                    ));
                }
                Ok(())
            }
            Self::ManualCheckout {
                agent_description, ..
            } if agent_description.len() > 1024 => Err(ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "manual checkout description too long",
            )),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CardPrepareRequest {
    pub surface: SurfaceRef,
    pub operation_id: OperationId,
    pub effect: CardEffect,
}
impl CardPrepareRequest {
    pub fn digest(&self) -> Result<Digest32, ProtocolError> {
        self.effect.validate()?;
        let bytes = serde_jcs::to_vec(self).map_err(|_| {
            ProtocolError::new(
                ProtocolErrorCode::MalformedFrame,
                "card terms cannot be canonicalized",
            )
        })?;
        let mut hash = Sha256::new();
        hash.update(b"bloom-card-terms/v1\0");
        hash.update(bytes);
        Ok(Digest32::from_bytes(hash.finalize().into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn facts() -> CheckoutFacts {
        CheckoutFacts {
            origin: "https://shop.example".into(),
            payment_frame_origins: vec!["https://payment.example".into()],
            total_minor: Some(34200),
            currency: Some("BRL".into()),
            installments: Some(6),
            recurring: false,
            renewal_minor: None,
            renewal_period: None,
            renewal_starts_on: None,
        }
    }
    fn subscription() -> CheckoutFacts {
        CheckoutFacts {
            total_minor: Some(100),
            currency: Some("USD".into()),
            installments: Some(1),
            recurring: true,
            renewal_minor: Some(1299),
            renewal_period: Some(RenewalPeriod::Month),
            renewal_starts_on: Some("2026-11-25".into()),
            ..facts()
        }
    }
    fn request(facts: CheckoutFacts, key: u8) -> CardPrepareRequest {
        CardPrepareRequest {
            surface: crate::legacy_local_surface(),
            operation_id: OperationId::from_bytes([1; 32]),
            effect: CardEffect::Checkout {
                card_id: Token::new("card-one").unwrap(),
                facts,
                recipient_key: Base64UrlBytes::from_bytes(&[key; 32]),
                agent_description: "Unverified item description".into(),
            },
        }
    }
    #[test]
    fn every_payment_term_and_recipient_changes_the_binding() {
        let original = request(facts(), 2).digest().unwrap();
        for index in 0..7 {
            let mut f = facts();
            let mut key = 2;
            match index {
                0 => f.origin = "https://other.example".into(),
                1 => f.payment_frame_origins = vec!["https://other.example".into()],
                2 => f.total_minor = Some(34201),
                3 => f.currency = Some("USD".into()),
                4 => f.installments = Some(7),
                5 => {
                    f.recurring = true;
                    f.renewal_minor = f.total_minor;
                    f.renewal_period = Some(RenewalPeriod::Month);
                }
                _ => key = 3,
            }
            assert!(request(f, key).digest().unwrap() != original);
        }
    }
    #[test]
    fn origin_only_screenshot_checkout_is_valid() {
        let minimal = CheckoutFacts {
            origin: "https://shop.example".into(),
            payment_frame_origins: vec![],
            total_minor: None,
            currency: None,
            installments: None,
            recurring: false,
            renewal_minor: None,
            renewal_period: None,
            renewal_starts_on: None,
        };
        assert!(minimal.validate().is_ok());
    }

    #[test]
    fn approved_amounts_survive_browser_json_parsing() {
        for amount in [9_007_199_254_740_991, 9_007_199_254_740_992, u64::MAX] {
            let mut facts = subscription();
            facts.total_minor = Some(amount);
            assert_eq!(facts.validate().is_ok(), amount == 9_007_199_254_740_991);
            facts.total_minor = Some(100);
            facts.renewal_minor = Some(amount);
            assert_eq!(facts.validate().is_ok(), amount == 9_007_199_254_740_991);
        }
    }

    #[test]
    fn invalid_renewal_dates_and_origins_are_rejected() {
        for date in [
            "2026-11-5",
            "26-11-05",
            "2026/11/05",
            "2026-13-01",
            "2026-02-30",
            "2026-00-10",
            "2026-11-00",
            "2026-11-05 ",
            "two thousand",
        ] {
            let mut f = subscription();
            f.renewal_starts_on = Some(date.into());
            assert!(f.validate().is_err(), "{date}");
        }
        for date in ["2026-02-29", "2024-02-29", "2026-12-31", "2026-11-25"] {
            let mut f = subscription();
            f.renewal_starts_on = Some(date.into());
            assert_eq!(f.validate().is_ok(), date != "2026-02-29", "{date}");
        }
        for origin in [
            "http://shop.example",
            "https://shop.example/path",
            "https://user@shop.example",
            "https://shop.example?token=1",
            "https://shop.example#fragment",
        ] {
            let mut f = facts();
            f.origin = origin.into();
            assert!(f.validate().is_err());
        }
        let mut f = facts();
        f.installments = Some(0);
        assert!(f.validate().is_err());
        let mut f = facts();
        f.currency = Some("usd".into());
        assert!(f.validate().is_err());
    }
}
