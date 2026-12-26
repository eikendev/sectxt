use super::parse_error::{DatetimeError, ParseError};
use iri_string::types::IriString;
use jiff::{Timestamp, fmt::temporal::Pieces, tz::Offset};
use oxilangtag::LanguageTag;
use std::cmp::Ordering;
use std::fmt;

macro_rules! IriStringImpl {
    ($structname:ident, $fieldname:literal) => {
        impl $structname {
            /// The name of the field as it appears in a security.txt file
            pub const NAME: &'static str = $fieldname;

            pub(crate) fn new(uri: &str) -> Result<Self, ParseError> {
                let uri = uri
                    .trim()
                    .parse::<IriString>()
                    .map_err(|source| ParseError::InvalidUri {
                        field: Self::NAME,
                        source,
                    })?;

                if uri.scheme_str() == "http" {
                    return Err(ParseError::InsecureHTTP { field: Self::NAME });
                }

                Ok(Self { uri })
            }
        }

        impl fmt::Display for $structname {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.uri.as_str())
            }
        }

        #[cfg(feature = "valuable")]
        impl valuable::Valuable for $structname {
            fn as_value(&self) -> valuable::Value<'_> {
                valuable::Value::String(self.uri.as_str())
            }

            fn visit(&self, visit: &mut dyn valuable::Visit) {
                visit.visit_value(self.as_value());
            }
        }
    };
}

/// An [Acknowledgments field](https://www.rfc-editor.org/rfc/rfc9116#name-acknowledgments) links to a page where security researchers are recognized
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct AcknowledgmentsField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(AcknowledgmentsField, "Acknowledgments");

/// A [Canonical field](https://www.rfc-editor.org/rfc/rfc9116#name-canonical) contains a canonical URI for the security.txt file
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct CanonicalField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(CanonicalField, "Canonical");

/// A [Contact field](https://www.rfc-editor.org/rfc/rfc9116#name-contact) contains contact information to use for reporting vulnerabilities
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct ContactField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(ContactField, "Contact");

/// A [CSAF field](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html#718-requirement-8-securitytxt) contains the canonical URI for the CSAF provider-metadata.json
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct CsafField {
    /// The URI of the link according to the [CSAF Standard](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html#718-requirement-8-securitytxt)
    pub uri: IriString,
}
IriStringImpl!(CsafField, "CSAF");

/// An [Encryption field](https://www.rfc-editor.org/rfc/rfc9116#name-encryption) links to a key to be used for encrypted communication
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct EncryptionField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(EncryptionField, "Encryption");

/// Parses an [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) date and time.
fn parse_datetime(text: &str) -> Result<Timestamp, DatetimeError> {
    // jiff accepts many more ISO 8601 forms, such as `2030-01-01T00Z`, which the RFC forbids.
    if !has_rfc3339_shape(text) {
        return Err(DatetimeError::new("not in the format YYYY-MM-DDThh:mm:ssZ"));
    }

    let pieces = Pieces::parse(text).map_err(|e| DatetimeError::new(e.to_string()))?;
    let (Some(time), Some(offset)) = (pieces.time(), pieces.to_numeric_offset()) else {
        return Err(DatetimeError::new("missing time or offset"));
    };

    // Years have four digits, so this only fails for the last hours of the year 9999. Such values
    // are valid, and used for files that never expire.
    Ok(offset
        .to_timestamp(pieces.date().to_datetime(time))
        .unwrap_or(Timestamp::MAX))
}

/// Checks the layout of an RFC 3339 date and time, but not the range of its components. The colon
/// in the offset is optional, for leniency.
fn has_rfc3339_shape(text: &str) -> bool {
    fn matches(text: &str, shape: &str) -> bool {
        text.len() == shape.len()
            && text.bytes().zip(shape.bytes()).all(|(byte, expected)| match expected {
                b'0' => byte.is_ascii_digit(),
                b'T' => matches!(byte, b'T' | b't' | b' '),
                _ => byte == expected,
            })
    }

    let Some((datetime, rest)) = text.split_at_checked("0000-00-00T00:00:00".len()) else {
        return false;
    };

    let offset = match rest.strip_prefix('.') {
        Some(fraction) => {
            let offset = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
            if offset.len() == fraction.len() {
                return false;
            }
            offset
        }
        None => rest,
    };

    matches(datetime, "0000-00-00T00:00:00")
        && (offset.eq_ignore_ascii_case("Z")
            || offset
                .strip_prefix(['+', '-'])
                .is_some_and(|o| o < "24" && (matches(o, "00:00") || matches(o, "0000"))))
}

/// The [Expires field](https://www.rfc-editor.org/rfc/rfc9116#name-expires) represents the date and time after which the security.txt file is considered stale
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct ExpiresField {
    /// The date and time from which the security.txt file is considered stale
    ///
    /// Values past [`Timestamp::MAX`], which lies on 9999-12-30, are clamped to it.
    pub datetime: Timestamp,

    // Cached `Display` output, so that `valuable::Valuable::as_value` can hand out a borrowed string.
    #[cfg_attr(feature = "serde", serde(skip))]
    rendered: String,
}

impl ExpiresField {
    pub(crate) fn new(datetime: &str, now: Timestamp) -> Result<Self, ParseError> {
        let datetime = parse_datetime(datetime.trim()).map_err(|source| ParseError::InvalidDatetime { source })?;

        if datetime < now {
            return Err(ParseError::ExpiresFieldExpired);
        }

        let rendered = datetime.display_with_offset(Offset::UTC).to_string();

        Ok(Self { datetime, rendered })
    }
}

impl fmt::Display for ExpiresField {
    /// Formats the date and time according to [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) in UTC
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

impl PartialOrd for ExpiresField {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.datetime.partial_cmp(&other.datetime)
    }
}

#[cfg(feature = "valuable")]
impl valuable::Valuable for ExpiresField {
    fn as_value(&self) -> valuable::Value<'_> {
        valuable::Value::String(&self.rendered)
    }

    fn visit(&self, visit: &mut dyn valuable::Visit) {
        visit.visit_value(self.as_value());
    }
}

/// A [Hiring field](https://www.rfc-editor.org/rfc/rfc9116#name-hiring) links to the vendor's security-related job positions
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct HiringField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(HiringField, "Hiring");

/// A [Policy field](https://www.rfc-editor.org/rfc/rfc9116#name-policy) links to the security policy page
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct PolicyField {
    /// The URI of the link according to [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
    pub uri: IriString,
}
IriStringImpl!(PolicyField, "Policy");

/// The [Preferred-Languages field](https://www.rfc-editor.org/rfc/rfc9116#name-preferred-languages) lists the preferred languages for security reports
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize), serde(transparent))]
pub struct PreferredLanguagesField {
    /// The set of preferred languages according to [RFC 5646](https://www.rfc-editor.org/rfc/rfc5646)
    pub languages: Vec<LanguageTag<String>>,

    // Cached `Display` output, so that `valuable::Valuable::as_value` can hand out a borrowed string.
    #[cfg_attr(feature = "serde", serde(skip))]
    rendered: String,
}

impl PreferredLanguagesField {
    pub(crate) fn new(languages: &str) -> Result<Self, ParseError> {
        let languages = languages
            .split(',')
            .map(str::trim)
            .map(|tag| {
                LanguageTag::parse_and_normalize(tag)
                    .map_err(|_| ParseError::InvalidLanguageTag { tag: tag.to_owned() })
            })
            .collect::<Result<Vec<LanguageTag<String>>, ParseError>>()?;

        let rendered = languages.join(", ");

        Ok(Self { languages, rendered })
    }
}

impl fmt::Display for PreferredLanguagesField {
    /// Formats the language tags as a comma-separated list, for example `en, fr`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

#[cfg(feature = "valuable")]
impl valuable::Valuable for PreferredLanguagesField {
    fn as_value(&self) -> valuable::Value<'_> {
        valuable::Value::String(&self.rendered)
    }

    fn visit(&self, visit: &mut dyn valuable::Visit) {
        visit.visit_value(self.as_value());
    }
}

/// The "Extension" field acts as a catch-all for any fields not explicitly supported by this library
///
/// This feature accommodates [section 2.4 on Extensibility](https://www.rfc-editor.org/rfc/rfc9116#name-extensibility) in the specification.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "valuable", derive(valuable::Valuable))]
pub struct ExtensionField {
    /// Name of the extension field
    pub name: String,
    /// Value of the extension field
    pub value: String,
}

impl ExtensionField {
    pub(crate) fn new(name: String, value: String) -> Self {
        Self { name, value }
    }
}

impl fmt::Display for ExtensionField {
    /// Formats the field as it appears in the file, `Name: value`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uri_field_display() {
        let field = ContactField::new(" https://example.com/security ").unwrap();
        assert_eq!(field.to_string(), "https://example.com/security");
    }

    #[test]
    fn test_expires_field_display() {
        let now = "2020-01-01T00:00:00Z".parse().unwrap();
        let field = ExpiresField::new("2020-06-01T02:00:00+02:00", now).unwrap();
        assert_eq!(field.to_string(), "2020-06-01T00:00:00+00:00");
    }

    #[test]
    fn test_preferred_languages_field_display() {
        let field = PreferredLanguagesField::new("en,  FR").unwrap();
        assert_eq!(field.to_string(), "en, fr");
    }

    #[cfg(feature = "valuable")]
    #[test]
    fn test_valuable_matches_display() {
        use valuable::Valuable;

        let now = "2020-01-01T00:00:00Z".parse().unwrap();
        let contact = ContactField::new("https://example.com/security").unwrap();
        let expires = ExpiresField::new("2020-06-01T02:00:00+02:00", now).unwrap();
        let languages = PreferredLanguagesField::new("en,  FR").unwrap();

        assert_eq!(contact.as_value().as_str(), Some(contact.to_string().as_str()));
        assert_eq!(expires.as_value().as_str(), Some(expires.to_string().as_str()));
        assert_eq!(languages.as_value().as_str(), Some(languages.to_string().as_str()));
    }

    #[test]
    fn test_uri_field_errors() {
        assert_eq!(
            PolicyField::new("http://example.com/policy"),
            Err(ParseError::InsecureHTTP { field: "Policy" })
        );
        assert!(matches!(
            ContactField::new("not a uri"),
            Err(ParseError::InvalidUri { field: "Contact", .. })
        ));
    }

    #[test]
    fn test_expires_field_errors() {
        let now = "2020-01-01T00:00:00Z".parse().unwrap();
        assert!(matches!(
            ExpiresField::new("tomorrow", now),
            Err(ParseError::InvalidDatetime { .. })
        ));
        assert_eq!(
            ExpiresField::new("2019-12-31T00:00:00Z", now),
            Err(ParseError::ExpiresFieldExpired)
        );
    }

    #[test]
    fn test_parse_datetime() {
        for (text, expected) in [
            ("2030-01-01T00:00:00Z", "2030-01-01T00:00:00Z"),
            ("2030-01-01t00:00:00z", "2030-01-01T00:00:00Z"),
            ("2030-01-01 00:00:00.52Z", "2030-01-01T00:00:00.52Z"),
            ("2030-01-01T00:00:00-02:00", "2030-01-01T02:00:00Z"),
            ("2030-01-01T00:00:00+0200", "2029-12-31T22:00:00Z"),
            ("2030-06-30T23:59:60Z", "2030-06-30T23:59:59Z"),
        ] {
            assert_eq!(parse_datetime(text), Ok(expected.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn test_parse_datetime_clamps_end_of_year_9999() {
        for text in [
            "9999-12-31T00:00:00Z",
            "9999-12-31T23:59:59Z",
            "9999-12-31T23:59:59-12:00",
        ] {
            assert_eq!(parse_datetime(text), Ok(Timestamp::MAX), "{text}");
        }
    }

    // RFC 9116 requires the date and time format defined in RFC 3339:
    // https://www.rfc-editor.org/rfc/rfc9116.html#section-2.5.5-1
    #[test]
    fn test_parse_datetime_rejects_non_rfc3339() {
        for text in [
            "",
            "2030-01-01",
            "2030-01-01T00:00:00",
            "2030-01-01T00Z",
            "2030-01-01T00:00Z",
            "20300101T000000Z",
            "2030-01-01T00:00:00.Z",
            "2030-01-01T00:00:00,5Z",
            "2030-01-01T00:00:00+02",
            "2030-01-01T00:00:00+24:00",
            "2030-01-01T00:00:00+01:00:30",
            "2030-01-01T00:00:00Z[UTC]",
            "2030-01-01T00:00:00+01:00[Europe/Berlin]",
            "2030-02-30T00:00:00Z",
            "2030-01-01T24:00:00Z",
            "9999-12-32T00:00:00Z",
            "2030-01-01T00:00:0\u{e9}Z",
        ] {
            assert!(parse_datetime(text).is_err(), "{text}");
        }
    }

    #[test]
    fn test_preferred_languages_field_errors() {
        assert_eq!(
            PreferredLanguagesField::new("en, !!"),
            Err(ParseError::InvalidLanguageTag { tag: "!!".into() })
        );
        assert_eq!(
            PreferredLanguagesField::new(""),
            Err(ParseError::InvalidLanguageTag { tag: String::new() })
        );
    }

    #[test]
    fn test_extension_field_display() {
        let field = ExtensionField::new("foo".into(), "bar".into());
        assert_eq!(field.to_string(), "foo: bar");
    }
}
