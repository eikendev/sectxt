use jiff::Timestamp;

/// Options for parsing a security.txt file
///
/// # Examples
///
/// ```
/// use sectxtlib::SecurityTxtOptions;
///
/// let options = SecurityTxtOptions::new().with_now("2020-01-01T00:00:00Z".parse()?);
/// # Ok::<(), jiff::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SecurityTxtOptions {
    pub(crate) now: Timestamp,
}

impl SecurityTxtOptions {
    /// Creates options that validate the "Expires" field against the current time
    #[must_use]
    pub fn new() -> Self {
        Self { now: Timestamp::now() }
    }

    /// Sets the date and time to validate the "Expires" field against
    ///
    /// Files whose "Expires" field lies before this point are rejected with
    /// [`ParseError::ExpiresFieldExpired`](crate::ParseError::ExpiresFieldExpired).
    #[must_use]
    pub fn with_now(mut self, now: Timestamp) -> Self {
        self.now = now;
        self
    }

    /// The date and time the "Expires" field is validated against
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.now
    }
}

impl Default for SecurityTxtOptions {
    fn default() -> Self {
        Self::new()
    }
}
