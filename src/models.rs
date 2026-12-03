use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use laravel::db::{AnyRow, Decode, Nullable, Value};
use laravel::model::model;
use laravel::time::Timestamp;

use crate::service::SocialiteError;

/// Wrapper for an encrypted OAuth token column that redacts ciphertext in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedToken(String);

impl EncryptedToken {
    pub fn new(ciphertext: impl Into<String>) -> Self {
        Self(ciphertext.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for EncryptedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl Deref for EncryptedToken {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for EncryptedToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for EncryptedToken {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl Nullable for EncryptedToken {
    fn null() -> Value<'static> {
        Value::Text(None)
    }
}

impl From<EncryptedToken> for Value<'_> {
    fn from(value: EncryptedToken) -> Self {
        Self::Text(Some(Cow::Owned(value.0)))
    }
}

impl<'a> From<&'a EncryptedToken> for Value<'a> {
    fn from(value: &'a EncryptedToken) -> Self {
        Self::Text(Some(Cow::Borrowed(value.0.as_str())))
    }
}

impl<'a> From<&&'a EncryptedToken> for Value<'a> {
    fn from(value: &&'a EncryptedToken) -> Self {
        Self::Text(Some(Cow::Borrowed(value.0.as_str())))
    }
}

impl Decode for EncryptedToken {
    fn decode(row: &AnyRow, index: usize) -> laravel::Result<Self> {
        String::decode(row, index).map(Self)
    }
}

#[model(table = "social_accounts")]
pub struct SocialAccount {
    pub id: i64,
    pub user_id: String,
    pub provider: String,
    pub issuer: String,
    pub provider_user_id: String,
    pub email: Option<String>,
    pub nickname: Option<String>,
    pub avatar_url: Option<String>,
    #[serde(skip)]
    pub access_token_encrypted: Option<EncryptedToken>,
    #[serde(skip)]
    pub refresh_token_encrypted: Option<EncryptedToken>,
    pub expires_at: Option<i64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl SocialAccount {
    /// Decrypts the stored provider access token using `laravel::crypt::decrypt_string`, if stored.
    pub fn decrypt_access_token(&self) -> Result<Option<String>, SocialiteError> {
        match self.access_token_encrypted.as_deref() {
            Some(ciphertext) => laravel::crypt::decrypt_string(ciphertext)
                .map(Some)
                .map_err(|err| {
                    tracing::error!(account_id = self.id, error = %err, "Failed to decrypt social access token");
                    SocialiteError::Encryption(err.to_string())
                }),
            None => Ok(None),
        }
    }

    /// Decrypts the stored provider refresh token using `laravel::crypt::decrypt_string`, if stored.
    pub fn decrypt_refresh_token(&self) -> Result<Option<String>, SocialiteError> {
        match self.refresh_token_encrypted.as_deref() {
            Some(ciphertext) => laravel::crypt::decrypt_string(ciphertext)
                .map(Some)
                .map_err(|err| {
                    tracing::error!(account_id = self.id, error = %err, "Failed to decrypt social refresh token");
                    SocialiteError::Encryption(err.to_string())
                }),
            None => Ok(None),
        }
    }
}
