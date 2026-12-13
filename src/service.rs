use std::fmt;
use std::future::Future;

use laravel::auth::social::User as LaravelSocialUser;
use laravel::db;
use laravel::errors::Status;
use laravel::model::create;
use url::Url;

use crate::config::{MAX_ISSUER_BYTES, SocialiteConfig};
use crate::models::{EncryptedToken, SocialAccount};

const MAX_USER_ID_BYTES: usize = 128;
const MAX_PROVIDER_BYTES: usize = 64;
const MAX_PROVIDER_USER_ID_BYTES: usize = 255;
const MAX_EMAIL_BYTES: usize = 254;
const MAX_NAME_BYTES: usize = 255;
const MAX_NICKNAME_BYTES: usize = 128;
const MAX_AVATAR_URL_BYTES: usize = 2048;

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum SocialiteError {
    #[error("Invalid social account input: {0}")]
    #[status(422)]
    InvalidInput(String),

    #[error("Invalid socialite configuration.")]
    #[status(500)]
    InvalidConfig(String),

    #[error("This social account is already linked to another user.")]
    #[status(409)]
    AlreadyLinkedToAnotherUser,

    #[error("This user already has a linked account for this provider.")]
    #[status(409)]
    ProviderAlreadyLinked,

    #[error("An account with this email already exists and requires manual linking after sign-in.")]
    #[status(409)]
    EmailAccountRequiresManualLink,

    #[error("New account registration via social login is disabled.")]
    #[status(403)]
    RegistrationDisabled,

    #[error("Cannot unlink the last remaining sign-in method when no other authentication method is available.")]
    #[status(422)]
    CannotUnlinkLastAuthMethod,

    #[error("Social account link not found.")]
    #[status(404)]
    NotFound,

    #[error("Token encryption or decryption failed.")]
    #[status(500)]
    Encryption(String),

    #[error("Social login callback failed.")]
    #[status(500)]
    Callback(String),

    #[error("Database operation failed.")]
    #[status(500)]
    Database(laravel::Error),
}

impl SocialiteError {
    fn database(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Socialite database operation failed");
        Self::Database(err)
    }

    fn callback(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Socialite host callback failed");
        Self::Callback(err.to_string())
    }
}

/// Local user lookup result returned by `find_user_by_email` in
/// [`SocialAccountService::resolve_login`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingEmailUser {
    pub user_id: String,
    pub email_verified: bool,
}

impl ExistingEmailUser {
    pub fn new(user_id: impl Into<String>, email_verified: bool) -> Self {
        Self {
            user_id: user_id.into(),
            email_verified,
        }
    }
}

/// Sanitized, token-free profile passed to the `create_user` callback during
/// [`SocialAccountService::resolve_login`].
///
/// Plaintext OAuth tokens are omitted, and verified vs. unverified email addresses are strictly
/// separated so host registration code cannot accidentally mark an unverified provider email as
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SocialRegistrationProfile {
    pub provider: String,
    pub issuer: String,
    pub provider_user_id: String,
    pub name: Option<String>,
    pub nickname: Option<String>,
    pub verified_email: Option<String>,
    pub unverified_email: Option<String>,
    pub avatar_url: Option<String>,
}

/// Normalized social profile passed into [`SocialAccountService`].
///
/// `Debug` intentionally redacts `access_token` and `refresh_token`.
#[derive(Clone)]
#[non_exhaustive]
pub struct SocialProfile {
    pub provider: String,
    pub issuer: Option<String>,
    pub provider_user_id: String,
    pub name: Option<String>,
    pub nickname: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub avatar_url: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
}

impl fmt::Debug for SocialProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialProfile")
            .field("provider", &self.provider)
            .field("issuer", &self.issuer)
            .field("provider_user_id", &self.provider_user_id)
            .field("name", &self.name)
            .field("nickname", &self.nickname)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("avatar_url", &self.avatar_url)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl SocialProfile {
    pub fn new(provider: impl Into<String>, provider_user_id: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            issuer: None,
            provider_user_id: provider_user_id.into(),
            name: None,
            nickname: None,
            email: None,
            email_verified: false,
            avatar_url: None,
            access_token: None,
            refresh_token: None,
            expires_at: None,
        }
    }

    /// Converts a [`laravel::auth::social::User`] returned by `laravel::auth::social::user()` into
    /// a [`SocialProfile`].
    pub fn from_laravel(user: &LaravelSocialUser) -> Self {
        let access_token = (!user.token.access.is_empty()).then(|| user.token.access.clone());
        let refresh_token = user.token.refresh.clone().filter(|t| !t.is_empty());
        let expires_at = user.token.expires_at.map(|ts| ts.as_second());

        Self {
            provider: user.provider.as_str().trim().to_ascii_lowercase(),
            issuer: None,
            provider_user_id: user.id.trim().to_owned(),
            name: user.name.clone(),
            nickname: user.nickname.clone(),
            email: user.email.as_ref().map(|e| e.address.clone()),
            email_verified: user.email.as_ref().is_some_and(|e| e.verified),
            avatar_url: user.avatar.clone(),
            access_token,
            refresh_token,
            expires_at,
        }
    }

    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    #[must_use]
    pub fn with_nickname(mut self, nickname: impl Into<String>) -> Self {
        self.nickname = Some(nickname.into());
        self
    }

    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>, verified: bool) -> Self {
        self.email = Some(email.into());
        self.email_verified = verified;
        self
    }

    #[must_use]
    pub fn with_avatar_url(mut self, avatar_url: impl Into<String>) -> Self {
        self.avatar_url = Some(avatar_url.into());
        self
    }

    #[must_use]
    pub fn with_tokens(
        mut self,
        access_token: Option<String>,
        refresh_token: Option<String>,
        expires_at: Option<i64>,
    ) -> Self {
        self.access_token = access_token;
        self.refresh_token = refresh_token;
        self.expires_at = expires_at;
        self
    }

    /// Returns the trimmed, lowercased email address if present and non-empty.
    pub fn normalized_email(&self) -> Option<String> {
        self.email
            .as_deref()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SocialResolution {
    ExistingLink {
        user_id: String,
        account: SocialAccount,
    },
    LinkedByVerifiedEmail {
        user_id: String,
        account: SocialAccount,
    },
    Created {
        user_id: String,
        account: SocialAccount,
    },
}

impl SocialResolution {
    pub fn user_id(&self) -> &str {
        match self {
            Self::ExistingLink { user_id, .. }
            | Self::LinkedByVerifiedEmail { user_id, .. }
            | Self::Created { user_id, .. } => user_id,
        }
    }

    pub fn account(&self) -> &SocialAccount {
        match self {
            Self::ExistingLink { account, .. }
            | Self::LinkedByVerifiedEmail { account, .. }
            | Self::Created { account, .. } => account,
        }
    }
}

struct ValidatedProfile {
    provider: String,
    issuer: String,
    provider_user_id: String,
    name: Option<String>,
    nickname: Option<String>,
    email: Option<String>,
    email_verified: bool,
    avatar_url: Option<String>,
    access_token_encrypted: Option<EncryptedToken>,
    refresh_token_encrypted: Option<EncryptedToken>,
    expires_at: Option<i64>,
}

impl ValidatedProfile {
    fn provider_key(&self) -> String {
        if self.provider == "gitlab" {
            SocialiteConfig::gitlab_provider_key_for_url(&self.issuer)
        } else {
            self.provider.clone()
        }
    }

    fn to_registration_profile(&self) -> SocialRegistrationProfile {
        let (verified_email, unverified_email) = match &self.email {
            Some(email) if self.email_verified => (Some(email.clone()), None),
            Some(email) => (None, Some(email.clone())),
            None => (None, None),
        };

        SocialRegistrationProfile {
            provider: self.provider.clone(),
            issuer: self.issuer.clone(),
            provider_user_id: self.provider_user_id.clone(),
            name: self.name.clone(),
            nickname: self.nickname.clone(),
            verified_email,
            unverified_email,
            avatar_url: self.avatar_url.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SocialAccountService {
    config: SocialiteConfig,
}

fn validate_user_id(user_id: &str) -> Result<String, SocialiteError> {
    let trimmed = user_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_USER_ID_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(SocialiteError::InvalidInput(format!(
            "user_id must be 1..={MAX_USER_ID_BYTES} non-control bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

fn normalize_provider(provider: &str) -> Result<String, SocialiteError> {
    let normalized = provider.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > MAX_PROVIDER_BYTES
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(SocialiteError::InvalidInput(format!(
            "provider must be 1..={MAX_PROVIDER_BYTES} ASCII lowercase/digit/'-'/'_' bytes"
        )));
    }
    Ok(normalized)
}

fn validate_provider_user_id(provider_user_id: &str) -> Result<String, SocialiteError> {
    let trimmed = provider_user_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PROVIDER_USER_ID_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(SocialiteError::InvalidInput(format!(
            "provider_user_id must be 1..={MAX_PROVIDER_USER_ID_BYTES} non-control bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_email(value: Option<&str>) -> Result<Option<String>, SocialiteError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_EMAIL_BYTES || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(SocialiteError::InvalidInput(format!(
            "email must be at most {MAX_EMAIL_BYTES} non-control bytes"
        )));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn sanitize_cosmetic_text(value: Option<&str>, max_bytes: usize) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_bytes
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn sanitize_avatar_url(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AVATAR_URL_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(trimmed.to_owned())
}

impl SocialAccountService {
    pub fn new(config: SocialiteConfig) -> Self {
        Self { config }
    }

    /// Validates `config` and creates a [`SocialAccountService`].
    pub fn try_new(config: SocialiteConfig) -> Result<Self, SocialiteError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &SocialiteConfig {
        &self.config
    }

    fn resolve_issuer(
        &self,
        provider: &str,
        explicit_issuer: Option<&str>,
    ) -> Result<String, SocialiteError> {
        let explicit = explicit_issuer.map(str::trim).filter(|s| !s.is_empty());
        if provider == "gitlab" {
            let issuer = match explicit {
                Some(raw) => SocialiteConfig::validate_base_url_with_policy(
                    raw,
                    self.config.allow_insecure_gitlab_url,
                )
                .map_err(SocialiteError::InvalidInput)?,
                None => self
                    .config
                    .validated_gitlab_url()
                    .map_err(SocialiteError::InvalidConfig)?,
            };
            if issuer.len() > MAX_ISSUER_BYTES {
                return Err(SocialiteError::InvalidConfig(format!(
                    "GitLab issuer URL exceeds {MAX_ISSUER_BYTES} bytes."
                )));
            }
            return Ok(issuer);
        }

        match explicit {
            Some(_) => Err(SocialiteError::InvalidInput(
                "issuer is only supported for the 'gitlab' provider".into(),
            )),
            None => Ok(String::new()),
        }
    }

    fn validate_profile(&self, profile: &SocialProfile) -> Result<ValidatedProfile, SocialiteError> {
        let provider = normalize_provider(&profile.provider)?;
        let issuer = self.resolve_issuer(&provider, profile.issuer.as_deref())?;
        let provider_user_id = validate_provider_user_id(&profile.provider_user_id)?;
        let email = validate_optional_email(profile.email.as_deref())?;
        let email_verified = profile.email_verified && email.is_some();

        // Cosmetic fields are sanitized/dropped safely rather than denying login.
        let name = sanitize_cosmetic_text(profile.name.as_deref(), MAX_NAME_BYTES);
        let nickname = sanitize_cosmetic_text(profile.nickname.as_deref(), MAX_NICKNAME_BYTES);
        let avatar_url = sanitize_avatar_url(profile.avatar_url.as_deref());

        let (access_token_encrypted, refresh_token_encrypted, expires_at) =
            if self.config.store_tokens {
                let access = match profile
                    .access_token
                    .as_deref()
                    .filter(|token| !token.is_empty())
                {
                    Some(token) => Some(EncryptedToken::new(
                        laravel::crypt::encrypt_string(token).map_err(|err| {
                            tracing::error!(provider = %provider, error = %err, "Failed to encrypt social access token");
                            SocialiteError::Encryption(err.to_string())
                        })?,
                    )),
                    None => None,
                };
                let refresh = match profile
                    .refresh_token
                    .as_deref()
                    .filter(|token| !token.is_empty())
                {
                    Some(token) => Some(EncryptedToken::new(
                        laravel::crypt::encrypt_string(token).map_err(|err| {
                            tracing::error!(provider = %provider, error = %err, "Failed to encrypt social refresh token");
                            SocialiteError::Encryption(err.to_string())
                        })?,
                    )),
                    None => None,
                };
                // Bind `expires_at` strictly to the presence of an access token.
                let expires_at = access.as_ref().and(profile.expires_at);
                (access, refresh, expires_at)
            } else {
                (None, None, None)
            };

        Ok(ValidatedProfile {
            provider,
            issuer,
            provider_user_id,
            name,
            nickname,
            email,
            email_verified,
            avatar_url,
            access_token_encrypted,
            refresh_token_encrypted,
            expires_at,
        })
    }

    pub async fn find_link(
        &self,
        provider: &str,
        provider_user_id: &str,
    ) -> Result<Option<SocialAccount>, SocialiteError> {
        let provider = normalize_provider(provider)?;
        let issuer = self.resolve_issuer(&provider, None)?;
        let provider_user_id = validate_provider_user_id(provider_user_id)?;
        self.find_link_with_issuer(&provider, &issuer, &provider_user_id)
            .await
    }

    pub async fn find_link_with_issuer(
        &self,
        provider: &str,
        issuer: &str,
        provider_user_id: &str,
    ) -> Result<Option<SocialAccount>, SocialiteError> {
        let provider = normalize_provider(provider)?;
        let issuer = self.resolve_issuer(&provider, Some(issuer))?;
        let provider_user_id = validate_provider_user_id(provider_user_id)?;

        SocialAccount::first_where(
            SocialAccount::provider.eq(provider)
                & SocialAccount::issuer.eq(issuer)
                & SocialAccount::provider_user_id.eq(provider_user_id),
        )
        .await
        .map_err(SocialiteError::database)
    }

    async fn user_has_provider_link(
        &self,
        user_id: &str,
        provider: &str,
        issuer: &str,
    ) -> Result<bool, SocialiteError> {
        let existing = SocialAccount::first_where(
            SocialAccount::user_id.eq(user_id.to_owned())
                & SocialAccount::provider.eq(provider.to_owned())
                & SocialAccount::issuer.eq(issuer.to_owned()),
        )
        .await
        .map_err(SocialiteError::database)?;
        Ok(existing.is_some())
    }

    pub async fn list_for_user(&self, user_id: &str) -> Result<Vec<SocialAccount>, SocialiteError> {
        let user_id = validate_user_id(user_id)?;

        SocialAccount::query()
            .filter(SocialAccount::user_id.eq(user_id))
            .order_by(SocialAccount::created_at.asc())
            .order_by(SocialAccount::id.asc())
            .get()
            .await
            .map_err(SocialiteError::database)
    }

    /// Update-only refresh of an existing social link row.
    ///
    /// Never inserts a row if the link was concurrently deleted; fails with
    /// [`SocialiteError::NotFound`] when zero rows are updated. Uses SQL `COALESCE` for refresh
    /// token preservation and binds `expires_at` strictly to the new access token.
    pub async fn refresh_existing_link(
        &self,
        account_id: i64,
        user_id: &str,
        profile: &SocialProfile,
    ) -> Result<SocialAccount, SocialiteError> {
        let user_id = validate_user_id(user_id)?;
        let validated = self.validate_profile(profile)?;
        self.refresh_existing_link_validated(account_id, &user_id, &validated)
            .await
    }

    async fn refresh_existing_link_validated(
        &self,
        account_id: i64,
        user_id: &str,
        validated: &ValidatedProfile,
    ) -> Result<SocialAccount, SocialiteError> {
        let now = laravel::now().timestamp();
        let email = &validated.email;
        let nickname = &validated.nickname;
        let avatar_url = &validated.avatar_url;
        let provider = &validated.provider;
        let issuer = &validated.issuer;
        let provider_user_id = &validated.provider_user_id;

        let affected = if self.config.store_tokens {
            let new_refresh = validated.refresh_token_encrypted.as_deref();
            if let Some(new_access) = validated.access_token_encrypted.as_deref() {
                let new_expires = validated.expires_at;
                db::query!(
                    "UPDATE social_accounts
                     SET email = {email},
                         nickname = {nickname},
                         avatar_url = {avatar_url},
                         access_token_encrypted = {new_access},
                         refresh_token_encrypted = COALESCE({new_refresh}, refresh_token_encrypted),
                         expires_at = {new_expires},
                         updated_at = {now}
                     WHERE id = {account_id}
                       AND user_id = {user_id}
                       AND provider = {provider}
                       AND issuer = {issuer}
                       AND provider_user_id = {provider_user_id}"
                )
                .update()
                .await
                .map_err(SocialiteError::database)?
            } else {
                // Metadata-only refresh (no new access token supplied): keep existing access token
                // and its paired expiry intact, while updating refresh token only if supplied.
                db::query!(
                    "UPDATE social_accounts
                     SET email = {email},
                         nickname = {nickname},
                         avatar_url = {avatar_url},
                         refresh_token_encrypted = COALESCE({new_refresh}, refresh_token_encrypted),
                         updated_at = {now}
                     WHERE id = {account_id}
                       AND user_id = {user_id}
                       AND provider = {provider}
                       AND issuer = {issuer}
                       AND provider_user_id = {provider_user_id}"
                )
                .update()
                .await
                .map_err(SocialiteError::database)?
            }
        } else {
            // Scrub any previously stored tokens when `store_tokens` is disabled.
            let null_text: Option<String> = None;
            let null_i64: Option<i64> = None;
            db::query!(
                "UPDATE social_accounts
                 SET email = {email},
                     nickname = {nickname},
                     avatar_url = {avatar_url},
                     access_token_encrypted = {null_text},
                     refresh_token_encrypted = {null_text},
                     expires_at = {null_i64},
                     updated_at = {now}
                 WHERE id = {account_id}
                   AND user_id = {user_id}
                   AND provider = {provider}
                   AND issuer = {issuer}
                   AND provider_user_id = {provider_user_id}"
            )
            .update()
            .await
            .map_err(SocialiteError::database)?
        };

        if affected == 0 {
            return Err(SocialiteError::NotFound);
        }

        SocialAccount::first_where(
            SocialAccount::id.eq(account_id) & SocialAccount::user_id.eq(user_id.to_owned()),
        )
        .await
        .map_err(SocialiteError::database)?
        .ok_or(SocialiteError::NotFound)
    }

    /// Token-only refresh of an existing social link row that preserves stored profile metadata
    /// (`email`, `nickname`, `avatar_url`).
    ///
    /// Updates encrypted OAuth tokens and expiry according to `store_tokens`, preserving the
    /// existing `refresh_token_encrypted` when `refresh_token` is `None` or empty via SQL
    /// `COALESCE`. When `store_tokens` is disabled, scrubs previously stored tokens without
    /// altering profile metadata.
    pub async fn refresh_tokens(
        &self,
        account_id: i64,
        user_id: &str,
        access_token: Option<&str>,
        refresh_token: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<SocialAccount, SocialiteError> {
        let user_id = validate_user_id(user_id)?;
        let now = laravel::now().timestamp();

        let affected = if self.config.store_tokens {
            let new_access = match access_token.filter(|token| !token.is_empty()) {
                Some(token) => Some(EncryptedToken::new(
                    laravel::crypt::encrypt_string(token).map_err(|err| {
                        tracing::error!(account_id, error = %err, "Failed to encrypt social access token");
                        SocialiteError::Encryption(err.to_string())
                    })?,
                )),
                None => None,
            };
            let new_refresh = match refresh_token.filter(|token| !token.is_empty()) {
                Some(token) => Some(EncryptedToken::new(
                    laravel::crypt::encrypt_string(token).map_err(|err| {
                        tracing::error!(account_id, error = %err, "Failed to encrypt social refresh token");
                        SocialiteError::Encryption(err.to_string())
                    })?,
                )),
                None => None,
            };

            let refresh_ref = new_refresh.as_deref();
            if let Some(access_ref) = new_access.as_deref() {
                db::query!(
                    "UPDATE social_accounts
                     SET access_token_encrypted = {access_ref},
                         refresh_token_encrypted = COALESCE({refresh_ref}, refresh_token_encrypted),
                         expires_at = {expires_at},
                         updated_at = {now}
                     WHERE id = {account_id}
                       AND user_id = {user_id}"
                )
                .update()
                .await
                .map_err(SocialiteError::database)?
            } else {
                db::query!(
                    "UPDATE social_accounts
                     SET refresh_token_encrypted = COALESCE({refresh_ref}, refresh_token_encrypted),
                         updated_at = {now}
                     WHERE id = {account_id}
                       AND user_id = {user_id}"
                )
                .update()
                .await
                .map_err(SocialiteError::database)?
            }
        } else {
            let null_text: Option<String> = None;
            let null_i64: Option<i64> = None;
            db::query!(
                "UPDATE social_accounts
                 SET access_token_encrypted = {null_text},
                     refresh_token_encrypted = {null_text},
                     expires_at = {null_i64},
                     updated_at = {now}
                 WHERE id = {account_id}
                   AND user_id = {user_id}"
            )
            .update()
            .await
            .map_err(SocialiteError::database)?
        };

        if affected == 0 {
            return Err(SocialiteError::NotFound);
        }

        SocialAccount::first_where(
            SocialAccount::id.eq(account_id) & SocialAccount::user_id.eq(user_id),
        )
        .await
        .map_err(SocialiteError::database)?
        .ok_or(SocialiteError::NotFound)
    }

    async fn insert_new_link(
        &self,
        user_id: &str,
        validated: &ValidatedProfile,
    ) -> Result<SocialAccount, SocialiteError> {
        let user_id_owned = user_id.to_owned();
        let provider = validated.provider.clone();
        let issuer = validated.issuer.clone();
        let provider_user_id = validated.provider_user_id.clone();
        let email = validated.email.clone();
        let nickname = validated.nickname.clone();
        let avatar_url = validated.avatar_url.clone();
        let access_token_encrypted = validated.access_token_encrypted.clone();
        let refresh_token_encrypted = validated.refresh_token_encrypted.clone();
        let expires_at = validated.expires_at;

        // Wrap INSERT in a nested transaction/savepoint so a unique violation on PostgreSQL does
        // not abort an enclosing registration transaction before conflict reconciliation runs.
        let created = db::transaction(async move |_tx| {
            create!(SocialAccount {
                user_id: user_id_owned,
                provider,
                issuer,
                provider_user_id,
                email,
                nickname,
                avatar_url,
                access_token_encrypted,
                refresh_token_encrypted,
                expires_at,
            })
            .await
        })
        .await;

        match created {
            Ok(account) => {
                tracing::info!(
                    account_id = account.id,
                    user_id = %account.user_id,
                    provider = %account.provider,
                    "Linked social account"
                );
                Ok(account)
            }
            Err(err) => {
                // Only reconcile genuine unique-constraint violations; surface all other database
                // failures directly without issuing extra queries or masking the original error.
                if !db::is_unique_violation(&err) {
                    return Err(SocialiteError::database(err));
                }

                match self
                    .find_link_with_issuer(
                        &validated.provider,
                        &validated.issuer,
                        &validated.provider_user_id,
                    )
                    .await
                {
                    Ok(Some(existing)) => {
                        if existing.user_id != user_id {
                            return Err(SocialiteError::AlreadyLinkedToAnotherUser);
                        }
                        return self
                            .refresh_existing_link_validated(existing.id, user_id, validated)
                            .await;
                    }
                    Ok(None) => {}
                    Err(reconcile_err) => {
                        tracing::error!(
                            original_error = %err,
                            reconciliation_error = %reconcile_err,
                            "Unique-violation reconciliation lookup failed"
                        );
                        return Err(SocialiteError::database(err));
                    }
                }

                match self
                    .user_has_provider_link(user_id, &validated.provider, &validated.issuer)
                    .await
                {
                    Ok(true) => return Err(SocialiteError::ProviderAlreadyLinked),
                    Ok(false) => {}
                    Err(reconcile_err) => {
                        tracing::error!(
                            original_error = %err,
                            reconciliation_error = %reconcile_err,
                            "Unique-violation provider-link check failed"
                        );
                        return Err(SocialiteError::database(err));
                    }
                }

                Err(SocialiteError::database(err))
            }
        }
    }

    /// Claims `(profile.provider, issuer, profile.provider_user_id)` for `user_id`, or refreshes
    /// metadata and encrypted tokens if that exact provider identity is already linked to the same
    /// user.
    ///
    /// Fails with:
    /// - [`SocialiteError::AlreadyLinkedToAnotherUser`] if the provider identity belongs to a
    ///   different user.
    /// - [`SocialiteError::ProviderAlreadyLinked`] if `user_id` already has a different identity
    ///   linked for the same `(provider, issuer)`.
    ///
    /// Callers implementing manual account linking MUST authenticate the current user from the
    /// session, enforce CSRF protection, and bind callback intent before calling this method.
    pub async fn link_account(
        &self,
        user_id: &str,
        profile: &SocialProfile,
    ) -> Result<SocialAccount, SocialiteError> {
        let user_id = validate_user_id(user_id)?;
        let validated = self.validate_profile(profile)?;

        if let Some(existing) = self
            .find_link_with_issuer(
                &validated.provider,
                &validated.issuer,
                &validated.provider_user_id,
            )
            .await?
        {
            if existing.user_id != user_id {
                return Err(SocialiteError::AlreadyLinkedToAnotherUser);
            }
            return self
                .refresh_existing_link_validated(existing.id, &user_id, &validated)
                .await;
        }

        if self
            .user_has_provider_link(&user_id, &validated.provider, &validated.issuer)
            .await?
        {
            return Err(SocialiteError::ProviderAlreadyLinked);
        }

        self.insert_new_link(&user_id, &validated).await
    }

    /// Resolves a social callback into an existing linked user, a verified-email link, or a newly
    /// created user.
    ///
    /// Security invariants:
    /// - Validates `provider`, `issuer`, `provider_user_id`, `email`, and token encryption BEFORE
    ///   invoking `find_user_by_email` or `create_user`. Cosmetic fields (`name`, `nickname`,
    ///   `avatar_url`) are sanitized/dropped safely rather than failing login.
    /// - Existing links use update-only [`Self::refresh_existing_link`] so a concurrent unlink can
    ///   never be recreated by a login refresh.
    /// - `LinkedByVerifiedEmail` is permitted ONLY when ALL FOUR hold:
    ///   1. `profile.email_verified == true`
    ///   2. `config.is_trusted_for_email_linking(&provider_key)`
    ///   3. `existing.email_verified == true` (local user's email is verified)
    ///   4. The existing user does NOT already have a linked identity for that `(provider, issuer)`
    /// - When any existing user matches by email and any of the four checks fails, returns
    ///   [`SocialiteError::EmailAccountRequiresManualLink`].
    /// - `create_user` receives a token-free [`SocialRegistrationProfile`] that separates
    ///   `verified_email` from `unverified_email`.
    /// - After receiving a [`SocialResolution`], the host MUST still load and authorize the active
    ///   local user (e.g. checking deleted/suspended status and MFA policy) before establishing a
    ///   session.
    pub async fn resolve_login<F, G, FutF, FutG>(
        &self,
        profile: &SocialProfile,
        find_user_by_email: F,
        create_user: G,
    ) -> Result<SocialResolution, SocialiteError>
    where
        F: FnOnce(String) -> FutF,
        FutF: Future<Output = laravel::Result<Option<ExistingEmailUser>>>,
        G: FnOnce(SocialRegistrationProfile) -> FutG,
        FutG: Future<Output = laravel::Result<String>>,
    {
        self.resolve_login_in_transaction(profile, find_user_by_email, async move |_tx, reg| {
            create_user(reg).await
        })
        .await
    }

    /// Transaction-explicit variant of [`Self::resolve_login`] that passes `&mut db::Transaction<'_>`
    /// directly to `create_user` so host registration writes and social-account insertion commit
    /// or roll back atomically on the same transaction handle.
    pub async fn resolve_login_in_transaction<F, G, FutF>(
        &self,
        profile: &SocialProfile,
        find_user_by_email: F,
        create_user: G,
    ) -> Result<SocialResolution, SocialiteError>
    where
        F: FnOnce(String) -> FutF,
        FutF: Future<Output = laravel::Result<Option<ExistingEmailUser>>>,
        G: AsyncFnOnce(&mut db::Transaction<'_>, SocialRegistrationProfile) -> laravel::Result<String>,
    {
        let validated = self.validate_profile(profile)?;

        if let Some(existing) = self
            .find_link_with_issuer(
                &validated.provider,
                &validated.issuer,
                &validated.provider_user_id,
            )
            .await?
        {
            let account = self
                .refresh_existing_link_validated(existing.id, &existing.user_id, &validated)
                .await?;
            return Ok(SocialResolution::ExistingLink {
                user_id: account.user_id.clone(),
                account,
            });
        }

        if let Some(normalized_email) = validated.email.clone()
            && let Some(existing_user) = find_user_by_email(normalized_email)
                .await
                .map_err(SocialiteError::callback)?
        {
            let existing_user_id = validate_user_id(&existing_user.user_id)?;
            let provider_key = validated.provider_key();
            let already_has_provider = self
                .user_has_provider_link(&existing_user_id, &validated.provider, &validated.issuer)
                .await?;

            if validated.email_verified
                && self.config.is_trusted_for_email_linking(&provider_key)
                && existing_user.email_verified
                && !already_has_provider
            {
                let account = match self.insert_new_link(&existing_user_id, &validated).await {
                    Ok(account) => account,
                    Err(SocialiteError::ProviderAlreadyLinked) => {
                        return Err(SocialiteError::EmailAccountRequiresManualLink);
                    }
                    Err(err) => return Err(err),
                };
                return Ok(SocialResolution::LinkedByVerifiedEmail {
                    user_id: account.user_id.clone(),
                    account,
                });
            }

            return Err(SocialiteError::EmailAccountRequiresManualLink);
        }

        if !self.config.allow_registration {
            return Err(SocialiteError::RegistrationDisabled);
        }

        let reg_profile = validated.to_registration_profile();
        let mut tx = db::begin().await.map_err(SocialiteError::database)?;
        let mut inner_err: Option<SocialiteError> = None;
        let scope_result = tx
            .scope(async |tx| {
                let raw_user_id = match create_user(tx, reg_profile).await {
                    Ok(id) => id,
                    Err(err) => {
                        inner_err = Some(SocialiteError::callback(err));
                        return Ok(None);
                    }
                };
                let new_user_id = match validate_user_id(&raw_user_id) {
                    Ok(id) => id,
                    Err(err) => {
                        inner_err = Some(err);
                        return Ok(None);
                    }
                };
                match self.insert_new_link(&new_user_id, &validated).await {
                    Ok(account) => Ok(Some(account)),
                    Err(err) => {
                        inner_err = Some(err);
                        Ok(None)
                    }
                }
            })
            .await;

        match scope_result {
            Ok(Some(account)) => {
                tx.commit().await.map_err(SocialiteError::database)?;
                Ok(SocialResolution::Created {
                    user_id: account.user_id.clone(),
                    account,
                })
            }
            Ok(None) => {
                if let Err(rb_err) = tx.rollback().await {
                    tracing::error!(
                        error = %rb_err,
                        "Failed to roll back social registration transaction"
                    );
                }
                Err(inner_err.unwrap_or_else(|| {
                    SocialiteError::Callback("Social registration transaction failed.".into())
                }))
            }
            Err(err) => {
                if let Err(rb_err) = tx.rollback().await {
                    tracing::error!(
                        error = %rb_err,
                        "Failed to roll back social registration transaction"
                    );
                }
                Err(SocialiteError::database(err))
            }
        }
    }

    /// Unlinks `provider` (for the configured issuer) from `user_id`.
    ///
    /// Refuses with [`SocialiteError::CannotUnlinkLastAuthMethod`] when `!has_other_auth_method`
    /// and removing this link would leave the user with zero linked social accounts.
    ///
    /// # Concurrency caveat
    ///
    /// Under PostgreSQL's default `READ COMMITTED` isolation level, two concurrent `unlink` calls
    /// targeting different providers (or a concurrent password removal) can race past the
    /// last-method check. Hosts requiring a strict last-method invariant under concurrency should
    /// serialize all authentication-method mutations for a user on a shared lock (for example,
    /// `SELECT id FROM users WHERE id = $1 FOR UPDATE`) or execute inside a `SERIALIZABLE`
    /// transaction with retries.
    pub async fn unlink(
        &self,
        user_id: &str,
        provider: &str,
        has_other_auth_method: bool,
    ) -> Result<(), SocialiteError> {
        let user_id = validate_user_id(user_id)?;
        let provider = normalize_provider(provider)?;
        let issuer = self.resolve_issuer(&provider, None)?;

        let result: Result<(), SocialiteError> = db::transaction(async |tx| {
            let matching: i64 = db::query!(
                tx,
                "SELECT COUNT(*) FROM social_accounts
                 WHERE user_id = {user_id} AND provider = {provider} AND issuer = {issuer}"
            )
            .scalar()
            .await?
            .unwrap_or(0);

            if matching == 0 {
                return Ok(Err(SocialiteError::NotFound));
            }

            if !has_other_auth_method {
                let remaining: i64 = db::query!(
                    tx,
                    "SELECT COUNT(*) FROM social_accounts
                     WHERE user_id = {user_id}
                       AND NOT (provider = {provider} AND issuer = {issuer})"
                )
                .scalar()
                .await?
                .unwrap_or(0);

                if remaining == 0 {
                    return Ok(Err(SocialiteError::CannotUnlinkLastAuthMethod));
                }
            }

            let deleted = db::query!(
                tx,
                "DELETE FROM social_accounts
                 WHERE user_id = {user_id} AND provider = {provider} AND issuer = {issuer}"
            )
            .delete()
            .await?;

            if deleted == 0 {
                return Ok(Err(SocialiteError::NotFound));
            }

            Ok(Ok(()))
        })
        .await
        .map_err(SocialiteError::database)?;

        result?;
        tracing::info!(user_id = %user_id, provider = %provider, "Unlinked social account");
        Ok(())
    }

    /// Unlinks a specific `social_accounts.id` owned by `user_id`.
    ///
    /// Checks the affected row count and enforces the same last-auth-method guard as
    /// [`Self::unlink`]. See [`Self::unlink`] for the `READ COMMITTED` concurrency caveat.
    pub async fn unlink_by_id(
        &self,
        user_id: &str,
        account_id: i64,
        has_other_auth_method: bool,
    ) -> Result<(), SocialiteError> {
        let user_id = validate_user_id(user_id)?;

        let result: Result<(), SocialiteError> = db::transaction(async |tx| {
            let matching: i64 = db::query!(
                tx,
                "SELECT COUNT(*) FROM social_accounts
                 WHERE id = {account_id} AND user_id = {user_id}"
            )
            .scalar()
            .await?
            .unwrap_or(0);

            if matching == 0 {
                return Ok(Err(SocialiteError::NotFound));
            }

            if !has_other_auth_method {
                let remaining: i64 = db::query!(
                    tx,
                    "SELECT COUNT(*) FROM social_accounts
                     WHERE user_id = {user_id} AND id <> {account_id}"
                )
                .scalar()
                .await?
                .unwrap_or(0);

                if remaining == 0 {
                    return Ok(Err(SocialiteError::CannotUnlinkLastAuthMethod));
                }
            }

            let deleted = db::query!(
                tx,
                "DELETE FROM social_accounts
                 WHERE id = {account_id} AND user_id = {user_id}"
            )
            .delete()
            .await?;

            if deleted == 0 {
                return Ok(Err(SocialiteError::NotFound));
            }

            Ok(Ok(()))
        })
        .await
        .map_err(SocialiteError::database)?;

        result?;
        tracing::info!(user_id = %user_id, account_id, "Unlinked social account by ID");
        Ok(())
    }

    /// Removes ALL social account links for `user_id`.
    ///
    /// Hosts MUST invoke this whenever a local user is deleted so stale social links can never
    /// outlive the user or bind to a recycled user ID.
    pub async fn unlink_all_for_user(&self, user_id: &str) -> Result<u64, SocialiteError> {
        let user_id = validate_user_id(user_id)?;
        let deleted = db::query!(
            "DELETE FROM social_accounts WHERE user_id = {user_id}"
        )
        .delete()
        .await
        .map_err(SocialiteError::database)?;

        tracing::info!(user_id = %user_id, deleted, "Removed all social account links for user");
        Ok(deleted)
    }

    /// Scrubs all persisted encrypted OAuth tokens and expiry timestamps across `social_accounts`.
    ///
    /// Call this after disabling `SOCIALITE_STORE_TOKENS=false` so untouched accounts do not
    /// retain decryptable ciphertext at rest. Does NOT remove valid sign-in links.
    pub async fn purge_all_stored_tokens(&self) -> Result<u64, SocialiteError> {
        let now = laravel::now().timestamp();
        let null_text: Option<String> = None;
        let null_i64: Option<i64> = None;
        let updated = db::query!(
            "UPDATE social_accounts
             SET access_token_encrypted = {null_text},
                 refresh_token_encrypted = {null_text},
                 expires_at = {null_i64},
                 updated_at = {now}
             WHERE access_token_encrypted IS NOT NULL
                OR refresh_token_encrypted IS NOT NULL
                OR expires_at IS NOT NULL"
        )
        .update()
        .await
        .map_err(SocialiteError::database)?;

        tracing::info!(updated, "Purged stored social OAuth tokens");
        Ok(updated)
    }
}
