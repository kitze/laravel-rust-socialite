use std::sync::LazyLock;
use std::time::Duration;

use futures_util::StreamExt;
use laravel::auth::social::{Driver, Email, Error, Profile, Tokens};
use laravel::config::Config;
use laravel::http::client::{Client, PendingRequest};
use serde_json::{Value, json};

use crate::config::{DEFAULT_GITLAB_URL, SocialiteConfig};
use crate::service::SocialiteError;

/// Maximum OAuth profile response body size (1 MiB) before aborting stream buffering.
const MAX_PROFILE_RESPONSE_BYTES: usize = 1024 * 1024;

static CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::new()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .configure_transport(|transport| {
            transport
                .redirect(laravel::http::client::reqwest::redirect::Policy::none())
                .retry(laravel::http::client::reqwest::retry::never())
        })
});

async fn fetch_bounded_json(
    pending: PendingRequest,
    provider: &str,
    label: &str,
) -> Result<Value, Error> {
    let streamed = pending.ensure_successful().stream().await.map_err(|error| {
        tracing::warn!(provider, error = %error, "Failed to fetch {label}");
        Error::Provider(format!("couldn't fetch {label}"))
    })?;
    let mut chunks = streamed.chunks();
    let mut body = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|error| {
            tracing::warn!(provider, error = %error, "Failed reading {label} response body");
            Error::Provider(format!("couldn't fetch {label}"))
        })?;
        if chunk.len() > MAX_PROFILE_RESPONSE_BYTES.saturating_sub(body.len()) {
            tracing::warn!(
                provider,
                max_bytes = MAX_PROFILE_RESPONSE_BYTES,
                "OAuth {label} response exceeded maximum allowed size"
            );
            return Err(Error::Provider(format!(
                "couldn't fetch {label}: response too large"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|error| {
        tracing::warn!(provider, error = %error, "Failed parsing {label} JSON");
        Error::Provider(format!("couldn't fetch {label}"))
    })
}

fn non_empty_str(value: &Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn required_id(value: &Value, provider: &str) -> Result<String, Error> {
    let id = match value.get("id") {
        Some(Value::String(id)) => id.trim().to_owned(),
        Some(Value::Number(id)) => id
            .as_u64()
            .map(|n| n.to_string())
            .ok_or_else(|| {
                Error::Provider(format!(
                    "{provider}'s profile `id` must be a non-negative integer or string"
                ))
            })?,
        _ => String::new(),
    };
    if id.is_empty() {
        return Err(Error::Provider(format!("{provider}'s profile has no `id`")));
    }
    Ok(id)
}

fn is_safe_cdn_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_discord_profile(raw: Value) -> Result<Profile, Error> {
    if !raw.is_object() {
        return Err(Error::Provider(
            "Discord's profile response isn't a JSON object".to_owned(),
        ));
    }

    let id = required_id(&raw, "Discord")?;
    let username = non_empty_str(&raw, "username");
    let name = non_empty_str(&raw, "global_name").or_else(|| username.clone());
    let email = non_empty_str(&raw, "email").map(|address| Email {
        address,
        verified: raw.get("verified").and_then(Value::as_bool) == Some(true),
    });
    let avatar = non_empty_str(&raw, "avatar")
        .filter(|hash| is_safe_cdn_segment(&id) && is_safe_cdn_segment(hash))
        .map(|hash| {
            let ext = if hash.starts_with("a_") { "gif" } else { "png" };
            format!("https://cdn.discordapp.com/avatars/{id}/{hash}.{ext}")
        });

    Ok(Profile {
        id,
        name,
        nickname: username,
        email,
        avatar,
        raw,
    })
}

fn parse_gitlab_profile(raw: Value) -> Result<Profile, Error> {
    if !raw.is_object() {
        return Err(Error::Provider(
            "GitLab's profile response isn't a JSON object".to_owned(),
        ));
    }

    let id = required_id(&raw, "GitLab")?;
    let confirmed = raw
        .get("confirmed_at")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let email = non_empty_str(&raw, "email").map(|address| Email {
        address,
        verified: confirmed,
    });

    Ok(Profile {
        id,
        name: non_empty_str(&raw, "name"),
        nickname: non_empty_str(&raw, "username"),
        email,
        avatar: non_empty_str(&raw, "avatar_url"),
        raw,
    })
}

fn parse_linear_profile(raw: Value) -> Result<Profile, Error> {
    if !raw.is_object() {
        return Err(Error::Provider(
            "Linear's GraphQL response isn't a JSON object".to_owned(),
        ));
    }

    if raw
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| !errors.is_empty())
    {
        return Err(Error::Provider(
            "Linear's GraphQL response returned errors".to_owned(),
        ));
    }

    let viewer = raw
        .get("data")
        .and_then(|d| d.get("viewer"))
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            Error::Provider("Linear's GraphQL response has no `data.viewer`".to_owned())
        })?;

    let id = required_id(viewer, "Linear")?;
    let display_name = non_empty_str(viewer, "displayName");
    let name = non_empty_str(viewer, "name").or_else(|| display_name.clone());
    // Linear's `viewer` query does not expose an email verification boolean; fail closed.
    let email = non_empty_str(viewer, "email").map(|address| Email {
        address,
        verified: false,
    });

    Ok(Profile {
        id,
        name,
        nickname: display_name,
        email,
        avatar: non_empty_str(viewer, "avatarUrl"),
        raw,
    })
}

fn parse_x_profile(raw: Value) -> Result<Profile, Error> {
    if !raw.is_object() {
        return Err(Error::Provider(
            "X's profile response isn't a JSON object".to_owned(),
        ));
    }

    let data = raw
        .get("data")
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            Error::Provider("X's profile response has no `data` object".to_owned())
        })?;

    let id = required_id(data, "X")?;

    Ok(Profile {
        id,
        name: non_empty_str(data, "name"),
        nickname: non_empty_str(data, "username"),
        email: None,
        avatar: non_empty_str(data, "profile_image_url"),
        raw,
    })
}

/// Discord OAuth2 driver (`provider = "discord"`).
///
/// Configure `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` (and optional `DISCORD_REDIRECT_URI`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Discord;

impl Discord {
    pub const PROVIDER: &'static str = "discord";
    pub const PROFILE_URL: &'static str = "https://discord.com/api/v10/users/@me";
}

impl Driver for Discord {
    fn authorize_url(&self) -> String {
        "https://discord.com/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://discord.com/api/oauth2/token".to_owned()
    }

    fn scopes(&self) -> &[&str] {
        &["identify", "email"]
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, Error> {
        let raw = fetch_bounded_json(
            CLIENT
                .get(Self::PROFILE_URL)
                .token(tokens.access_token())
                .accept_json(),
            Self::PROVIDER,
            "Discord profile",
        )
        .await?;

        parse_discord_profile(raw)
    }
}

/// GitLab OAuth2 driver (`provider = "gitlab"`), supporting `https://gitlab.com` or self-hosted
/// instances configured via `SOCIALITE_GITLAB_URL`.
///
/// Configure `GITLAB_CLIENT_ID` and `GITLAB_CLIENT_SECRET` (and optional `GITLAB_REDIRECT_URI`).
#[derive(Debug, Clone)]
pub struct GitLab {
    base_url: String,
}

impl Default for GitLab {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_GITLAB_URL.to_owned(),
        }
    }
}

impl GitLab {
    pub const PROVIDER: &'static str = "gitlab";

    /// Constructs a GitLab driver targeting `base_url` after strict `https://` validation.
    ///
    /// Never silently falls back to `https://gitlab.com` on invalid URLs.
    pub fn try_new(base_url: impl AsRef<str>) -> Result<Self, SocialiteError> {
        Self::try_new_with_policy(base_url, false)
    }

    /// Constructs a GitLab driver targeting `base_url`. Allows `http://` ONLY for loopback hosts
    /// when `allow_insecure_loopback` is `true`.
    pub fn try_new_with_policy(
        base_url: impl AsRef<str>,
        allow_insecure_loopback: bool,
    ) -> Result<Self, SocialiteError> {
        let base_url =
            SocialiteConfig::validate_base_url_with_policy(base_url.as_ref(), allow_insecure_loopback)
                .map_err(SocialiteError::InvalidConfig)?;
        Ok(Self { base_url })
    }

    /// Constructs a GitLab driver from the application's [`SocialiteConfig`].
    ///
    /// Returns [`SocialiteError::InvalidConfig`] when `SOCIALITE_GITLAB_URL` is invalid.
    pub fn from_config(config: &Config) -> Result<Self, SocialiteError> {
        let socialite = config.section::<SocialiteConfig>();
        Self::try_new_with_policy(&socialite.gitlab_url, socialite.allow_insecure_gitlab_url)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl Driver for GitLab {
    fn authorize_url(&self) -> String {
        format!("{}/oauth/authorize", self.base_url)
    }

    fn token_url(&self) -> String {
        format!("{}/oauth/token", self.base_url)
    }

    fn scopes(&self) -> &[&str] {
        &["read_user"]
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, Error> {
        let url = format!("{}/api/v4/user", self.base_url);
        let raw = fetch_bounded_json(
            CLIENT.get(url).token(tokens.access_token()).accept_json(),
            Self::PROVIDER,
            "GitLab profile",
        )
        .await?;

        parse_gitlab_profile(raw)
    }
}

/// Linear OAuth2 driver (`provider = "linear"`).
///
/// Configure `LINEAR_CLIENT_ID` and `LINEAR_CLIENT_SECRET` (and optional `LINEAR_REDIRECT_URI`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Linear;

impl Linear {
    pub const PROVIDER: &'static str = "linear";
    const VIEWER_QUERY: &'static str = "{ viewer { id name displayName email avatarUrl } }";
}

impl Driver for Linear {
    fn authorize_url(&self) -> String {
        "https://linear.app/oauth/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://api.linear.app/oauth/token".to_owned()
    }

    fn scopes(&self) -> &[&str] {
        &["read"]
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, Error> {
        let raw = fetch_bounded_json(
            CLIENT
                .post("https://api.linear.app/graphql")
                .token(tokens.access_token())
                .accept_json()
                .json(json!({ "query": Self::VIEWER_QUERY })),
            Self::PROVIDER,
            "Linear viewer",
        )
        .await?;

        parse_linear_profile(raw)
    }
}

/// X (Twitter) OAuth2 v2 driver (`provider = "x"`).
///
/// Configure `X_CLIENT_ID` and `X_CLIENT_SECRET` (and optional `X_REDIRECT_URI`).
#[derive(Debug, Default, Clone, Copy)]
pub struct X;

impl X {
    pub const PROVIDER: &'static str = "x";
}

impl Driver for X {
    fn authorize_url(&self) -> String {
        "https://x.com/i/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://api.x.com/2/oauth2/token".to_owned()
    }

    fn scopes(&self) -> &[&str] {
        &["users.read", "tweet.read"]
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, Error> {
        let raw = fetch_bounded_json(
            CLIENT
                .get("https://api.x.com/2/users/me?user.fields=profile_image_url,username,name")
                .token(tokens.access_token())
                .accept_json(),
            Self::PROVIDER,
            "X profile",
        )
        .await?;

        parse_x_profile(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_float_and_negative_numeric_ids() {
        assert!(required_id(&json!({ "id": 42.5 }), "GitLab").is_err());
        assert!(required_id(&json!({ "id": -1 }), "GitLab").is_err());
        assert_eq!(required_id(&json!({ "id": 42 }), "GitLab").unwrap(), "42");
        assert_eq!(
            required_id(&json!({ "id": "sub_123" }), "Discord").unwrap(),
            "sub_123"
        );
    }

    #[test]
    fn parses_discord_static_and_animated_avatars() {
        let static_profile = parse_discord_profile(json!({
            "id": "1234567890",
            "username": "kitze",
            "global_name": "Kitze",
            "email": "kitze@example.com",
            "verified": true,
            "avatar": "deadbeef1234"
        }))
        .unwrap();
        assert_eq!(static_profile.id, "1234567890");
        assert_eq!(static_profile.name.as_deref(), Some("Kitze"));
        assert_eq!(static_profile.nickname.as_deref(), Some("kitze"));
        assert_eq!(
            static_profile.email,
            Some(Email {
                address: "kitze@example.com".into(),
                verified: true,
            })
        );
        assert_eq!(
            static_profile.avatar.as_deref(),
            Some("https://cdn.discordapp.com/avatars/1234567890/deadbeef1234.png")
        );

        let animated = parse_discord_profile(json!({
            "id": "1234567890",
            "username": "kitze",
            "avatar": "a_9999"
        }))
        .unwrap();
        assert_eq!(
            animated.avatar.as_deref(),
            Some("https://cdn.discordapp.com/avatars/1234567890/a_9999.gif")
        );

        let injected = parse_discord_profile(json!({
            "id": "1234567890",
            "username": "kitze",
            "avatar": "../evil"
        }))
        .unwrap();
        assert!(injected.avatar.is_none());
    }

    #[test]
    fn parses_gitlab_confirmed_and_unconfirmed_emails() {
        let confirmed = parse_gitlab_profile(json!({
            "id": 42,
            "name": "Ada",
            "username": "ada",
            "email": "ada@example.com",
            "confirmed_at": "2025-01-01T00:00:00Z",
            "avatar_url": "https://gitlab.com/uploads/ada.png"
        }))
        .unwrap();
        assert_eq!(confirmed.id, "42");
        assert_eq!(
            confirmed.email,
            Some(Email {
                address: "ada@example.com".into(),
                verified: true,
            })
        );

        let unconfirmed = parse_gitlab_profile(json!({
            "id": 43,
            "username": "unconfirmed",
            "email": "u@example.com",
            "confirmed_at": null
        }))
        .unwrap();
        assert_eq!(
            unconfirmed.email,
            Some(Email {
                address: "u@example.com".into(),
                verified: false,
            })
        );
    }

    #[test]
    fn parses_linear_viewer_and_rejects_graphql_errors() {
        let ok = parse_linear_profile(json!({
            "data": {
                "viewer": {
                    "id": "lin_1",
                    "name": "Linear User",
                    "displayName": "linuser",
                    "email": "lin@example.com",
                    "avatarUrl": "https://linear.app/a.png"
                }
            }
        }))
        .unwrap();
        assert_eq!(ok.id, "lin_1");
        assert_eq!(ok.name.as_deref(), Some("Linear User"));
        assert_eq!(ok.nickname.as_deref(), Some("linuser"));
        assert_eq!(
            ok.email,
            Some(Email {
                address: "lin@example.com".into(),
                verified: false,
            })
        );

        let err = parse_linear_profile(json!({
            "errors": [{ "message": "Unauthorized" }]
        }));
        assert!(err.is_err());
    }

    #[test]
    fn parses_x_profile_without_email() {
        let ok = parse_x_profile(json!({
            "data": {
                "id": "987654321",
                "name": "Kitze",
                "username": "thekitze",
                "profile_image_url": "https://pbs.twimg.com/avatar.jpg"
            }
        }))
        .unwrap();
        assert_eq!(ok.id, "987654321");
        assert_eq!(ok.name.as_deref(), Some("Kitze"));
        assert_eq!(ok.nickname.as_deref(), Some("thekitze"));
        assert!(ok.email.is_none());
        assert_eq!(
            ok.avatar.as_deref(),
            Some("https://pbs.twimg.com/avatar.jpg")
        );
    }
}
