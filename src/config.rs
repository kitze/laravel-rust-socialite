use std::net::Ipv6Addr;

use laravel::config::Section;
use url::{Host, Url};

use crate::service::SocialiteError;

pub const DEFAULT_GITLAB_URL: &str = "https://gitlab.com";
pub const MAX_ISSUER_BYTES: usize = 255;

const DISABLE_SENTINELS: &[&str] = &["none", "off", "false", "disabled"];

#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct SocialiteConfig {
    /// Comma-separated allowlist of providers permitted to auto-link to an existing account by
    /// verified email. Defaults to empty (fail closed, opt-in).
    ///
    /// For self-hosted GitLab instances, entries must match the canonical issuer-bound provider key
    /// `gitlab:<host>` (or `gitlab:<host>:<port>`); `"gitlab"` only matches `https://gitlab.com`.
    #[env("SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS", default = "")]
    pub trusted_email_linking_providers: String,

    /// Opt-in flag controlling whether OAuth access/refresh tokens are encrypted via
    /// `laravel::crypt` and persisted in `social_accounts`. Disabled by default.
    #[env("SOCIALITE_STORE_TOKENS", default = false)]
    pub store_tokens: bool,

    /// Whether social login may create new user accounts when no existing link or trusted
    /// verified email matches.
    #[env("SOCIALITE_ALLOW_REGISTRATION", default = true)]
    pub allow_registration: bool,

    /// Whether `SocialiteServiceProvider` registers the extra OAuth drivers
    /// (`discord`, `gitlab`, `linear`, `x`) on `laravel::auth::social`.
    #[env("SOCIALITE_REGISTER_EXTRA_DRIVERS", default = true)]
    pub register_extra_drivers: bool,

    /// Base URL for the GitLab OAuth driver (supports self-hosted GitLab instances).
    /// Must use `https://` unless `allow_insecure_gitlab_url` is explicitly enabled for loopback.
    #[env("SOCIALITE_GITLAB_URL", default = "https://gitlab.com")]
    pub gitlab_url: String,

    /// Explicit opt-in allowing plain `http://` for `SOCIALITE_GITLAB_URL` ONLY on loopback hosts
    /// (`localhost`, `127.0.0.0/8`, `::1`) for local development and testing. Disabled by default.
    #[env("SOCIALITE_ALLOW_INSECURE_GITLAB_URL", default = false)]
    pub allow_insecure_gitlab_url: bool,
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn parse_trusted_provider_token(token: &str) -> Option<String> {
    if token.is_empty() || token.len() > MAX_ISSUER_BYTES {
        return None;
    }

    if let Some(rest) = token.strip_prefix("gitlab:[") {
        let (ip_str, after) = rest.split_once(']')?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let canonical = if after.is_empty() {
            format!("gitlab:[{ip}]")
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port: u16 = port_str.parse().ok()?;
            format!("gitlab:[{ip}]:{port}")
        };
        return (canonical.len() <= MAX_ISSUER_BYTES).then_some(canonical);
    }

    if token.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b':' | b'.')
    }) {
        Some(token.to_owned())
    } else {
        None
    }
}

impl SocialiteConfig {
    /// Validates all configuration invariants (fail-closed).
    ///
    /// Called during `SocialiteServiceProvider::boot` and `SocialAccountService::try_new`.
    pub fn validate(&self) -> Result<(), SocialiteError> {
        self.validated_gitlab_url()
            .map_err(SocialiteError::InvalidConfig)?;

        let whole = self.trusted_email_linking_providers.trim().to_ascii_lowercase();
        if whole.is_empty() || DISABLE_SENTINELS.contains(&whole.as_str()) {
            return Ok(());
        }

        let tokens: Vec<&str> = whole
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        if tokens.iter().any(|t| DISABLE_SENTINELS.contains(t)) {
            return Err(SocialiteError::InvalidConfig(
                "SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS cannot mix disable sentinels with provider names.".into(),
            ));
        }

        for token in tokens {
            if parse_trusted_provider_token(token).is_none() {
                return Err(SocialiteError::InvalidConfig(format!(
                    "Invalid trusted email-linking provider entry: '{token}'."
                )));
            }
        }

        Ok(())
    }

    /// Returns the normalized (trimmed, lowercased, deduplicated) list of providers trusted for
    /// verified-email account linking.
    ///
    /// Always fails closed (returns an empty list) when empty, set to a disable sentinel
    /// (`"none"`, `"off"`, `"false"`, `"disabled"`), or mixed with a disable sentinel.
    pub fn trusted_email_linking_provider_list(&self) -> Vec<String> {
        let whole = self.trusted_email_linking_providers.trim().to_ascii_lowercase();
        if whole.is_empty() || DISABLE_SENTINELS.contains(&whole.as_str()) {
            return Vec::new();
        }
        let tokens: Vec<&str> = whole
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.iter().any(|t| DISABLE_SENTINELS.contains(t)) {
            return Vec::new();
        }

        let mut providers = Vec::new();
        for item in tokens {
            if let Some(canonical) = parse_trusted_provider_token(item)
                && !providers.iter().any(|p| p == &canonical)
            {
                providers.push(canonical);
            }
        }
        providers
    }

    /// Returns `true` ONLY when `trusted_email_linking_providers` is non-empty and explicitly
    /// contains `provider_key` (case-insensitive). Always fails closed on empty configuration or
    /// input.
    pub fn is_trusted_for_email_linking(&self, provider_key: &str) -> bool {
        let Some(normalized) =
            parse_trusted_provider_token(&provider_key.trim().to_ascii_lowercase())
        else {
            return false;
        };
        self.trusted_email_linking_provider_list()
            .iter()
            .any(|trusted| trusted == &normalized)
    }

    /// Validates and normalizes `gitlab_url` according to `allow_insecure_gitlab_url`.
    ///
    /// Requires `https://` unless `allow_insecure_gitlab_url == true` AND the host is loopback.
    /// Enforces [`MAX_ISSUER_BYTES`] on the normalized URL and never silently falls back to
    /// `https://gitlab.com`.
    pub fn validated_gitlab_url(&self) -> Result<String, String> {
        let normalized =
            Self::validate_base_url_with_policy(&self.gitlab_url, self.allow_insecure_gitlab_url)?;
        if normalized.len() > MAX_ISSUER_BYTES {
            return Err(format!(
                "GitLab issuer URL exceeds {MAX_ISSUER_BYTES} bytes."
            ));
        }
        Ok(normalized)
    }

    /// Returns the canonical provider key for the configured GitLab instance:
    /// `"gitlab"` for `https://gitlab.com`, or `"gitlab:<host>"` (with `:<port>` if non-default)
    /// for self-hosted instances.
    pub fn gitlab_provider_key(&self) -> Result<String, String> {
        let url = self.validated_gitlab_url()?;
        Ok(Self::gitlab_provider_key_for_url(&url))
    }

    /// Computes the canonical issuer-bound provider key from a validated GitLab base URL.
    pub fn gitlab_provider_key_for_url(validated_url: &str) -> String {
        if validated_url.eq_ignore_ascii_case(DEFAULT_GITLAB_URL) {
            return "gitlab".to_owned();
        }
        if let Ok(parsed) = Url::parse(validated_url)
            && let Some(host) = parsed.host_str()
        {
            let host = host.to_ascii_lowercase();
            return match parsed.port() {
                Some(port) => format!("gitlab:{host}:{port}"),
                None => format!("gitlab:{host}"),
            };
        }
        format!("gitlab:{validated_url}")
    }

    /// Strictly validates a base URL requiring `https://`, no embedded credentials, and no query
    /// or fragment.
    pub fn validate_base_url(raw: &str) -> Result<String, String> {
        Self::validate_base_url_with_policy(raw, false)
    }

    /// Validates a base URL requiring `https://`, or allowing `http://` ONLY on loopback hosts
    /// when `allow_insecure_loopback` is `true`.
    pub fn validate_base_url_with_policy(
        raw: &str,
        allow_insecure_loopback: bool,
    ) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Base URL must not be empty.".into());
        }
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err("Base URL must not contain control characters.".into());
        }
        let parsed = Url::parse(trimmed).map_err(|err| format!("Invalid base URL: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("Base URL must not embed credentials.".into());
        }
        if parsed.host_str().is_none() {
            return Err("Base URL must include a host.".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("Base URL must not contain query parameters or fragments.".into());
        }
        match parsed.scheme() {
            "https" => {}
            "http" => {
                if !allow_insecure_loopback || !is_loopback_host(&parsed) {
                    return Err(
                        "Plain HTTP base URL is only permitted for loopback hosts when SOCIALITE_ALLOW_INSECURE_GITLAB_URL=true."
                            .into(),
                    );
                }
            }
            scheme => {
                return Err(format!(
                    "Base URL scheme '{scheme}' is not allowed; expected https."
                ));
            }
        }
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }
}
