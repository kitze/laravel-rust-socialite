# laravel-rust-socialite

Extra OAuth2 drivers (`discord`, `gitlab`, `linear`, `x`) and hardened database-backed social account linking for **Laravel for Rust** (`laravel-rust = "0.1.6"`).

## Features

- Extends `laravel::auth::social` (which ships Google, GitHub, and Microsoft OAuth2 + PKCE) with four additional `Driver` implementations:
  - **Discord** (`discord`): `identify` + `email` scopes, pinned `/api/v10/users/@me` profile endpoint, verified email parsing, and validated Discord CDN avatar URLs.
  - **GitLab** (`gitlab`): `read_user` scope, strict HTTPS `SOCIALITE_GITLAB_URL` validation (opt-in loopback-only HTTP via `SOCIALITE_ALLOW_INSECURE_GITLAB_URL=true`), and issuer-bound identity storage (`(provider, issuer, provider_user_id)`).
  - **Linear** (`linear`): `read` scope, GraphQL `viewer` profile query (email always treated as unverified).
  - **X** (`x`): OAuth2 v2 `users.read` + `tweet.read` scopes, `/2/users/me` profile.
- Embedded `social_accounts` migration supporting both integer-string and UUID/CUID `user_id`s with `UNIQUE (provider, issuer, provider_user_id)`, `UNIQUE (user_id, provider, issuer)`, and an index on `user_id`.
- Account-takeover-resistant `SocialAccountService::resolve_login`:
  - **Opt-in email auto-linking** (`SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS` defaults to empty `""`, failing closed).
  - Only auto-links by email (`SocialResolution::LinkedByVerifiedEmail`) when **all four** hold:
    1. `profile.email_verified == true`
    2. `config.is_trusted_for_email_linking(&provider_key)` (`gitlab:<host>` for self-hosted GitLab)
    3. Local `ExistingEmailUser.email_verified == true`
    4. The local user does **not** already have a linked identity for that `(provider, issuer)`
  - Returns `SocialiteError::EmailAccountRequiresManualLink` whenever a matching email exists and any check fails.
  - Passes a clean, token-free `SocialRegistrationProfile` to `create_user` with separate `verified_email` and `unverified_email` fields.
  - Validates inputs before side effects, safely drops invalid cosmetic fields (`nickname`, non-HTTPS/overlong `avatar_url`), and refreshes existing links via update-only SQL (`refresh_existing_link`) so a concurrent unlink cannot be resurrected.
  - Lifecycle hygiene helpers: `unlink`, `unlink_by_id`, `unlink_all_for_user` (mandatory on user deletion), and `purge_all_stored_tokens` (after disabling `SOCIALITE_STORE_TOKENS`).
- Opt-in encrypted token storage (`SOCIALITE_STORE_TOKENS=false` by default) using `laravel::crypt::encrypt_string`; redacted `Debug` on `SocialProfile` and `SocialAccount` (`EncryptedToken`), plus `#[serde(skip)]` on encrypted token columns.
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust = { version = "0.1.6", features = ["database-postgres"] } # or database-sqlite / database-mysql
laravel-rust-socialite = { git = "https://github.com/kitze/laravel-rust-socialite" }
```

Register `SocialiteServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_socialite::SocialiteServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS` | `""` (empty, fail closed) | Opt-in comma-separated allowlist of providers permitted to auto-link verified emails (e.g. `google,github`). Blank or `none`/`off`/`false`/`disabled` disables all email auto-linking. For self-hosted GitLab, use `gitlab:<host>` (and only if your instance enforces email verification before setting `confirmed_at`). |
| `SOCIALITE_STORE_TOKENS` | `false` | When `true`, encrypts and persists OAuth access/refresh tokens via `laravel::crypt`. After switching back to `false`, call `service.purge_all_stored_tokens().await` to scrub untouched rows. |
| `SOCIALITE_ALLOW_REGISTRATION` | `true` | Set to `false` to disable creating new users from social logins. |
| `SOCIALITE_REGISTER_EXTRA_DRIVERS` | `true` | Automatically registers `discord`, `gitlab`, `linear`, and `x` drivers. |
| `SOCIALITE_GITLAB_URL` | `https://gitlab.com` | Base URL for GitLab OAuth. Must use `https://` unless `SOCIALITE_ALLOW_INSECURE_GITLAB_URL=true` on a loopback host. Invalid values fail startup instead of falling back. |
| `SOCIALITE_ALLOW_INSECURE_GITLAB_URL` | `false` | Permits plain `http://` for `SOCIALITE_GITLAB_URL` **only** on loopback hosts (`localhost`, `127.0.0.1`, `::1`). |

Provider credentials follow `laravel::auth::social` conventions:

| Provider | Environment Variables |
| --- | --- |
| Discord | `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, optional `DISCORD_REDIRECT_URI` |
| GitLab | `GITLAB_CLIENT_ID`, `GITLAB_CLIENT_SECRET`, optional `GITLAB_REDIRECT_URI` |
| Linear | `LINEAR_CLIENT_ID`, `LINEAR_CLIENT_SECRET`, optional `LINEAR_REDIRECT_URI` |
| X | `X_CLIENT_ID`, `X_CLIENT_SECRET`, optional `X_REDIRECT_URI` |

## Usage

### OAuth Callback (Resolution + Session Login)

After `resolve_login` returns a `SocialResolution`, load and authorize the active local user (checking suspension/deletion and MFA policy) and establish/rotate the authenticated session:

```rust
use laravel::auth::social::{self, Provider};
use laravel::container::Inject;
use laravel::http::Redirect;
use laravel::routing::Params;
use laravel_rust_socialite::{
    ExistingEmailUser, SocialAccountService, SocialProfile, SocialRegistrationProfile,
};

pub async fn callback(
    Params(provider): Params<Provider>,
    socialite: Inject<SocialAccountService>,
) -> laravel::Result<Redirect> {
    let social_user = social::user(provider).await?;
    let profile = SocialProfile::from_laravel(&social_user);

    let resolution = socialite
        .resolve_login(
            &profile,
            |normalized_email| async move {
                // Return BOTH user_id AND whether the local user's email is verified.
                let Some(user) = find_user_by_email(&normalized_email).await? else {
                    return Ok(None);
                };
                Ok(Some(ExistingEmailUser::new(
                    user.id.to_string(),
                    user.email_verified_at.is_some(),
                )))
            },
            |reg: SocialRegistrationProfile| async move {
                // Insert a NEW user only (never find-or-create by email).
                // Only `reg.verified_email` may be marked verified; `reg.unverified_email` MUST
                // remain unverified (`email_verified_at = NULL`).
                create_user_from_social(&reg).await
            },
        )
        .await?;

    // Load active local user, verify account is not disabled/deleted, enforce MFA policy,
    // and establish/regenerate the authenticated session before redirecting.
    let user = load_active_user_or_fail(resolution.user_id()).await?;
    login_and_regenerate_session(&user).await?;

    Ok(Redirect::to("/dashboard"))
}
```

### User Deletion Lifecycle (Mandatory)

`social_accounts.user_id` supports arbitrary string/UUID/CUID IDs without a generic foreign key. Always remove all linked social accounts whenever a local user is deleted:

```rust
socialite.unlink_all_for_user(&user.id.to_string()).await?;
```

### Unlinking and Concurrency Note

Call `socialite.unlink(user_id, provider, has_other_auth_method)` or `socialite.unlink_by_id(user_id, account_id, has_other_auth_method)`. Under PostgreSQL's default `READ COMMITTED` isolation, serialize authentication-method mutations (unlinking providers and removing passwords/passkeys) per user on a shared lock row (e.g. `SELECT id FROM users WHERE id = $1 FOR UPDATE`) or use `SERIALIZABLE` transactions with retries.

## License

MIT — see [LICENSE](LICENSE).
