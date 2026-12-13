use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use laravel::auth::social::{self, Driver, Provider, User as SocialUser};
use laravel::crypt::{Cipher, Encrypter};
use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel::routing::Params;
use laravel::testing::prelude::*;
use laravel_rust_socialite::{
    Discord, ExistingEmailUser, GitLab, Linear, SocialAccountService, SocialProfile,
    SocialRegistrationProfile, SocialResolution, SocialiteConfig, SocialiteError,
    SocialiteServiceProvider, X,
};

fn configure_app(
    trusted: Option<&'static str>,
    store_tokens: bool,
    allow_registration: bool,
    gitlab_url: &'static str,
) -> ApplicationBuilder {
    let mut envs = vec![
        ("DB_CONNECTION", "sqlite"),
        ("DATABASE_URL", "sqlite::memory:"),
        (
            "SOCIALITE_STORE_TOKENS",
            if store_tokens { "true" } else { "false" },
        ),
        (
            "SOCIALITE_ALLOW_REGISTRATION",
            if allow_registration { "true" } else { "false" },
        ),
        ("SOCIALITE_GITLAB_URL", gitlab_url),
    ];
    if let Some(trusted) = trusted {
        envs.push(("SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS", trusted));
    }

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
        })
        .with_providers(|providers| {
            providers.add(SocialiteServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get(
                    "/auth/{provider}/redirect",
                    |Params(provider): Params<Provider>| async move { social::redirect(provider) },
                );
                route.get(
                    "/auth/{provider}/callback",
                    |Params(provider): Params<Provider>,
                     socialite: Inject<SocialAccountService>| async move {
                        let user = social::user(provider).await?;
                        let profile = SocialProfile::from_laravel(&user);
                        let res = socialite
                            .resolve_login(
                                &profile,
                                |_email| async move { Ok(None) },
                                |p| async move {
                                    Ok(format!("usr_{}_{}", p.provider, p.provider_user_id))
                                },
                            )
                            .await?;
                        Ok::<_, laravel::Error>(Json(serde_json::json!({
                            "user_id": res.user_id(),
                            "provider": res.account().provider,
                            "issuer": res.account().issuer,
                            "provider_user_id": res.account().provider_user_id,
                            "email": res.account().email,
                        })))
                    },
                );
            });
        })
        .refresh_database()
}

fn create_trusted_google_github() -> Application {
    configure_app(
        Some("google,github"),
        false,
        true,
        "https://git.internal.example",
    )
    .create()
}

fn create_with_tokens() -> Application {
    configure_app(
        Some("google,github"),
        true,
        true,
        "https://git.internal.example",
    )
    .create()
}

fn create_default_env() -> Application {
    configure_app(None, false, true, "https://gitlab.com").create()
}

fn create_blank_trusted_env() -> Application {
    configure_app(Some(""), false, false, "https://gitlab.com").create()
}

#[test]
fn driver_endpoints_scopes_and_strict_https_validation() {
    assert_eq!(Discord.authorize_url(), "https://discord.com/oauth2/authorize");
    assert_eq!(Discord.token_url(), "https://discord.com/api/oauth2/token");
    assert_eq!(Discord::PROFILE_URL, "https://discord.com/api/v10/users/@me");
    assert_eq!(Discord.scopes(), &["identify", "email"]);

    let gitlab_default = GitLab::default();
    assert_eq!(
        gitlab_default.authorize_url(),
        "https://gitlab.com/oauth/authorize"
    );
    assert_eq!(gitlab_default.token_url(), "https://gitlab.com/oauth/token");
    assert_eq!(gitlab_default.scopes(), &["read_user"]);

    let gitlab_self_hosted = GitLab::try_new("https://git.acme.test///").unwrap();
    assert_eq!(
        gitlab_self_hosted.authorize_url(),
        "https://git.acme.test/oauth/authorize"
    );

    // Plain HTTP rejected by default (even on loopback) and ALWAYS rejected on non-loopback.
    assert!(GitLab::try_new("http://git.acme.test").is_err());
    assert!(GitLab::try_new("http://127.0.0.1:8080").is_err());
    assert!(GitLab::try_new_with_policy("http://git.acme.test", true).is_err());
    assert!(GitLab::try_new_with_policy("http://127.0.0.1:8080", true).is_ok());
    assert!(GitLab::try_new_with_policy("http://localhost:3000", true).is_ok());
    assert!(GitLab::try_new_with_policy("http://[::1]:3000", true).is_ok());

    // Invalid URLs fail cleanly instead of silently falling back to gitlab.com.
    assert!(GitLab::try_new("not-a-url").is_err());
    assert!(GitLab::try_new("ftp://gitlab.com").is_err());
    assert!(GitLab::try_new("https://user:pass@gitlab.com").is_err());
    assert!(GitLab::try_new("https://gitlab.com?foo=bar").is_err());

    assert_eq!(Linear.authorize_url(), "https://linear.app/oauth/authorize");
    assert_eq!(Linear.token_url(), "https://api.linear.app/oauth/token");
    assert_eq!(Linear.scopes(), &["read"]);

    assert_eq!(X.authorize_url(), "https://x.com/i/oauth2/authorize");
    assert_eq!(X.token_url(), "https://api.x.com/2/oauth2/token");
    assert_eq!(X.scopes(), &["users.read", "tweet.read"]);

    // Mixed disable sentinel + provider fails validation AND fails closed.
    let mut cfg = SocialiteConfig::default();
    assert!(cfg.trusted_email_linking_provider_list().is_empty());
    cfg.trusted_email_linking_providers = "none,google".into();
    assert!(cfg.validate().is_err());
    assert!(!cfg.is_trusted_for_email_linking("google"));
}

#[test]
fn profile_debug_redacts_tokens() {
    let profile = SocialProfile::new("google", "sub-123").with_tokens(
        Some("super-secret-access-token".into()),
        Some("super-secret-refresh-token".into()),
        Some(1_900_000_000),
    );
    let debug = format!("{profile:?}");
    assert!(!debug.contains("super-secret-access-token"));
    assert!(!debug.contains("super-secret-refresh-token"));
    assert!(debug.contains("[REDACTED]"));
}

#[tokio::test]
async fn invalid_gitlab_url_fails_boot_without_silent_fallback() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("SOCIALITE_GITLAB_URL", "http://git.insecure.example"),
        ])
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
        })
        .with_providers(|providers| {
            providers.add(SocialiteServiceProvider);
        })
        .create();

    let err = app
        .boot()
        .await
        .expect_err("invalid SOCIALITE_GITLAB_URL must fail boot");
    assert!(
        err.to_string().contains("Invalid socialite configuration"),
        "unexpected boot error: {err}"
    );
}

#[laravel::test(app = create_default_env)]
async fn default_trust_list_is_empty_and_fails_closed(app: Application) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;
    assert!(service.config().trusted_email_linking_provider_list().is_empty());
    assert!(!service.config().is_trusted_for_email_linking("google"));
    assert!(!service.config().is_trusted_for_email_linking("github"));

    let profile = SocialProfile::new("google", "g-default-closed")
        .with_email("alice@example.com", true);
    let err = service
        .resolve_login(
            &profile,
            |_email| async move { Ok(Some(ExistingEmailUser::new("user_alice", true))) },
            |_p| async move { panic!("should not create user when email exists") },
        )
        .await
        .expect_err("default empty trust list must fail closed");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));
    Ok(())
}

#[laravel::test(app = create_blank_trusted_env)]
async fn blank_env_var_fails_closed_and_registration_disabled(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;
    assert!(!service.config().is_trusted_for_email_linking("google"));
    assert!(!service.config().is_trusted_for_email_linking("github"));
    assert!(service.config().trusted_email_linking_provider_list().is_empty());

    let profile = SocialProfile::new("google", "g-closed").with_email("a@b.com", true);
    let err = service
        .resolve_login(
            &profile,
            |_email| async move { Ok(Some(ExistingEmailUser::new("existing-u1", true))) },
            |_p| async move { Ok("new-u".into()) },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    let err = service
        .resolve_login(
            &profile,
            |_email| async move { Ok(None) },
            |_p| async move { Ok("new-u".into()) },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SocialiteError::RegistrationDisabled));

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn c1_blocks_pre_hijack_unverified_local_and_recycled_provider_email(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    // 1. Attacker signs up via Discord with unverified victim email.
    // `create_user` receives clean SocialRegistrationProfile with unverified_email only (NO tokens).
    let attacker_discord = SocialProfile::new("discord", "dc-attacker")
        .with_email("victim@corp.com", false)
        .with_tokens(Some("attacker-secret-token".into()), None, Some(999));

    let res = service
        .resolve_login(
            &attacker_discord,
            |_email| async move { Ok(None) },
            |reg: SocialRegistrationProfile| async move {
                assert!(reg.verified_email.is_none());
                assert_eq!(reg.unverified_email.as_deref(), Some("victim@corp.com"));
                assert_eq!(reg.provider, "discord");
                Ok("user_attacker".to_owned())
            },
        )
        .await?;
    assert!(matches!(res, SocialResolution::Created { ref user_id, .. } if user_id == "user_attacker"));

    // 2. Victim later signs in with trusted Google (verified email).
    // Local user has `email_verified = false`, so auto-linking MUST be blocked!
    let victim_google =
        SocialProfile::new("google", "g-victim").with_email("victim@corp.com", true);
    let err = service
        .resolve_login(
            &victim_google,
            |email| async move {
                assert_eq!(email, "victim@corp.com");
                Ok(Some(ExistingEmailUser::new("user_attacker", false)))
            },
            |_reg| async move { panic!("must not create duplicate user on email collision") },
        )
        .await
        .expect_err("pre-hijack against unverified local account must fail");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    // 3. Trusted provider + verified remote + verified local + no existing link for that provider -> succeeds!
    let verified_google = SocialProfile::new("google", "g-alice-1")
        .with_email("  Alice@Example.com ", true)
        .with_nickname("alice")
        .with_avatar_url("https://cdn.example.com/a.png")
        .with_tokens(Some("raw-access-should-not-persist".into()), None, Some(999));

    let res = service
        .resolve_login(
            &verified_google,
            |email| async move {
                assert_eq!(email, "alice@example.com");
                Ok(Some(ExistingEmailUser::new("user_cuid_alice", true)))
            },
            |_reg| async move { panic!("should not create user when verified email matches") },
        )
        .await?;

    match &res {
        SocialResolution::LinkedByVerifiedEmail { user_id, account } => {
            assert_eq!(user_id, "user_cuid_alice");
            assert_eq!(account.user_id, "user_cuid_alice");
            assert_eq!(account.provider, "google");
            assert_eq!(account.provider_user_id, "g-alice-1");
            assert_eq!(account.email.as_deref(), Some("alice@example.com"));
            assert!(account.access_token_encrypted.is_none());
        }
        other => panic!("expected LinkedByVerifiedEmail, got {other:?}"),
    }

    // 4. Recycled email takeover: a DIFFERENT Google subject with Alice's verified email MUST NOT
    // auto-link because Alice already has a `google` link!
    let recycled_google =
        SocialProfile::new("google", "g-alice-recycled").with_email("alice@example.com", true);
    let err = service
        .resolve_login(
            &recycled_google,
            |_email| async move { Ok(Some(ExistingEmailUser::new("user_cuid_alice", true))) },
            |_reg| async move { panic!("must not create user") },
        )
        .await
        .expect_err("second identity for same provider must not auto-link");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    // 5. Unverified email on trusted provider MUST NOT auto-link.
    let unverified_github =
        SocialProfile::new("github", "gh-999").with_email("alice@example.com", false);
    let err = service
        .resolve_login(
            &unverified_github,
            |_email| async move { Ok(Some(ExistingEmailUser::new("user_cuid_alice", true))) },
            |_reg| async move { panic!("must never create duplicate on unverified email") },
        )
        .await
        .expect_err("unverified email collision must fail");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    // 6. Verified email on untrusted provider MUST NOT auto-link.
    let untrusted_discord =
        SocialProfile::new("discord", "dc-555").with_email("alice@example.com", true);
    let err = service
        .resolve_login(
            &untrusted_discord,
            |_email| async move { Ok(Some(ExistingEmailUser::new("user_cuid_alice", true))) },
            |_reg| async move { panic!("must never create duplicate on untrusted provider") },
        )
        .await
        .expect_err("untrusted provider email collision must fail");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    // 7. Cross-user link hijack blocked.
    let conflict = service
        .link_account("user_cuid_mallory", &verified_google)
        .await
        .expect_err("cross-user link hijack must fail");
    assert!(matches!(conflict, SocialiteError::AlreadyLinkedToAnotherUser));

    // 8. Callback errors preserve Callback variant (not misclassified as Database) and redact details.
    let x_profile = SocialProfile::new("x", "x-callback-err");
    let cb_err = service
        .resolve_login(
            &x_profile,
            |_email| async move { Ok(None) },
            |_reg| async move { Err(laravel::Error::msg("secret internal constraint detail")) },
        )
        .await
        .expect_err("callback failure must propagate");
    assert!(matches!(cb_err, SocialiteError::Callback(_)));
    assert!(!cb_err.to_string().contains("secret internal constraint detail"));

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn h1_validates_before_side_effects_sanitizes_cosmetics_and_refresh_never_resurrects(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    // 1. Invalid email fails BEFORE create_user is called.
    let create_called = Arc::new(AtomicBool::new(false));
    let create_called_clone = Arc::clone(&create_called);
    let bad_email = SocialProfile::new("x", "x-bad-email")
        .with_email(format!("{}@example.com", "a".repeat(300)), true);
    let err = service
        .resolve_login(
            &bad_email,
            |_email| async move { Ok(None) },
            move |_reg| async move {
                create_called_clone.store(true, Ordering::SeqCst);
                Ok("orphan_user".into())
            },
        )
        .await
        .expect_err("overlong email must fail before create_user");
    assert!(matches!(err, SocialiteError::InvalidInput(_)));
    assert!(
        !create_called.load(Ordering::SeqCst),
        "create_user must NOT be called when validation fails"
    );

    // 2. Overlong nickname and non-HTTPS avatar URLs are dropped safely instead of failing login!
    let messy_first_login = SocialProfile::new("x", "x-cosmetic")
        .with_nickname("n".repeat(250))
        .with_avatar_url("javascript:alert(1)");
    let created = service
        .resolve_login(
            &messy_first_login,
            |_email| async move { Ok(None) },
            |reg| async move {
                assert!(reg.nickname.is_none());
                assert!(reg.avatar_url.is_none());
                Ok("user_cosmetic".into())
            },
        )
        .await?;
    assert!(created.account().nickname.is_none());
    assert!(created.account().avatar_url.is_none());

    // Also test plain http:// avatar is dropped on re-login, while https:// is kept.
    let http_avatar_relogin = SocialProfile::new("x", "x-cosmetic")
        .with_nickname("good_nick")
        .with_avatar_url("http://insecure.example.com/a.png");
    let relogged = service
        .resolve_login(
            &http_avatar_relogin,
            |_email| async move { panic!("existing link must not look up by email") },
            |_reg| async move { panic!("existing link must not create user") },
        )
        .await?;
    assert!(matches!(relogged, SocialResolution::ExistingLink { .. }));
    assert_eq!(relogged.account().nickname.as_deref(), Some("good_nick"));
    assert!(relogged.account().avatar_url.is_none());

    let account_id = relogged.account().id;

    // 3. Unlink then call update-only `refresh_existing_link`: MUST fail with NotFound and NEVER resurrect!
    service.unlink("user_cosmetic", "x", true).await?;
    let refresh_err = service
        .refresh_existing_link(account_id, "user_cosmetic", &http_avatar_relogin)
        .await
        .expect_err("refresh after unlink must not resurrect row");
    assert!(matches!(refresh_err, SocialiteError::NotFound));
    assert!(service.find_link("x", "x-cosmetic").await?.is_none());

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn h2_gitlab_issuer_binding_prevents_cross_instance_subject_aliasing(
    app: Application,
) -> laravel::Result<()> {
    // Service A points to https://gitlab.com (with "gitlab" trusted for email linking)
    let mut cfg_com = app.resolve::<SocialAccountService>().await.config().clone();
    cfg_com.gitlab_url = "https://gitlab.com".into();
    cfg_com.trusted_email_linking_providers = "gitlab".into();
    let svc_com = SocialAccountService::try_new(cfg_com)?;

    // Service B points to https://git.acme.test (still has "gitlab" in trust list — NOT "gitlab:git.acme.test"!)
    let mut cfg_acme = svc_com.config().clone();
    cfg_acme.gitlab_url = "https://git.acme.test".into();
    let svc_acme = SocialAccountService::try_new(cfg_acme)?;

    // Link user 42 on gitlab.com -> user_com_42
    let gl_42 = SocialProfile::new("gitlab", "42").with_email("dev@acme.test", true);
    let linked_com = svc_com.link_account("user_com_42", &gl_42).await?;
    assert_eq!(linked_com.issuer, "https://gitlab.com");

    // On self-hosted git.acme.test, subject "42" MUST NOT resolve to user_com_42!
    assert!(svc_acme.find_link("gitlab", "42").await?.is_none());

    // Also, "gitlab" in trust list MUST NOT auto-link "gitlab:git.acme.test" by email!
    let err = svc_acme
        .resolve_login(
            &gl_42,
            |_email| async move { Ok(Some(ExistingEmailUser::new("user_com_42", true))) },
            |_reg| async move { panic!("should not create user on email collision") },
        )
        .await
        .expect_err("gitlab.com email trust must not extend to self-hosted GitLab");
    assert!(matches!(err, SocialiteError::EmailAccountRequiresManualLink));

    // Creating a separate user for subject "42" on git.acme.test succeeds with distinct issuer.
    let res_acme = svc_acme
        .resolve_login(
            &SocialProfile::new("gitlab", "42"),
            |_email| async move { Ok(None) },
            |reg| async move {
                assert_eq!(reg.issuer, "https://git.acme.test");
                Ok("user_acme_42".into())
            },
        )
        .await?;
    assert_eq!(res_acme.user_id(), "user_acme_42");
    assert_eq!(res_acme.account().issuer, "https://git.acme.test");

    // Both links coexist without aliasing!
    assert_eq!(
        svc_com.find_link("gitlab", "42").await?.unwrap().user_id,
        "user_com_42"
    );
    assert_eq!(
        svc_acme.find_link("gitlab", "42").await?.unwrap().user_id,
        "user_acme_42"
    );

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn h3_unlink_by_id_last_auth_guard_and_unlink_all_for_user(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    let gh = SocialProfile::new("github", "gh-1");
    let dc = SocialProfile::new("discord", "dc-1");
    let gh_acc = service.link_account("u1", &gh).await?;

    // Passwordless user with only 1 linked social account CANNOT unlink it.
    let err = service
        .unlink("u1", "github", false)
        .await
        .expect_err("must block unlinking last auth method");
    assert!(matches!(err, SocialiteError::CannotUnlinkLastAuthMethod));

    let err = service
        .unlink_by_id("u1", gh_acc.id, false)
        .await
        .expect_err("unlink_by_id must block last auth method");
    assert!(matches!(err, SocialiteError::CannotUnlinkLastAuthMethod));

    // Adding a second provider allows unlinking by ID without a password.
    let dc_acc = service.link_account("u1", &dc).await?;
    assert_eq!(service.list_for_user("u1").await?.len(), 2);

    // Wrong user cannot unlink u1's account by ID.
    let err = service
        .unlink_by_id("u2", gh_acc.id, true)
        .await
        .expect_err("wrong owner must get NotFound");
    assert!(matches!(err, SocialiteError::NotFound));

    service.unlink_by_id("u1", gh_acc.id, false).await?;
    assert_eq!(service.list_for_user("u1").await?.len(), 1);

    // Unlink remaining via user deletion cleanup (`unlink_all_for_user`).
    service.link_account("u1", &SocialProfile::new("x", "x-u1")).await?;
    assert_eq!(service.list_for_user("u1").await?.len(), 2);
    let deleted = service.unlink_all_for_user("u1").await?;
    assert_eq!(deleted, 2);
    assert!(service.list_for_user("u1").await?.is_empty());
    assert!(service.find_link("discord", "dc-1").await?.is_none());
    let _ = dc_acc;

    Ok(())
}

#[laravel::test(app = create_with_tokens)]
async fn encrypts_tokens_redacts_debug_binds_expiry_and_purges_tokens(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    let initial = SocialProfile::new("github", "gh-enc-1").with_tokens(
        Some("gho_initial_access_secret".into()),
        Some("ghr_initial_refresh_secret".into()),
        Some(1_800_000_000),
    );
    let linked = service.link_account("u-enc", &initial).await?;

    // Ciphertext stored, plaintext never stored, JSON skips tokens, AND Debug redacts ciphertext!
    let raw_ciphertext = linked
        .access_token_encrypted
        .as_deref()
        .expect("ciphertext stored")
        .to_owned();
    assert_ne!(raw_ciphertext, "gho_initial_access_secret");
    let debug_out = format!("{linked:?}");
    assert!(
        !debug_out.contains(&raw_ciphertext),
        "SocialAccount Debug must redact ciphertext"
    );
    assert!(debug_out.contains("[REDACTED]"));

    assert_eq!(
        linked.decrypt_access_token()?.as_deref(),
        Some("gho_initial_access_secret")
    );
    assert_eq!(
        linked.decrypt_refresh_token()?.as_deref(),
        Some("ghr_initial_refresh_secret")
    );
    let serialized = serde_json::to_string(&linked)?;
    assert!(!serialized.contains("access_token_encrypted"));
    assert!(!serialized.contains("refresh_token_encrypted"));

    // Rotating to a new access token with `expires_at: None` clears old expiry while preserving
    // refresh token via SQL COALESCE!
    let relogin_no_expiry = SocialProfile::new("github", "gh-enc-1").with_tokens(
        Some("gho_non_expiring_access".into()),
        None,
        None,
    );
    let refreshed = service
        .refresh_existing_link(linked.id, "u-enc", &relogin_no_expiry)
        .await?;
    assert_eq!(
        refreshed.decrypt_access_token()?.as_deref(),
        Some("gho_non_expiring_access")
    );
    assert_eq!(
        refreshed.decrypt_refresh_token()?.as_deref(),
        Some("ghr_initial_refresh_secret")
    );
    assert_eq!(
        refreshed.expires_at, None,
        "expires_at must follow the new access token rather than retaining stale expiry"
    );

    // Turning store_tokens off and re-logging in scrubs that row's tokens.
    let mut cfg_no_tokens = service.config().clone();
    cfg_no_tokens.store_tokens = false;
    let svc_no_tokens = SocialAccountService::try_new(cfg_no_tokens)?;
    let scrubbed = svc_no_tokens
        .refresh_existing_link(linked.id, "u-enc", &relogin_no_expiry)
        .await?;
    assert!(scrubbed.access_token_encrypted.is_none());
    assert!(scrubbed.refresh_token_encrypted.is_none());
    assert!(scrubbed.expires_at.is_none());

    // Add another row with stored tokens, then verify `purge_all_stored_tokens` scrubs everything
    // without removing the links!
    service
        .link_account(
            "u-enc-2",
            &SocialProfile::new("discord", "dc-enc-2").with_tokens(
                Some("dc_access".into()),
                Some("dc_refresh".into()),
                Some(1_900_000_000),
            ),
        )
        .await?;
    let purged = svc_no_tokens.purge_all_stored_tokens().await?;
    assert_eq!(purged, 1);

    let after_purge = svc_no_tokens
        .find_link("discord", "dc-enc-2")
        .await?
        .expect("sign-in link must survive token purge");
    assert!(after_purge.access_token_encrypted.is_none());
    assert!(after_purge.refresh_token_encrypted.is_none());
    assert!(after_purge.expires_at.is_none());

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn registers_extra_drivers_and_works_with_social_fake(
    app: Application,
) -> laravel::Result<()> {
    let fake = social::fake()
        .with(
            "discord",
            SocialUser::fake("dc-42")
                .name("Discord User")
                .verified_email("dc@example.com"),
        )
        .with(
            "gitlab",
            SocialUser::fake("gl-99")
                .name("GitLab User")
                .verified_email("gl@example.com"),
        )
        .with("linear", SocialUser::fake("lin-7").name("Linear User"))
        .with("x", SocialUser::fake("x-13").name("X User"));

    for provider in ["discord", "gitlab", "linear", "x"] {
        app.get(format!("/auth/{provider}/redirect"))
            .await
            .assert_redirect_to(format!("https://social.fake/{provider}/authorize"));
        fake.assert_redirected(provider);
    }

    // Unknown unregistered provider still 404s.
    app.get("/auth/myspace/redirect").await.assert_not_found();

    // Callbacks resolve via SocialProfile::from_laravel and persist links in SQLite.
    let dc_resp = app.get("/auth/discord/callback").await;
    dc_resp.assert_ok();
    let dc_body: serde_json::Value = dc_resp.json();
    assert_eq!(dc_body["provider"], "discord");
    assert_eq!(dc_body["issuer"], "");
    assert_eq!(dc_body["provider_user_id"], "dc-42");
    assert_eq!(dc_body["email"], "dc@example.com");

    let gl_resp = app.get("/auth/gitlab/callback").await;
    gl_resp.assert_ok();
    let gl_body: serde_json::Value = gl_resp.json();
    assert_eq!(gl_body["provider"], "gitlab");
    assert_eq!(gl_body["issuer"], "https://git.internal.example");
    assert_eq!(gl_body["provider_user_id"], "gl-99");

    let service = app.resolve::<SocialAccountService>().await;
    assert!(service.find_link("discord", "dc-42").await?.is_some());
    assert!(service.find_link("gitlab", "gl-99").await?.is_some());

    // Non-GitLab providers reject explicit issuers so storage, find_link, and unlink always agree.
    let bad_issuer = SocialProfile::new("discord", "dc-999").with_issuer("https://custom.idp");
    let err = service
        .link_account("user_1", &bad_issuer)
        .await
        .expect_err("explicit issuer for non-gitlab provider must be rejected");
    assert!(matches!(err, SocialiteError::InvalidInput(_)));

    Ok(())
}

#[tokio::test]
async fn gitlab_issuer_length_limit_enforced_in_config_and_boot() {
    // Prefix "https://a.example/" is 18 bytes; 255 - 18 = 237 path bytes -> exact 255-byte URL.
    let prefix = "https://a.example/";
    let exact_255 = format!("{prefix}{}", "x".repeat(255 - prefix.len()));
    assert_eq!(exact_255.len(), 255);
    let too_long_256 = format!("{prefix}{}", "x".repeat(256 - prefix.len()));
    assert_eq!(too_long_256.len(), 256);

    let mut ok_cfg = SocialiteConfig::default();
    ok_cfg.gitlab_url = exact_255.clone();
    assert!(ok_cfg.validate().is_ok());
    assert!(SocialAccountService::try_new(ok_cfg).is_ok());

    let mut bad_cfg = SocialiteConfig::default();
    bad_cfg.gitlab_url = too_long_256.clone();
    assert!(matches!(
        bad_cfg.validate(),
        Err(SocialiteError::InvalidConfig(_))
    ));
    assert!(matches!(
        SocialAccountService::try_new(bad_cfg),
        Err(SocialiteError::InvalidConfig(_))
    ));

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("SOCIALITE_GITLAB_URL", too_long_256.as_str()),
        ])
        .with_config(|config, _| {
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc));
        })
        .with_providers(|providers| {
            providers.add(SocialiteServiceProvider);
        })
        .create();

    let err = app
        .boot()
        .await
        .expect_err("256-byte GitLab issuer URL must fail application boot");
    assert!(
        err.to_string().contains("Invalid socialite configuration"),
        "unexpected boot error: {err}"
    );
}

#[test]
fn ipv6_gitlab_provider_keys_round_trip_and_reject_malformed_brackets() {
    // IPv6 with explicit port round-trips cleanly.
    let mut cfg = SocialiteConfig::default();
    cfg.gitlab_url = "https://[::1]:8443".into();
    let key = cfg.gitlab_provider_key().expect("valid ipv6 gitlab key");
    assert_eq!(key, "gitlab:[::1]:8443");
    cfg.trusted_email_linking_providers = key.clone();
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.trusted_email_linking_provider_list(), vec![key.clone()]);
    assert!(cfg.is_trusted_for_email_linking(&key));

    // Expanded IPv6 canonicalizes to the same representation.
    cfg.trusted_email_linking_providers = "gitlab:[0:0:0:0:0:0:0:1]:8443".into();
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.trusted_email_linking_provider_list(),
        vec!["gitlab:[::1]:8443".to_owned()]
    );
    assert!(cfg.is_trusted_for_email_linking("gitlab:[::1]:8443"));

    // IPv6 without explicit port round-trips cleanly.
    let mut no_port = SocialiteConfig::default();
    no_port.gitlab_url = "https://[2001:db8::1]".into();
    let no_port_key = no_port.gitlab_provider_key().expect("valid ipv6 key");
    assert_eq!(no_port_key, "gitlab:[2001:db8::1]");
    no_port.trusted_email_linking_providers = no_port_key.clone();
    assert!(no_port.validate().is_ok());
    assert!(no_port.is_trusted_for_email_linking(&no_port_key));

    // Malformed bracketed values are rejected.
    for bad in [
        "gitlab:[not-an-ip]",
        "gitlab:[::1]:99999",
        "gitlab:[::1]extra",
        "gitlab:[::1]:abc",
        "gitlab:[::1]:",
        "google:[::1]",
        "gitlab:[::1",
    ] {
        let mut bad_cfg = SocialiteConfig::default();
        bad_cfg.trusted_email_linking_providers = bad.into();
        assert!(
            bad_cfg.validate().is_err(),
            "expected invalid trusted provider token to fail validation: {bad}"
        );
    }
}

#[laravel::test(app = create_trusted_google_github)]
async fn resolve_login_rolls_back_created_user_on_invalid_id_or_link_failure(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    laravel::db::query!(
        "CREATE TABLE test_users (id TEXT PRIMARY KEY, email TEXT UNIQUE)"
    )
    .statement()
    .await?;

    // 1. Callback inserts a local user but returns an invalid (blank) user_id -> rollback!
    let p1 = SocialProfile::new("google", "g-atomic-bad-id")
        .with_email("atomic1@example.com", true);
    let err = service
        .resolve_login(
            &p1,
            |_email| async move { Ok(None) },
            |_reg| async move {
                laravel::db::query!(
                    "INSERT INTO test_users (id, email) VALUES ('usr_orphan_1', 'atomic1@example.com')"
                )
                .insert()
                .await?;
                Ok("   ".to_owned())
            },
        )
        .await
        .expect_err("blank user_id must fail and roll back user creation");
    assert!(matches!(err, SocialiteError::InvalidInput(_)));

    let count: i64 = laravel::db::query!("SELECT COUNT(*) FROM test_users")
        .scalar()
        .await?
        .unwrap_or(-1);
    assert_eq!(count, 0, "failed ID validation must not leave an orphan user");

    // 2. Callback inserts a local user via explicit `&mut Transaction<'_>`, then social link
    // insertion fails because `usr_existing_owner` already has a google link -> rollback!
    service
        .link_account("usr_existing_owner", &SocialProfile::new("google", "g-first"))
        .await?;

    let p2 = SocialProfile::new("google", "g-second")
        .with_email("atomic2@example.com", true);
    let err = service
        .resolve_login_in_transaction(
            &p2,
            |_email| async move { Ok(None) },
            async move |tx, _reg| {
                laravel::db::query!(
                    tx,
                    "INSERT INTO test_users (id, email) VALUES ('usr_existing_owner', 'atomic2@example.com')"
                )
                .insert()
                .await?;
                Ok("usr_existing_owner".to_owned())
            },
        )
        .await
        .expect_err("link insertion conflict must roll back user creation");
    assert!(matches!(err, SocialiteError::ProviderAlreadyLinked));

    let count_after: i64 = laravel::db::query!("SELECT COUNT(*) FROM test_users")
        .scalar()
        .await?
        .unwrap_or(-1);
    assert_eq!(
        count_after, 0,
        "failed social_account insertion must roll back local user insert"
    );

    Ok(())
}

#[laravel::test(app = create_trusted_google_github)]
async fn non_unique_insert_failure_skips_reconciliation_and_preserves_original_error(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    // Install a trigger that raises a non-unique error on INSERT into social_accounts.
    laravel::db::query!(
        "CREATE TRIGGER fail_insert_non_unique
         BEFORE INSERT ON social_accounts
         BEGIN
             SELECT RAISE(ABORT, 'simulated_non_unique_db_failure');
         END"
    )
    .statement()
    .await?;

    let profile = SocialProfile::new("google", "g-non-unique");
    let err = service
        .link_account("usr_1", &profile)
        .await
        .expect_err("non-unique trigger failure must surface as Database error");
    match err {
        SocialiteError::Database(db_err) => {
            assert!(
                db_err
                    .to_string()
                    .contains("simulated_non_unique_db_failure"),
                "expected original DB error to be preserved, got: {db_err}"
            );
        }
        other => panic!("expected SocialiteError::Database, got: {other:?}"),
    }

    Ok(())
}

#[laravel::test(app = create_with_tokens)]
async fn refresh_tokens_preserves_metadata_while_full_refresh_can_clear_it(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<SocialAccountService>().await;

    let initial = SocialProfile::new("google", "g-meta-keep")
        .with_email("keep@example.com", true)
        .with_nickname("keeper")
        .with_avatar_url("https://cdn.example.com/keep.png")
        .with_tokens(
            Some("access-v1".into()),
            Some("refresh-v1".into()),
            Some(1_700_000_100),
        );
    let created = service.link_account("user_meta", &initial).await?;

    // Token-only refresh updates access token and expiry while preserving metadata & refresh token.
    let refreshed = service
        .refresh_tokens(
            created.id,
            "user_meta",
            Some("access-v2"),
            None,
            Some(1_700_000_999),
        )
        .await?;
    assert_eq!(refreshed.email.as_deref(), Some("keep@example.com"));
    assert_eq!(refreshed.nickname.as_deref(), Some("keeper"));
    assert_eq!(
        refreshed.avatar_url.as_deref(),
        Some("https://cdn.example.com/keep.png")
    );
    assert_eq!(
        refreshed.decrypt_access_token()?.as_deref(),
        Some("access-v2")
    );
    assert_eq!(
        refreshed.decrypt_refresh_token()?.as_deref(),
        Some("refresh-v1")
    );
    assert_eq!(refreshed.expires_at, Some(1_700_000_999));

    // Explicit full-profile replacement can still intentionally clear metadata.
    let cleared_profile = SocialProfile::new("google", "g-meta-keep").with_tokens(
        Some("access-v3".into()),
        None,
        Some(1_700_001_500),
    );
    let cleared = service
        .refresh_existing_link(created.id, "user_meta", &cleared_profile)
        .await?;
    assert!(cleared.email.is_none());
    assert!(cleared.nickname.is_none());
    assert!(cleared.avatar_url.is_none());
    assert_eq!(
        cleared.decrypt_access_token()?.as_deref(),
        Some("access-v3")
    );
    assert_eq!(
        cleared.decrypt_refresh_token()?.as_deref(),
        Some("refresh-v1")
    );

    Ok(())
}
