#![forbid(unsafe_code)]
//! Extra OAuth2 drivers (Discord, GitLab, Linear, X) and hardened database-backed social account
//! linking for Laravel for Rust.

pub mod config;
pub mod drivers;
pub mod models;
pub mod service;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use crate::config::SocialiteConfig;
pub use crate::drivers::{Discord, GitLab, Linear, X};
pub use crate::models::{EncryptedToken, SocialAccount};
pub use crate::service::{
    ExistingEmailUser, SocialAccountService, SocialProfile, SocialRegistrationProfile,
    SocialResolution, SocialiteError,
};

laravel::db::migrations!(fn migrations = "database/migrations");

pub struct SocialiteServiceProvider;

impl ServiceProvider for SocialiteServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(migrations());

        let socialite_cfg = app.config().section::<SocialiteConfig>().clone();
        if socialite_cfg.register_extra_drivers {
            app.social()
                .extend(Discord::PROVIDER, |_| Discord)
                .extend(Linear::PROVIDER, |_| Linear)
                .extend(X::PROVIDER, |_| X);

            if let Ok(gitlab) = GitLab::from_config(app.config()) {
                app.social().extend(GitLab::PROVIDER, move |_| gitlab);
            }
        }

        app.singleton(async |app| {
            let config = app.config().section::<SocialiteConfig>().clone();
            let service = SocialAccountService::try_new(config)?;
            Ok(service)
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<SocialiteConfig>();
        config.validate()?;
        Ok(())
    }
}
