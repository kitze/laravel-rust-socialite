use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("social_accounts", |table| {
            table.id();
            table.string("user_id").index();
            table.string("provider");
            table.string("issuer").default("");
            table.string("provider_user_id");
            table.string("email").nullable();
            table.string("nickname").nullable();
            table.text("avatar_url").nullable();
            table.text("access_token_encrypted").nullable();
            table.text("refresh_token_encrypted").nullable();
            table.big_integer("expires_at").nullable();
            table.timestamps();

            table
                .unique(["provider", "issuer", "provider_user_id"])
                .name("social_accounts_provider_issuer_user_unique");
            table
                .unique(["user_id", "provider", "issuer"])
                .name("social_accounts_user_provider_issuer_unique");
        })
        .await
}
