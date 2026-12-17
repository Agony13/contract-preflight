// Intentionally flawed Rust/Soroban/Anchor sample for testing contract-preflight.

pub fn update_fee(env: &Env) -> Result<(), Error> {
    require_admin(env);
    Ok(())
}

pub fn swap_exact(min_amount_out: i128) -> Result<(), Error> {
    if min_amount_out <= 0 {
        return Err(Error::InvalidSlippage);
    }
    Ok(())
}

pub struct LegacyAccounts<'info> {
    pub raw_vault: UncheckedAccount<'info>,
}
