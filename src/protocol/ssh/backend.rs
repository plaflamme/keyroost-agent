use ssh_agent_lib::{
    proto::{Identity, PublicCredential},
    ssh_key::HashAlg,
};

use crate::protocol::ssh::cache::SignOutcome;

#[ssh_agent_lib::async_trait]
pub(crate) trait SshBackend: Send + Sync {
    async fn disconnect(&self);
    fn clear_cache(&self);
    fn has_cached_identity(&self, credential: &PublicCredential) -> bool;
    async fn request_identities(&self) -> Result<Vec<Identity>, crate::Error>;
    async fn sign(
        &self,
        credential: &PublicCredential,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
    ) -> Result<SignOutcome, crate::Error>;
}
