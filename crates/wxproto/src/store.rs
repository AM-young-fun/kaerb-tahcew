//! On-disk account state so a phone scan is needed only once.

use crate::client::AccountState;
use anyhow::{ensure, Result};
use std::path::{Path, PathBuf};

/// A directory holding one account file plus the sync cursor.
#[derive(Clone)]
pub struct AccountStore {
    root: PathBuf,
}

/// A cursor plus everything the chat list needs to survive a restart.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct LocalState {
    pub cursor: Vec<u8>,
    pub own_username: String,
    #[serde(default)]
    pub contacts: Vec<crate::media::StoredContact>,
    #[serde(default)]
    pub chats: Vec<crate::media::StoredChat>,
    #[serde(default)]
    pub messages: Vec<crate::media::StoredMessage>,
}

impl AccountStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// A fresh `--state-dir` does not exist yet and `std::fs::write` does not
    /// create it, so every save used to fail silently until something else made
    /// the directory.
    fn ensure_root(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        Ok(())
    }

    pub fn account_path(&self) -> PathBuf {
        self.root.join("account.json")
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("local-state.json")
    }

    /// Persist the secrets. The file contains session keys, so treat it as such.
    pub fn save_account(&self, state: &AccountState) -> Result<()> {
        self.ensure_root()?;
        std::fs::create_dir_all(&self.root)?;
        let json = serde_json::to_vec_pretty(state)?;
        let tmp = self.account_path().with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, self.account_path())?;
        Ok(())
    }

    pub fn load_account(&self) -> Result<AccountState> {
        let raw = std::fs::read(self.account_path())?;
        let state: AccountState = serde_json::from_slice(&raw)?;
        state.validate()?;
        Ok(state)
    }

    /// The installation device, kept outside the account so it is stable before
    /// any login - the client's own identity is meant to persist.
    /// The sync cursor alone, so a process that runs for days does not rewrite
    /// the whole state (messages, contacts, chats) on every sync.
    pub fn cursor_path(&self) -> PathBuf {
        self.root.join("cursor.json")
    }

    pub fn save_cursor(&self, cursor: &[u8]) -> Result<()> {
        self.ensure_root()?;
        let tmp = self.cursor_path().with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(cursor)?)?;
        std::fs::rename(&tmp, self.cursor_path())?;
        Ok(())
    }

    pub fn load_cursor(&self) -> Option<Vec<u8>> {
        serde_json::from_slice(&std::fs::read(self.cursor_path()).ok()?).ok()
    }

    pub fn device_path(&self) -> PathBuf {
        self.root.join("device.json")
    }

    pub fn save_device(&self, device: &crate::client::DeviceProfile) -> Result<()> {
        self.ensure_root()?;
        let json = serde_json::to_vec_pretty(device)?;
        let path = self.device_path();
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn load_device(&self) -> Option<crate::client::DeviceProfile> {
        let raw = std::fs::read(self.device_path()).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn pending_qr_path(&self) -> PathBuf {
        self.root.join("pending-qr.json")
    }

    pub fn save_qr(&self, qr: &crate::client::PendingQr) -> Result<()> {
        self.ensure_root()?;
        std::fs::create_dir_all(&self.root)?;
        let tmp = self.pending_qr_path().with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(qr)?)?;
        std::fs::rename(&tmp, self.pending_qr_path())?;
        Ok(())
    }

    pub fn load_qr(&self) -> Option<crate::client::PendingQr> {
        serde_json::from_slice(&std::fs::read(self.pending_qr_path()).ok()?).ok()
    }

    pub fn clear_qr(&self) {
        let _ = std::fs::remove_file(self.pending_qr_path());
    }

    pub fn pending_auth_path(&self) -> PathBuf {
        self.root.join("pending-auth.json")
    }

    /// Persist a phone-approved login whose credential exchange has not
    /// succeeded yet, so a retry costs no new scan.
    pub fn save_pending(&self, pending: &crate::client::PendingAuth) -> Result<()> {
        self.ensure_root()?;
        std::fs::create_dir_all(&self.root)?;
        let tmp = self.pending_auth_path().with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(pending)?)?;
        std::fs::rename(&tmp, self.pending_auth_path())?;
        Ok(())
    }

    pub fn load_pending(&self) -> Option<crate::client::PendingAuth> {
        serde_json::from_slice(&std::fs::read(self.pending_auth_path()).ok()?).ok()
    }

    pub fn clear_pending(&self) {
        let _ = std::fs::remove_file(self.pending_auth_path());
    }

    pub fn has_account(&self) -> bool {
        self.account_path().is_file()
    }

    pub fn save_state(&self, state: &LocalState) -> Result<()> {
        self.ensure_root()?;
        std::fs::create_dir_all(&self.root)?;
        let json = serde_json::to_vec_pretty(state)?;
        let tmp = self.state_path().with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, self.state_path())?;
        Ok(())
    }

    pub fn load_state(&self) -> Result<LocalState> {
        ensure!(self.state_path().is_file(), "no local state yet");
        Ok(serde_json::from_slice(&std::fs::read(self.state_path())?)?)
    }

    /// Load local state, or a default one seeded with the account name.
    pub fn load_or_default(&self, own_username: &str) -> LocalState {
        let mut state = self.load_state().unwrap_or_default();
        state.own_username = own_username.to_string();
        state
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_is_separate_from_the_state() {
        let root = std::env::temp_dir().join("wxproto-cursor-test");
        let _ = std::fs::remove_dir_all(&root);
        let store = AccountStore::new(&root);
        assert!(store.load_cursor().is_none(), "fresh dir");
        store.save_cursor(&[9, 8, 7]).unwrap();
        assert_eq!(store.load_cursor().unwrap(), vec![9, 8, 7]);
        assert!(store.cursor_path().exists());
    }
}
