// This file is part of Astarte.
//
// Copyright 2025, 2026 SECO Mind Srl
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

#![warn(missing_docs, rustdoc::missing_crate_level_docs)]

//! FIDO Device Onboarding protocol implementation

pub mod client;
pub mod crypto;
pub mod storage;
pub(crate) mod time;

pub mod di;
pub mod srv_info;
pub mod to1;
pub mod to2;

pub use astarte_fdo_protocol;
use astarte_fdo_protocol::Error;
use astarte_fdo_protocol::error::ErrorKind;
use astarte_fdo_protocol::v101::device_credentials::DeviceCredential;
pub use rustls;
use tracing::{debug, error, info, instrument};
pub use url;

pub use self::crypto::Crypto;
pub use self::storage::Storage;

/// Resets the stored Astarte module data and re-enables FDO enrollment.
///
/// Sets `dc_active` back to `true` in the stored [`DeviceCredential`] and removes the stored
/// Astarte module file if present. Returns an error if device initialization (`DI`) has not yet
/// been completed.
#[instrument(skip_all)]
pub async fn factory_reset<S>(storage: &S) -> Result<(), Error>
where
    S: Storage,
{
    let creds = storage.read(di::DEVICE_CREDS).await?.ok_or_else(|| {
        error!("device credentials missing, DI not yet completed");

        Error::new(ErrorKind::Io, "device credentials missing")
    })?;

    let mut device_creds: DeviceCredential<'static> = ciborium::from_reader(creds.as_slice())
        .map_err(|err| {
            error!(error = %err, "couldn't decode device credentials");

            Error::new(ErrorKind::Decode, "device credentials")
        })?;

    if !device_creds.dc_active {
        device_creds.dc_active = true;

        let mut buf = Vec::new();
        ciborium::into_writer(&device_creds, &mut buf).map_err(|err| {
            error!(error = %err, "couldn't encode device credentials");

            Error::new(ErrorKind::Encode, "device credentials")
        })?;

        storage.overwrite(di::DEVICE_CREDS, &buf).await?;

        info!("re-enabled FDO enrollment in device credentials");
    } else {
        debug!("FDO enrollment already active in device credentials");
    }

    if storage.delete(to2::ASTARTE_MOD_PATH).await? {
        info!("deleted stored Astarte mod data");
    } else {
        debug!("no stored Astarte mod data to delete");
    }

    Ok(())
}

/// Context for the FDO protocol
#[derive(Debug)]
pub struct Ctx<'a, C, S> {
    crypto: &'a mut C,
    storage: &'a mut S,
    tls: rustls::ClientConfig,
}

impl<'a, C, S> Ctx<'a, C, S> {
    /// Creates a new context.
    pub fn new(crypto: &'a mut C, storage: &'a mut S, tls: rustls::ClientConfig) -> Self
    where
        C: Crypto,
        S: Storage,
    {
        Self {
            crypto,
            storage,
            tls,
        }
    }

    /// Returns the TLS config
    pub fn tls(&self) -> &rustls::ClientConfig {
        &self.tls
    }

    /// Returns a reference to the underlying storage.
    pub fn storage(&self) -> &S {
        self.storage
    }

    /// Resets the stored Astarte module data and re-enables FDO enrollment.
    ///
    /// See [`factory_reset`] for details.
    pub async fn factory_reset(&self) -> Result<(), Error>
    where
        S: Storage,
    {
        factory_reset(self.storage).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::borrow::Cow;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use astarte_fdo_protocol::v101::hash_hmac::Hash;
    use astarte_fdo_protocol::v101::rendezvous_info::{
        RendezvousInfo, RendezvousInstr, RvVariable,
    };
    use astarte_fdo_protocol::v101::{Guid, PROTOCOL_VERSION};
    use insta::assert_snapshot;
    use pretty_assertions::assert_eq;
    use serde_bytes::{ByteBuf, Bytes};

    use crate::crypto::software::SoftwareCrypto;
    use crate::srv_info::AstarteMod;
    use crate::storage::FileStorage;

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(crate) async fn temp_storage() -> (PathBuf, FileStorage) {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "astarte-device-fdo-lib-test-{}-{id}",
            std::process::id()
        ));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let storage = FileStorage::open(dir.clone()).await.unwrap();
        (dir, storage)
    }

    pub(crate) fn sample_device_creds(dc_active: bool) -> DeviceCredential<'static> {
        let mut rv_val = Vec::new();
        ciborium::into_writer(&ciborium::Value::Bool(true), &mut rv_val).unwrap();
        let instr = RendezvousInstr {
            rv_variable: RvVariable::DevOnly,
            rv_value: Cow::Owned(ByteBuf::from(rv_val)),
        };
        let mut rv_buf = Vec::new();
        ciborium::into_writer(&vec![vec![instr]], &mut rv_buf).unwrap();
        let rv_info: RendezvousInfo<'static> = ciborium::from_reader(rv_buf.as_slice()).unwrap();
        let hash = Hash::with_sha256(Cow::Owned(ByteBuf::from(vec![0xaa; 32]))).unwrap();

        DeviceCredential {
            dc_active,
            dc_prot_ver: PROTOCOL_VERSION,
            dc_hmac_secret: Cow::Owned(Bytes::new(&[0x11; 32]).to_owned()),
            dc_device_info: Cow::Owned("fdo-astarte".to_string()),
            dc_guid: Guid::new([0x22; 16]),
            dc_rv_info: rv_info,
            dc_pub_key_hash: hash,
        }
    }

    pub(crate) fn test_tls_config() -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    }

    macro_rules! with_settings {
        ($asserts:block) => {
            ::insta::with_settings!({
                snapshot_path => concat!(env!("CARGO_MANIFEST_DIR"), "/snapshots")
            }, $asserts);
        };
    }

    pub(crate) use with_settings;

    #[test]
    fn use_macro() {
        self::with_settings!({
            assert_snapshot!("using the macro");
        });
    }

    #[tokio::test]
    async fn factory_reset_missing_device_creds_returns_error() {
        let (dir, storage) = temp_storage().await;

        storage
            .write(to2::ASTARTE_MOD_PATH, b"astarte-mod")
            .await
            .unwrap();

        let err = factory_reset(&storage).await.unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::Io);
        assert!(storage.exists(to2::ASTARTE_MOD_PATH).await.unwrap());

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[tokio::test]
    async fn factory_reset_invalid_device_creds_returns_decode_error() {
        let (dir, storage) = temp_storage().await;

        storage
            .write(di::DEVICE_CREDS, b"not-valid-cbor")
            .await
            .unwrap();

        let err = factory_reset(&storage).await.unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::Decode);

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[tokio::test]
    async fn factory_reset_reactivates_creds_and_deletes_astarte_mod() {
        let (dir, storage) = temp_storage().await;

        let creds = sample_device_creds(false);
        let mut creds_buf = Vec::new();
        ciborium::into_writer(&creds, &mut creds_buf).unwrap();
        storage.write(di::DEVICE_CREDS, &creds_buf).await.unwrap();

        let astarte_mod = AstarteMod {
            realm: "test".to_string(),
            secret: "secret".to_string(),
            base_url: "http://api.astarte.localhost".to_string(),
            device_id: "P_5k8T1SQ3KHgpFoDFozmA".to_string(),
        };
        let mut mod_buf = Vec::new();
        ciborium::into_writer(&astarte_mod, &mut mod_buf).unwrap();
        storage
            .write(to2::ASTARTE_MOD_PATH, &mod_buf)
            .await
            .unwrap();

        storage
            .write("private-key.ecc.p8", b"signing-key")
            .await
            .unwrap();

        factory_reset(&storage).await.unwrap();

        assert!(!storage.exists(to2::ASTARTE_MOD_PATH).await.unwrap());
        assert!(storage.exists("private-key.ecc.p8").await.unwrap());

        let updated_bytes = storage.read(di::DEVICE_CREDS).await.unwrap().unwrap();
        let updated: DeviceCredential<'static> =
            ciborium::from_reader(updated_bytes.as_slice()).unwrap();

        let mut expected = creds;
        expected.dc_active = true;
        assert_eq!(updated, expected);

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[tokio::test]
    async fn factory_reset_via_ctx_is_idempotent() {
        let (dir, mut storage) = temp_storage().await;
        let mut crypto = SoftwareCrypto::create(storage.clone()).await.unwrap();

        let creds = sample_device_creds(true);
        let mut creds_buf = Vec::new();
        ciborium::into_writer(&creds, &mut creds_buf).unwrap();
        storage.write(di::DEVICE_CREDS, &creds_buf).await.unwrap();

        let ctx = Ctx::new(&mut crypto, &mut storage, test_tls_config());
        ctx.factory_reset().await.unwrap();
        ctx.factory_reset().await.unwrap();

        let stored_bytes = ctx.storage().read(di::DEVICE_CREDS).await.unwrap().unwrap();
        let stored: DeviceCredential<'static> =
            ciborium::from_reader(stored_bytes.as_slice()).unwrap();
        assert!(stored.dc_active);
        assert!(!ctx.storage().exists(to2::ASTARTE_MOD_PATH).await.unwrap());

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }
}
