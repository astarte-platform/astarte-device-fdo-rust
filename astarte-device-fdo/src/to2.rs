// This file is part of Astarte.
//
// Copyright 2025, 2026 SECO Mind Srl
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! Transfer Ownership Protocol 2 (TO2)
//!
//! Transfer Ownership Protocol 2 (TO2) is an interaction between the Device ROE and the Owner
//! Onboarding Service where the transfer of ownership to the new Owner actually happens.

use std::marker::PhantomData;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use astarte_fdo_protocol::Error;
use astarte_fdo_protocol::error::ErrorKind;
use astarte_fdo_protocol::utils::CborBstr;
use astarte_fdo_protocol::v101::device_credentials::DeviceCredential;
use astarte_fdo_protocol::v101::eat_signature::{EAT_FDO, EAT_NONCE, EAT_UEID, EUPH_NONCE};
use astarte_fdo_protocol::v101::error::{ErrorCode, ErrorMessage, Timestamp};
use astarte_fdo_protocol::v101::hash_hmac::Hash;
use astarte_fdo_protocol::v101::key_exchange::XAKeyExchange;
use astarte_fdo_protocol::v101::ownership_voucher::OvHeader;
use astarte_fdo_protocol::v101::public_key::PublicKey;
use astarte_fdo_protocol::v101::rv_to2_addr::{RvTo2Addr, RvTo2AddrEntry};
use astarte_fdo_protocol::v101::sign_info::{EASigInfo, SigInfo};
use astarte_fdo_protocol::v101::to1::rv_redirect::RvRedirect;
use astarte_fdo_protocol::v101::to2::device_service_info::DeviceServiceInfo;
use astarte_fdo_protocol::v101::to2::device_service_info_ready::DeviceServiceInfoReady;
use astarte_fdo_protocol::v101::to2::done::Done;
use astarte_fdo_protocol::v101::to2::get_ov_next_entry::GetOvNextEntry;
use astarte_fdo_protocol::v101::to2::hello_device::HelloDevice;
use astarte_fdo_protocol::v101::to2::ov_next_entry::OvNextEntry;
use astarte_fdo_protocol::v101::to2::owner_service_info::OwnerServiceInfo;
use astarte_fdo_protocol::v101::to2::prove_device::ProveDevice;
use astarte_fdo_protocol::v101::to2::prove_ov_hdr::{
    ProveOvHdr, PvOvHdrPayload, PvOvHdrUnprotected,
};
use astarte_fdo_protocol::v101::to2::setup_device::{SetupDevice, SetupDevicePayload};
use astarte_fdo_protocol::v101::{Message, Msgtype, NonceTo2ProveDv, NonceTo2ProveOv};
use astarte_fdo_protocol::v101::{NonceTo2SetupDv, TransportProtocol};
use coset::HeaderBuilder;
use coset::iana::EnumI64;
use tracing::{debug, error, info, instrument, warn};
use url::{Host, Url};

use crate::client::http::{AuthClient, EncryptedClient, InitialClient};
use crate::crypto::Crypto;
use crate::di::DEVICE_CREDS;
use crate::srv_info::ServiceInfoDecode;
use crate::{Ctx, Storage};

const MAX_DEVICE_MESSAGE_SIZE: u16 = 0;

#[derive(Debug)]
enum Address {
    Http(Url),
}

impl Address {
    fn http(
        idx: usize,
        acc: &mut Vec<Self>,
        schema: &'static str,
        addr: &RvTo2AddrEntry,
    ) -> Result<(), Error> {
        if addr.rv_dns().is_none() && addr.rv_ip().is_none() {
            error!(idx, "address is missing both ip and domain name");

            return Err(Error::new(
                ErrorKind::Invalid,
                "RvTo2AddrEntry missing ip and domain",
            ));
        }

        if let Some(dns) = addr.rv_dns() {
            debug!(idx, %dns, "adding dns address");

            let url =
                Url::parse(&format!("{schema}://{dns}:{}", addr.rv_port())).map_err(|err| {
                    error!(error = %err, %dns, "couldn't parse url");

                    Error::new(ErrorKind::Invalid, "RvTo2AddrEntry dns")
                })?;

            acc.push(Address::Http(url));
        }

        if let Some(ip) = addr.rv_ip() {
            let ip = IpAddr::from(*ip);

            debug!(idx, %ip, "adding ip address");

            let host: Host<String> = match ip {
                IpAddr::V4(ipv4_addr) => Host::Ipv4(ipv4_addr),
                IpAddr::V6(ipv6_addr) => Host::Ipv6(ipv6_addr),
            };

            let url =
                Url::parse(&format!("{schema}://{host}:{}", addr.rv_port())).map_err(|err| {
                    error!(error = %err, %host, "couldn't parse url");

                    Error::new(ErrorKind::Invalid, "RvTo2AddrEntry ip")
                })?;

            acc.push(Address::Http(url));
        }

        Ok(())
    }

    fn rv_to2_addr_decode(value: RvTo2Addr) -> Result<Vec<Self>, Error> {
        value
            .iter()
            .enumerate()
            .try_fold(Vec::new(), |mut acc, (idx, addr)| {
                match addr.rv_protocol() {
                    TransportProtocol::Http => {
                        Address::http(idx, &mut acc, "http", addr)?;
                    }
                    TransportProtocol::Https => {
                        Address::http(idx, &mut acc, "https", addr)?;
                    }
                    TransportProtocol::Tcp
                    | TransportProtocol::Tls
                    | TransportProtocol::CoAp
                    | TransportProtocol::CoAps => {
                        warn!(protocol = ?addr.rv_protocol(), "not supported");
                    }
                }

                Ok(acc)
            })
    }
}

pub(crate) const ASTARTE_MOD_PATH: &str = "astarte.mod.cbor";

/// Creates an error message for the previous message received from the owner.
fn error_message(code: ErrorCode, prev_msg: Msgtype, msg: &'static str) -> ErrorMessage<'static> {
    // TODO improve timestamp
    let system_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    ErrorMessage::new(
        code,
        prev_msg as u8,
        msg.into(),
        // Make go server client happy
        Some(Timestamp::TimeT(system_time)),
        None,
    )
}

/// Compares two public keys by key material, ignoring how they are encoded.
///
/// Keys with an unsupported encoding are never equal.
fn same_key(a: &PublicKey<'_>, b: &PublicKey<'_>) -> bool {
    match (a.key(), b.key()) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Header of the Ownership Voucher that will replace the current one.
///
/// The owner creates it with the values sent in TO2.SetupDevice, the other fields are unchanged from
/// the TO2.ProveOVHdr.OVHeader. The replacement HMAC must be calculated on this header.
fn replacement_ov_header(
    previous: &OvHeader<'static>,
    payload: &SetupDevicePayload<'static>,
) -> OvHeader<'static> {
    OvHeader {
        ovh_prot_ver: previous.ovh_prot_ver,
        ov_guid: payload.guid(),
        ov_rv_info: payload.rendezvous_info().clone(),
        ov_device_info: previous.ov_device_info.clone(),
        ov_pub_key: payload.ow_pubkey().clone(),
        ov_dev_cert_chain_hash: previous.ov_dev_cert_chain_hash.clone(),
    }
}

/// TO2 protocol
pub struct To2<'a, D, S> {
    device_creds: DeviceCredential<'static>,
    sn: &'a str,
    enable_credential_reuse: bool,
    service_info: D,
    state: S,
}

/// Fist state of TO2
pub struct Hello {
    rv: RvRedirect,
    addresses: Vec<Address>,
}

impl<'a, D> To2<'a, D, Hello> {
    /// Create the TO2 client
    pub fn create(
        device_creds: DeviceCredential<'static>,
        rv: RvRedirect,
        sn: &'a str,
        service_info: D,
    ) -> Result<Self, Error> {
        let addresses = rv
            .rv_to2_addr()
            .and_then(|blob| Address::rv_to2_addr_decode(blob.take_to1d_rv()))?;

        let state = Hello { rv, addresses };

        Ok(Self {
            device_creds,
            state,
            sn,
            service_info,
            enable_credential_reuse: false,
        })
    }

    /// Enable the Credential Reuse sub-protocol
    ///
    /// <https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#credreuse>
    #[cfg(feature = "credential-reuse")]
    pub fn enable_credential_reuse(&mut self) {
        self.enable_credential_reuse = true;
    }

    /// Changes the owner
    pub async fn to2_change<C, S>(
        self,
        ctx: &mut Ctx<'_, C, S>,
    ) -> Result<(To2<'a, D, DvDone>, D::Output), Error>
    where
        C: Crypto,
        S: Storage,
        D: ServiceInfoDecode,
    {
        info!("To2 started");

        let prove_ov = self.run(ctx).await?;
        let verify = prove_ov.run(ctx).await?;
        let prove_dv = verify.run(ctx).await?;
        let setup = prove_dv.run(ctx).await?;
        let ready = setup.run(ctx).await?;

        ready.run(ctx).await
    }

    /// Read an already stored Astarte mod
    pub async fn read_existing<C, S>(ctx: &mut Ctx<'_, C, S>) -> Result<Option<D::Output>, Error>
    where
        S: Storage,
        D: ServiceInfoDecode,
    {
        let Some(buf) = ctx.storage.read(ASTARTE_MOD_PATH).await? else {
            return Ok(None);
        };

        ciborium::from_reader(buf.as_slice())
            .map(Some)
            .map_err(|error| {
                error!(%error, "couldn't decode Astarte mod");

                Error::new(ErrorKind::Decode, "couldn't decode Astarte mod")
            })
    }

    fn hello<C, S>(&self, ctx: &mut Ctx<'_, C, S>, nonce: NonceTo2ProveOv) -> HelloDevice<'static>
    where
        C: Crypto,
    {
        HelloDevice::new(
            MAX_DEVICE_MESSAGE_SIZE,
            self.device_creds.dc_guid,
            nonce,
            ctx.crypto.kex_suit(),
            ctx.crypto.cipher_suite().to_i64(),
            EASigInfo(SigInfo::new(ctx.crypto.sign_info_type())),
        )
    }

    async fn run<C, S>(self, ctx: &mut Ctx<'_, C, S>) -> Result<To2<'a, D, Prove>, Error>
    where
        C: Crypto,
    {
        for addr in &self.state.addresses {
            match addr {
                Address::Http(url) => match self.http(ctx, url).await {
                    Ok((hello_device, nonce_to2_prove_ov, hdr, client)) => {
                        return Ok(To2 {
                            device_creds: self.device_creds,
                            sn: self.sn,
                            service_info: self.service_info,
                            enable_credential_reuse: self.enable_credential_reuse,
                            state: Prove {
                                hello_device,
                                nonce_to2_prove_ov,
                                rv: self.state.rv,
                                hdr,
                                client,
                            },
                        });
                    }
                    Err(err) => {
                        error!(error = format!("{err:#}"), %url, "tried connecting to server");
                    }
                },
            }
        }

        Err(Error::new(
            ErrorKind::Io,
            "to connect with the ownership server",
        ))
    }

    async fn http<C, S>(
        &self,
        ctx: &mut Ctx<'_, C, S>,
        base_url: &Url,
    ) -> Result<
        (
            HelloDevice<'static>,
            NonceTo2ProveOv,
            ProveOvHdr,
            AuthClient,
        ),
        Error,
    >
    where
        C: Crypto,
    {
        let mut client = InitialClient::create(base_url.clone(), ctx.tls.clone())?;

        let nonce = ctx.crypto.create_nonce().map(NonceTo2ProveOv)?;
        let hello = self.hello(ctx, nonce);

        let (pv_ov, auth) = client.send(&hello).await?;

        info!("To2.HelloDevice sent");

        Ok((hello, nonce, pv_ov, client.into_session(auth)))
    }
}

struct Prove {
    hello_device: HelloDevice<'static>,
    nonce_to2_prove_ov: NonceTo2ProveOv,
    rv: RvRedirect,
    hdr: ProveOvHdr,
    client: AuthClient,
}

impl<'a, D> To2<'a, D, Prove> {
    async fn run<C, S>(mut self, ctx: &mut Ctx<'_, C, S>) -> Result<To2<'a, D, VerifyChain>, Error>
    where
        C: Crypto,
    {
        let payload = self.state.hdr.payload()?;
        let hdr = self.state.hdr.header()?;

        // 1. Verify with CUPH owner key
        C::verify_cose_signature(self.state.rv.to1d(), hdr.pubkey())
            .inspect_err(|_| error!("couldn't verify To1.RvRedirect.to1d signature"))?;

        info!("To2.ProveOvHdr RvRedirect verified");

        C::verify_cose_signature(self.state.hdr.sign(), hdr.pubkey())
            .inspect_err(|_| error!("couldn't verify To2.ProveOvHdr signature"))?;

        info!("To2.ProveOvHdr ProveOvHdr verified");

        // 2. Verify OVHeader against device credentials
        let mut buf = Vec::new();
        ciborium::into_writer(&payload.ov_header.ov_pub_key, &mut buf).map_err(|err| {
            error!(error = %err, "couldn't encode ov header public key");

            Error::new(ErrorKind::Encode, "ov header public key")
        })?;
        C::verify_hash(&self.device_creds.dc_pub_key_hash, &buf)
            .inspect_err(|_| error!("couldn't verify device public key hash"))?;

        info!("To2.ProveOvHdr OVPubKey verified");

        let data = payload.ov_header.bytes()?;

        ctx.crypto
            .verify_hmac(&self.device_creds.dc_hmac_secret, &payload.hmac, data)
            .await
            .inspect_err(|_| error!("couldn't verify device credentials hmac"))?;

        info!("To2.ProveOvHdr Hmac verified");

        // 3. Verify HelloDevice hash
        buf.clear();
        self.state.hello_device.encode(&mut buf)?;

        let res = C::verify_hash(&payload.hello_device_hash, &buf)
            .inspect_err(|_| error!("couldn't verify hello device hash"));

        if let Err(err) = res {
            let err_msg = error_message(
                ErrorCode::MessageBodyError,
                ProveOvHdr::MSG_TYPE,
                "failed to validate HelloDevice hash",
            );

            self.state.client.send_err(&err_msg).await?;

            return Err(err);
        }

        if payload.nonce_to2_prove_ov != self.state.nonce_to2_prove_ov {
            return Err(Error::new(
                ErrorKind::Invalid,
                "mismatched prove ownership voucher nonce",
            ));
        }

        info!("To2.ProveOvHdr HelloDevice verified");

        // 4. Create variable to validate the chain
        // let dev_chain_hash = payload
        //     .ov_header
        //     .ov_dev_cert_chain_hash
        //     .as_ref()
        //     .ok_or(Error::new(ErrorKind::Invalid, "device cert chain missing"))?
        //     .clone()
        //     .into_owned();

        Ok(To2 {
            device_creds: self.device_creds,
            sn: self.sn,
            service_info: self.service_info,
            enable_credential_reuse: self.enable_credential_reuse,
            state: VerifyChain {
                hdr,
                payload,
                full: self.state.hdr,
                // dev_chain_hash,
                client: self.state.client,
            },
        })
    }
}

struct VerifyChain {
    full: ProveOvHdr,
    payload: PvOvHdrPayload<'static>,
    hdr: PvOvHdrUnprotected<'static>,
    // TODO: do we need to check this?
    // dev_chain_hash: Hash<'static>,
    // dev_chain_hash: Hash<'static>,
    client: AuthClient,
}

impl<'a, D> To2<'a, D, VerifyChain> {
    async fn run<C, S>(mut self, _ctx: &mut Ctx<'_, C, S>) -> Result<To2<'a, D, ProveDv>, Error>
    where
        C: Crypto,
    {
        let num_ov_entries = self.state.payload.num_ov_entries;

        // The spec allows zero entries (section 5.5.3), but the Rendezvous Server must refuse those
        // vouchers. They could only be used with the Rendezvous bypass, which is not implemented.
        if num_ov_entries == 0 {
            return Err(Error::new(
                ErrorKind::Invalid,
                "number of entries must be greater than 0",
            ));
        }

        debug!(num_ov_entries, "checking entries");

        // SHA[TO2.ProveOVHdr.OVHeader||TO2.ProveOVHdr.HMac] (no cbor hdr)
        let mut hash_prev_entry = self.state.payload.ov_header.bytes()?.to_vec();
        // Use the vec as writer to extend it
        ciborium::into_writer(&self.state.payload.hmac, &mut hash_prev_entry).map_err(|err| {
            error!(error = %err, "couldn't encode hmac");

            Error::new(ErrorKind::Encode, "Hmac")
        })?;

        // SHA[TO2.ProveOVHdr.OVHeader.Guid||TO2.ProveOVHdr.OVHeader.DeviceInfo]
        let mut hash_hdr_info = self.state.payload.ov_header.ov_guid.to_vec();
        hash_hdr_info.extend_from_slice(self.state.payload.ov_header.ov_device_info.as_bytes());

        let mut variable = Variables {
            hash_prev_entry,
            pub_key: self.state.payload.ov_header.ov_pub_key.clone(),
            hash_hdr_info,
        };

        for ov_entry_num in 0..num_ov_entries {
            let entry = self
                .state
                .client
                .send(&GetOvNextEntry::new(ov_entry_num))
                .await?;

            info!("To2.GetOvNextEntry sent");

            debug!(ov_entry_num, "entry received, validating");

            if entry.num() != ov_entry_num {
                error!(
                    expected = ov_entry_num,
                    received = entry.num(),
                    "wrong ov entry received"
                );

                return Err(Error::new(ErrorKind::Invalid, "mismatched ov entry number"));
            }

            variable.validate::<C>(entry)?;

            info!("To2.OvNextEntry validated");
        }

        // 6. If OVEntryNum == TO2.ProveOpHdr.NumOVEntries-1 then verify
        //    TO2.ProveOVHdr.pk == TO2.OVNextEntry.OVNextEntry.OVPubKey
        if !same_key(&variable.pub_key, self.state.hdr.pubkey()) {
            debug!(
                k1 = ?variable.pub_key,
                k2 = ?self.state.hdr.pubkey(),
                "final key mismatch"
            );

            return Err(Error::new(ErrorKind::Invalid, "final key mismatch"));
        }

        C::verify_cose_signature(self.state.full.sign(), &variable.pub_key)?;

        info!("To2.OvNextEntry chain verified");

        Ok(To2 {
            device_creds: self.device_creds,
            sn: self.sn,
            service_info: self.service_info,
            enable_credential_reuse: self.enable_credential_reuse,
            state: ProveDv {
                ov_header: self.state.payload.ov_header,
                ow_pubkey: variable.pub_key,
                nonce_to2_prove_dv: self.state.hdr.nonce(),
                x_a_key_exchange: self.state.payload.x_a_key_exchange,
                client: self.state.client,
            },
        })
    }
}

/// Variables steps:
/// - **HashPrevEntry** – data to hash for the previous entry. It's the whole previous OVEntry.
///   For the first entry, the hash is SHA[TO2.ProveOVHdr.OVHeader||TO2.ProveOVHdr.HMac]. The bstr
///   wrapping for the OVHeader is not included.
/// - **PubKey** – public key signed in previous entry (initialize with
///   TO2.ProveOVHdr.OVHeader.OVPubKey)
/// - **HashHdrInfo** – hash of GUID and DeviceInfo, compute from TO2.ProveOVHdr as:
///   SHA[TO2.ProveOVHdr.OVHeader.Guid||TO2.ProveOVHdr.OVHeader.DeviceInfo]
///   - Pad the hash text on the right with zeros to match the hash length.
struct Variables<'a> {
    hash_prev_entry: Vec<u8>,
    pub_key: PublicKey<'a>,
    hash_hdr_info: Vec<u8>,
}

impl Variables<'_> {
    /// Validate an ownership voucher entry.
    ///
    /// 1. Verify signature TO2.OVNextEntry.OVEntry using variable PubKey
    /// 2. Verify variable HashHdrInfo matches TO2.OVEntry.OVEHashHdrInfo
    /// 3. Verify variable HashPrevEntry matches TO2.OVEntry.OVEHashPrevEntry
    /// 4. Update variable PubKey to TO2.OVNextEntry.OVEPubKey.OVPubKey
    /// 5. Update variable HashPrevEntry to the hash of the whole TO2.OVNextEntry.OVEntry
    ///
    /// Last step is done outside
    #[instrument(skip_all, fields(nbr = entry.num()))]
    fn validate<C>(&mut self, entry: OvNextEntry) -> Result<(), Error>
    where
        C: Crypto,
    {
        // 1. Verify signature TO2.OVNextEntry.OVEntry using variable PubKey
        C::verify_cose_signature(entry.ov_entry().sign(), &self.pub_key)
            .inspect_err(|_| error!("coudln't validate ov entry signature"))?;
        info!("cose signature verified");

        // 2. Verify variable HashHdrInfo matches TO2.OVEntry.OVEHashHdrInfo
        let entry = entry.take_ov_entry();
        let payload = entry.try_payload()?;

        C::verify_hash(payload.hdr(), &self.hash_hdr_info)
            .inspect_err(|_| error!("couldn't validate hash hdr info"))?;
        info!("hash hdr info verified");

        // 3. Verify variable HashPrevEntry matches TO2.OVEntry.OVEHashPrevEntry
        C::verify_hash(payload.prev(), &self.hash_prev_entry)
            .inspect_err(|_| error!("couldn't validate previous entry hash"))?;
        info!("hash prev entry verified");

        // 4. Update variable PubKey to TO2.OVNextEntry.OVEPubKey.OVPubKey
        self.pub_key = payload.take_pubkey();

        // 5. Update variable HashPrevEntry to the hash of the whole entry
        //
        // The spec is contradictory: section 5.5.5 uses only the OVEntryPayload, while the voucher
        // format (sections 3.4.2 and 3.4.3) uses the whole previous entry. We follow the latter,
        // which is also what the go-fdo implementation does.
        self.hash_prev_entry.clear();
        ciborium::into_writer(&entry, &mut self.hash_prev_entry).map_err(|error| {
            error!(%error, "couldn't encode ov entry");

            Error::new(ErrorKind::Encode, "ov entry")
        })?;

        Ok(())
    }
}

struct ProveDv {
    ov_header: CborBstr<'static, OvHeader<'static>>,
    ow_pubkey: PublicKey<'static>,
    // TODO: do we need to check this?
    // owner_sing_info: EBSigInfo<'static>,
    nonce_to2_prove_dv: NonceTo2ProveDv,
    x_a_key_exchange: XAKeyExchange<'static>,
    client: AuthClient,
}

impl<'a, D> To2<'a, D, ProveDv> {
    async fn run<C, S>(self, ctx: &mut Ctx<'_, C, S>) -> Result<To2<'a, D, Setup<C>>, Error>
    where
        C: Crypto,
    {
        let (xb, key) = ctx.crypto.key_exchange(&self.state.x_a_key_exchange)?;

        info!("To2.ProveDevice key exchange generated");

        // TODO: deduplicate
        let mut guid = vec![1u8; 17];
        guid.get_mut(1..)
            .ok_or(Error::new(
                ErrorKind::Invalid,
                "BUG: guid must be more then 1 byte",
            ))?
            .copy_from_slice(self.device_creds.dc_guid.as_ref());

        let prv_dv_payload =
            ciborium::Value::Array(vec![ciborium::Value::Bytes(xb.as_ref().to_vec())]);

        let payload = ciborium::Value::Map(vec![
            (
                EAT_NONCE.into(),
                ciborium::Value::Bytes(self.state.nonce_to2_prove_dv.0.to_vec()),
            ),
            (EAT_UEID.into(), ciborium::Value::Bytes(guid)),
            (EAT_FDO.into(), prv_dv_payload),
        ]);

        let mut buf = Vec::new();
        ciborium::into_writer(&payload, &mut buf).map_err(|err| {
            error!(error = %err, "coudln't encode EAT");

            Error::new(ErrorKind::Encode, "EAT")
        })?;

        let nonce_setup_dv = ctx.crypto.create_nonce().map(NonceTo2SetupDv)?;

        let unprotected = HeaderBuilder::new().value(
            EUPH_NONCE,
            ciborium::Value::Bytes(nonce_setup_dv.0.to_vec()),
        );

        let sign = ctx.crypto.cose_sign(unprotected, buf).await?;

        let prove_dv = ProveDevice::new(sign);

        Ok(To2 {
            device_creds: self.device_creds,
            sn: self.sn,
            service_info: self.service_info,
            enable_credential_reuse: self.enable_credential_reuse,
            state: Setup {
                ow_pubkey: self.state.ow_pubkey,
                ov_header: self.state.ov_header,
                nonce_setup_dv,
                prove_dv,
                client: self.state.client.into_encrypted(key),
                _marker: PhantomData,
                nonce_to2_prove_dv: self.state.nonce_to2_prove_dv,
            },
        })
    }
}

struct Setup<C>
where
    C: Crypto,
{
    /// Last voucher entry owner's public key
    ///
    /// It's used to check for credentials reuse
    ow_pubkey: PublicKey<'static>,
    ov_header: CborBstr<'static, OvHeader<'static>>,
    nonce_to2_prove_dv: NonceTo2ProveDv,
    nonce_setup_dv: NonceTo2SetupDv,
    prove_dv: ProveDevice,
    client: EncryptedClient,
    _marker: PhantomData<C>,
}

impl<'a, C, D> To2<'a, D, Setup<C>>
where
    C: Crypto,
{
    async fn run<S>(mut self, ctx: &mut Ctx<'_, C, S>) -> Result<To2<'a, D, DvReady>, Error>
    where
        C: Crypto,
    {
        let setup_dv = self
            .state
            .client
            .send_plain::<C, _>(&self.state.prove_dv)
            .await?;

        info!("To2.ProveDevice succeeded");

        let payload = setup_dv.payload()?;

        C::verify_cose_signature(setup_dv.sign(), payload.ow_pubkey())?;
        info!("To2.SetupDevice signature verified");

        if *payload.nonce() != self.state.nonce_setup_dv {
            return Err(Error::new(
                ErrorKind::Invalid,
                "mismatched setup device nonce",
            ));
        }
        info!("To2.SetupDevice nonce verified");

        info!("To2.SetupDevice done");

        let (hmac, credentials) = match (
            self.enable_credential_reuse,
            self.is_credential_reuse(&payload),
        ) {
            (true, true) => {
                info!("credentials reuse used");

                (None, None)
            }
            (false, false) | (true, false) => {
                info!("generated new credentials");

                let secret = ctx.crypto.create_hmac_secret().await?;

                // This must not be the TO2.ProveOVHdr.OVHeader, since the owner will create the new
                // voucher with the values of the TO2.SetupDevice
                let ov_header =
                    CborBstr::new(replacement_ov_header(&self.state.ov_header, &payload));

                let hmac = ctx.crypto.hmac(&secret, ov_header.bytes()?).await?;
                let hash = self.owner_key_hash(ctx, &payload)?;

                let device_creds = payload.into_credentials(&self.device_creds, secret, hash);

                (Some(hmac), Some(device_creds))
            }
            (false, true) => {
                let err_msg = error_message(
                    ErrorCode::CredReuseError,
                    SetupDevice::MSG_TYPE,
                    "credentials reuse is not enabled",
                );

                if let Err(err) = self.state.client.send_err(&err_msg).await {
                    error!(error = %err, "couldn't send credentials reuse error");
                }

                return Err(Error::new(
                    ErrorKind::Invalid,
                    "credentials reuse is not enabled",
                ));
            }
        };

        Ok(To2 {
            device_creds: self.device_creds,
            sn: self.sn,
            service_info: self.service_info,
            enable_credential_reuse: self.enable_credential_reuse,
            state: DvReady {
                credentials,
                dv_srv_info_ready: DeviceServiceInfoReady::new(hmac, None),
                client: self.state.client,
                nonce_to2_prove_dv: self.state.nonce_to2_prove_dv,
                nonce_to2_setup_dv: self.state.nonce_setup_dv,
            },
        })
    }

    fn owner_key_hash<S>(
        &mut self,
        ctx: &mut Ctx<'_, C, S>,
        payload: &SetupDevicePayload<'_>,
    ) -> Result<Hash<'static>, Error> {
        let mut buf = Vec::new();

        ciborium::into_writer(payload.ow_pubkey(), &mut buf).map_err(|err| {
            error!(error = %err, "couldn't encode ov public key");

            Error::new(ErrorKind::Encode, "ov public key")
        })?;

        let dc_pub_key_hash = ctx.crypto.hash(&buf)?;

        Ok(dc_pub_key_hash)
    }

    /// [Credential reuse sub-protocol](https://fidoalliance.org/specs/FDO/FIDO-Device-Onboard-PS-v1.1-20220419/FIDO-Device-Onboard-PS-v1.1-20220419.html#credreuse)
    ///
    /// - If TO2.SetupDevice.Guid == TO2.ProveOVHdr.OVHeader.OVGuid (GUID same as previous),
    /// - and TO2.SetupDevice.RendezvousInfo == TO2.ProveOVHdr.OVHeader.OVRendezvousInfo (RendezvousInfo same as previous)
    /// - and TO2.SetupDevice.Owner2Key == Owner’s current public key (which is the public key in the last entry of Ownership Voucher),
    /// - and TO2.SetupDevice is verified as a valid COSE signature primitive
    /// - and the device supports the credential reuse protocol
    fn is_credential_reuse(&self, payload: &SetupDevicePayload) -> bool {
        payload.guid() == self.device_creds.dc_guid
            && *payload.rendezvous_info() == self.state.ov_header.ov_rv_info
            && same_key(payload.ow_pubkey(), &self.state.ow_pubkey)
    }
}

struct DvReady {
    credentials: Option<DeviceCredential<'static>>,
    dv_srv_info_ready: DeviceServiceInfoReady<'static>,
    nonce_to2_prove_dv: NonceTo2ProveDv,
    nonce_to2_setup_dv: NonceTo2SetupDv,
    client: EncryptedClient,
}

impl<'a, D> To2<'a, D, DvReady> {
    async fn run<C, S>(
        mut self,
        ctx: &mut Ctx<'_, C, S>,
    ) -> Result<(To2<'a, D, DvDone>, D::Output), Error>
    where
        C: Crypto,
        D: ServiceInfoDecode,
    {
        let own_srv_info_ready = self
            .state
            .client
            .send(ctx, &self.state.dv_srv_info_ready)
            .await?;

        info!(
            srv_max = own_srv_info_ready.max_size(),
            "To2.DeviceServiceInfoReady done"
        );

        // TODO: this part should be improved
        let device_srv_info = DeviceServiceInfo::example(self.sn);

        self.service_info.reset()?;

        info!("To2.DeviceServiceInfo started");

        let mut own_srv_info = self.owner_srv_info(ctx, &device_srv_info).await?;

        // NOTE: The spec has 1,000,000 roundtrips but we should finish in no more than 100
        let mut roundtrips: u32 = 100;

        while !own_srv_info.is_done && roundtrips > 0 {
            if !own_srv_info.is_more_service_info {
                return Err(Error::new(
                    ErrorKind::Invalid,
                    "device info more is false, but own srv info not done and more flag is false",
                ));
            }

            if own_srv_info.service_info.is_empty() {
                warn!("empty own_srv_info and more flag set, this will continue the loop")
            }

            let more = DeviceServiceInfo::new(false, Vec::new());

            own_srv_info = self.owner_srv_info(ctx, &more).await?;

            roundtrips = roundtrips.saturating_sub(1);
        }

        if roundtrips == 0 {
            return Err(Error::new(
                ErrorKind::OutOfRange,
                "too many roundtrips for service info ",
            ));
        }

        let srv_mod = self.service_info.finalize()?;

        info!("To2.OwnerServiceInfo done");

        let this = To2 {
            device_creds: self.device_creds,
            sn: self.sn,
            service_info: self.service_info,
            enable_credential_reuse: self.enable_credential_reuse,
            state: DvDone {
                credentials: self.state.credentials,
                nonce_to2_prove_dv: self.state.nonce_to2_prove_dv,
                nonce_to2_setup_dv: self.state.nonce_to2_setup_dv,
                client: self.state.client,
            },
        };

        Ok((this, srv_mod))
    }

    async fn owner_srv_info<C, S>(
        &mut self,
        ctx: &mut Ctx<'_, C, S>,
        device_srv_info: &DeviceServiceInfo<'_>,
    ) -> Result<OwnerServiceInfo<'static>, Error>
    where
        C: Crypto,
        D: ServiceInfoDecode,
    {
        let own_srv_info = self.state.client.send(ctx, device_srv_info).await?;

        debug!(?own_srv_info, "Owner service info");

        info!(
            len = own_srv_info.service_info.len(),
            "To2.OwnerServiceInfo received"
        );

        for i in &own_srv_info.service_info {
            self.service_info.decode(i)?;
        }

        Ok(own_srv_info)
    }
}

/// Final message for the FDO
pub struct DvDone {
    credentials: Option<DeviceCredential<'static>>,
    nonce_to2_prove_dv: NonceTo2ProveDv,
    nonce_to2_setup_dv: NonceTo2SetupDv,
    client: EncryptedClient,
}

impl<'a, D> To2<'a, D, DvDone> {
    /// Finishes the transfer protocol.
    ///
    /// This should be called after establishing a connection with the Cloud.
    pub async fn done<C, S>(mut self, ctx: &mut Ctx<'_, C, S>) -> Result<(), Error>
    where
        C: Crypto,
        S: Storage,
    {
        let done = self
            .state
            .client
            .send(ctx, &Done::new(self.state.nonce_to2_prove_dv))
            .await?;

        if *done.nonce() != self.state.nonce_to2_setup_dv {
            return Err(Error::new(
                ErrorKind::Invalid,
                "mismatched setup device nonce",
            ));
        }

        // Device does not update the Device Credential,
        // and Device does not internally change the HMAC,
        if let Some(credentials) = self.state.credentials {
            let mut buf = Vec::new();
            ciborium::into_writer(&credentials, &mut buf).map_err(|err| {
                error!(error = %err, "couldn't encode device credentials");

                Error::new(ErrorKind::Encode, "device credentials")
            })?;

            ctx.storage.overwrite(DEVICE_CREDS, &buf).await?;
        } else {
            info!("reusing credentials")
        }

        info!("To2.Done finished");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use astarte_fdo_protocol::v101::hash_hmac::HMac;
    use astarte_fdo_protocol::v101::ownership_voucher::{OvEntry, OvEntryPayload};
    use astarte_fdo_protocol::v101::public_key::PkType;
    use astarte_fdo_protocol::v101::rendezvous_info::{
        RendezvousInfo, RendezvousInstr, RvVariable,
    };
    use astarte_fdo_protocol::v101::x509::{CoseX509, X509};
    use astarte_fdo_protocol::v101::{Guid, Nonce, PROTOCOL_VERSION};
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use coset::{CoseKeyBuilder, CoseSign1Builder};
    use pretty_assertions::{assert_eq, assert_ne};
    use serde::Serialize;
    use serde_bytes::ByteBuf;

    use crate::crypto::software::SoftwareCrypto;
    use crate::storage::FileStorage;
    use crate::tests::{temp_storage, test_tls_config};

    use super::*;

    type TestCrypto = SoftwareCrypto<FileStorage>;

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).unwrap();
        buf
    }

    fn sha256(data: &[u8]) -> Hash<'static> {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);

        Hash::with_sha256(Cow::Owned(ByteBuf::from(digest.as_ref()))).unwrap()
    }

    fn key_pair() -> EcdsaKeyPair {
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
    }

    fn public_key(key: &EcdsaKeyPair) -> PublicKey<'static> {
        let der = key.public_key().as_der().unwrap();

        PublicKey::with_x509_pub_key(
            PkType::Secp256R1,
            Cow::Owned(ByteBuf::from(der.as_ref().to_vec())),
        )
    }

    fn rv_info(dev_only: bool) -> RendezvousInfo<'static> {
        let instr = RendezvousInstr {
            rv_variable: RvVariable::DevOnly,
            rv_value: Cow::Owned(ByteBuf::from(encode(&dev_only))),
        };

        ciborium::from_reader(encode(&vec![vec![instr]]).as_slice()).unwrap()
    }

    fn ov_header(pub_key: PublicKey<'static>) -> OvHeader<'static> {
        OvHeader {
            ovh_prot_ver: PROTOCOL_VERSION,
            ov_guid: Guid::new([1; 16]),
            ov_rv_info: rv_info(false),
            ov_device_info: "fdo-astarte".into(),
            ov_pub_key: pub_key,
            ov_dev_cert_chain_hash: Some(sha256(b"chain")),
        }
    }

    fn setup_payload(owner2_key: &PublicKey<'static>) -> SetupDevicePayload<'static> {
        let buf = encode(&(
            rv_info(true),
            Guid::new([2; 16]),
            NonceTo2SetupDv(Nonce::default()),
            owner2_key,
        ));

        ciborium::from_reader(buf.as_slice()).unwrap()
    }

    #[test]
    fn replacement_header_uses_setup_device_values() {
        let owner2_key = public_key(&key_pair());
        let previous = ov_header(public_key(&key_pair()));

        let header = replacement_ov_header(&previous, &setup_payload(&owner2_key));

        let exp = OvHeader {
            ovh_prot_ver: PROTOCOL_VERSION,
            ov_guid: Guid::new([2; 16]),
            ov_rv_info: rv_info(true),
            ov_device_info: "fdo-astarte".into(),
            ov_pub_key: owner2_key,
            ov_dev_cert_chain_hash: Some(sha256(b"chain")),
        };

        assert_eq!(header, exp);
        assert_ne!(header, previous);
    }

    fn sign_entry(
        signer: &EcdsaKeyPair,
        prev: &[u8],
        hdr_info: &[u8],
        next: PublicKey<'static>,
    ) -> OvEntry {
        let payload = encode(&OvEntryPayload {
            ov_e_hash_prev_entry: sha256(prev),
            ov_e_hash_hdr_info: sha256(hdr_info),
            ov_e_extra: None,
            ov_e_pubkey: next,
        });

        let sign = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::ES256)
                    .build(),
            )
            .payload(payload)
            .create_signature(&[], |data| {
                let sign = signer.sign(&SystemRandom::new(), data).unwrap();

                sign.as_ref().to_vec()
            })
            .build();

        OvEntry::new(sign)
    }

    fn next_entry(num: u8, entry: &OvEntry) -> OvNextEntry {
        let buf = encode(&(num, entry));

        OvNextEntry::decode(&buf).unwrap()
    }

    #[test]
    fn validate_chain_hashes_whole_previous_entry() {
        let (mfg, first, second) = (key_pair(), key_pair(), key_pair());
        let (hdr, info) = (b"header and hmac", b"guid and info");

        let variables = || Variables {
            hash_prev_entry: hdr.to_vec(),
            pub_key: public_key(&mfg),
            hash_hdr_info: info.to_vec(),
        };

        let entry_0 = sign_entry(&mfg, hdr, info, public_key(&first));

        let entry_1 = sign_entry(&first, &encode(&entry_0), info, public_key(&second));
        let mut vars = variables();
        vars.validate::<TestCrypto>(next_entry(0, &entry_0))
            .unwrap();
        vars.validate::<TestCrypto>(next_entry(1, &entry_1))
            .unwrap();
        assert!(same_key(&vars.pub_key, &public_key(&second)));

        // Only the payload of the previous entry
        let payload = entry_0.sign().payload.as_deref().unwrap();
        let entry_1 = sign_entry(&first, payload, info, public_key(&second));
        let mut vars = variables();
        vars.validate::<TestCrypto>(next_entry(0, &entry_0))
            .unwrap();
        vars.validate::<TestCrypto>(next_entry(1, &entry_1))
            .unwrap_err();
    }

    #[test]
    fn same_key_ignores_encoding() {
        let cert_key = rcgen::generate_simple_self_signed(["owner".to_string()]).unwrap();
        let cert = X509::parse(cert_key.cert.der()).unwrap();

        let x509 = PublicKey::with_x509_pub_key(
            PkType::Secp256R1,
            Cow::Owned(ByteBuf::from(cert.key().to_vec())),
        );
        let chain = PublicKey::with_x509_certs(PkType::Secp256R1, CoseX509::One(cert));

        assert_ne!(x509, chain);
        assert!(same_key(&x509, &chain));
        assert!(!same_key(&x509, &public_key(&key_pair())));
    }

    #[test]
    fn same_key_unsupported_is_never_equal() {
        let cose = CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            vec![1; 32],
            vec![2; 32],
        )
        .build();
        let value = coset::AsCborValue::to_cbor_value(cose).unwrap();
        // SECP256R1 with COSEKEY encoding
        let buf = encode(&(10, 3, value));
        let key: PublicKey<'static> = ciborium::from_reader(buf.as_slice()).unwrap();

        assert_eq!(key.key(), None);
        assert!(!same_key(&key, &key));
    }

    async fn setup_state(
        server: &mockito::ServerGuard,
        header: OvHeader<'static>,
        owner: &EcdsaKeyPair,
    ) -> To2<'static, (), Setup<TestCrypto>> {
        let client =
            InitialClient::create(server.url().parse().unwrap(), test_tls_config()).unwrap();

        To2 {
            device_creds: crate::tests::sample_device_creds(true),
            sn: "sn",
            enable_credential_reuse: false,
            service_info: (),
            state: Setup {
                ow_pubkey: public_key(owner),
                ov_header: CborBstr::new(header),
                nonce_to2_prove_dv: NonceTo2ProveDv(Nonce::default()),
                nonce_setup_dv: NonceTo2SetupDv(Nonce::default()),
                prove_dv: ProveDevice::new(CoseSign1Builder::new().payload(Vec::new()).build()),
                client: client
                    .into_session("token".parse().unwrap())
                    .into_encrypted([7; 32].into()),
                _marker: PhantomData,
            },
        }
    }

    /// Mocks the encrypted TO2.SetupDevice response
    async fn mock_setup_device(
        server: &mut mockito::ServerGuard,
        crypto: &mut TestCrypto,
        owner2: &EcdsaKeyPair,
        payload: &SetupDevicePayload<'static>,
    ) -> mockito::Mock {
        let sign = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::ES256)
                    .build(),
            )
            .payload(encode(payload))
            .create_signature(&[], |data| {
                let sign = owner2.sign(&SystemRandom::new(), data).unwrap();

                sign.as_ref().to_vec()
            })
            .build();
        let msg = coset::TaggedCborSerializable::to_tagged_vec(sign).unwrap();
        let enc = crypto.cose_encrypt(&[7; 32].into(), &msg).unwrap();
        let body = coset::TaggedCborSerializable::to_tagged_vec(enc).unwrap();

        server
            .mock("POST", "/fdo/101/msg/64")
            .with_header("content-type", "application/cbor")
            .with_header("message-type", "65")
            .with_header("authorization", "token")
            .with_body(body)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn setup_device_hmac_is_on_the_replacement_header() {
        let (dir, mut storage) = temp_storage().await;
        let mut crypto = SoftwareCrypto::create(storage.clone()).await.unwrap();
        let mut server = mockito::Server::new_async().await;

        let (mfg, owner, owner2) = (key_pair(), key_pair(), key_pair());
        let previous = ov_header(public_key(&mfg));
        let payload = setup_payload(&public_key(&owner2));

        let mock = mock_setup_device(&mut server, &mut crypto, &owner2, &payload).await;
        let to2 = setup_state(&server, previous.clone(), &owner).await;

        let mut ctx = Ctx::new(&mut crypto, &mut storage, test_tls_config());
        let ready = to2.run(&mut ctx).await.unwrap();
        mock.assert_async().await;

        let creds = ready.state.credentials.unwrap();
        let hmac: HMac = ready
            .state
            .dv_srv_info_ready
            .replacement_hmac()
            .unwrap()
            .clone();

        // Header created by the owner for the new voucher
        let new = encode(&(
            PROTOCOL_VERSION,
            Guid::new([2; 16]),
            rv_info(true),
            "fdo-astarte",
            public_key(&owner2),
            Some(sha256(b"chain")),
        ));

        crypto
            .verify_hmac(&creds.dc_hmac_secret, &hmac, &new)
            .await
            .unwrap();
        crypto
            .verify_hmac(&creds.dc_hmac_secret, &hmac, &encode(&previous))
            .await
            .unwrap_err();
        assert_eq!(creds.dc_guid, Guid::new([2; 16]));
        TestCrypto::verify_hash(&creds.dc_pub_key_hash, &encode(&public_key(&owner2))).unwrap();

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[tokio::test]
    async fn setup_device_sends_cred_reuse_error() {
        let (dir, mut storage) = temp_storage().await;
        let mut crypto = SoftwareCrypto::create(storage.clone()).await.unwrap();
        let mut server = mockito::Server::new_async().await;

        let owner = key_pair();
        let payload = setup_payload(&public_key(&owner));
        let mut header = ov_header(public_key(&key_pair()));
        header.ov_guid = payload.guid();
        header.ov_rv_info = payload.rendezvous_info().clone();

        let _setup = mock_setup_device(&mut server, &mut crypto, &owner, &payload).await;
        let err_mock = server
            .mock("POST", "/fdo/101/msg/255")
            .match_header("authorization", "token")
            .match_request(|req| {
                let msg: ErrorMessage =
                    ciborium::from_reader(req.body().unwrap().as_slice()).unwrap();

                msg.known_code() == Some(ErrorCode::CredReuseError)
            })
            .expect(1)
            .create_async()
            .await;

        let mut to2 = setup_state(&server, header, &owner).await;
        to2.device_creds.dc_guid = payload.guid();

        let mut ctx = Ctx::new(&mut crypto, &mut storage, test_tls_config());
        let Err(err) = to2.run(&mut ctx).await else {
            panic!("credentials reuse should be rejected");
        };

        assert_eq!(*err.kind(), ErrorKind::Invalid);
        err_mock.assert_async().await;

        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }
}
