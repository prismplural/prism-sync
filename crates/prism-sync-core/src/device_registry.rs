//! Device registry management — key pinning and change detection.
//!
//! When a device is first seen during pairing or pull, its hybrid identity
//! keys are "pinned" in local storage. Each device record includes its full
//! hybrid identity: Ed25519 (classical signing), ML-DSA-65 (post-quantum
//! signing), X25519 (classical key exchange), ML-KEM-768 (post-quantum
//! key exchange), and X-Wing (hybrid key exchange). Subsequent operations
//! verify that the claimed keys match the pinned keys, raising an error on
//! mismatch (TOFU model).

use crate::error::{CoreError, Result};
use crate::pairing::models::MAX_ROTATION_LINKS;
use crate::pairing::{SignedRegistrySnapshot, SIGNED_REGISTRY_VERSION_MIN_WITH_EPOCH_BINDING};
use crate::relay::SyncRelay;
use crate::storage::{DeviceRecord, StorageError, SyncStorage};
use prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const SUPPORTED_REGISTRY_ARTIFACT_VERSION: u8 = 0x03;

/// Outcome of reconciling an incoming device record (from a signed registry
/// import or a snapshot import) against the locally pinned record.
///
/// This is the single source of truth for the fail-closed rules that every
/// registry *write* path must honour, so the signed-registry path
/// ([`DeviceRegistryManager::pin_device`]) and the snapshot-import path
/// (`storage::exec_import_snapshot`) cannot diverge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryImportAction {
    /// The candidate is safe to persist.
    Write,
    /// Keep the existing record untouched. Either the candidate is a stale /
    /// unverified ML-DSA view, or it would silently un-revoke a local tombstone.
    KeepExisting,
    /// The candidate changes a permanent identity key. Fail closed.
    RejectKeyChange,
}

/// Where an incoming device record came from, which determines how much trust
/// its ML-DSA key carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryImportSource {
    /// A hybrid-signed registry artifact or pairing keyring: a trusted device
    /// has signed over every entry, so a strictly-forward ML-DSA rotation is
    /// vouched for and may be applied.
    SignedArtifact,
    /// A state snapshot blob. Its per-device registry entries are *not*
    /// individually authenticated — the blob can name any device id with any
    /// ML-DSA key. Never apply an ML-DSA change from this source; a legitimate
    /// rotation always arrives through a [`RegistryImportSource::SignedArtifact`]
    /// import or an explicit continuity-proof acceptance.
    Snapshot,
}

/// Reconcile an incoming `candidate` device record against the locally pinned
/// `existing` record, returning the fail-closed action to take. The invariants:
/// permanent identity keys (Ed25519 / X25519 / ML-KEM / X-Wing) never change, a
/// revoked tombstone is never un-revoked, and an ML-DSA rotation is honoured
/// only from a signed artifact (see [`RegistryImportSource`]).
pub(crate) fn registry_import_action(
    existing: Option<&DeviceRecord>,
    candidate: &DeviceRecord,
    source: RegistryImportSource,
) -> RegistryImportAction {
    let Some(existing) = existing else {
        return RegistryImportAction::Write;
    };

    if existing.status == "revoked" && candidate.status != "revoked" {
        return RegistryImportAction::KeepExisting;
    }

    if DeviceRegistryManager::keys_match(existing, candidate) {
        return RegistryImportAction::Write;
    }

    let permanent_keys_match = existing.ed25519_public_key == candidate.ed25519_public_key
        && existing.x25519_public_key == candidate.x25519_public_key
        && existing.ml_kem_768_public_key == candidate.ml_kem_768_public_key
        && existing.x_wing_public_key == candidate.x_wing_public_key;
    if !permanent_keys_match {
        return RegistryImportAction::RejectKeyChange;
    }

    // Only the ML-DSA key differs. Accept a strictly-forward rotation only from
    // a signed artifact; a snapshot's entries are unauthenticated, so applying
    // one would let a malicious member rebind a victim's signing key or wedge it
    // with a bogus generation.
    match source {
        RegistryImportSource::SignedArtifact
            if candidate.ml_dsa_key_generation > existing.ml_dsa_key_generation =>
        {
            RegistryImportAction::Write
        }
        _ => RegistryImportAction::KeepExisting,
    }
}

/// See [`DeviceRegistryManager::served_changes`].
struct ServedChanges {
    signer: String,
    version: i64,
    changes: Vec<DeviceRecord>,
}

/// Stateless helper for device registry operations.
///
/// All state lives in the [`SyncStorage`] implementation; this struct provides
/// a convenient API surface.
pub struct DeviceRegistryManager;

impl DeviceRegistryManager {
    fn keys_match(existing: &DeviceRecord, candidate: &DeviceRecord) -> bool {
        existing.ed25519_public_key == candidate.ed25519_public_key
            && existing.x25519_public_key == candidate.x25519_public_key
            && existing.ml_dsa_65_public_key == candidate.ml_dsa_65_public_key
            && existing.ml_kem_768_public_key == candidate.ml_kem_768_public_key
            && existing.x_wing_public_key == candidate.x_wing_public_key
    }

    fn write_device_record(storage: &dyn SyncStorage, device: &DeviceRecord) -> Result<()> {
        let mut tx = storage.begin_tx()?;
        // Archive the superseded ML-DSA key BEFORE overwriting it, in the same tx
        // as the upsert, so a straggling pre-rotation batch can still be verified
        // against the exact generation it was signed with. Only a strictly-
        // forward ML-DSA rotation (the only case where the stored key is about to
        // be lost) archives; status/metadata-only writes do not touch history.
        if let Some(existing) = tx.get_device_record(&device.sync_id, &device.device_id)? {
            if device.ml_dsa_key_generation > existing.ml_dsa_key_generation
                && !existing.ml_dsa_65_public_key.is_empty()
            {
                tx.archive_device_key(
                    &existing.sync_id,
                    &existing.device_id,
                    existing.ml_dsa_key_generation,
                    &existing.ml_dsa_65_public_key,
                )?;
            }
        }
        tx.upsert_device_record(device)?;
        tx.commit()
    }

    fn is_same_version_repair_only(
        storage: &dyn SyncStorage,
        sync_id: &str,
        devices: &[DeviceRecord],
    ) -> Result<bool> {
        for device in devices {
            let existing = storage.get_device_record(sync_id, &device.device_id)?;
            let Some(existing) = existing else {
                continue;
            };

            if !Self::keys_match(&existing, device)
                || existing.status != device.status
                || existing.ml_dsa_key_generation != device.ml_dsa_key_generation
            {
                return Ok(false);
            }
        }

        Ok(true)
    }

    fn import_missing_keyring_records(
        storage: &dyn SyncStorage,
        sync_id: &str,
        keyring: &[DeviceRecord],
    ) -> Result<()> {
        let mut missing = Vec::new();
        for device in keyring {
            if storage.get_device_record(sync_id, &device.device_id)?.is_none() {
                missing.push(device.clone());
            }
        }

        Self::import_keyring(storage, sync_id, &missing)
    }

    /// Pin a device's keys on first sight (Trust On First Use).
    ///
    /// If the device already exists with the same keys, status metadata may be
    /// updated. Permanent key changes fail closed. A locally revoked device is
    /// never silently un-revoked by an incoming record listing it as active.
    /// ML-DSA rotations are accepted only when the generation strictly increases.
    pub fn pin_device(
        storage: &dyn SyncStorage,
        sync_id: &str,
        device: &DeviceRecord,
    ) -> Result<()> {
        let _ = sync_id; // sync_id is part of the DeviceRecord
        let existing = storage.get_device_record(sync_id, &device.device_id)?;
        match registry_import_action(
            existing.as_ref(),
            device,
            RegistryImportSource::SignedArtifact,
        ) {
            RegistryImportAction::Write => Self::write_device_record(storage, device),
            RegistryImportAction::KeepExisting => {
                if existing.as_ref().is_some_and(|e| e.status == "revoked")
                    && device.status != "revoked"
                {
                    tracing::warn!(
                        device_id = %device.device_id,
                        "ignoring registry import that would un-revoke a locally revoked device"
                    );
                }
                Ok(())
            }
            RegistryImportAction::RejectKeyChange => {
                Err(CoreError::DeviceKeyChanged { device_id: device.device_id.clone() })
            }
        }
    }

    /// Verify that a device's claimed Ed25519 public key matches the pinned key.
    ///
    /// Returns `Ok(())` if the key matches, or an error if:
    /// - The device is not in the registry
    /// - The key has changed since it was pinned
    /// - The device has been revoked
    pub fn verify_device_key(
        storage: &dyn SyncStorage,
        sync_id: &str,
        device_id: &str,
        claimed_ed25519_pk: &[u8],
    ) -> Result<()> {
        let record = storage.get_device_record(sync_id, device_id)?;
        match record {
            None => Err(CoreError::Storage(StorageError::Logic(format!(
                "device {device_id} not in registry"
            )))),
            Some(r) if r.status == "revoked" => Err(CoreError::Storage(StorageError::Logic(
                format!("device {device_id} has been revoked"),
            ))),
            Some(r) if r.ed25519_public_key != claimed_ed25519_pk => {
                Err(CoreError::DeviceKeyChanged { device_id: device_id.to_string() })
            }
            Some(_) => Ok(()),
        }
    }

    /// Import a batch of device records (e.g. from a signed keyring during pairing).
    ///
    /// Each device in the keyring is pinned via upsert. This is used when a
    /// joining device receives the existing device registry from the inviting
    /// device.
    pub fn import_keyring(
        storage: &dyn SyncStorage,
        sync_id: &str,
        keyring: &[DeviceRecord],
    ) -> Result<()> {
        Self::check_keyring(storage, sync_id, keyring)?;
        for device in keyring {
            Self::pin_device(storage, sync_id, device)?;
        }
        Ok(())
    }

    /// Whether [`Self::import_keyring`] would accept `keyring`.
    fn check_keyring(
        storage: &dyn SyncStorage,
        sync_id: &str,
        keyring: &[DeviceRecord],
    ) -> Result<()> {
        // Preflight every entry before any write: `pin_device` commits per
        // record, so a reject on a later entry would otherwise leave earlier
        // ones partially applied. A duplicate device id is checked here too —
        // the per-entry check only compares against current storage, so two
        // entries for the same new device would both pass and then conflict
        // mid-write. A well-formed artifact lists each device once.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for device in keyring {
            if !seen.insert(device.device_id.as_str()) {
                return Err(CoreError::Engine(format!(
                    "duplicate device id {} in registry artifact",
                    device.device_id
                )));
            }
            let existing = storage.get_device_record(sync_id, &device.device_id)?;
            if registry_import_action(
                existing.as_ref(),
                device,
                RegistryImportSource::SignedArtifact,
            ) == RegistryImportAction::RejectKeyChange
            {
                return Err(CoreError::DeviceKeyChanged { device_id: device.device_id.clone() });
            }
        }
        Ok(())
    }

    /// Merge a relay-provided device record without allowing silent key
    /// replacement for a known device.
    ///
    /// Unknown devices are rejected. New group members must arrive through a
    /// locally verified signed registry import or pairing artifact, not through
    /// the relay's unauthenticated device list.
    pub fn merge_relay_device(
        storage: &dyn SyncStorage,
        sync_id: &str,
        device: &DeviceRecord,
    ) -> Result<()> {
        let _ = sync_id; // sync_id is part of the DeviceRecord
        let existing = storage.get_device_record(sync_id, &device.device_id)?;
        let merged = match existing {
            None => {
                return Err(CoreError::Storage(StorageError::Logic(format!(
                    "unknown device {} cannot be merged from relay device list without verified registry",
                    device.device_id
                ))));
            }
            Some(existing) if !Self::keys_match(&existing, device) => {
                // Check if this is an ML-DSA rotation (only ML-DSA key differs, generation increased)
                if device.ml_dsa_key_generation > existing.ml_dsa_key_generation
                    && device.ed25519_public_key == existing.ed25519_public_key
                    && device.x25519_public_key == existing.x25519_public_key
                    && device.ml_kem_768_public_key == existing.ml_kem_768_public_key
                    && device.x_wing_public_key == existing.x_wing_public_key
                {
                    // Reject unverified ML-DSA rotation from relay device list.
                    //
                    // ML-DSA rotations must arrive through either:
                    // 1. Verified signed registry import (verify_and_import_signed_registry)
                    // 2. Explicit accept_ml_dsa_rotation with continuity proof
                    //
                    // The relay verifies the continuity proof at rotation time, but a
                    // compromised relay could inject a fake ML-DSA key via list_devices.
                    // Closing this gap forces all rotation trust through client-verifiable
                    // artifacts.
                    tracing::warn!(
                        device_id = %device.device_id,
                        local_gen = existing.ml_dsa_key_generation,
                        relay_gen = device.ml_dsa_key_generation,
                        "Rejecting unverified ML-DSA rotation from relay device list"
                    );
                    // Don't fail the entire merge — just skip this device's key update.
                    // Other metadata (status, timestamps) from the existing record is kept.
                    return Ok(());
                } else {
                    return Err(CoreError::DeviceKeyChanged {
                        device_id: device.device_id.clone(),
                    });
                }
            }
            Some(existing) if existing.status == "revoked" && device.status != "revoked" => {
                return Ok(());
            }
            Some(existing) => DeviceRecord {
                sync_id: device.sync_id.clone(),
                device_id: device.device_id.clone(),
                ed25519_public_key: existing.ed25519_public_key,
                x25519_public_key: existing.x25519_public_key,
                ml_dsa_65_public_key: existing.ml_dsa_65_public_key,
                ml_kem_768_public_key: existing.ml_kem_768_public_key,
                x_wing_public_key: existing.x_wing_public_key,
                status: device.status.clone(),
                registered_at: existing.registered_at,
                revoked_at: if device.status == "revoked" {
                    existing.revoked_at.or(device.revoked_at).or_else(|| Some(chrono::Utc::now()))
                } else {
                    None
                },
                // Preserve the local generation counter; do not accept the relay's
                // unverified value.  A malicious relay could inflate this field to
                // poison the generation-hint check in resolve_sender_keys_with_generation_hint.
                // Legitimate ML-DSA rotations arrive through verify_and_import_signed_registry.
                ml_dsa_key_generation: existing.ml_dsa_key_generation,
            },
        };

        Self::write_device_record(storage, &merged)
    }

    /// Merge a relay-provided device list using [`merge_relay_device`] rules.
    pub fn merge_relay_devices(
        storage: &dyn SyncStorage,
        sync_id: &str,
        devices: &[DeviceRecord],
    ) -> Result<()> {
        for device in devices {
            Self::merge_relay_device(storage, sync_id, device)?;
        }
        Ok(())
    }

    /// Mark a device as revoked by setting its status to "revoked".
    ///
    /// The record is preserved (not deleted) so that:
    /// 1. `verify_device_key` correctly reports "revoked" instead of "not found"
    /// 2. Other devices can see the revocation history
    ///
    /// An epoch rotation should be triggered after revocation to exclude
    /// the device from future encrypted traffic.
    pub fn revoke_device(storage: &dyn SyncStorage, sync_id: &str, device_id: &str) -> Result<()> {
        let record = storage.get_device_record(sync_id, device_id)?.ok_or_else(|| {
            CoreError::Storage(StorageError::Logic(format!("device {device_id} not in registry")))
        })?;

        let revoked = DeviceRecord {
            status: "revoked".into(),
            revoked_at: Some(chrono::Utc::now()),
            ..record
        };

        let mut tx = storage.begin_tx()?;
        tx.upsert_device_record(&revoked)?;
        tx.commit()
    }

    /// Accept an ML-DSA key rotation for a known device.
    ///
    /// Verifies the continuity proof, then updates the local device record
    /// with the new ML-DSA key and generation.
    pub fn accept_ml_dsa_rotation(
        storage: &dyn SyncStorage,
        sync_id: &str,
        device_id: &str,
        new_ml_dsa_pk: &[u8],
        new_generation: u32,
        proof: &MlDsaContinuityProof,
    ) -> Result<()> {
        let existing = storage.get_device_record(sync_id, device_id)?.ok_or_else(|| {
            CoreError::Storage(StorageError::Logic(format!("device {device_id} not in registry")))
        })?;

        if existing.status == "revoked" {
            return Err(CoreError::Storage(StorageError::Logic(format!(
                "device {device_id} has been revoked"
            ))));
        }

        if new_generation <= existing.ml_dsa_key_generation {
            return Err(CoreError::DeviceKeyChanged { device_id: device_id.to_string() });
        }

        // Verify the continuity proof against the stored keys
        let ed25519_pk: [u8; 32] =
            existing.ed25519_public_key.clone().try_into().map_err(|_| {
                CoreError::Storage(StorageError::Logic(
                    "invalid ed25519 pk length in registry".into(),
                ))
            })?;

        proof.verify(&ed25519_pk, &existing.ml_dsa_65_public_key).map_err(|e| {
            CoreError::Storage(StorageError::Logic(format!(
                "continuity proof verification failed: {e}"
            )))
        })?;

        // Update the device record with the new ML-DSA key
        let updated = DeviceRecord {
            ml_dsa_65_public_key: new_ml_dsa_pk.to_vec(),
            ml_dsa_key_generation: new_generation,
            ..existing.clone()
        };

        let mut tx = storage.begin_tx()?;
        // Archive the outgoing key alongside the rotation so a still-unpulled
        // pre-rotation batch verifies after this device record advances.
        if !existing.ml_dsa_65_public_key.is_empty() {
            tx.archive_device_key(
                sync_id,
                device_id,
                existing.ml_dsa_key_generation,
                &existing.ml_dsa_65_public_key,
            )?;
        }
        tx.upsert_device_record(&updated)?;
        tx.commit()
    }

    /// List all device records for a sync group.
    pub fn list_devices(storage: &dyn SyncStorage, sync_id: &str) -> Result<Vec<DeviceRecord>> {
        storage.list_device_records(sync_id)
    }

    /// Verify and import a signed registry artifact.
    ///
    /// Parses the V3 hybrid-signed registry snapshot, verifies the signature
    /// against a locally known device's keys, and imports the device records.
    ///
    /// Returns the signed `registry_version` on success, or an error if
    /// verification or the monotonicity check fails.
    pub fn verify_and_import_signed_registry(
        storage: &dyn SyncStorage,
        sync_id: &str,
        artifact_blob: &[u8],
        last_imported_version: Option<i64>,
    ) -> Result<i64> {
        let (snapshot, signer) = Self::verify_and_identify_signer(storage, sync_id, artifact_blob)?;

        let signed_version = snapshot.registry_version;
        let entries = snapshot.entries;

        let device_records: Vec<DeviceRecord> = entries
            .into_iter()
            .filter(|e| e.sync_id == sync_id)
            .map(|e| {
                let now = chrono::Utc::now();
                DeviceRecord {
                    sync_id: e.sync_id,
                    device_id: e.device_id,
                    ed25519_public_key: e.ed25519_public_key,
                    x25519_public_key: e.x25519_public_key,
                    ml_dsa_65_public_key: e.ml_dsa_65_public_key,
                    ml_kem_768_public_key: e.ml_kem_768_public_key,
                    x_wing_public_key: e.x_wing_public_key,
                    status: e.status,
                    registered_at: now,
                    revoked_at: None,
                    ml_dsa_key_generation: e.ml_dsa_key_generation,
                }
            })
            .collect();

        let last_imported = last_imported_version.unwrap_or(-1);
        if signed_version < last_imported {
            return Err(CoreError::Engine(format!(
                "stale registry artifact: version {signed_version} < last imported {last_imported}",
            )));
        }

        if signed_version == last_imported {
            if !Self::is_same_version_repair_only(storage, sync_id, &device_records)? {
                return Err(CoreError::Engine(format!(
                    "stale registry artifact: version {signed_version} changes existing device records",
                )));
            }
            Self::import_missing_keyring_records(storage, sync_id, &device_records)?;
            return Ok(signed_version);
        }

        // Once we know it will be imported, but before the import, which may retire
        // the key that signed this: a crash in between must not leave a registry we
        // can no longer verify.
        Self::check_keyring(storage, sync_id, &device_records)?;
        Self::remember_accepted_registry(storage, sync_id, &signer, artifact_blob, signed_version)?;
        Self::import_keyring(storage, sync_id, &device_records)?;

        Ok(signed_version)
    }

    /// Take in the served registry and advance our baseline to it, in that order.
    ///
    /// Advancing the baseline alone would lose a rotation the registry announces,
    /// and everything the rotated device sends from then on would stall.
    ///
    /// Publishers call this before replacing it from local pins, which may be
    /// behind: a device someone else paired is unknown here until it sends us
    /// something, and publishing without it would drop it from the group.
    ///
    /// A change is taken only if the registry's signature verifies and the relay's
    /// device list shows the same thing. Both are required; do not relax this. A
    /// change the relay does not confirm yet is looked at again next time. Our own
    /// record, `self_device_id`, is never taken from a registry; see
    /// [`Self::advance_own_key`].
    pub async fn accept_served_registry(
        storage: Arc<dyn SyncStorage>,
        relay: &dyn SyncRelay,
        sync_id: &str,
        self_device_id: &str,
        artifact_blob: &[u8],
    ) -> Result<()> {
        let sid = sync_id.to_string();
        let own_id = self_device_id.to_string();
        let blob = artifact_blob.to_vec();
        let store = storage.clone();
        let needed =
            Self::blocking(move || Self::served_changes(store.as_ref(), &sid, &own_id, &blob));
        let Some(served) = needed.await? else { return Ok(()) };

        // Listed after the registry was fetched, so that it is not the older one.
        let listed = relay.list_devices().await.map_err(CoreError::from_relay)?;
        let sid = sync_id.to_string();
        let blob = artifact_blob.to_vec();
        Self::blocking(move || {
            let storage = storage.as_ref();
            let agreed: Vec<DeviceRecord> = served
                .changes
                .into_iter()
                .filter(|change| {
                    let revoked = change.status == "revoked";
                    let agrees = match listed.iter().find(|d| d.device_id == change.device_id) {
                        Some(d) => {
                            (d.status == "revoked") == revoked
                                && d.ml_dsa_key_generation == change.ml_dsa_key_generation
                                && d.ed25519_public_key == change.ed25519_public_key
                                && d.x25519_public_key == change.x25519_public_key
                                && d.ml_dsa_65_public_key == change.ml_dsa_65_public_key
                                && d.ml_kem_768_public_key == change.ml_kem_768_public_key
                                && d.x_wing_public_key == change.x_wing_public_key
                        }
                        // The relay forgets removed devices after a while. One we never
                        // knew needs no record here.
                        None => {
                            revoked
                                && matches!(
                                    storage.get_device_record(&sid, &change.device_id),
                                    Ok(Some(_))
                                )
                        }
                    };
                    if !agrees {
                        tracing::debug!(
                            device_id = %change.device_id,
                            "ignoring a registry change the relay does not confirm"
                        );
                    }
                    agrees
                })
                .collect();
            Self::check_keyring(storage, &sid, &agreed)?;
            let is_newer = storage
                .get_sync_metadata(&sid)?
                .and_then(|m| m.last_imported_registry_version)
                .is_none_or(|baseline| served.version > baseline);
            if is_newer || !agreed.is_empty() {
                // Before the import, which may retire the key that signed this.
                Self::remember_accepted_registry(
                    storage,
                    &sid,
                    &served.signer,
                    &blob,
                    served.version,
                )?;
            }
            Self::import_keyring(storage, &sid, &agreed)?;
            crate::registry_publish::ratchet_last_imported_registry_version(
                storage,
                &sid,
                served.version,
            )
        })
        .await
    }

    async fn blocking<T: Send + 'static>(
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(|e| CoreError::Storage(StorageError::Logic(e.to_string())))?
    }

    /// What a verified served registry would change here, or None if it is the one
    /// we already accepted and there is nothing left to take from it.
    fn served_changes(
        storage: &dyn SyncStorage,
        sync_id: &str,
        self_device_id: &str,
        artifact_blob: &[u8],
    ) -> Result<Option<ServedChanges>> {
        let (snapshot, signer) = Self::verify_and_identify_signer(storage, sync_id, artifact_blob)?;
        let version = snapshot.registry_version;
        let baseline = Self::check_not_stale(storage, sync_id, version)?;

        let mut changes = Vec::new();
        for mut candidate in snapshot.to_device_records() {
            if candidate.sync_id != sync_id || candidate.device_id == self_device_id {
                continue;
            }
            // Any other status, once pinned, would make every later removal fail.
            // The relay has to agree that the device is not revoked.
            if candidate.status != "revoked" {
                candidate.status = "active".into();
            }
            let existing = storage.get_device_record(sync_id, &candidate.device_id)?;
            let changed = existing.as_ref().is_none_or(|existing| {
                (!Self::keys_match(existing, &candidate)
                    || (existing.status == "revoked") != (candidate.status == "revoked"))
                    && registry_import_action(
                        Some(existing),
                        &candidate,
                        RegistryImportSource::SignedArtifact,
                    ) == RegistryImportAction::Write
            });
            if changed {
                changes.push(candidate);
            }
        }
        Ok((baseline != Some(version) || !changes.is_empty()).then_some(ServedChanges {
            signer,
            version,
            changes,
        }))
    }

    /// Our baseline, unless `version` is older than it.
    fn check_not_stale(
        storage: &dyn SyncStorage,
        sync_id: &str,
        version: i64,
    ) -> Result<Option<i64>> {
        let baseline =
            storage.get_sync_metadata(sync_id)?.and_then(|m| m.last_imported_registry_version);
        match baseline {
            Some(accepted) if version < accepted => Err(CoreError::Engine(format!(
                "stale registry artifact: version {version} < last imported {accepted}"
            ))),
            _ => Ok(baseline),
        }
    }

    /// Finish a rotation of our own that the relay committed but we did not get to
    /// record. The served registry must list us as active with exactly this key,
    /// which the caller must have derived from our own secret.
    pub fn advance_own_key(
        storage: &dyn SyncStorage,
        sync_id: &str,
        self_device_id: &str,
        artifact_blob: &[u8],
        generation: u32,
        ml_dsa_pk: &[u8],
    ) -> Result<()> {
        let (snapshot, signer) = Self::verify_and_identify_signer(storage, sync_id, artifact_blob)?;
        Self::check_not_stale(storage, sync_id, snapshot.registry_version)?;
        let listed = snapshot.entries.iter().any(|e| {
            e.device_id == self_device_id
                && e.status == "active"
                && e.ml_dsa_key_generation == generation
                && e.ml_dsa_65_public_key == ml_dsa_pk
        });
        let own = storage.get_device_record(sync_id, self_device_id)?;
        let Some(mut own) = own.filter(|own| listed && own.status != "revoked") else {
            return Err(CoreError::Engine("served registry does not show our rotation".into()));
        };
        if generation > own.ml_dsa_key_generation {
            // First, because this retires the key that signed the registry.
            Self::remember_accepted_registry(
                storage,
                sync_id,
                &signer,
                artifact_blob,
                snapshot.registry_version,
            )?;
            own.ml_dsa_key_generation = generation;
            own.ml_dsa_65_public_key = ml_dsa_pk.to_vec();
            Self::write_device_record(storage, &own)?;
        }
        Ok(())
    }

    /// Version of the served registry, for a publisher about to replace it.
    ///
    /// Normally the artifact must verify against a trusted pin. Two kinds of
    /// artifact are recognized besides, because if they could not be superseded
    /// this device could never publish or pair again:
    ///
    /// - signed by a device that has since been revoked, which is what removing the
    ///   device that approved the current registry leaves behind;
    /// - signed with a key its device has since retired, which is what a rotation
    ///   left behind before devices remembered the registry they accepted.
    ///
    /// Both are limited to artifacts at or below our own
    /// `last_imported_registry_version`, so neither can introduce anything new.
    /// Only the version is returned: the replacement's contents must come from
    /// local pins, never from this artifact.
    pub fn served_registry_version(
        storage: &dyn SyncStorage,
        sync_id: &str,
        artifact_blob: &[u8],
    ) -> Result<i64> {
        let error = match Self::verify_signed_registry_snapshot(storage, sync_id, artifact_blob) {
            Ok(snapshot) => return Ok(snapshot.registry_version),
            Err(error) => error,
        };
        let Some(accepted_version) =
            storage.get_sync_metadata(sync_id)?.and_then(|m| m.last_imported_registry_version)
        else {
            return Err(error);
        };
        for device in storage.list_device_records(sync_id)? {
            let Ok(ed_pk) = <[u8; 32]>::try_from(device.ed25519_public_key.as_slice()) else {
                continue;
            };
            let current = device.ml_dsa_key_generation;
            let mut signed = (device.status == "revoked")
                .then(|| {
                    Self::decode_if_signed_by(storage, sync_id, &device, &ed_pk, artifact_blob)
                })
                .and_then(|decoded| decoded.ok());
            for generation in (current.saturating_sub(MAX_ROTATION_LINKS)..current).rev() {
                if signed.is_some() {
                    break;
                }
                signed = storage
                    .get_archived_device_key(sync_id, &device.device_id, generation)?
                    .and_then(|retired| {
                        SignedRegistrySnapshot::verify_and_decode_hybrid(
                            artifact_blob,
                            &ed_pk,
                            &retired,
                        )
                        .ok()
                    });
            }
            if signed.is_some_and(|snapshot| snapshot.registry_version <= accepted_version) {
                return Ok(accepted_version);
            }
        }
        Err(error)
    }

    /// Decode `artifact_blob` if `device` signed it, coping with ML-DSA rotations:
    ///
    /// - We know about the rotation: the registry announcing it was signed with the
    ///   outgoing key, which importing it retired. A retired key is never trusted
    ///   again; the registry is recognized by being the exact bytes we verified.
    /// - We missed the rotation: the registry is signed with a key we have never
    ///   seen, but the key we have pinned authorized that one.
    fn decode_if_signed_by(
        storage: &dyn SyncStorage,
        sync_id: &str,
        device: &DeviceRecord,
        ed_pk: &[u8; 32],
        artifact_blob: &[u8],
    ) -> std::result::Result<SignedRegistrySnapshot, String> {
        let decode = |ml_dsa_pk: &[u8]| {
            SignedRegistrySnapshot::verify_and_decode_hybrid(artifact_blob, ed_pk, ml_dsa_pk)
        };
        let error = match decode(&device.ml_dsa_65_public_key) {
            Ok(snapshot) => return Ok(snapshot),
            Err(error) => error,
        };

        let accepted = storage.get_accepted_registry(sync_id).map_err(|e| e.to_string())?;
        if accepted.is_some_and(|(signer, digest)| {
            signer == device.device_id && digest == Sha256::digest(artifact_blob).as_slice()
        }) {
            let snapshot = SignedRegistrySnapshot::decode_already_verified(artifact_blob)?;
            // Something newer may have been accepted since, by publishing it.
            let baseline = storage
                .get_sync_metadata(sync_id)
                .map_err(|e| e.to_string())?
                .and_then(|m| m.last_imported_registry_version);
            if baseline.is_some_and(|baseline| snapshot.registry_version < baseline) {
                return Err("registry is older than one already accepted".into());
            }
            return Ok(snapshot);
        }

        for link in SignedRegistrySnapshot::unverified_rotation_links(artifact_blob) {
            if link.device_id != device.device_id
                || link.old_generation != device.ml_dsa_key_generation
            {
                continue;
            }
            let Some(new_pk) = link.authorized_key(ed_pk, &device.ml_dsa_65_public_key) else {
                continue;
            };
            let Ok(snapshot) = decode(&new_pk) else { continue };
            // The signer must list the key it signed with, or a later one if this
            // registry announces a further rotation.
            let consistent = snapshot.entries.iter().any(|e| {
                e.device_id == device.device_id
                    && (e.ml_dsa_key_generation > link.new_generation
                        || (e.ml_dsa_key_generation == link.new_generation
                            && e.ml_dsa_65_public_key == new_pk))
            });
            if consistent {
                return Ok(snapshot);
            }
        }
        Err(error)
    }

    /// Remember `artifact_blob` as accepted, so it stays recognizable after the
    /// key that signed it is retired. Only call this for an artifact this device
    /// verified or signed itself.
    pub fn remember_accepted_registry(
        storage: &dyn SyncStorage,
        sync_id: &str,
        signer_device_id: &str,
        artifact_blob: &[u8],
        registry_version: i64,
    ) -> Result<()> {
        let mut tx = storage.begin_tx()?;
        tx.set_accepted_registry(
            sync_id,
            signer_device_id,
            Sha256::digest(artifact_blob).as_slice(),
            registry_version,
        )?;
        tx.commit()
    }

    /// Verify a signed registry artifact against any locally known active
    /// device and return the decoded snapshot without importing it.
    pub fn verify_signed_registry_snapshot(
        storage: &dyn SyncStorage,
        sync_id: &str,
        artifact_blob: &[u8],
    ) -> Result<SignedRegistrySnapshot> {
        Self::verify_and_identify_signer(storage, sync_id, artifact_blob)
            .map(|(snapshot, _)| snapshot)
    }

    /// [`Self::verify_signed_registry_snapshot`], also naming the signing device.
    fn verify_and_identify_signer(
        storage: &dyn SyncStorage,
        sync_id: &str,
        artifact_blob: &[u8],
    ) -> Result<(SignedRegistrySnapshot, String)> {
        match artifact_blob.first().copied() {
            Some(SUPPORTED_REGISTRY_ARTIFACT_VERSION) => {}
            Some(version) => {
                return Err(CoreError::Engine(format!(
                    "unsupported registry artifact version 0x{version:02x}; expected 0x{SUPPORTED_REGISTRY_ARTIFACT_VERSION:02x}"
                )));
            }
            None => {
                return Err(CoreError::Engine(
                    "unsupported registry artifact version: missing version byte".into(),
                ));
            }
        }

        let local_devices = storage.list_device_records(sync_id)?;
        let mut last_error: Option<String> = None;

        for device in &local_devices {
            if device.status == "revoked" {
                continue;
            }
            if device.ed25519_public_key.len() != 32 || device.ml_dsa_65_public_key.is_empty() {
                continue;
            }
            let ed_pk: [u8; 32] = match <[u8; 32]>::try_from(device.ed25519_public_key.as_slice()) {
                Ok(pk) => pk,
                Err(_) => {
                    last_error = Some(format!(
                        "device {} has invalid Ed25519 public key length {}",
                        device.device_id,
                        device.ed25519_public_key.len()
                    ));
                    continue;
                }
            };
            match Self::decode_if_signed_by(storage, sync_id, device, &ed_pk, artifact_blob) {
                Ok(snapshot) => {
                    match snapshot.entries.iter().find(|e| e.device_id == device.device_id) {
                        None => {
                            return Err(CoreError::Engine(
                                "registry signer not present in own snapshot".into(),
                            ));
                        }
                        Some(entry) if entry.status == "revoked" => {
                            return Err(CoreError::Engine(
                                "registry signed by device that marks itself as revoked".into(),
                            ));
                        }
                        _ => {}
                    }
                    if snapshot.registry_version < SIGNED_REGISTRY_VERSION_MIN_WITH_EPOCH_BINDING {
                        tracing::warn!(
                            registry_version = snapshot.registry_version,
                            "deprecated: signed registry artifact lacks current_epoch / epoch_key_hashes binding (registry_version < {})",
                            SIGNED_REGISTRY_VERSION_MIN_WITH_EPOCH_BINDING
                        );
                    }
                    return Ok((snapshot, device.device_id.clone()));
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        Err(CoreError::Engine(match last_error {
            Some(e) => format!(
                "registry artifact signature could not be verified against any known device: {e}"
            ),
            None => "registry artifact signature could not be verified against any known device"
                .to_string(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::rusqlite_storage::RusqliteSyncStorage;
    use chrono::Utc;

    const X_WING_PUBLIC_KEY_LEN: usize = 1216;

    fn make_storage() -> RusqliteSyncStorage {
        RusqliteSyncStorage::in_memory().expect("in-memory storage")
    }

    fn make_device(sync_id: &str, device_id: &str, ed_pk: &[u8]) -> DeviceRecord {
        DeviceRecord {
            sync_id: sync_id.into(),
            device_id: device_id.into(),
            ed25519_public_key: ed_pk.to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: vec![0u8; 1952],
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        }
    }

    fn with_x_wing_public_key(mut device: DeviceRecord, value: u8) -> DeviceRecord {
        device.x_wing_public_key = vec![value; X_WING_PUBLIC_KEY_LEN];
        device
    }

    // ── registries around an ML-DSA rotation ──

    use crate::pairing::{compute_epoch_key_hash, RegistrySnapshotEntry};
    use prism_sync_crypto::DeviceSecret;

    const ROTATOR: &str = "a1b2c3d4e5f6";

    fn entry(secret: &DeviceSecret, id: &str, generation: u32) -> RegistrySnapshotEntry {
        RegistrySnapshotEntry {
            sync_id: "sync-1".into(),
            device_id: id.into(),
            ed25519_public_key: secret.ed25519_keypair(id).unwrap().public_key_bytes().to_vec(),
            x25519_public_key: secret.x25519_keypair(id).unwrap().public_key_bytes().to_vec(),
            ml_dsa_65_public_key: secret
                .ml_dsa_65_keypair_v(id, generation)
                .unwrap()
                .public_key_bytes(),
            ml_kem_768_public_key: secret.ml_kem_768_keypair(id).unwrap().public_key_bytes(),
            x_wing_public_key: secret.xwing_keypair(id).unwrap().encapsulation_key_bytes(),
            status: "active".into(),
            ml_dsa_key_generation: generation,
            remote_wipe: false,
        }
    }

    fn registry(entries: Vec<RegistrySnapshotEntry>, version: i64) -> SignedRegistrySnapshot {
        let hashes = std::collections::BTreeMap::from([(0, compute_epoch_key_hash(&[1; 32]))]);
        SignedRegistrySnapshot::new_with_epoch_binding(entries, version, 0, hashes)
    }

    fn listed(entry: &RegistrySnapshotEntry) -> crate::relay::traits::DeviceInfo {
        crate::relay::traits::DeviceInfo {
            device_id: entry.device_id.clone(),
            epoch: 0,
            status: entry.status.clone(),
            ed25519_public_key: entry.ed25519_public_key.clone(),
            x25519_public_key: entry.x25519_public_key.clone(),
            ml_dsa_65_public_key: entry.ml_dsa_65_public_key.clone(),
            ml_kem_768_public_key: entry.ml_kem_768_public_key.clone(),
            x_wing_public_key: entry.x_wing_public_key.clone(),
            permission: None,
            ml_dsa_key_generation: entry.ml_dsa_key_generation,
            needs_rekey: false,
        }
    }

    /// A rotation the relay does not confirm at first is taken once it does, though
    /// the registry announcing it is no longer new. A removal is taken even if the
    /// relay has forgotten the device.
    #[tokio::test]
    async fn an_unconfirmed_change_is_retried_and_an_old_removal_is_taken() {
        let (secret, removed) = (DeviceSecret::generate(), DeviceSecret::generate());
        let removed_id = "b7c8d9e0f1a2";
        let storage = Arc::new(peer_of(&secret, 0));
        let pins = registry(vec![entry(&removed, removed_id, 0)], 1).to_device_records();
        DeviceRegistryManager::import_keyring(storage.as_ref(), "sync-1", &pins).unwrap();
        let mut tombstone = entry(&removed, removed_id, 0);
        tombstone.status = "revoked".into();
        let invented_id = "d1d2d3d4d5d6";
        let mut invented = entry(&DeviceSecret::generate(), invented_id, 0);
        invented.status = "revoked".into();
        let blob = registry(vec![entry(&secret, ROTATOR, 1), tombstone, invented], 5)
            .sign_as_device(&secret, ROTATOR, 0)
            .unwrap();
        let pin = |id: &str| storage.get_device_record("sync-1", id).unwrap().unwrap();

        for (relay_generation, expected) in [(0, 0), (1, 1), (1, 1)] {
            let relay = crate::relay::MockRelay::new();
            relay.add_device(listed(&entry(&secret, ROTATOR, relay_generation)));
            DeviceRegistryManager::accept_served_registry(
                storage.clone(),
                &relay,
                "sync-1",
                "c1c2c3c4c5c6",
                &blob,
            )
            .await
            .unwrap();
            assert_eq!(pin(ROTATOR).ml_dsa_key_generation, expected);
            assert_eq!(pin(removed_id).status, "revoked");
            assert!(storage.get_device_record("sync-1", invented_id).unwrap().is_none());
            let metadata = storage.get_sync_metadata("sync-1").unwrap().unwrap();
            assert_eq!(metadata.last_imported_registry_version, Some(5));
        }
    }

    /// Storage of a peer that has the rotator pinned at `generation`.
    fn peer_of(secret: &DeviceSecret, generation: u32) -> RusqliteSyncStorage {
        let storage = make_storage();
        let mut tx = storage.begin_tx().unwrap();
        tx.update_current_epoch("sync-1", 0).unwrap();
        tx.commit().unwrap();
        let pins = registry(vec![entry(secret, ROTATOR, generation)], 1).to_device_records();
        DeviceRegistryManager::import_keyring(&storage, "sync-1", &pins).unwrap();
        storage
    }

    fn import(storage: &RusqliteSyncStorage, blob: &[u8]) -> Result<i64> {
        let baseline =
            storage.get_sync_metadata("sync-1")?.and_then(|m| m.last_imported_registry_version);
        let version = DeviceRegistryManager::verify_and_import_signed_registry(
            storage, "sync-1", blob, baseline,
        )?;
        crate::registry_publish::ratchet_last_imported_registry_version(
            storage, "sync-1", version,
        )?;
        Ok(version)
    }

    fn verifies(storage: &RusqliteSyncStorage, blob: &[u8]) -> bool {
        DeviceRegistryManager::verify_signed_registry_snapshot(storage, "sync-1", blob).is_ok()
    }

    #[test]
    fn a_rotation_registry_still_verifies_once_it_retired_its_own_key() {
        let secret = DeviceSecret::generate();
        // Second case: the peer also missed the rotation before this one.
        for pinned in [1, 0] {
            let blob = registry(vec![entry(&secret, ROTATOR, 2)], 5)
                .sign_as_device(&secret, ROTATOR, 1)
                .unwrap();
            let peer = peer_of(&secret, pinned);
            assert_eq!(import(&peer, &blob).unwrap(), 5);
            assert_eq!(
                peer.get_device_record("sync-1", ROTATOR).unwrap().unwrap().ml_dsa_key_generation,
                2
            );
            assert!(verifies(&peer, &blob), "pinned={pinned}");
            assert_eq!(import(&peer, &blob).unwrap(), 5, "re-import is a no-op");

            DeviceRegistryManager::revoke_device(&peer, "sync-1", ROTATOR).unwrap();
            assert!(!verifies(&peer, &blob), "a removed signer vouches for nothing");
        }
    }

    /// Whoever holds a retired key, even with the device's Ed25519 key and a
    /// cooperating relay, gets nothing out of it once the rotation is known.
    #[test]
    fn a_retired_key_cannot_sign_anything() {
        let secret = DeviceSecret::generate();
        let intruder = entry(&DeviceSecret::generate(), "d9e0f1a2b3c4", 0);
        let peer = peer_of(&secret, 0);
        let rotation = registry(vec![entry(&secret, ROTATOR, 1)], 5)
            .sign_as_device(&secret, ROTATOR, 0)
            .unwrap();
        import(&peer, &rotation).unwrap();

        for version in [4, 5, 6] {
            for (generation, extra) in [(1, true), (1, false), (0, false), (7, false)] {
                let mut entries = vec![entry(&secret, ROTATOR, generation)];
                if extra {
                    entries.push(intruder.clone());
                }
                let forged =
                    registry(entries, version).sign_as_device(&secret, ROTATOR, 0).unwrap();
                if forged == rotation {
                    continue;
                }
                assert!(!verifies(&peer, &forged), "v{version} generation {generation}");
                assert!(import(&peer, &forged).is_err());
            }
        }

        // Nor can it authorize a different successor: these links start at the
        // retired generation, or at the current one but signed by the wrong key.
        let mut skip_ahead = registry(vec![entry(&secret, ROTATOR, 3)], 9);
        skip_ahead.rotation_links = links(&secret, 0, 3);
        assert!(!verifies(&peer, &sign_raw(&skip_ahead, &secret, 3)));
        skip_ahead.rotation_links[0].old_generation = 1;
        assert!(!verifies(&peer, &sign_raw(&skip_ahead, &secret, 3)));

        let mut tampered = rotation.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(!verifies(&peer, &tampered), "only the exact bytes are recognized");
    }

    #[test]
    fn the_remembered_registry_is_forgotten_only_for_a_newer_accepted_one() {
        let secret = DeviceSecret::generate();
        let peer = peer_of(&secret, 0);
        let rotation = registry(vec![entry(&secret, ROTATOR, 1)], 5)
            .sign_as_device(&secret, ROTATOR, 0)
            .unwrap();
        import(&peer, &rotation).unwrap();

        // Validly signed and newer, but refused: it swaps a permanent key.
        let mut swapped = entry(&secret, ROTATOR, 1);
        swapped.x_wing_public_key = vec![9; X_WING_PUBLIC_KEY_LEN];
        let refused = registry(vec![swapped], 6).sign_as_device(&secret, ROTATOR, 1).unwrap();
        assert!(import(&peer, &refused).is_err());
        assert!(verifies(&peer, &rotation));

        // A slower import of something older does not replace it.
        DeviceRegistryManager::remember_accepted_registry(&peer, "sync-1", ROTATOR, b"old", 4)
            .unwrap();
        assert!(verifies(&peer, &rotation));

        // Publishing something newer ends it: replayed, it would undo that.
        crate::registry_publish::ratchet_last_imported_registry_version(&peer, "sync-1", 6)
            .unwrap();
        assert!(!verifies(&peer, &rotation));
        assert_eq!(
            DeviceRegistryManager::served_registry_version(&peer, "sync-1", &rotation).unwrap(),
            6,
            "but it can still be superseded"
        );
    }

    /// Superseding is all a retired key's registry is good for, and only one no
    /// newer than what was already accepted.
    #[test]
    fn a_retired_keys_registry_can_be_superseded_but_not_raise_the_version() {
        let secret = DeviceSecret::generate();
        let peer = peer_of(&secret, 0);
        let rotation = |version| {
            registry(vec![entry(&secret, ROTATOR, 1)], version)
                .sign_as_device(&secret, ROTATOR, 0)
                .unwrap()
        };
        import(&peer, &rotation(5)).unwrap();
        let served =
            |blob: &[u8]| DeviceRegistryManager::served_registry_version(&peer, "sync-1", blob);
        assert_eq!(served(&rotation(4)).unwrap(), 5);
        assert!(served(&rotation(6)).is_err());
        let stranger = registry(vec![entry(&DeviceSecret::generate(), ROTATOR, 0)], 4)
            .sign_as_device(&DeviceSecret::generate(), ROTATOR, 0)
            .unwrap();
        assert!(served(&stranger).is_err());
    }

    fn links(secret: &DeviceSecret, old: u32, new: u32) -> Vec<crate::pairing::RotationLink> {
        let blob = registry(vec![entry(secret, ROTATOR, new)], 1)
            .sign_as_device(secret, ROTATOR, new)
            .unwrap();
        let mut links = SignedRegistrySnapshot::unverified_rotation_links(&blob);
        links.retain(|l| l.old_generation == old);
        assert_eq!(links.len(), 1);
        links
    }

    fn sign_raw(snapshot: &SignedRegistrySnapshot, secret: &DeviceSecret, gen: u32) -> Vec<u8> {
        snapshot.sign_hybrid(
            &secret.ed25519_keypair(ROTATOR).unwrap(),
            &secret.ml_dsa_65_keypair_v(ROTATOR, gen).unwrap(),
        )
    }

    #[test]
    fn rotation_links_are_only_honoured_from_the_pinned_key_to_the_real_signer() {
        let secret = DeviceSecret::generate();
        let attacker = DeviceSecret::generate();
        let peer = peer_of(&secret, 0);
        let genuine = links(&secret, 0, 1);

        let mut good = registry(vec![entry(&secret, ROTATOR, 1)], 5);
        good.rotation_links = genuine.clone();
        assert!(verifies(&peer, &sign_raw(&good, &secret, 1)), "control");

        // The attacker's own keys, with its own link or a copied genuine one.
        for copied in [links(&attacker, 0, 1), genuine.clone()] {
            let mut forged = registry(vec![entry(&attacker, ROTATOR, 1)], 5);
            forged.rotation_links = copied;
            assert!(!verifies(&peer, &sign_raw(&forged, &attacker, 1)));
        }
        // No link at all: an unknown key stays unknown.
        assert!(!verifies(&peer, &sign_raw(&registry(good.entries.clone(), 5), &secret, 1)));
        // The signer listing a key other than the one it signed with.
        let mut inconsistent = registry(vec![entry(&attacker, ROTATOR, 1)], 5);
        inconsistent.rotation_links = genuine.clone();
        assert!(!verifies(&peer, &sign_raw(&inconsistent, &secret, 1)));
        // A link for one device must not help another.
        let mut other_device = good.clone();
        other_device.rotation_links[0].device_id = "b7c8d9e0f1a2".into();
        assert!(!verifies(&peer, &sign_raw(&other_device, &secret, 1)));
        // A removed device cannot come back through a rotation.
        DeviceRegistryManager::revoke_device(&peer, "sync-1", ROTATOR).unwrap();
        assert!(!verifies(&peer, &sign_raw(&good, &secret, 1)));
        // And a stale registry stays stale, links or not.
        let current = peer_of(&secret, 0);
        crate::registry_publish::ratchet_last_imported_registry_version(&current, "sync-1", 6)
            .unwrap();
        assert!(import(&current, &sign_raw(&good, &secret, 1)).is_err());
    }

    /// Published versions of the app and relay read registries without knowing
    /// the links field, and registries from unrotated devices do not change.
    #[test]
    fn rotation_links_only_appear_after_a_rotation_and_stay_small() {
        let secret = DeviceSecret::generate();
        let snapshot = registry(vec![entry(&secret, ROTATOR, 0)], 5);
        let unrotated = snapshot.sign_as_device(&secret, ROTATOR, 0).unwrap();
        assert!(!String::from_utf8_lossy(&unrotated).contains("rotation_links"));

        let rotated = registry(vec![entry(&secret, ROTATOR, 50)], 5)
            .sign_as_device(&secret, ROTATOR, 50)
            .unwrap();
        assert_eq!(SignedRegistrySnapshot::unverified_rotation_links(&rotated).len(), 4);
        assert!(rotated.len() < unrotated.len() + 64 * 1024, "{}", rotated.len());
    }

    #[test]
    fn pin_and_verify() {
        let storage = make_storage();
        let device = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();
        DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[1u8; 32]).unwrap();
    }

    #[test]
    fn verify_unknown_device_fails() {
        let storage = make_storage();
        let result =
            DeviceRegistryManager::verify_device_key(&storage, "sync-1", "unknown", &[1u8; 32]);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("not in registry"), "got: {msg}");
    }

    #[test]
    fn key_change_detected() {
        let storage = make_storage();
        let device = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Try to verify with a different key
        let result =
            DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[2u8; 32]);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("key changed"), "got: {msg}");
    }

    #[test]
    fn revoked_device_fails_verification() {
        let storage = make_storage();
        let device = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();
        DeviceRegistryManager::revoke_device(&storage, "sync-1", "dev-a").unwrap();

        let result =
            DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[1u8; 32]);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("revoked"), "expected 'revoked' error, got: {msg}");

        // Device record still exists (not deleted)
        let record = storage.get_device_record("sync-1", "dev-a").unwrap();
        assert!(record.is_some());
        assert_eq!(record.unwrap().status, "revoked");
    }

    #[test]
    fn import_keyring_pins_multiple_devices() {
        let storage = make_storage();
        let devices = vec![
            make_device("sync-1", "dev-a", &[1u8; 32]),
            make_device("sync-1", "dev-b", &[2u8; 32]),
            make_device("sync-1", "dev-c", &[3u8; 32]),
        ];
        DeviceRegistryManager::import_keyring(&storage, "sync-1", &devices).unwrap();

        // All three should verify
        DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[1u8; 32]).unwrap();
        DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-b", &[2u8; 32]).unwrap();
        DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-c", &[3u8; 32]).unwrap();
    }

    #[test]
    fn list_devices_returns_all() {
        let storage = make_storage();
        let devices = vec![
            make_device("sync-1", "dev-a", &[1u8; 32]),
            make_device("sync-1", "dev-b", &[2u8; 32]),
        ];
        DeviceRegistryManager::import_keyring(&storage, "sync-1", &devices).unwrap();

        let listed = DeviceRegistryManager::list_devices(&storage, "sync-1").unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn upsert_updates_existing_device() {
        let storage = make_storage();
        let device1 = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device1).unwrap();

        // Re-pinning with a different key should fail closed.
        let device2 = make_device("sync-1", "dev-a", &[99u8; 32]);
        let result = DeviceRegistryManager::pin_device(&storage, "sync-1", &device2);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));

        DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[1u8; 32]).unwrap();
    }

    #[test]
    fn keys_match_rejects_x_wing_key_change() {
        let original = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);
        let mut changed = original.clone();
        changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];

        assert!(!DeviceRegistryManager::keys_match(&original, &changed));
    }

    #[test]
    fn pin_device_rejects_x_wing_key_change() {
        let storage = make_storage();
        let original = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let mut changed = original.clone();
        changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];

        let result = DeviceRegistryManager::pin_device(&storage, "sync-1", &changed);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));

        let stored = storage.get_device_record("sync-1", "dev-a").unwrap().unwrap();
        assert_eq!(stored.x_wing_public_key, original.x_wing_public_key);
    }

    #[test]
    fn pin_device_rejects_x_wing_change_during_ml_dsa_rotation() {
        let storage = make_storage();
        let original = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let mut changed = original.clone();
        changed.ml_dsa_65_public_key = vec![9u8; 1952];
        changed.ml_dsa_key_generation = 1;
        changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];

        let result = DeviceRegistryManager::pin_device(&storage, "sync-1", &changed);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));
    }

    #[test]
    fn merge_relay_device_updates_status_without_repinning() {
        let storage = make_storage();
        let original = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let mut revoked = original.clone();
        revoked.status = "revoked".into();
        revoked.revoked_at = Some(Utc::now());

        DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &revoked).unwrap();

        let stored = storage.get_device_record("sync-1", "dev-a").unwrap().unwrap();
        assert_eq!(stored.status, "revoked");
        assert_eq!(stored.ed25519_public_key, original.ed25519_public_key);
        assert_eq!(stored.x25519_public_key, original.x25519_public_key);
    }

    #[test]
    fn merge_relay_device_rejects_key_change() {
        let storage = make_storage();
        let original = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let changed = make_device("sync-1", "dev-a", &[9u8; 32]);
        let result = DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &changed);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));
    }

    #[test]
    fn merge_relay_device_rejects_x_wing_key_change() {
        let storage = make_storage();
        let original = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let mut changed = original.clone();
        changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];

        let result = DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &changed);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));

        let stored = storage.get_device_record("sync-1", "dev-a").unwrap().unwrap();
        assert_eq!(stored.x_wing_public_key, original.x_wing_public_key);
    }

    #[test]
    fn merge_relay_device_rejects_x_wing_change_during_ml_dsa_rotation() {
        let storage = make_storage();
        let original = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &original).unwrap();

        let mut changed = original.clone();
        changed.ml_dsa_65_public_key = vec![9u8; 1952];
        changed.ml_dsa_key_generation = 1;
        changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];

        let result = DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &changed);
        assert!(matches!(
            result,
            Err(CoreError::DeviceKeyChanged { ref device_id }) if device_id == "dev-a"
        ));
    }

    #[test]
    fn import_keyring_rejects_duplicate_device_ids() {
        let storage = make_storage();
        // Two entries for the same not-yet-pinned device with different keys.
        let a1 = make_device("sync-1", "dev-dup", &[1u8; 32]);
        let a2 = make_device("sync-1", "dev-dup", &[2u8; 32]);
        let result = DeviceRegistryManager::import_keyring(&storage, "sync-1", &[a1, a2]);
        assert!(result.is_err(), "duplicate device id in artifact must be rejected");
        // Rejected during preflight — nothing was written.
        assert!(storage.get_device_record("sync-1", "dev-dup").unwrap().is_none());
    }

    #[test]
    fn pin_device_does_not_unrevoke_local_tombstone() {
        let storage = make_storage();
        let device = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();
        DeviceRegistryManager::revoke_device(&storage, "sync-1", "dev-a").unwrap();

        // A signed registry import that lists the device as active again (same
        // pinned keys) must NOT silently un-revoke it.
        let active_again = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &active_again).unwrap();

        let stored = storage.get_device_record("sync-1", "dev-a").unwrap().unwrap();
        assert_eq!(stored.status, "revoked");

        // And verification still fails closed.
        let result =
            DeviceRegistryManager::verify_device_key(&storage, "sync-1", "dev-a", &[1u8; 32]);
        assert!(result.is_err());
    }

    #[test]
    fn registry_import_action_covers_fail_closed_rules() {
        use RegistryImportSource::{SignedArtifact, Snapshot};
        let existing = with_x_wing_public_key(make_device("sync-1", "dev-a", &[1u8; 32]), 1);

        // No existing record → write (TOFU), regardless of source.
        assert_eq!(
            registry_import_action(None, &existing, SignedArtifact),
            RegistryImportAction::Write
        );
        assert_eq!(registry_import_action(None, &existing, Snapshot), RegistryImportAction::Write);

        // Same keys → write.
        assert_eq!(
            registry_import_action(Some(&existing), &existing, Snapshot),
            RegistryImportAction::Write
        );

        // Permanent key change → reject, regardless of source.
        let mut ed_changed = existing.clone();
        ed_changed.ed25519_public_key = vec![9u8; 32];
        assert_eq!(
            registry_import_action(Some(&existing), &ed_changed, SignedArtifact),
            RegistryImportAction::RejectKeyChange
        );
        assert_eq!(
            registry_import_action(Some(&existing), &ed_changed, Snapshot),
            RegistryImportAction::RejectKeyChange
        );
        let mut xwing_changed = existing.clone();
        xwing_changed.x_wing_public_key = vec![2u8; X_WING_PUBLIC_KEY_LEN];
        assert_eq!(
            registry_import_action(Some(&existing), &xwing_changed, Snapshot),
            RegistryImportAction::RejectKeyChange
        );

        // ML-DSA forward rotation (permanent keys equal, gen up): accepted from a
        // signed artifact, but NEVER from an (unauthenticated) snapshot.
        let mut rotated = existing.clone();
        rotated.ml_dsa_65_public_key = vec![7u8; 1952];
        rotated.ml_dsa_key_generation = existing.ml_dsa_key_generation + 1;
        assert_eq!(
            registry_import_action(Some(&existing), &rotated, SignedArtifact),
            RegistryImportAction::Write
        );
        assert_eq!(
            registry_import_action(Some(&existing), &rotated, Snapshot),
            RegistryImportAction::KeepExisting,
            "snapshot must never apply an ML-DSA rotation"
        );

        // ML-DSA stale/downgrade (gen not higher) → keep existing, never downgrade.
        let mut stale = existing.clone();
        stale.ml_dsa_65_public_key = vec![8u8; 1952];
        // generation unchanged
        assert_eq!(
            registry_import_action(Some(&existing), &stale, SignedArtifact),
            RegistryImportAction::KeepExisting
        );

        // Revoked locally, candidate active → keep tombstone.
        let mut revoked = existing.clone();
        revoked.status = "revoked".into();
        let mut active = existing.clone();
        active.status = "active".into();
        assert_eq!(
            registry_import_action(Some(&revoked), &active, SignedArtifact),
            RegistryImportAction::KeepExisting
        );
        // Revoked locally, candidate also revoked → write (apply metadata).
        assert_eq!(
            registry_import_action(Some(&revoked), &revoked, Snapshot),
            RegistryImportAction::Write
        );
    }

    #[test]
    fn merge_relay_device_does_not_unrevoke_local_tombstone() {
        let storage = make_storage();
        let device = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();
        DeviceRegistryManager::revoke_device(&storage, "sync-1", "dev-a").unwrap();

        let active_again = make_device("sync-1", "dev-a", &[1u8; 32]);
        DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &active_again).unwrap();

        let stored = storage.get_device_record("sync-1", "dev-a").unwrap().unwrap();
        assert_eq!(stored.status, "revoked");
    }

    #[test]
    fn accept_ml_dsa_rotation_with_valid_proof() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-rotate";

        // Create initial device with gen 0 keys
        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();

        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Create rotation proof
        let proof = prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof::create(
            &secret, device_id, 0, 1,
        )
        .unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        // Accept the rotation
        DeviceRegistryManager::accept_ml_dsa_rotation(
            &storage,
            "sync-1",
            device_id,
            &ml_dsa_1.public_key_bytes(),
            1,
            &proof,
        )
        .unwrap();

        // Verify the new key is stored
        let stored = storage.get_device_record("sync-1", device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 1);
        assert_eq!(stored.ml_dsa_65_public_key, ml_dsa_1.public_key_bytes());

        // The superseded gen-0 key is archived so a straggling pre-rotation
        // batch can still verify after the record advanced to gen 1.
        assert_eq!(
            storage.get_archived_device_key("sync-1", device_id, 0).unwrap(),
            Some(ml_dsa_0.public_key_bytes()),
            "rotation must archive the outgoing gen-0 key"
        );
    }

    #[test]
    fn verified_import_rotation_archives_superseded_key() {
        // pin_device (the verified-import write path) archives the existing
        // ML-DSA key when a higher generation supersedes it.
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![7u8; 32]).unwrap();
        let device_id = "dev-import-rotate";
        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        let gen0 = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &gen0).unwrap();
        assert!(
            storage.get_archived_device_key("sync-1", device_id, 0).unwrap().is_none(),
            "no history before any rotation"
        );

        let gen1 = DeviceRecord {
            ml_dsa_65_public_key: ml_dsa_1.public_key_bytes(),
            ml_dsa_key_generation: 1,
            ..gen0.clone()
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &gen1).unwrap();

        let stored = storage.get_device_record("sync-1", device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 1);
        assert_eq!(
            storage.get_archived_device_key("sync-1", device_id, 0).unwrap(),
            Some(ml_dsa_0.public_key_bytes()),
            "the superseded gen-0 key must be archived on a verified-import rotation"
        );

        // A metadata-only re-pin at the same generation must not touch history.
        DeviceRegistryManager::pin_device(&storage, "sync-1", &gen1).unwrap();
        assert_eq!(
            storage.get_archived_device_key("sync-1", device_id, 1).unwrap(),
            None,
            "no archival when the generation does not advance"
        );
    }

    #[test]
    fn accept_ml_dsa_rotation_rejects_invalid_proof() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-rotate-bad";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();

        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Create a valid proof but tamper with old_signs_new
        let mut proof = prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof::create(
            &secret, device_id, 0, 1,
        )
        .unwrap();
        proof.old_signs_new[10] ^= 0xFF;
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        let result = DeviceRegistryManager::accept_ml_dsa_rotation(
            &storage,
            "sync-1",
            device_id,
            &ml_dsa_1.public_key_bytes(),
            1,
            &proof,
        );
        assert!(result.is_err(), "tampered proof should be rejected");
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("continuity proof verification failed"), "got: {msg}");
    }

    #[test]
    fn accept_ml_dsa_rotation_rejects_generation_rollback() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-rotate-rollback";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        // Pin device at generation 1
        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_1.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 1,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Try to rotate back to generation 0 (should fail)
        let proof = prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof::create(
            &secret, device_id, 1, 2,
        )
        .unwrap();

        // Even with a valid proof for 1->2, try to pass generation 0
        let result = DeviceRegistryManager::accept_ml_dsa_rotation(
            &storage,
            "sync-1",
            device_id,
            &ml_dsa_0.public_key_bytes(),
            0,
            &proof,
        );
        assert!(
            matches!(result, Err(CoreError::DeviceKeyChanged { .. })),
            "generation rollback should be rejected"
        );

        // Also try the same generation
        let result = DeviceRegistryManager::accept_ml_dsa_rotation(
            &storage,
            "sync-1",
            device_id,
            &ml_dsa_1.public_key_bytes(),
            1,
            &proof,
        );
        assert!(
            matches!(result, Err(CoreError::DeviceKeyChanged { .. })),
            "same generation should be rejected"
        );
    }

    #[test]
    fn merge_relay_device_rejects_unverified_ml_dsa_rotation() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-merge-rotate";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Relay sends updated device with new ML-DSA key and higher generation —
        // merge_relay_device should return Ok but NOT update the key.
        let rotated = DeviceRecord {
            ml_dsa_65_public_key: ml_dsa_1.public_key_bytes(),
            ml_dsa_key_generation: 1,
            ..device.clone()
        };
        DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &rotated).unwrap();

        // The stored record should still have the OLD key and generation
        let stored = storage.get_device_record("sync-1", device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 0, "generation should not be updated");
        assert_eq!(
            stored.ml_dsa_65_public_key,
            ml_dsa_0.public_key_bytes(),
            "ML-DSA key should not be updated"
        );
    }

    #[test]
    fn merge_relay_device_still_rejects_ed25519_change() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-merge-ed-change";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();

        // Change both Ed25519 key AND ML-DSA key — should still be rejected
        let changed = DeviceRecord {
            ed25519_public_key: vec![99u8; 32],
            ml_dsa_65_public_key: ml_dsa_1.public_key_bytes(),
            ml_dsa_key_generation: 1,
            ..device.clone()
        };
        let result = DeviceRegistryManager::merge_relay_device(&storage, "sync-1", &changed);
        assert!(
            matches!(result, Err(CoreError::DeviceKeyChanged { .. })),
            "Ed25519 key change should still be rejected even with higher ML-DSA generation"
        );
    }

    #[test]
    fn accept_ml_dsa_rotation_rejects_revoked_device() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-revoked";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let device = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device).unwrap();
        DeviceRegistryManager::revoke_device(&storage, "sync-1", device_id).unwrap();

        let proof = prism_sync_crypto::pq::continuity_proof::MlDsaContinuityProof::create(
            &secret, device_id, 0, 1,
        )
        .unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        let result = DeviceRegistryManager::accept_ml_dsa_rotation(
            &storage,
            "sync-1",
            device_id,
            &ml_dsa_1.public_key_bytes(),
            1,
            &proof,
        );
        assert!(result.is_err(), "rotation on revoked device should fail");
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("revoked"), "error should mention revoked, got: {msg}");
    }

    #[test]
    fn pin_device_accepts_ml_dsa_rotation_via_keyring() {
        let storage = make_storage();
        let secret = prism_sync_crypto::DeviceSecret::from_bytes(vec![42u8; 32]).unwrap();
        let device_id = "dev-pin-rotate";

        let ed25519 = secret.ed25519_keypair(device_id).unwrap();
        let ml_dsa_0 = secret.ml_dsa_65_keypair_v(device_id, 0).unwrap();
        let ml_dsa_1 = secret.ml_dsa_65_keypair_v(device_id, 1).unwrap();

        // Pin at generation 0
        let device_gen0 = DeviceRecord {
            sync_id: "sync-1".into(),
            device_id: device_id.into(),
            ed25519_public_key: ed25519.public_key_bytes().to_vec(),
            x25519_public_key: vec![0u8; 32],
            ml_dsa_65_public_key: ml_dsa_0.public_key_bytes(),
            ml_kem_768_public_key: vec![0u8; 1184],
            x_wing_public_key: vec![],
            status: "active".into(),
            registered_at: Utc::now(),
            revoked_at: None,
            ml_dsa_key_generation: 0,
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device_gen0).unwrap();

        // Re-pin with generation 1 (simulates keyring import from a snapshot
        // that saw the rotation)
        let device_gen1 = DeviceRecord {
            ml_dsa_65_public_key: ml_dsa_1.public_key_bytes(),
            ml_dsa_key_generation: 1,
            ..device_gen0.clone()
        };
        DeviceRegistryManager::pin_device(&storage, "sync-1", &device_gen1).unwrap();

        let stored = storage.get_device_record("sync-1", device_id).unwrap().unwrap();
        assert_eq!(stored.ml_dsa_key_generation, 1);
        assert_eq!(stored.ml_dsa_65_public_key, ml_dsa_1.public_key_bytes());
    }

    #[test]
    fn future_registry_version_byte_rejected() {
        let storage = make_storage();

        // Build an artifact blob starting with version byte 0x04 (unknown future version)
        let mut blob = Vec::new();
        blob.push(0x04u8); // future version byte — not 0x03
        blob.extend_from_slice(b"some payload that would never be parsed");

        let result = DeviceRegistryManager::verify_and_import_signed_registry(
            &storage, "sync-1", &blob, None,
        );
        assert!(result.is_err(), "future registry version byte should be rejected");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("unsupported registry artifact version"),
            "error should mention unsupported version, got: {msg}"
        );
    }

    #[test]
    fn malformed_registry_json_rejected() {
        let storage = make_storage();

        // Build a blob with valid version byte 0x03, followed by a plausible
        // HybridSignature encoding (length-prefixed zeros), followed by invalid JSON.
        //
        // Format per verify_and_import_signed_registry:
        //   [0x03] || le_u32(ed_len) || ed_bytes || le_u32(ml_len) || ml_bytes || json
        //
        // This will fail at signature verification (not JSON parsing), which is
        // expected — the test verifies the function handles malformed input
        // without panicking.
        let mut blob = Vec::new();
        blob.push(0x03u8); // version byte

        // Fake Ed25519 signature part (64 zero bytes with LE length prefix)
        let ed_len: u32 = 64;
        blob.extend_from_slice(&ed_len.to_le_bytes());
        blob.extend_from_slice(&[0u8; 64]);

        // Fake ML-DSA signature part (100 zero bytes with LE length prefix)
        let ml_len: u32 = 100;
        blob.extend_from_slice(&ml_len.to_le_bytes());
        blob.extend_from_slice(&[0u8; 100]);

        // Invalid JSON payload
        blob.extend_from_slice(b"not valid json {{{{");

        let result = DeviceRegistryManager::verify_and_import_signed_registry(
            &storage, "sync-1", &blob, None,
        );
        assert!(result.is_err(), "blob with invalid content should be rejected without panic");
    }
}
