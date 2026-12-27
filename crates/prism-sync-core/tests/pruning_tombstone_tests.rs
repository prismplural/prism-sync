//! Regression tests for pruning tombstoned entities.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;

use prism_sync_core::engine::{SyncConfig, SyncEngine};
use prism_sync_core::pruning::TombstonePruner;
use prism_sync_core::relay::{MockRelay, SignedBatchEnvelope};
use prism_sync_core::schema::SyncValue;
use prism_sync_core::storage::{AppliedOp, FieldVersion, RusqliteSyncStorage, SyncStorage};
use prism_sync_core::syncable_entity::SyncableEntity;
use prism_sync_core::{batch_signature, sync_aad, CrdtChange, Hlc};

use common::*;

fn make_encrypted_batch(
    ops: &[CrdtChange],
    key_hierarchy: &prism_sync_crypto::KeyHierarchy,
    signing_key: &SigningKey,
    ml_dsa_signing_key: &prism_sync_crypto::DevicePqSigningKey,
    batch_id: &str,
    sender_device_id: &str,
) -> SignedBatchEnvelope {
    let plaintext = CrdtChange::encode_batch(ops).unwrap();
    let payload_hash = batch_signature::compute_payload_hash(&plaintext);
    let epoch_key = key_hierarchy.epoch_key(0).unwrap();
    let aad = sync_aad::build_sync_aad(SYNC_ID, sender_device_id, 0, batch_id, "ops");
    let (ciphertext, nonce) =
        prism_sync_crypto::aead::xchacha_encrypt_for_sync(epoch_key, &plaintext, &aad).unwrap();

    batch_signature::sign_batch(
        signing_key,
        ml_dsa_signing_key,
        SYNC_ID,
        0,
        batch_id,
        "ops",
        sender_device_id,
        0,
        &payload_hash,
        nonce,
        ciphertext,
    )
    .unwrap()
}

#[tokio::test]
async fn prune_preserves_tombstone_and_blocks_stale_pre_tombstone_update() {
    let key_hierarchy = init_key_hierarchy();
    let signing_key_local = make_signing_key();
    let signing_key_remote = make_signing_key();
    let ml_dsa_key_remote = make_ml_dsa_keypair();
    let local_device = "device-local";
    let remote_device = "device-remote";
    let entity_id = "t-dead";

    let relay = Arc::new(MockRelay::new());
    let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
    let entity = Arc::new(MockTaskEntity::new());
    let entity_ref: Arc<dyn SyncableEntity> = entity.clone();

    setup_sync_metadata(&storage, local_device);
    register_device(&relay, &storage, local_device, &signing_key_local.verifying_key());
    register_device_with_pq(
        &relay,
        &storage,
        remote_device,
        &signing_key_remote.verifying_key(),
        &ml_dsa_key_remote.public_key_bytes(),
    );

    let title_hlc = Hlc::new(1_000, 0, remote_device);
    let delete_hlc = Hlc::new(2_000, 0, remote_device);
    let title_op_id = format!("tasks:{entity_id}:title:{title_hlc}:{remote_device}");
    let delete_op_id = format!("tasks:{entity_id}:is_deleted:{delete_hlc}:{remote_device}");

    let mut local_fields = HashMap::new();
    local_fields.insert("title".to_string(), SyncValue::String("Before delete".to_string()));
    entity.write_fields(entity_id, &local_fields, &title_hlc.to_string(), true).await.unwrap();
    entity.soft_delete(entity_id, &delete_hlc.to_string()).await.unwrap();

    {
        let mut tx = storage.begin_tx().unwrap();
        tx.insert_applied_op(&AppliedOp {
            op_id: title_op_id.clone(),
            sync_id: SYNC_ID.to_string(),
            epoch: 0,
            device_id: remote_device.to_string(),
            client_hlc: title_hlc.to_string(),
            server_seq: 1,
            applied_at: chrono::Utc::now(),
        })
        .unwrap();
        tx.insert_applied_op(&AppliedOp {
            op_id: delete_op_id.clone(),
            sync_id: SYNC_ID.to_string(),
            epoch: 0,
            device_id: remote_device.to_string(),
            client_hlc: delete_hlc.to_string(),
            server_seq: 2,
            applied_at: chrono::Utc::now(),
        })
        .unwrap();
        tx.upsert_field_version(&FieldVersion {
            sync_id: SYNC_ID.to_string(),
            entity_table: "tasks".to_string(),
            entity_id: entity_id.to_string(),
            field_name: "title".to_string(),
            winning_op_id: title_op_id.clone(),
            winning_device_id: remote_device.to_string(),
            winning_hlc: title_hlc.to_string(),
            winning_encoded_value: Some("\"Before delete\"".to_string()),
            updated_at: chrono::Utc::now(),
        })
        .unwrap();
        tx.upsert_field_version(&FieldVersion {
            sync_id: SYNC_ID.to_string(),
            entity_table: "tasks".to_string(),
            entity_id: entity_id.to_string(),
            field_name: "is_deleted".to_string(),
            winning_op_id: delete_op_id.clone(),
            winning_device_id: remote_device.to_string(),
            winning_hlc: delete_hlc.to_string(),
            winning_encoded_value: Some("true".to_string()),
            updated_at: chrono::Utc::now(),
        })
        .unwrap();
        tx.commit().unwrap();
    }

    let registered_entities = vec![entity_ref.clone()];
    let prune_result =
        TombstonePruner::prune(storage.clone(), &registered_entities, SYNC_ID, 3, 100)
            .await
            .unwrap();

    assert_eq!(prune_result.entities_hard_deleted, 1);
    assert_eq!(prune_result.field_versions_pruned, 1);
    assert_eq!(prune_result.applied_ops_pruned, 2);
    assert!(entity.get_field(entity_id, "title").is_none());
    assert!(!storage.is_op_applied(&title_op_id).unwrap());
    assert!(!storage.is_op_applied(&delete_op_id).unwrap());
    assert!(storage.get_field_version(SYNC_ID, "tasks", entity_id, "title").unwrap().is_none());

    let tombstone = storage
        .get_field_version(SYNC_ID, "tasks", entity_id, "is_deleted")
        .unwrap()
        .expect("prune must preserve is_deleted tombstone field version");
    assert_eq!(tombstone.winning_op_id, delete_op_id);
    assert_eq!(tombstone.winning_encoded_value.as_deref(), Some("true"));

    let stale_hlc = Hlc::new(1_500, 0, remote_device);
    let stale_op_id = format!("tasks:{entity_id}:title:{stale_hlc}:{remote_device}");
    let stale_update = CrdtChange {
        op_id: stale_op_id,
        batch_id: Some("stale-batch".to_string()),
        entity_id: entity_id.to_string(),
        entity_table: "tasks".to_string(),
        field_name: "title".to_string(),
        encoded_value: "\"Resurrected\"".to_string(),
        client_hlc: stale_hlc.to_string(),
        is_delete: false,
        device_id: remote_device.to_string(),
        epoch: 0,
        server_seq: None,
    };
    let envelope = make_encrypted_batch(
        &[stale_update],
        &key_hierarchy,
        &signing_key_remote,
        &ml_dsa_key_remote,
        "stale-batch",
        remote_device,
    );
    relay.inject_batch(envelope);

    let engine = SyncEngine::new(
        storage.clone(),
        relay.clone(),
        vec![entity_ref],
        test_schema(),
        SyncConfig::default(),
    );

    let result = engine
        .sync(SYNC_ID, &key_hierarchy, &signing_key_local, None, local_device, 0)
        .await
        .unwrap();

    assert!(result.error.is_none(), "sync error: {:?}", result.error);
    assert_eq!(result.pulled, 1);
    assert_eq!(result.merged, 0, "stale pre-tombstone op must not win after prune");
    assert!(entity.get_field(entity_id, "title").is_none());

    let tombstone_after = storage
        .get_field_version(SYNC_ID, "tasks", entity_id, "is_deleted")
        .unwrap()
        .expect("stale replay must not remove the tombstone field version");
    assert_eq!(tombstone_after.winning_encoded_value.as_deref(), Some("true"));
}

fn field_version(entity_id: &str, field: &str, op_id: &str, value: &str) -> FieldVersion {
    FieldVersion {
        sync_id: SYNC_ID.to_string(),
        entity_table: "tasks".to_string(),
        entity_id: entity_id.to_string(),
        field_name: field.to_string(),
        winning_op_id: op_id.to_string(),
        winning_device_id: "device-remote".to_string(),
        winning_hlc: Hlc::new(1_000, 0, "device-remote").to_string(),
        winning_encoded_value: Some(value.to_string()),
        updated_at: chrono::Utc::now(),
    }
}

/// Entities that still hold data although every device confirmed their delete.
fn unpruned(storage: &RusqliteSyncStorage, ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| storage.get_field_version(SYNC_ID, "tasks", id, "title").unwrap().is_some())
        .cloned()
        .collect()
}

/// Deletes acknowledged by every device must all be cleaned up, over several
/// passes, when there are more of them than one pass handles.
async fn assert_backlog_drains(entities: Vec<Arc<dyn SyncableEntity>>) {
    let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
    setup_sync_metadata(&storage, "device-local");
    let ids: Vec<String> = (0..7).map(|i| format!("t-{i}")).collect();
    {
        let mut tx = storage.begin_tx().unwrap();
        for (i, id) in ids.iter().enumerate() {
            let op_id = format!("delete-{id}");
            tx.insert_applied_op(&AppliedOp {
                op_id: op_id.clone(),
                sync_id: SYNC_ID.to_string(),
                epoch: 0,
                device_id: "device-remote".to_string(),
                client_hlc: Hlc::new(1_000, 0, "device-remote").to_string(),
                // Opposite order to the ids, so "oldest op" and "first
                // tombstone found" disagree.
                server_seq: 10 - i as i64,
                applied_at: chrono::Utc::now(),
            })
            .unwrap();
            tx.upsert_field_version(&field_version(id, "title", "title-op", "\"Data\"")).unwrap();
            tx.upsert_field_version(&field_version(id, "is_deleted", &op_id, "true")).unwrap();
        }
        tx.commit().unwrap();
    }

    for _ in 0..5 {
        TombstonePruner::prune(storage.clone(), &entities, SYNC_ID, 100, 2).await.unwrap();
    }

    assert_eq!(unpruned(&storage, &ids), Vec::<String>::new());
    for id in &ids {
        let tombstone = storage.get_field_version(SYNC_ID, "tasks", id, "is_deleted").unwrap();
        assert_eq!(tombstone.unwrap().winning_encoded_value.as_deref(), Some("true"));
        assert!(!storage.is_op_applied(&format!("delete-{id}")).unwrap());
    }
}

#[tokio::test]
async fn prune_drains_backlog_larger_than_one_pass_with_registered_entity() {
    assert_backlog_drains(vec![Arc::new(MockTaskEntity::new())]).await;
}

/// The FFI registers no entities: consumer rows are the app's own business.
#[tokio::test]
async fn prune_drains_backlog_larger_than_one_pass_without_entities() {
    assert_backlog_drains(vec![]).await;
}

/// The device that deletes something never pulls its own delete back as an
/// applied op, but must still drop the deleted data once everyone confirmed.
#[tokio::test]
async fn prune_cleans_up_deletes_made_on_this_device() {
    let local_device = "device-local";
    let key_hierarchy = init_key_hierarchy();
    let signing_key = make_signing_key();
    let ml_dsa_key = make_ml_dsa_keypair();
    let relay = Arc::new(MockRelay::new());
    let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
    setup_sync_metadata(&storage, local_device);
    register_device_with_pq(
        &relay,
        &storage,
        local_device,
        &signing_key.verifying_key(),
        &ml_dsa_key.public_key_bytes(),
    );

    let hlc = Hlc::new(2_000, 0, local_device).to_string();
    let delete = CrdtChange {
        op_id: format!("tasks:t-own:is_deleted:{hlc}:{local_device}"),
        batch_id: Some("delete-batch".to_string()),
        entity_id: "t-own".to_string(),
        entity_table: "tasks".to_string(),
        field_name: "is_deleted".to_string(),
        encoded_value: "true".to_string(),
        client_hlc: hlc,
        is_delete: true,
        device_id: local_device.to_string(),
        epoch: 0,
        server_seq: None,
    };
    {
        let mut tx = storage.begin_tx().unwrap();
        tx.upsert_field_version(&field_version("t-own", "title", "title-op", "\"Data\"")).unwrap();
        tx.upsert_field_version(&field_version("t-own", "is_deleted", &delete.op_id, "true"))
            .unwrap();
        tx.commit().unwrap();
    }
    insert_pending_ops(&storage, &[delete], "delete-batch");

    let engine = SyncEngine::new(
        storage.clone(),
        relay.clone(),
        vec![],
        test_schema(),
        SyncConfig::default(),
    );
    let ids = ["t-own".to_string()];
    let sync =
        || engine.sync(SYNC_ID, &key_hierarchy, &signing_key, Some(&ml_dsa_key), local_device, 0);

    let pushed = sync().await.unwrap();
    assert!(pushed.error.is_none(), "sync error: {:?}", pushed.error);
    assert_eq!(pushed.pushed, 1);

    // Another device hasn't confirmed the delete (seq 1) yet: keep the data.
    relay.set_min_acked_seq(1);
    sync().await.unwrap();
    assert_eq!(unpruned(&storage, &ids), ids);

    relay.set_min_acked_seq(2);
    let result = sync().await.unwrap();
    assert!(result.error.is_none(), "sync error: {:?}", result.error);
    assert_eq!(unpruned(&storage, &ids), Vec::<String>::new());
    let tombstone = storage.get_field_version(SYNC_ID, "tasks", "t-own", "is_deleted").unwrap();
    assert_eq!(tombstone.unwrap().winning_encoded_value.as_deref(), Some("true"));
}

/// Tombstones with no record of where their delete landed: deletes made here
/// before that was recorded, or imported with a pairing snapshot.
struct Unrecorded {
    relay: Arc<MockRelay>,
    storage: Arc<RusqliteSyncStorage>,
    key_hierarchy: prism_sync_crypto::KeyHierarchy,
    signing_key: SigningKey,
    ml_dsa_key: prism_sync_crypto::DevicePqSigningKey,
    engine: SyncEngine,
}

impl Unrecorded {
    const DEVICE: &'static str = "device-local";

    fn new(ids: &[&str]) -> Self {
        let relay = Arc::new(MockRelay::new());
        let storage = Arc::new(RusqliteSyncStorage::in_memory().unwrap());
        let signing_key = make_signing_key();
        let ml_dsa_key = make_ml_dsa_keypair();
        setup_sync_metadata(&storage, Self::DEVICE);
        register_device_with_pq(
            &relay,
            &storage,
            Self::DEVICE,
            &signing_key.verifying_key(),
            &ml_dsa_key.public_key_bytes(),
        );
        let mut tx = storage.begin_tx().unwrap();
        for id in ids {
            let op_id = format!("delete-{id}");
            tx.upsert_field_version(&field_version(id, "title", "title-op", "\"Data\"")).unwrap();
            tx.upsert_field_version(&field_version(id, "is_deleted", &op_id, "true")).unwrap();
        }
        tx.upsert_field_version(&field_version("alive", "title", "title-op", "\"Data\"")).unwrap();
        tx.commit().unwrap();
        let engine = SyncEngine::new(
            storage.clone(),
            relay.clone(),
            vec![],
            test_schema(),
            SyncConfig::default(),
        );
        Self {
            relay,
            storage,
            key_hierarchy: init_key_hierarchy(),
            signing_key,
            ml_dsa_key,
            engine,
        }
    }

    /// Put an unrelated change by this device on the relay, at the next seq.
    fn inject(&self, batch_id: &str) -> i64 {
        self.relay.inject_batch(make_encrypted_batch(
            &[],
            &self.key_hierarchy,
            &self.signing_key,
            &self.ml_dsa_key,
            batch_id,
            Self::DEVICE,
        ))
    }

    async fn sync(&self) {
        let result = self
            .engine
            .sync(
                SYNC_ID,
                &self.key_hierarchy,
                &self.signing_key,
                Some(&self.ml_dsa_key),
                Self::DEVICE,
                0,
            )
            .await
            .unwrap();
        assert!(result.error.is_none(), "sync error: {:?}", result.error);
    }

    fn unpruned(&self, ids: &[&str]) -> Vec<String> {
        let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        unpruned(&self.storage, &ids)
    }
}

#[tokio::test]
async fn unrecorded_tombstones_are_cleaned_up_once_every_device_is_caught_up() {
    let t = Unrecorded::new(&["t-a", "t-b"]);
    t.inject("one");
    let head = t.inject("two");

    // Another device is still one batch behind; it may not have the deletes.
    t.relay.set_min_acked_seq(head - 1);
    t.sync().await;
    t.sync().await;
    assert_eq!(t.unpruned(&["t-a", "t-b"]), ["t-a", "t-b"]);

    t.relay.set_min_acked_seq(head);
    t.sync().await;
    assert_eq!(t.unpruned(&["t-a", "t-b", "alive"]), ["alive"]);
    for id in ["t-a", "t-b"] {
        let tombstone = t.storage.get_field_version(SYNC_ID, "tasks", id, "is_deleted").unwrap();
        assert_eq!(tombstone.unwrap().winning_encoded_value.as_deref(), Some("true"));
    }
}

#[tokio::test]
async fn unrecorded_tombstones_wait_while_their_delete_is_not_pushed() {
    let t = Unrecorded::new(&["t-a", "t-b"]);
    let head = t.inject("one");
    t.relay.set_min_acked_seq(head);
    // t-b's delete is still queued, and the relay refuses to take it.
    let hlc = Hlc::new(2_000, 0, Unrecorded::DEVICE).to_string();
    insert_pending_ops(
        &t.storage,
        &[CrdtChange {
            op_id: "delete-t-b".to_string(),
            batch_id: Some("queued".to_string()),
            entity_id: "t-b".to_string(),
            entity_table: "tasks".to_string(),
            field_name: "is_deleted".to_string(),
            encoded_value: "true".to_string(),
            client_hlc: hlc,
            is_delete: true,
            device_id: Unrecorded::DEVICE.to_string(),
            epoch: 0,
            server_seq: None,
        }],
        "queued",
    );
    t.relay.fail_push_with_413("queued");

    t.sync().await;
    t.sync().await;
    assert_eq!(t.unpruned(&["t-a", "t-b"]), ["t-b"]);
}

#[tokio::test]
async fn unrecorded_tombstones_drain_over_several_passes() {
    let t = Unrecorded::new(&["t-0", "t-1", "t-2", "t-3", "t-4"]);
    let mut total = 0;
    for _ in 0..3 {
        let pass =
            TombstonePruner::prune_unrecorded(t.storage.clone(), &[], SYNC_ID, 2).await.unwrap();
        assert!(pass.field_versions_pruned <= 2);
        total += pass.field_versions_pruned;
    }
    assert_eq!(total, 5);
    assert_eq!(t.unpruned(&["t-0", "t-1", "t-2", "t-3", "t-4", "alive"]), ["alive"]);
}
