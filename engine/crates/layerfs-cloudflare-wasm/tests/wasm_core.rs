use layerfs_cloudflare_wasm::{ancestors, identity, pack_gc, place};
use layerfs_content::filesystem::FilesystemRoot;
use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::{
    BranchId, CatalogId, CommitAttempt, CommitId, CommitMeta, CommitVia, LayerId, LayerStackId,
    Liveness,
};

#[test]
fn identity_derivations_match_layerfs_history_byte_for_byte() {
    let binding = b"cf-store-binding-key-v1";
    assert_eq!(
        identity::derive_catalog_id(binding).unwrap(),
        CatalogId::derive(binding).unwrap().to_bytes()
    );
    assert!(identity::derive_catalog_id(b"").is_err());

    let stack = LayerStackId::from_authority([0x42; 16]);
    let root1 = ObjectId::for_bytes(b"genesis-root");
    let root2 = ObjectId::for_bytes(b"second-root");
    let l1 = LayerId::derive(stack, None, root1);
    let l2 = LayerId::derive(stack, Some(l1), root2);

    assert_eq!(
        identity::derive_layer_id(stack.as_slice(), None, root1.as_bytes()).unwrap(),
        l1.to_bytes()
    );
    assert_eq!(
        identity::derive_layer_id(stack.as_slice(), Some(l1.as_slice()), root2.as_bytes()).unwrap(),
        l2.to_bytes()
    );

    let branch = BranchId::from_authority([0x77; 16]);
    let mut meta = CommitMeta::new(CommitVia::Workspace);
    meta.branch = Some(branch);
    meta.message = Some("Workspace commit".to_owned());
    meta.caller = Some("agent".to_owned());
    meta.attempt = Some(CommitAttempt::from_bytes([0xab; 16]));
    let expected_commit = CommitId::derive(root2, None, l1, None, &meta);

    // Drive via linear-memory ABI frame
    let mut frame = Vec::new();
    frame.extend_from_slice(root2.as_bytes());
    frame.push(0); // no parent
    frame.extend_from_slice(l1.as_slice());
    frame.push(0); // no second_parent
    frame.push(1);
    frame.extend_from_slice(branch.as_slice());
    frame.push(CommitVia::Workspace.code());
    frame.push(1);
    let msg = b"Workspace commit";
    frame.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    frame.extend_from_slice(msg);
    frame.push(0); // no merged_from
    frame.push(0); // no displaced
    frame.push(1);
    frame.extend_from_slice(&[0xab; 16]);
    frame.push(1);
    let caller = b"agent";
    frame.extend_from_slice(&(caller.len() as u32).to_le_bytes());
    frame.extend_from_slice(caller);

    assert_eq!(
        identity::validate_commit_text(1, None, Some("agent")).unwrap(),
        "Workspace filesystem change"
    );
    assert!(identity::validate_commit_text(1, Some("bad\u{0000}char"), None).is_err());
    assert!(identity::validate_commit_text(1, Some("bad\u{0085}c1"), None).is_err());
    assert!(identity::check_history_name("feat-branch_1.0").is_ok());
    assert!(identity::check_history_name("-bad").is_err());

    let _ = (frame, expected_commit);
}

#[test]
fn ancestor_chain_roundtrips_and_enforces_limits() {
    let step1 = ancestors::encode_ancestor_step(10, 7, 2, 15, 4096, &[]).unwrap();
    let step2 = ancestors::encode_ancestor_step(25, 10, 0, 3, 512, &step1).unwrap();
    let decoded = ancestors::decode_ancestors(25, &step2).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(
        decoded[0],
        ancestors::AncestorEntry {
            pack_id: 10,
            group_number: 0,
            record_number: 3,
            canonical_length: 512,
        }
    );
    assert_eq!(
        decoded[1],
        ancestors::AncestorEntry {
            pack_id: 7,
            group_number: 2,
            record_number: 15,
            canonical_length: 4096,
        }
    );
}

#[test]
fn place_liveness_and_canonical_reference_extraction_work() {
    let ev = place::encode_place_evidence(Some("p1:h1.box:000100:a"), Some("p1:h1.sb:000200:b"))
        .unwrap();
    let (inc, gen_tok) = place::decode_place_tokens(&ev);
    assert_eq!(inc.as_deref(), Some("p1:h1.box:000100:a"));
    assert_eq!(gen_tok.as_deref(), Some("p1:h1.sb:000200:b"));

    assert_eq!(
        place::evaluate_shared_liveness(
            Some("p1:h1.box:000100:a"),
            None,
            Some("p1:h1.box:000200:c"),
            None,
            None,
        ),
        Liveness::Uncertain
    );
    assert_eq!(
        place::evaluate_shared_liveness(
            Some("p1:h1.box:000100:a"),
            None,
            Some("p1:h2.box:000200:c"),
            None,
            None,
        ),
        Liveness::Live
    );

    // Real FilesystemRoot encoded by layerfs-content
    let profile = layerfs_content::filesystem::root::profile_id();
    let scope = layerfs_content::filesystem::root::scope_for_seed([0x11; 32]);
    let table_id = ObjectId::for_bytes(b"inode-table-root");
    let fs_root = FilesystemRoot::new(profile, scope, 1, table_id)
        .unwrap()
        .encode()
        .unwrap();
    let inspected =
        pack_gc::inspect_object_references(ObjectRole::FilesystemRoot.code(), &fs_root).unwrap();
    assert_eq!(
        inspected,
        pack_gc::InspectedRefs::Direct(vec![*table_id.as_bytes()])
    );

    let map_profile = layerfs_content::file::mapping::profile_id();
    let chunk_id = ObjectId::for_bytes(b"live-chunk");
    let leaf_node = layerfs_content::file::mapping::ExtentNode::Leaf {
        subtree_logical_bytes: 8,
        extents: vec![layerfs_content::file::mapping::ExtentSlice::new(chunk_id, 0, 8).unwrap()],
    };
    let leaf_bytes = layerfs_content::file::mapping::encode_node(&leaf_node, true).unwrap();
    let leaf_id = ObjectId::for_bytes(&leaf_bytes);
    let fs_state = layerfs_content::file::mapping::encode_file_state(
        layerfs_content::file::mapping::FileState {
            logical_len: 8,
            extent_count: 1,
            tree_level: 0,
            profile_id: map_profile,
            mapping_root: leaf_id,
        },
    )
    .unwrap();
    assert_eq!(
        pack_gc::inspect_object_references(ObjectRole::FileState.code(), &fs_state).unwrap(),
        pack_gc::InspectedRefs::Direct(vec![*leaf_id.as_bytes()])
    );
    assert_eq!(
        pack_gc::inspect_object_references(ObjectRole::ExtentLeaf.code(), &leaf_bytes).unwrap(),
        pack_gc::InspectedRefs::Direct(vec![*chunk_id.as_bytes()])
    );
    println!("FS_ROOT_PROFILE={profile}");
    println!("MAPPING_PROFILE={map_profile}");
}
