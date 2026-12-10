// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rustix::fs::{CWD, FileType, Mode};
use rustix::io::Errno;
use serde::Serialize;
use tempfile::TempDir;
use uuid::Uuid;
use voidport_control::NamespaceSpec;
use voidport_proto::ops::handshake::TOKEN_LEN_MAX;

use super::{TestResult, ns_name};
use crate::persist::write_and_rename;
use crate::token::allowed;
use crate::{
    InstanceLock, KeyError, LockError, PersistError, Refused, STATE_FILE_MODE, Signer,
    StateDocument, create_if_missing, load_document, lock_path, persist, sweep_orphans,
};

#[derive(Serialize)]
struct RawClaims<'a> {
    sub: &'a str,
    iss: &'a str,
}

#[test]
fn instance_lock_resolves_symlinks_rejects_fifo_and_prevents_double_acquire() -> TestResult {
    let dir = TempDir::new()?;
    let state = dir.path().join("state.toml");
    fs::write(&state, "[server]\n")?;

    let link = dir.path().join("alias.toml");
    symlink(&state, &link)?;
    assert_eq!(lock_path(&state), lock_path(&link));

    let hard = dir.path().join("hard.toml");
    fs::hard_link(&state, &hard)?;

    let held = InstanceLock::acquire(&link)?;
    assert_eq!(held.resolved_path(), fs::canonicalize(&state)?);
    assert!(matches!(
        InstanceLock::acquire(&state),
        Err(LockError::Held { .. })
    ));
    assert!(matches!(
        InstanceLock::acquire(&link),
        Err(LockError::Held { .. })
    ));
    assert!(matches!(
        InstanceLock::acquire(&hard),
        Err(LockError::Held { .. })
    ));

    drop(held);
    let reacquired = InstanceLock::acquire(&state)?;
    assert!(reacquired.path().exists());

    let fifo = dir.path().join("state.fifo");
    rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert!(matches!(
        InstanceLock::acquire(&fifo),
        Err(LockError::NotRegularFile { .. })
    ));

    assert!(matches!(
        InstanceLock::acquire(Path::new("/")),
        Err(LockError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn persist_is_atomic_preserves_mode_requires_lock_and_distinguishes_committed() -> TestResult {
    let dir = TempDir::new()?;
    let state = dir.path().join("state.toml");
    let lock = InstanceLock::acquire(&state)?;

    assert!(create_if_missing(&lock)?);
    assert!(!create_if_missing(&lock)?);
    let mode = fs::metadata(&state)?.permissions().mode() & 0o7777;
    assert_eq!(mode, STATE_FILE_MODE);

    fs::set_permissions(&state, fs::Permissions::from_mode(0o640))?;
    let mut doc = StateDocument::default();
    doc.namespaces.push(NamespaceSpec::new(ns_name("alpha")?));
    persist(&doc, lock.resolved_path())?;
    assert_eq!(load_document(lock.resolved_path())?, doc);
    assert_eq!(fs::metadata(&state)?.permissions().mode() & 0o7777, 0o640);

    let dangling = dir.path().join("dangling.toml");
    symlink(dir.path().join("nowhere.toml"), &dangling)?;
    let dangling_lock = InstanceLock::acquire(&dangling)?;
    assert!(!create_if_missing(&dangling_lock)?);
    assert!(fs::symlink_metadata(&dangling)?.file_type().is_symlink());

    let orphan_a = dir.path().join(".state.toml.1234.0.tmp");
    let orphan_b = dir.path().join(".state.toml.9999.1.tmp");
    let unrelated = dir.path().join(".other.1234.0.tmp");
    fs::write(&orphan_a, b"stale")?;
    fs::write(&orphan_b, b"stale")?;
    fs::write(&unrelated, b"keep")?;
    sweep_orphans(&lock)?;
    assert!(!orphan_a.exists());
    assert!(!orphan_b.exists());
    assert!(unrelated.exists());

    let commit_tmp = dir.path().join(".commit.tmp");
    let commit_dst = dir.path().join("committed.toml");
    let missing_dir = dir.path().join("no-such-dir");
    let committed_err = write_and_rename(
        &commit_tmp,
        &commit_dst,
        &missing_dir,
        b"[server]\n",
        0o600,
        false,
    );
    assert!(matches!(committed_err, Err(PersistError::Committed { .. })));
    assert_eq!(fs::read_to_string(&commit_dst)?, "[server]\n");

    let Err(err) = persist(&doc, &missing_dir.join("state.toml")) else {
        return Err("expected NotCommitted".into());
    };
    assert!(matches!(err, PersistError::NotCommitted { .. }));
    assert!(matches!(
        persist(&doc, Path::new("/")),
        Err(PersistError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn signer_shares_seed_once_validates_claims_and_rejects_tampering() -> TestResult {
    let mut worker_a = Signer::generated()?;
    let Some(seed) = worker_a.take_worker_seed() else {
        return Err("expected initial worker seed".into());
    };
    assert!(
        worker_a.take_worker_seed().is_none(),
        "seed must be single-move"
    );

    let worker_b = Signer::from_seed_and_instance(&seed, worker_a.instance())?;
    assert_eq!(worker_a.instance(), worker_b.instance());
    assert_eq!(worker_a.longest(), TOKEN_LEN_MAX);
    assert_eq!(worker_b.longest(), TOKEN_LEN_MAX);
    assert_eq!(allowed(TOKEN_LEN_MAX).ok(), Some(TOKEN_LEN_MAX));
    assert!(matches!(
        allowed(TOKEN_LEN_MAX + 1),
        Err(KeyError::TokenTooLong { longest }) if longest == TOKEN_LEN_MAX + 1
    ));

    let token_a = worker_a.mint(42)?;
    assert_eq!(worker_b.verify(token_a.as_bytes()), Ok(42));
    let token_max = worker_b.mint(u64::MAX)?;
    assert_eq!(token_max.len(), worker_a.longest());
    assert_eq!(worker_a.verify(token_max.as_bytes()), Ok(u64::MAX));

    let mut tampered = token_a.clone().into_bytes();
    let idx = tampered.len() - 2;
    tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
    assert_eq!(worker_a.verify(&tampered), Err(Refused::Unverified));

    let hs256 = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &RawClaims {
            sub: "42",
            iss: worker_a.instance_str(),
        },
        &EncodingKey::from_secret(b"shared-secret"),
    )?;
    assert_eq!(worker_a.verify(hs256.as_bytes()), Err(Refused::Unverified));

    let key = SigningKey::from_bytes(&seed);
    let der = key.to_pkcs8_der()?;
    let non_numeric = jsonwebtoken::encode(
        &Header::new(Algorithm::EdDSA),
        &RawClaims {
            sub: "not-a-number",
            iss: worker_a.instance_str(),
        },
        &EncodingKey::from_ed_der(der.as_bytes()),
    )?;
    assert_eq!(
        worker_a.verify(non_numeric.as_bytes()),
        Err(Refused::Unverified)
    );

    let other_uuid = Uuid::parse_str("00000000-0000-4000-8000-000000000001")?;
    let same_key_other_instance = Signer::from_seed_and_instance(&seed, other_uuid)?;
    assert_eq!(
        same_key_other_instance.verify(token_a.as_bytes()),
        Err(Refused::Ended)
    );
    assert_eq!(Refused::Ended.errno(), Errno::NOENT);

    let unrelated = Signer::generated()?;
    assert_eq!(
        unrelated.verify(token_a.as_bytes()),
        Err(Refused::Unverified)
    );
    assert_eq!(Refused::Unverified.errno(), Errno::ACCESS);

    let debug_text = format!("{worker_a:?}");
    assert!(debug_text.contains(worker_a.instance_str()));
    assert!(!debug_text.contains("seed"));
    Ok(())
}

#[test]
fn signer_loads_ed25519_pem_and_rejects_public_or_malformed_files() -> TestResult {
    let dir = TempDir::new()?;
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pem_doc = key.to_pkcs8_pem(LineEnding::LF)?;
    let pem_path = dir.path().join("key.pem");
    fs::write(&pem_path, pem_doc.as_bytes())?;

    let first = Signer::load(Some(&pem_path))?;
    let second = Signer::from_file(&pem_path)?;
    assert_ne!(first.instance(), second.instance());
    let tok = first.mint(99)?;
    assert_eq!(first.verify(tok.as_bytes()), Ok(99));
    assert_eq!(second.verify(tok.as_bytes()), Err(Refused::Ended));

    let pub_pem = key.verifying_key().to_public_key_pem(LineEnding::LF)?;
    let pub_path = dir.path().join("pub.pem");
    fs::write(&pub_path, pub_pem.as_bytes())?;
    assert!(matches!(
        Signer::from_file(&pub_path),
        Err(KeyError::Pem { .. } | KeyError::Key { .. })
    ));

    let bad_path = dir.path().join("garbage.pem");
    fs::write(&bad_path, b"not pem\n")?;
    assert!(matches!(
        Signer::from_file(&bad_path),
        Err(KeyError::Pem { .. })
    ));
    assert!(matches!(
        Signer::from_file(&dir.path().join("absent.pem")),
        Err(KeyError::Read { .. })
    ));
    Ok(())
}
