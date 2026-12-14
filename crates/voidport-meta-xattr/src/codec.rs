// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use voidport_meta::{
    FileFingerprint, FileKind, MetadataError, PrivilegedBits, StoredMetadata, Timestamp,
    VIRTUAL_MODE_MASK, VirtualOwner,
};

const MAGIC: [u8; 3] = *b"VPM";
const VERSION: u8 = 1;
const TAG_LEN: usize = 8;

const HAS_BIRTH: u8 = 1 << 0;
const HAS_VIRTUAL_MODE: u8 = 1 << 1;
const HAS_VIRTUAL_OWNER: u8 = 1 << 2;
const KNOWN_FLAGS: u8 = HAS_BIRTH | HAS_VIRTUAL_MODE | HAS_VIRTUAL_OWNER;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredRecord {
    pub(crate) fingerprint: FileFingerprint,
    pub(crate) metadata: StoredMetadata,
}

fn kind_code(kind: FileKind) -> u8 {
    match kind {
        FileKind::Directory => 1,
        FileKind::Symlink => 2,
        FileKind::Regular => 3,
        FileKind::Other => 4,
    }
}

fn kind_of_code(code: u8) -> Option<FileKind> {
    match code {
        1 => Some(FileKind::Directory),
        2 => Some(FileKind::Symlink),
        3 => Some(FileKind::Regular),
        4 => Some(FileKind::Other),
        _ => None,
    }
}

fn corrupt(detail: &'static str) -> MetadataError {
    MetadataError::Corrupt { detail }
}

fn tag_of(body: &[u8]) -> [u8; TAG_LEN] {
    let digest = Sha256::digest(body);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&digest[..TAG_LEN]);
    tag
}

fn length_of(length: usize) -> Result<u32, MetadataError> {
    u32::try_from(length).map_err(|_| MetadataError::ValueTooLarge)
}

pub(crate) fn encode(record: &StoredRecord) -> Result<Vec<u8>, MetadataError> {
    let StoredRecord {
        fingerprint,
        metadata,
    } = record;
    metadata.validate()?;

    let mut flags = 0u8;
    if fingerprint.birth().is_some() {
        flags |= HAS_BIRTH;
    }
    if metadata.virtual_mode.is_some() {
        flags |= HAS_VIRTUAL_MODE;
    }
    if metadata.virtual_owner.is_some() {
        flags |= HAS_VIRTUAL_OWNER;
    }

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC);
    bytes.push(VERSION);
    bytes.push(kind_code(fingerprint.kind()));
    bytes.push(flags);
    bytes.extend_from_slice(&metadata.privileged_bits.to_u16().to_le_bytes());
    bytes.extend_from_slice(&fingerprint.size().to_le_bytes());
    bytes.extend_from_slice(&fingerprint.mtime().sec().to_le_bytes());
    bytes.extend_from_slice(&fingerprint.mtime().nsec().to_le_bytes());

    if let Some(birth) = fingerprint.birth() {
        bytes.extend_from_slice(&birth.sec().to_le_bytes());
        bytes.extend_from_slice(&birth.nsec().to_le_bytes());
    }
    if let Some(mode) = metadata.virtual_mode {
        let mode_u16 = u16::try_from(mode).map_err(|_| MetadataError::InvalidValue {
            detail: "virtual mode contains privileged or non-permission bits",
        })?;
        bytes.extend_from_slice(&mode_u16.to_le_bytes());
    }
    if let Some(VirtualOwner { uid, gid }) = metadata.virtual_owner {
        bytes.extend_from_slice(&uid.to_le_bytes());
        bytes.extend_from_slice(&gid.to_le_bytes());
    }

    bytes.extend_from_slice(&length_of(metadata.xattrs.len())?.to_le_bytes());
    for (name, value) in &metadata.xattrs {
        for field in [name, value] {
            bytes.extend_from_slice(&length_of(field.len())?.to_le_bytes());
            bytes.extend_from_slice(field);
        }
    }

    let tag = tag_of(&bytes);
    bytes.extend_from_slice(&tag);
    Ok(bytes)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<StoredRecord, MetadataError> {
    let magic = bytes
        .first_chunk::<4>()
        .ok_or_else(|| corrupt("metadata record is truncated"))?;
    if magic[..3] != MAGIC {
        return Err(corrupt("metadata record has invalid magic"));
    }
    if magic[3] != VERSION {
        return Err(corrupt("metadata record has unknown version"));
    }
    let (body, tag) = bytes
        .split_last_chunk::<TAG_LEN>()
        .ok_or_else(|| corrupt("metadata record is truncated"))?;
    if body.len() < magic.len() {
        return Err(corrupt("metadata record is truncated"));
    }
    if tag_of(body) != *tag {
        return Err(corrupt("metadata record checksum mismatch"));
    }

    let mut reader = Reader {
        rest: &body[magic.len()..],
    };
    let kind = kind_of_code(reader.u8()?)
        .ok_or_else(|| corrupt("metadata record has unknown file kind"))?;
    let flags = reader.u8()?;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(corrupt("metadata record has unknown flags"));
    }
    let privileged_bits = PrivilegedBits::from_stored(u32::from(reader.u16()?))
        .ok_or_else(|| corrupt("metadata record has unknown privileged bits"))?;
    let size = reader.u64()?;
    let mtime = {
        let seconds = reader.i64()?;
        let nanoseconds = reader.u32()?;
        Timestamp::new(seconds, nanoseconds)
            .ok_or_else(|| corrupt("metadata record has invalid mtime nanoseconds"))?
    };
    let birth = if flags & HAS_BIRTH == 0 {
        None
    } else {
        let seconds = reader.i64()?;
        let nanoseconds = reader.u32()?;
        let timestamp = Timestamp::new(seconds, nanoseconds)
            .ok_or_else(|| corrupt("metadata record has invalid birth nanoseconds"))?;
        Some(timestamp)
    };
    let virtual_mode = if flags & HAS_VIRTUAL_MODE == 0 {
        None
    } else {
        let mode = u32::from(reader.u16()?);
        if mode & !VIRTUAL_MODE_MASK != 0 {
            return Err(corrupt("metadata record has invalid virtual mode"));
        }
        Some(mode)
    };
    let virtual_owner = if flags & HAS_VIRTUAL_OWNER == 0 {
        None
    } else {
        Some(VirtualOwner {
            uid: reader.u32()?,
            gid: reader.u32()?,
        })
    };

    let mut xattrs = BTreeMap::new();
    for _ in 0..reader.u32()? {
        let name = reader.field()?;
        if name.is_empty() {
            return Err(corrupt("metadata record has empty xattr name"));
        }
        let value = reader.field()?;
        if xattrs.insert(name.to_vec(), value.to_vec()).is_some() {
            return Err(corrupt("metadata record has duplicate xattr name"));
        }
    }
    if !reader.rest.is_empty() {
        return Err(corrupt("metadata record has trailing bytes"));
    }

    Ok(StoredRecord {
        fingerprint: FileFingerprint::new(kind, size, mtime, birth),
        metadata: StoredMetadata {
            privileged_bits,
            virtual_mode,
            virtual_owner,
            xattrs,
        },
    })
}

pub(crate) fn decode_legacy_mode(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 || !bytes.iter().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let parsed = u32::from_str_radix(text, 8).ok()?;
    (parsed & !VIRTUAL_MODE_MASK == 0).then_some(parsed)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], MetadataError> {
        let (head, tail) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| corrupt("metadata record is truncated"))?;
        self.rest = tail;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, MetadataError> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn u16(&mut self) -> Result<u16, MetadataError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, MetadataError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, MetadataError> {
        self.array().map(u64::from_le_bytes)
    }

    fn i64(&mut self) -> Result<i64, MetadataError> {
        self.array().map(i64::from_le_bytes)
    }

    fn field(&mut self) -> Result<&'a [u8], MetadataError> {
        let length =
            usize::try_from(self.u32()?).map_err(|_| corrupt("metadata record is truncated"))?;
        let (field, tail) = self
            .rest
            .split_at_checked(length)
            .ok_or_else(|| corrupt("metadata record is truncated"))?;
        self.rest = tail;
        Ok(field)
    }
}

#[cfg(test)]
mod tests {
    use voidport_meta::NSEC_PER_SEC;

    use super::*;

    fn ts(sec: i64, nsec: u32) -> Timestamp {
        Timestamp::new(sec, nsec).unwrap_or_else(|| panic!("invalid test timestamp"))
    }

    fn full_record(kind: FileKind) -> StoredRecord {
        StoredRecord {
            fingerprint: FileFingerprint::new(
                kind,
                u64::MAX,
                ts(1_700_000_123, 456_789),
                Some(ts(-1_700_000_000, 999_999_999)),
            ),
            metadata: StoredMetadata {
                privileged_bits: PrivilegedBits::of(0o6000),
                virtual_mode: Some(0o1444),
                virtual_owner: Some(VirtualOwner {
                    uid: 0,
                    gid: u32::MAX,
                }),
                xattrs: BTreeMap::from([
                    (b"trusted.overlay.opaque".to_vec(), b"y".to_vec()),
                    (b"security.capability".to_vec(), vec![0, 1, 2, 255]),
                    (b"user.empty".to_vec(), Vec::new()),
                ]),
            },
        }
    }

    fn bare_record(kind: FileKind) -> StoredRecord {
        StoredRecord {
            fingerprint: FileFingerprint::new(kind, 0, ts(0, 0), None),
            metadata: StoredMetadata {
                privileged_bits: PrivilegedBits::of(0o2000),
                ..StoredMetadata::default()
            },
        }
    }

    fn header(kind: u8, flags: u8, size: u64, seconds: i64, nanoseconds: u32) -> Vec<u8> {
        let mut out = b"VPM\x01".to_vec();
        out.extend_from_slice(&[kind, flags, 0, 0]);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&seconds.to_le_bytes());
        out.extend_from_slice(&nanoseconds.to_le_bytes());
        out
    }

    fn sealed(body: &[u8]) -> Vec<u8> {
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&tag_of(body));
        bytes
    }

    fn body_of(bytes: &[u8]) -> Vec<u8> {
        bytes[..bytes.len() - TAG_LEN].to_vec()
    }

    fn corrupt_detail(bytes: &[u8]) -> &'static str {
        match decode(bytes) {
            Err(MetadataError::Corrupt { detail }) => detail,
            other => panic!("expected corrupt error, got {other:?}"),
        }
    }

    #[test]
    fn round_trip_all_kinds_and_fields() -> Result<(), MetadataError> {
        for kind in [
            FileKind::Directory,
            FileKind::Symlink,
            FileKind::Regular,
            FileKind::Other,
        ] {
            for record in [full_record(kind), bare_record(kind)] {
                let bytes = encode(&record)?;
                assert_eq!(decode(&bytes)?, record);
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_bad_magic_and_unknown_version() -> Result<(), MetadataError> {
        let mut bytes = encode(&full_record(FileKind::Regular))?;
        bytes[0] = b'X';
        assert_eq!(corrupt_detail(&bytes), "metadata record has invalid magic");

        let mut body = body_of(&encode(&full_record(FileKind::Regular))?);
        body[3] = 2;
        assert_eq!(
            corrupt_detail(&sealed(&body)),
            "metadata record has unknown version"
        );
        Ok(())
    }

    #[test]
    fn rejects_every_truncation_and_bit_flip() -> Result<(), MetadataError> {
        let bytes = encode(&full_record(FileKind::Regular))?;
        for length in 0..bytes.len() {
            assert!(matches!(
                decode(&bytes[..length]),
                Err(MetadataError::Corrupt { .. })
            ));
        }
        let body = body_of(&bytes);
        for length in 4..body.len() {
            assert_eq!(
                corrupt_detail(&sealed(&body[..length])),
                "metadata record is truncated"
            );
        }
        for at in 4..bytes.len() {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0x10;
            assert_eq!(
                corrupt_detail(&flipped),
                "metadata record checksum mismatch"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_and_invalid_header_values() -> Result<(), MetadataError> {
        let mut body = body_of(&encode(&full_record(FileKind::Regular))?);
        body.push(0);
        assert_eq!(
            corrupt_detail(&sealed(&body)),
            "metadata record has trailing bytes"
        );

        let bare_body = body_of(&encode(&bare_record(FileKind::Directory))?);
        for (at, value, detail) in [
            (4, 0, "metadata record has unknown file kind"),
            (4, 5, "metadata record has unknown file kind"),
            (5, 1 << 3, "metadata record has unknown flags"),
            (5, 1 << 7, "metadata record has unknown flags"),
            (6, 1, "metadata record has unknown privileged bits"),
        ] {
            let mut changed = bare_body.clone();
            changed[at] = value;
            assert_eq!(corrupt_detail(&sealed(&changed)), detail);
        }
        Ok(())
    }

    #[test]
    fn rejects_duplicate_empty_and_forged_length_xattrs() {
        let mut dup = header(3, 0, 0, 0, 0);
        dup.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            for field in [b"a".as_slice(), b"v".as_slice()] {
                dup.extend_from_slice(&1u32.to_le_bytes());
                dup.extend_from_slice(field);
            }
        }
        assert_eq!(
            corrupt_detail(&sealed(&dup)),
            "metadata record has duplicate xattr name"
        );

        let mut empty_name = header(3, 0, 0, 0, 0);
        empty_name.extend_from_slice(&1u32.to_le_bytes());
        empty_name.extend_from_slice(&0u32.to_le_bytes());
        empty_name.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            corrupt_detail(&sealed(&empty_name)),
            "metadata record has empty xattr name"
        );

        let mut huge = header(3, 0, 0, 0, 0);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            corrupt_detail(&sealed(&huge)),
            "metadata record is truncated"
        );
    }

    #[test]
    fn rejects_invalid_timestamps_and_virtual_mode_in_wire_format() {
        let mut bad_mtime = header(3, 0, 0, 10, NSEC_PER_SEC);
        bad_mtime.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            corrupt_detail(&sealed(&bad_mtime)),
            "metadata record has invalid mtime nanoseconds"
        );

        let mut bad_birth = header(3, HAS_BIRTH, 0, 10, 0);
        bad_birth.extend_from_slice(&10i64.to_le_bytes());
        bad_birth.extend_from_slice(&NSEC_PER_SEC.to_le_bytes());
        bad_birth.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            corrupt_detail(&sealed(&bad_birth)),
            "metadata record has invalid birth nanoseconds"
        );

        for invalid_mode in [0o2000u16, 0o4000, 0o4755, 0o7777, 0o10_000] {
            let mut bad_mode = header(3, HAS_VIRTUAL_MODE, 0, 10, 0);
            bad_mode.extend_from_slice(&invalid_mode.to_le_bytes());
            bad_mode.extend_from_slice(&0u32.to_le_bytes());
            assert_eq!(
                corrupt_detail(&sealed(&bad_mode)),
                "metadata record has invalid virtual mode"
            );
        }
    }

    #[test]
    fn decodes_legacy_octal_mode_and_treats_malformed_as_none() {
        assert_eq!(decode_legacy_mode(b"0444"), Some(0o0444));
        assert_eq!(decode_legacy_mode(b"1777"), Some(0o1777));
        assert_eq!(decode_legacy_mode(b"0"), Some(0));
        for bad in [
            b"".as_slice(),
            b"04444",
            b"0888",
            b"abcd",
            b"4755",
            b"2755",
            b"7777",
        ] {
            assert_eq!(decode_legacy_mode(bad), None, "{bad:?}");
        }
    }
}
