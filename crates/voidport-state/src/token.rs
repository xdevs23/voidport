// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use voidport_proto::ops::handshake::TOKEN_LEN_MAX;

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    iss: String,
}

#[derive(Serialize)]
struct Minted<'a> {
    sub: Decimal,
    iss: &'a str,
}

struct Decimal(u64);

impl Serialize for Decimal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

pub struct WorkerSeed {
    key: SigningKey,
}

impl Deref for WorkerSeed {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        self.key.as_bytes()
    }
}

impl fmt::Debug for WorkerSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerSeed").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    #[error("server.signing_key {}: cannot read the key file", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("server.signing_key {}: not an Ed25519 private key in PEM form", path.display())]
    Pem {
        path: PathBuf,
        #[source]
        source: jsonwebtoken::errors::Error,
    },
    #[error("server.signing_key {}: not an Ed25519 PKCS#8 private key", path.display())]
    Key {
        path: PathBuf,
        #[source]
        source: ed25519_dalek::pkcs8::Error,
    },
    #[error("cannot draw a signing key and a server id from the random source")]
    Random {
        #[source]
        source: io::Error,
    },
    #[error("cannot encode the generated signing key")]
    Encode {
        #[source]
        source: ed25519_dalek::pkcs8::Error,
    },
    #[error("the signing key cannot sign a session token")]
    Sign {
        #[source]
        source: jsonwebtoken::errors::Error,
    },
    #[error(
        "a session token of {longest} bytes is longer than the {TOKEN_LEN_MAX} bytes the protocol allows"
    )]
    TokenTooLong { longest: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Unverified,
    Ended,
}

impl Refused {
    #[must_use]
    pub fn errno(self) -> Errno {
        match self {
            Self::Unverified => Errno::ACCESS,
            Self::Ended => Errno::NOENT,
        }
    }
}

pub struct Signer {
    seed: Option<WorkerSeed>,
    encoding: EncodingKey,
    decoding: DecodingKey,
    instance: Uuid,
    instance_str: String,
    validation: Validation,
    longest: usize,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("instance", &self.instance_str)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// # Errors
    /// Returns [`KeyError`] if reading, parsing, generating, or validating token bounds fails.
    pub fn load(setting: Option<&Path>) -> Result<Self, KeyError> {
        match setting {
            Some(path) => Self::from_file(path),
            None => Self::generated(),
        }
    }

    /// # Errors
    /// Returns [`KeyError`] if the file is unreadable, not an Ed25519 private key, or fails signing.
    pub fn from_file(path: &Path) -> Result<Self, KeyError> {
        let pem = std::fs::read(path).map_err(|source| KeyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let encoding = EncodingKey::from_ed_pem(&pem).map_err(|source| KeyError::Pem {
            path: path.to_path_buf(),
            source,
        })?;
        let key =
            SigningKey::from_pkcs8_der(encoding.as_bytes()).map_err(|source| KeyError::Key {
                path: path.to_path_buf(),
                source,
            })?;
        let instance = random_instance_uuid()?;
        Self::with_instance(encoding, key, instance)
    }

    /// # Errors
    /// Returns [`KeyError`] if the OS random source or key encoding fails.
    pub fn generated() -> Result<Self, KeyError> {
        let seed = WorkerSeed {
            key: SigningKey::from_bytes(&random_bytes::<32>()?),
        };
        let instance = random_instance_uuid()?;
        Self::from_seed_and_instance(&seed, instance)
    }

    /// # Errors
    /// Returns [`KeyError`] if encoding, signing, or protocol token-length validation fails.
    pub fn from_seed_and_instance(seed: &[u8; 32], instance: Uuid) -> Result<Self, KeyError> {
        let key = SigningKey::from_bytes(seed);
        let der = key
            .to_pkcs8_der()
            .map_err(|source| KeyError::Encode { source })?;
        let encoding = EncodingKey::from_ed_der(der.as_bytes());
        Self::with_instance(encoding, key, instance)
    }

    fn with_instance(
        encoding: EncodingKey,
        signing_key: SigningKey,
        instance: Uuid,
    ) -> Result<Self, KeyError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.required_spec_claims = HashSet::from(["sub".to_owned(), "iss".to_owned()]);
        validation.validate_exp = false;
        let decoding = DecodingKey::from_ed_der(signing_key.verifying_key().as_bytes());
        let instance_str = instance.to_string();
        let mut signer = Self {
            seed: Some(WorkerSeed { key: signing_key }),
            encoding,
            decoding,
            instance,
            instance_str,
            validation,
            longest: 0,
        };
        let probe = signer
            .encode_session(u64::MAX)
            .map_err(|source| KeyError::Sign { source })?;
        signer.longest = allowed(probe.len())?;
        Ok(signer)
    }

    pub fn take_worker_seed(&mut self) -> Option<WorkerSeed> {
        self.seed.take()
    }

    #[must_use]
    pub const fn instance(&self) -> Uuid {
        self.instance
    }

    #[must_use]
    pub fn instance_str(&self) -> &str {
        &self.instance_str
    }

    #[must_use]
    pub const fn longest(&self) -> usize {
        self.longest
    }

    /// # Errors
    /// Returns [`Errno::IO`] if token signing fails.
    pub fn mint(&self, session: u64) -> Result<String, Errno> {
        self.encode_session(session).map_err(|error| {
            tracing::error!(%error, "a session token could not be signed");
            Errno::IO
        })
    }

    fn encode_session(&self, session: u64) -> Result<String, jsonwebtoken::errors::Error> {
        let claims = Minted {
            sub: Decimal(session),
            iss: &self.instance_str,
        };
        jsonwebtoken::encode(&Header::new(Algorithm::EdDSA), &claims, &self.encoding)
    }

    /// # Errors
    /// Returns [`Refused::Unverified`] (`EACCES`) on signature/format failure, or
    /// [`Refused::Ended`] (`ENOENT`) when signed by the same key under a different `iss`.
    pub fn verify(&self, token: &[u8]) -> Result<u64, Refused> {
        let data = jsonwebtoken::decode::<Claims>(token, &self.decoding, &self.validation)
            .map_err(|_| Refused::Unverified)?;
        let session = data.claims.sub.parse().map_err(|_| Refused::Unverified)?;
        if data.claims.iss != self.instance_str {
            return Err(Refused::Ended);
        }
        Ok(session)
    }
}

fn random_instance_uuid() -> Result<Uuid, KeyError> {
    Ok(uuid::Builder::from_random_bytes(random_bytes::<16>()?).into_uuid())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], KeyError> {
    let mut bytes = [0u8; N];
    voidport_host::getrandom_bytes(&mut bytes).map_err(|errno| KeyError::Random {
        source: errno.into(),
    })?;
    Ok(bytes)
}

pub(crate) fn allowed(longest: usize) -> Result<usize, KeyError> {
    if longest > TOKEN_LEN_MAX {
        return Err(KeyError::TokenTooLong { longest });
    }
    Ok(longest)
}
