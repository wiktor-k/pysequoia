use std::borrow::Cow;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use pyo3::prelude::*;
use sequoia_openpgp::cert::Preferences;
use sequoia_openpgp::cert::amalgamation::ValidAmalgamation;
use sequoia_openpgp::serialize::stream::Recipient;
use sequoia_openpgp::serialize::stream::{Armorer, Signer};
use sequoia_openpgp::serialize::stream::{Encryptor, LiteralWriter, Message};
use sequoia_openpgp::types::{Features, KeyFlags};

use crate::cert::Cert;
use crate::signer::PySigner;
use crate::types::HashAlgorithm;

type RecipientKey = (
    Features,
    sequoia_openpgp::packet::Key<
        sequoia_openpgp::packet::key::PublicParts,
        sequoia_openpgp::packet::key::UnspecifiedRole,
    >,
);

/// The features a recipient's certificate states.
///
/// A certificate without a Features subpacket states none, so it gets v1
/// SEIPD (RFC 9580, section 5.2.3.32). `Recipient::new` would read `None` as
/// `Features::sequoia()` and pick v2 SEIPD, so `Features::empty()` is used
/// instead, as in sequoia-openpgp's own `From` conversions for `Recipient`.
fn recipient_features(features: Option<Features>) -> Features {
    features.unwrap_or_else(Features::empty)
}

fn resolve_recipient_keys(recipients: &[PyRef<Cert>]) -> PyResult<Vec<RecipientKey>> {
    let mode = KeyFlags::empty()
        .set_storage_encryption()
        .set_transport_encryption();

    let mut recipient_keys = vec![];
    for cert in recipients.iter() {
        let mut found_one = false;
        let policy = cert.policy();

        for key in cert
            .cert()
            .keys()
            .with_policy(&**policy, None)
            .supported()
            .alive()
            .revoked(false)
            .key_flags(&mode)
        {
            recipient_keys.push((
                recipient_features(key.valid_cert().features()),
                key.key().clone(),
            ));
            found_one = true;
        }

        if !found_one {
            for key in cert
                .cert()
                .keys()
                .with_policy(&**policy, None)
                .supported()
                .revoked(false)
                .key_flags(&mode)
            {
                recipient_keys.push((
                    recipient_features(key.valid_cert().features()),
                    key.key().clone(),
                ));
                found_one = true;
            }
        }

        if !found_one {
            return Err(
                anyhow::anyhow!("No suitable encryption subkey for {}", cert.cert()).into(),
            );
        }
    }
    Ok(recipient_keys)
}

/// Encrypt data for the given recipients and/or passwords.
///
/// Optionally sign the message with the given `signer`.
/// Set `armor=False` to produce binary output instead of ASCII-armored.
/// Use `hash_algorithm` to choose the digest of the signature; by default the library picks one.
#[pyfunction]
#[pyo3(signature = (bytes, recipients=vec![], signer=None, passwords=vec![], *, armor=true, hash_algorithm=None))]
pub fn encrypt(
    bytes: &[u8],
    recipients: Vec<PyRef<Cert>>,
    signer: Option<PySigner>,
    passwords: Vec<String>,
    armor: bool,
    hash_algorithm: Option<HashAlgorithm>,
) -> PyResult<Cow<'static, [u8]>> {
    if recipients.is_empty() && passwords.is_empty() {
        return Err(anyhow::anyhow!(
            "Either `recipients` or `passwords` parameter should be given and non-empty."
        )
        .into());
    }

    let recipient_keys = resolve_recipient_keys(&recipients)?;

    let mut sink = vec![];

    let message = Message::new(&mut sink);

    let message = if armor {
        Armorer::new(message).build()?
    } else {
        message
    };

    let encryptor = Encryptor::for_recipients(
        message,
        recipient_keys
            .iter()
            .map(|(features, key)| Recipient::new(features.clone(), key.key_handle(), key)),
    )
    .add_passwords(passwords);

    let mut message = encryptor.build().context("Failed to create encryptor")?;

    if let Some(signer) = signer {
        let mut builder = Signer::new(message, signer)?;
        if let Some(algo) = hash_algorithm {
            builder = builder.hash_algo(algo.into())?;
        }
        message = builder.build()?;
    }
    let mut message = LiteralWriter::new(message)
        .build()
        .context("Failed to create literal writer")?;

    message.write_all(bytes.as_ref())?;

    message.finalize()?;

    Ok(sink.into())
}

/// Encrypt a file for the given recipients and/or passwords, writing to an output file.
///
/// Optionally sign the message with the given `signer`.
/// Set `armor=False` to produce binary output instead of ASCII-armored.
/// Use `hash_algorithm` to choose the digest of the signature; by default the library picks one.
#[pyfunction]
#[pyo3(signature = (input, output, recipients=vec![], signer=None, passwords=vec![], *, armor=true, hash_algorithm=None))]
pub fn encrypt_file(
    input: PathBuf,
    output: PathBuf,
    recipients: Vec<PyRef<Cert>>,
    signer: Option<PySigner>,
    passwords: Vec<String>,
    armor: bool,
    hash_algorithm: Option<HashAlgorithm>,
) -> PyResult<()> {
    if recipients.is_empty() && passwords.is_empty() {
        return Err(anyhow::anyhow!(
            "Either `recipients` or `passwords` parameter should be given and non-empty."
        )
        .into());
    }
    let recipient_keys = resolve_recipient_keys(&recipients)?;

    let mut sink = File::create(&output).context("Failed to create output file")?;

    let message = Message::new(&mut sink);

    let message = if armor {
        Armorer::new(message).build()?
    } else {
        message
    };

    let mut message = Encryptor::for_recipients(
        message,
        recipient_keys
            .iter()
            .map(|(features, key)| Recipient::new(features.clone(), key.key_handle(), key)),
    )
    .add_passwords(passwords)
    .build()
    .context("Failed to create encryptor")?;

    if let Some(signer) = signer {
        let mut builder = Signer::new(message, signer)?;
        if let Some(algo) = hash_algorithm {
            builder = builder.hash_algo(algo.into())?;
        }
        message = builder.build()?;
    }
    let mut message = LiteralWriter::new(message)
        .build()
        .context("Failed to create literal writer")?;

    let mut input_file = File::open(&input).context("Failed to open input file")?;
    std::io::copy(&mut input_file, &mut message)?;

    message.finalize()?;

    Ok(())
}
