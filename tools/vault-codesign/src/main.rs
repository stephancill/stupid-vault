//! vault-codesign: Developer ID signing, notarization and stapling of macOS apps and DMGs, with
//! the private key and the App Store Connect key held in stupid vault. See README.md.

mod signer;
mod vault;

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use apple_bundles::DirectoryBundle;
use apple_codesign::{
    stapling::Stapler, CodeSignatureFlags, SettingsScope, SigningSettings, UnifiedSigner,
};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use x509_certificate::CapturedX509Certificate;

use crate::{signer::VaultSigner, vault::Session};

const APPLE_TIMESTAMP_URL: &str = "http://timestamp.apple.com/ts01";
const NOTARY_POLL_INTERVAL: Duration = Duration::from_secs(15);
const NOTARY_WAIT_LIMIT: Duration = Duration::from_secs(30 * 60);

#[derive(Parser)]
#[command(
    version,
    about = "Developer ID signing and notarization through a stupid vault release session.\n\nReads the session URL from VAULT_RELEASE_SESSION."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign a .app bundle (and everything nested in it) or a .dmg in place, with the hardened
    /// runtime and a secure timestamp.
    Sign {
        path: PathBuf,
        /// Entitlements plist for the main executable. Nested code keeps its own.
        #[arg(long)]
        entitlements: Option<PathBuf>,
        /// Skip the check that the certificate is an Apple-issued Developer ID certificate.
        /// For testing against a mock vault only: Apple rejects such signatures.
        #[arg(long, hide = true)]
        allow_untrusted_certificate: bool,
    },
    /// Notarize a signed .app or .dmg through the session, waiting for Apple's verdict.
    Notarize {
        path: PathBuf,
        /// Staple the ticket once notarization is accepted.
        #[arg(long)]
        staple: bool,
    },
    /// Staple an already notarized .app or .dmg (needs no session).
    Staple { path: PathBuf },
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .format_timestamp(None)
        .init();
    if let Err(err) = run(Cli::parse()) {
        eprintln!("vault-codesign: {err:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Sign {
            path,
            entitlements,
            allow_untrusted_certificate,
        } => sign(&path, entitlements.as_deref(), allow_untrusted_certificate),
        Command::Notarize { path, staple: s } => {
            notarize(&path)?;
            if s {
                staple(&path)?;
            }
            Ok(())
        }
        Command::Staple { path } => staple(&path),
    }
}

fn sign(path: &Path, entitlements: Option<&Path>, allow_untrusted: bool) -> Result<()> {
    if !path.exists() {
        bail!("{} does not exist", path.display());
    }
    let session = Session::from_env()?;
    let info = session.info()?;
    if path.is_dir() {
        // The vault cannot see which bundle a signature is for, so check here that the run is
        // signing what the session was approved for.
        let bundle = DirectoryBundle::new_from_path(path)
            .with_context(|| format!("{} is not a bundle", path.display()))?;
        let identifier = bundle
            .identifier()
            .context("reading the bundle identifier")?
            .ok_or_else(|| anyhow!("{} has no CFBundleIdentifier", path.display()))?;
        if !info.bundle_ids.contains(&identifier) {
            bail!(
                "{identifier} is not among the session's approved bundle ids ({})",
                info.bundle_ids.join(", ")
            );
        }
    }
    let certificate = CapturedX509Certificate::from_der(Session::certificate_der(&info)?)
        .context("the session's certificate is not DER X.509")?;
    let signer = VaultSigner::new(&session, certificate.clone())?;

    let mut settings = SigningSettings::default();
    settings.set_signing_key(&signer, certificate);
    let chained = settings.chain_apple_certificates();
    if chained.is_none() && !allow_untrusted {
        bail!("the session's certificate does not chain to an Apple root CA; is it a Developer ID Application certificate?");
    }
    settings.set_time_stamp_url(APPLE_TIMESTAMP_URL)?;
    let team = settings
        .set_team_id_from_signing_certificate()
        .map(str::to_string);
    match team {
        Some(team) if team != info.team_id => {
            bail!(
                "the certificate's team {team} is not the session's team {}",
                info.team_id
            )
        }
        Some(_) => {}
        None if allow_untrusted => settings.set_team_id(&info.team_id),
        None => bail!("could not read the team ID from the session's certificate"),
    }
    // Notarization mode puts the hardened runtime flag on every Mach-O the signer reaches,
    // nested ones included: the flag is a global setting, so it survives the scoping that drops
    // most settings at nested bundle boundaries (SigningSettings::as_nested_bundle_settings).
    settings.set_for_notarization(true);
    settings.add_code_signature_flags(SettingsScope::Main, CodeSignatureFlags::RUNTIME);
    if let Some(entitlements) = entitlements {
        let xml = std::fs::read_to_string(entitlements)
            .with_context(|| format!("reading {}", entitlements.display()))?;
        settings.set_entitlements_xml(SettingsScope::Main, xml)?;
    }
    if !allow_untrusted {
        settings
            .ensure_for_notarization_settings()
            .map_err(|e| anyhow!("signing settings are not good enough for notarization: {e}"))?;
    }

    UnifiedSigner::new(settings)
        .sign_path_in_place(path)
        .with_context(|| format!("signing {}", path.display()))?;
    let n = signer.signatures();
    eprintln!(
        "signed {} ({n} signature{} from the vault)",
        path.display(),
        if n == 1 { "" } else { "s" }
    );
    Ok(())
}

enum Upload {
    Bytes(Vec<u8>),
    File(PathBuf),
}

fn notarize(path: &Path) -> Result<()> {
    let session = Session::from_env()?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?
        .to_string_lossy()
        .to_string();

    let (name, upload, digest) = if path.is_dir() {
        // The notary service takes a bundle as a zip, built the way rcodesign builds it.
        let bundle = DirectoryBundle::new_from_path(path)
            .with_context(|| format!("{} is not a bundle", path.display()))?;
        let zip = apple_codesign::bundle_to_zip(&bundle)
            .with_context(|| format!("zipping {}", path.display()))?;
        let digest = hex::encode(Sha256::digest(&zip));
        (format!("{file_name}.zip"), Upload::Bytes(zip), digest)
    } else {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let digest = hex::encode(Sha256::digest(&data));
        (file_name, Upload::File(path.to_path_buf()), digest)
    };

    let submission = session.create_submission(&name, &digest)?;
    let id = submission.data.id.clone();
    eprintln!("notary submission {id} for {name} (sha256 {digest})");
    upload_to_s3(&submission, upload)?;
    eprintln!("uploaded; waiting for Apple");

    let started = Instant::now();
    loop {
        let status = session.submission_status(&id)?;
        match status.as_str() {
            "Accepted" => {
                eprintln!(
                    "notarization accepted after {}s",
                    started.elapsed().as_secs()
                );
                return Ok(());
            }
            "In Progress" => {}
            "Invalid" | "Rejected" => {
                match session.submission_log(&id) {
                    Ok(log) => eprintln!("{}", serde_json::to_string_pretty(&log)?),
                    Err(err) => eprintln!("could not fetch the notarization log: {err:#}"),
                }
                bail!("notarization of {name} ended {status} (submission {id})");
            }
            other => bail!("unexpected notarization status {other:?} (submission {id})"),
        }
        if started.elapsed() > NOTARY_WAIT_LIMIT {
            bail!(
                "notarization still in progress after {} minutes (submission {id}); do not resubmit the same bytes, check it later",
                NOTARY_WAIT_LIMIT.as_secs() / 60
            );
        }
        std::thread::sleep(NOTARY_POLL_INTERVAL);
    }
}

fn upload_to_s3(submission: &vault::NewSubmission, upload: Upload) -> Result<()> {
    use aws_sdk_s3::{
        config::{Credentials, Region},
        primitives::ByteStream,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let attributes = &submission.data.attributes;
    let body = match upload {
        Upload::Bytes(data) => ByteStream::from(data),
        Upload::File(path) => rt
            .block_on(ByteStream::from_path(&path))
            .with_context(|| format!("reading {}", path.display()))?,
    };
    // Apple hands out temporary credentials for one object. The region is not documented;
    // rcodesign found it to be us-west-2.
    let config = rt.block_on(
        aws_config::defaults(aws_config::BehaviorVersion::latest())
            .credentials_provider(Credentials::new(
                attributes.aws_access_key_id.clone(),
                attributes.aws_secret_access_key.clone(),
                Some(attributes.aws_session_token.clone()),
                None,
                "notary",
            ))
            .region(Region::new("us-west-2"))
            .load(),
    );
    let client = aws_sdk_s3::Client::new(&config);
    rt.block_on(
        client
            .put_object()
            .bucket(attributes.bucket.clone())
            .key(attributes.object.clone())
            .body(body)
            .send(),
    )
    .map_err(|e| {
        use aws_sdk_s3::error::ProvideErrorMetadata;
        let detail = match e.as_service_error() {
            Some(service) => format!(
                "{}: {}",
                service.code().unwrap_or("unknown"),
                service.message().unwrap_or("no message")
            ),
            None => aws_sdk_s3::error::DisplayErrorContext(&e).to_string(),
        };
        anyhow!("uploading to the notary service's S3 bucket failed: {detail}")
    })?;
    Ok(())
}

fn staple(path: &Path) -> Result<()> {
    let stapler = Stapler::new()?;
    // Apple's ticket service can lag the Accepted status by a little.
    let mut attempt = 1;
    loop {
        match stapler.staple_path(path) {
            Ok(()) => {
                eprintln!("stapled {}", path.display());
                return Ok(());
            }
            Err(err) if attempt < 6 => {
                eprintln!("staple attempt {attempt} failed ({err}); retrying in 10s");
                attempt += 1;
                std::thread::sleep(Duration::from_secs(10));
            }
            Err(err) => return Err(anyhow!(err).context(format!("stapling {}", path.display()))),
        }
    }
}
