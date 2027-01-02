//! Stream the node's checked archive into a new directory. Only the client
//! knows the destination. The node never accepts a local path over HTTP.

use super::{confirm, refused, request_archive, Archive, Failure};
use crate::xite_zip::{account_file, Paths};
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path;
use tokio_util::io::{StreamReader, SyncIoBridge};
use zip::read::{ZipFile, ZipFileEntry};
use zip::result::ZipResult;
use zip::unstable::stream::{ZipStreamReader, ZipStreamVisitor};

/// Write the same signed public files as [super::export], without saving
/// a ZIP on the client. The parent must exist and the destination must not.
pub async fn export_directory(
    endpoint: SocketAddr,
    token: &str,
    address: &str,
    output: &Path,
) -> Result<(), Failure> {
    if epix_core::Address::parse(address).is_err() {
        return Err(refused(format!("{address} is not a xite address")));
    }
    let cannot_write =
        |error: io::Error| refused(format!("Cannot write {}: {error}", output.display()));
    let output = std::path::absolute(output).map_err(cannot_write)?;
    let parent = output
        .parent()
        .ok_or_else(|| refused("Choose a new folder for the export"))?;
    match tokio::fs::symlink_metadata(&output).await {
        Ok(_) => {
            return Err(refused(format!(
                "{} already exists. Choose a new folder",
                output.display()
            )))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(cannot_write(error)),
    }
    confirm(endpoint, token).await?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".epix-export-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = builder.tempdir_in(parent).map_err(cannot_write)?;
    let archive = request_archive(endpoint, address).await?;
    // Keep the temporary directory alive until the worker stops, even if
    // the caller cancels. Only the caller can publish a completed tree.
    let stage = tokio::task::spawn_blocking(move || {
        extract(archive, stage.path())?;
        Ok::<_, io::Error>(stage)
    })
    .await
    .map_err(|error| refused(format!("Export worker stopped: {error}")))?
    .map_err(cannot_write)?;
    publish(stage.path(), &output).map_err(cannot_write)?;
    let _ = stage.keep();
    Ok(())
}

// An ordinary Unix rename can replace an empty directory created after
// the initial check. Require an exclusive rename at publication too.
#[cfg(unix)]
fn publish(source: &Path, output: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, source, CWD, output, RenameFlags::NOREPLACE)?;
    Ok(())
}

#[cfg(windows)]
fn publish(source: &Path, output: &Path) -> io::Result<()> {
    epix_fs::install_file_write_through(source, output)
}

fn extract(archive: Archive, directory: &Path) -> io::Result<()> {
    let chunks = futures_util::stream::try_unfold(archive, |mut archive| async move {
        let chunk = archive
            .next_chunk()
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok::<_, io::Error>(chunk.map(|bytes| (bytes, archive)))
    });
    let stream = SyncIoBridge::new(StreamReader::new(Box::pin(chunks)));
    let mut reader = io::BufReader::with_capacity(64 * 1024, stream);
    let mut files = Files {
        directory,
        paths: Paths::default(),
        headers: Paths::default(),
        total: 0,
        manifest: false,
    };
    ZipStreamReader::new(&mut reader)
        .enforce_header_consistency(true)
        .visit(&mut files)?;
    if !files.manifest || reader.read(&mut [0])? != 0 {
        return Err(io::Error::other(
            "Expected a complete xite archive with content.json",
        ));
    }
    Ok(())
}

struct Files<'a> {
    directory: &'a Path,
    paths: Paths,
    headers: Paths,
    total: u64,
    manifest: bool,
}

impl ZipStreamVisitor for Files<'_> {
    fn visit_file<R: Read>(&mut self, file: &mut ZipFile<'_, R>) -> ZipResult<()> {
        // The node only sends uncompressed files. Apply the same portable
        // path, collision and size limits it uses when writing them.
        if file.compression() != zip::CompressionMethod::Stored
            || file.compressed_size() != file.size()
        {
            return Err(io::Error::other("Expected an uncompressed xite file").into());
        }
        account_file(&mut self.total, file.size()).map_err(io::Error::other)?;
        let name = file.name()?;
        self.paths.add(&name).map_err(io::Error::other)?;
        self.manifest |= name == "content.json";
        let path = self.directory.join(name.as_ref());
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = File::create_new(path)?;
        if io::copy(file, &mut output)? != file.size() {
            return Err(io::Error::other("Incomplete file in xite archive").into());
        }
        output.sync_data()?;
        Ok(())
    }

    fn visit_additional_metadata(&mut self, entry: &ZipFileEntry<'_>) -> ZipResult<()> {
        // Link attributes are only available in the central directory.
        // Never apply permissions or create links from archive metadata.
        if !entry.is_file() {
            return Err(io::Error::other("Expected a regular xite file").into());
        }
        self.headers.add(&entry.name()?).map_err(io::Error::other)?;
        Ok(())
    }
}
