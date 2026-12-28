use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

fn claim_temporary(parent: &Path) -> std::io::Result<(PathBuf, File)> {
    loop {
        let serial = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".catalog.{}.{serial}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn atomic_write(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    fs::create_dir_all(parent)?;
    let (temporary, mut output) = claim_temporary(parent)?;
    let mut published = false;
    let result = (|| {
        output.write_all(payload)?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temporary, path)?;
        published = true;
        sync_directory(parent)
    })();
    if result.is_err()
        && !published
        && let Err(error) = fs::remove_file(temporary)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error);
    }
    result
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> std::io::Result<()> {
    // Opening directories with std::fs::File is not supported on Windows.
    // The file itself is synced before the atomic rename.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{NEXT_TEMPORARY, atomic_write};
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    #[test]
    fn atomic_catalog_publication_replaces_complete_content() {
        let directory =
            std::env::temp_dir().join(format!("pkthere-catalog-atomic-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("create fixture directory");
        let destination = directory.join("catalog.json");
        fs::write(&destination, b"stale").expect("write stale fixture");

        atomic_write(&destination, b"current").expect("publish replacement");

        assert_eq!(
            fs::read(&destination).expect("read replacement"),
            b"current"
        );
        assert!(
            fs::read_dir(&directory)
                .expect("read fixture directory")
                .all(|entry| !entry
                    .expect("read fixture entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp"))
        );
        fs::remove_dir_all(directory).expect("remove fixture directory");
    }

    #[test]
    fn atomic_catalog_publication_creates_then_republishes() {
        let directory =
            std::env::temp_dir().join(format!("pkthere-catalog-create-{}", std::process::id()));
        fs::create_dir(&directory).expect("create fixture directory");
        let destination = directory.join("catalog.json");
        atomic_write(&destination, b"first").expect("publish first catalog");
        atomic_write(&destination, b"second").expect("republish catalog");
        assert_eq!(fs::read(&destination).unwrap(), b"second");
        fs::remove_dir_all(directory).expect("remove fixture directory");
    }

    #[test]
    fn competing_writers_publish_complete_contents_and_preserve_foreign_temporary() {
        let directory =
            std::env::temp_dir().join(format!("pkthere-catalog-compete-{}", std::process::id()));
        fs::create_dir(&directory).expect("claim fixture directory");
        // A stale name in this process namespace must never be truncated.
        let serial = NEXT_TEMPORARY.load(Ordering::Relaxed);
        let foreign = directory.join(format!(".catalog.{}.{serial}.tmp", std::process::id()));
        fs::write(&foreign, b"foreign").expect("create foreign temporary");
        let destination = Arc::new(directory.join("catalog.json"));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let writers = (0..8)
            .map(|index| {
                let destination = Arc::clone(&destination);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let payload = format!("writer-{index}");
                    barrier.wait();
                    atomic_write(&destination, payload.as_bytes())
                        .expect("publish complete catalog");
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer.join().expect("writer completed");
        }
        let content = fs::read_to_string(&*destination).expect("read published catalog");
        assert!((0..8).any(|index| content == format!("writer-{index}")));
        assert_eq!(
            fs::read(&foreign).expect("read foreign temporary"),
            b"foreign"
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        fs::remove_dir_all(directory).expect("remove fixture directory");
    }
}
