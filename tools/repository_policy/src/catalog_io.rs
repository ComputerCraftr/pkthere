use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

pub(crate) fn atomic_write(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".catalog.{}.tmp", std::process::id()));
    let result = (|| {
        let mut output = File::create(&temporary)?;
        output.write_all(payload)?;
        output.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err()
        && let Err(error) = fs::remove_file(temporary)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::atomic_write;
    use std::fs;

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
}
