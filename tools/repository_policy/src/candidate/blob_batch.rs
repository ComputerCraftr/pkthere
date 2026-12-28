use super::{git_object_command, read_blob_response, read_stream, violation, wait_bounded};
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::thread;

pub(super) fn read_blobs_batch(
    root: &Path,
    oids: &[String],
    violations: &mut Vec<crate::InventoryViolation>,
) -> Vec<Vec<u8>> {
    let result = stream_blobs(root, oids);
    result.unwrap_or_else(|detail| {
        violations.push(violation(Path::new("<git-candidate>"), detail));
        Vec::new()
    })
}

fn stream_blobs(root: &Path, oids: &[String]) -> Result<Vec<Vec<u8>>, String> {
    let mut child = git_object_command(root)
        .args(["cat-file", "--batch", "--buffer"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("start Git blob batch: {error}"))?;
    let mut input = child.stdin.take().expect("Git batch stdin");
    let mut output = BufReader::new(child.stdout.take().expect("Git batch stdout"));
    let stderr = child.stderr.take().expect("Git batch stderr");
    // Git can fill stdout before it has read every request. Drain both output
    // pipes concurrently while the writer sends the entire OID sequence.
    thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let mut requests = oids.join("\n");
            if !requests.is_empty() {
                requests.push('\n');
            }
            input.write_all(requests.as_bytes())
        });
        let reader = scope.spawn(move || -> Result<_, String> {
            let blobs = oids
                .iter()
                .map(|oid| read_blob_response(&mut output, oid))
                .collect::<Result<Vec<_>, _>>()?;
            if !matches!(output.read(&mut [0]), Ok(0)) {
                return Err("Git batch response has unreadable or trailing data".into());
            }
            Ok(blobs)
        });
        let errors = scope.spawn(move || read_stream(stderr));
        let status = wait_bounded(&mut child, "Git blob batch")?;
        let diagnostics = errors.join().map_err(|_| "Git stderr reader failed")?;
        let blobs = reader.join().map_err(|_| "Git batch reader failed")??;
        writer
            .join()
            .map_err(|_| "Git batch writer failed")?
            .map_err(|error| format!("write Git batch: {error}"))?;
        if !status.success() {
            return Err(format!(
                "Git batch failed ({status}): {}",
                String::from_utf8_lossy(&diagnostics)
            ));
        }
        Ok(blobs)
    })
}
