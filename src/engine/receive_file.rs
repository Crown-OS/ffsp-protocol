//! Where a received file lives while it arrives, and how it reaches its final name.
//!
//! The sender names the file, so nothing about that name is trusted: it is reduced to one plain
//! component, written first to a fresh hidden part file that cannot follow a symlink or replace
//! anything, and only given its name once every chunk has verified. An offer alone, or a
//! transfer that is cancelled or abandoned, never touches a file that was already there.

use std::fs::File;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};

/// Longest name, in bytes, that a received file may take. Leaves room for the part-file
/// decoration and a collision number inside the usual 255-byte limit.
const MAX_NAME_BYTES: usize = 200;

/// How many numbered names to try before giving up on a collision.
const MAX_ATTEMPTS: u32 = 1_000;

/// Reduces an offered name to one plain file name.
///
/// Only the last path component is kept (this engine only ever offers bare names), leading dots
/// are dropped so a sender cannot plant a hidden file such as `.bashrc`, and control and
/// bidirectional-formatting characters are replaced so the name shows what it is.
pub(crate) fn safe_file_name(offered: &str) -> String {
    let last = offered.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last
        .chars()
        .map(|character| {
            if character.is_control() || is_invisible_format(character) || character == ':' {
                '_'
            } else {
                character
            }
        })
        .collect();
    let visible = cleaned.trim_start_matches('.').trim();
    let mut name = if visible.is_empty() {
        "received".to_owned()
    } else {
        visible.to_owned()
    };
    if name.len() > MAX_NAME_BYTES {
        let mut cut = MAX_NAME_BYTES;
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        name.truncate(cut);
    }
    name
}

/// Characters that change how surrounding text is displayed without showing themselves.
const fn is_invisible_format(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Creates the hidden file a transfer writes into.
///
/// `create_new` is `O_CREAT | O_EXCL`, which fails rather than following a symlink at the final
/// component, so a link planted in the destination cannot redirect the write.
pub(crate) fn create_part(
    directory: &Path,
    name: &str,
    transfer: u32,
) -> std::io::Result<(File, PathBuf)> {
    std::fs::create_dir_all(directory)?;
    for attempt in 0..MAX_ATTEMPTS {
        let path = directory.join(format!(".{name}.{transfer}-{attempt}.ffsp-part"));
        match File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(Error::new(
        ErrorKind::AlreadyExists,
        "no free part-file name",
    ))
}

/// Gives a verified part file its final name without replacing anything already there.
///
/// A hard link fails if the name exists, even as a dangling symlink, so the first free name in
/// `name`, `name (1)`, `name (2)`, … is taken atomically. Filesystems without hard links (FAT and
/// some Android storage) fall back to checking and renaming.
pub(crate) fn install(part: &Path, directory: &Path, name: &str) -> std::io::Result<PathBuf> {
    for attempt in 0..MAX_ATTEMPTS {
        let candidate = directory.join(numbered(name, attempt));
        match std::fs::hard_link(part, &candidate) {
            Ok(()) => {
                std::fs::remove_file(part)?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => {
                if std::fs::symlink_metadata(&candidate).is_ok() {
                    continue;
                }
                std::fs::rename(part, &candidate)?;
                return Ok(candidate);
            }
        }
    }
    Err(Error::new(
        ErrorKind::AlreadyExists,
        "no free name for the received file",
    ))
}

/// Removes a part file that will never be finished.
pub(crate) fn discard(part: &Path) {
    let _ = std::fs::remove_file(part);
}

fn numbered(name: &str, attempt: u32) -> String {
    if attempt == 0 {
        return name.to_owned();
    }
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem} ({attempt}).{extension}"),
        _ => format!("{name} ({attempt})"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn names_are_reduced_to_one_visible_component() {
        assert_eq!(safe_file_name("report.pdf"), "report.pdf");
        assert_eq!(safe_file_name("sub/dir/evil.txt"), "evil.txt");
        assert_eq!(safe_file_name(".ssh/authorized_keys"), "authorized_keys");
        assert_eq!(safe_file_name(".bashrc"), "bashrc");
        assert_eq!(safe_file_name("..."), "received");
        assert_eq!(safe_file_name("a\u{202E}fdp.exe"), "a_fdp.exe");
        assert_eq!(safe_file_name("line\nbreak\u{1b}[31m"), "line_break_[31m");
        assert!(safe_file_name(&"x".repeat(400)).len() <= MAX_NAME_BYTES);
        assert!(safe_file_name(&"é".repeat(300)).is_char_boundary(0));
    }

    #[test]
    fn numbering_keeps_the_extension() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("archive", 1), "archive (1)");
        assert_eq!(numbered(".hidden", 1), ".hidden (1)");
    }

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ffsp-recv-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn an_existing_file_is_never_replaced() {
        let directory = scratch("keep");
        std::fs::write(directory.join("keep.txt"), b"old").unwrap();
        let (_file, part) = create_part(&directory, "keep.txt", 1).unwrap();
        std::fs::write(&part, b"new").unwrap();
        let landed = install(&part, &directory, "keep.txt").unwrap();
        assert_eq!(landed, directory.join("keep (1).txt"));
        assert_eq!(std::fs::read(directory.join("keep.txt")).unwrap(), b"old");
        assert_eq!(std::fs::read(landed).unwrap(), b"new");
        assert!(!part.exists());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_symlink_in_the_destination_is_not_followed() {
        let directory = scratch("link");
        let outside = scratch("link-outside").join("target.txt");
        std::fs::write(&outside, b"BEFORE").unwrap();
        std::os::unix::fs::symlink(&outside, directory.join("link.txt")).unwrap();
        let (_file, part) = create_part(&directory, "link.txt", 1).unwrap();
        std::fs::write(&part, b"ATTACKER").unwrap();
        let landed = install(&part, &directory, "link.txt").unwrap();
        assert_eq!(landed, directory.join("link (1).txt"));
        assert_eq!(std::fs::read(&outside).unwrap(), b"BEFORE");
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(outside.parent().unwrap());
    }
}
