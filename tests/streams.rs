//! The streams at the top of a compound file, read whatever order its directory keeps them in.

use office_crypto::root_streams;

fn file(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/files/{name}", env!("CARGO_MANIFEST_DIR"))).expect("the fixture")
}

/// The file with a stream renamed in place: a directory entry keeps its name in UTF-16LE in 64
/// bytes, and the name's length in bytes after it ([MS-CFB] 2.6.1). The red-black tree's order
/// is left as it was, which the new name may break.
fn renamed(compound: &[u8], name: &str, new_name: &str) -> Vec<u8> {
    let utf16 = |name: &str| -> Vec<u8> { name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let (old, new) = (utf16(name), utf16(new_name));
    let entry = compound.windows(old.len()).position(|window| window == old).expect("the entry");
    let mut renamed = compound.to_vec();
    let mut padded = new.clone();
    padded.resize(64, 0);
    renamed[entry..entry + 64].copy_from_slice(&padded);
    renamed[entry + 64..entry + 66].copy_from_slice(&(new.len() as u16).to_le_bytes());
    renamed
}

#[test]
fn an_encrypted_workbook_lists_its_encryption_streams() {
    let streams = root_streams(&file("testAgileSha512.xlsx")).expect("a compound file");

    assert!(streams.contains(&"EncryptionInfo".to_owned()), "{streams:?}");
    assert!(streams.contains(&"EncryptedPackage".to_owned()), "{streams:?}");
}

#[test]
fn an_xls_lists_its_workbook() {
    assert!(root_streams(&file("plain.xls")).expect("a compound file").contains(&"Workbook".to_owned()));
}

/// "Book" sorts before every name the file's tree compares it with: out of order, and found.
#[test]
fn a_stream_out_of_its_directorys_order_is_listed() {
    for fixture in ["testRC4.xls", "plain.xls"] {
        let streams = root_streams(&renamed(&file(fixture), "Workbook", "Book")).expect("a compound file");

        assert!(streams.contains(&"Book".to_owned()), "{fixture}: {streams:?}");
        assert!(!streams.contains(&"Workbook".to_owned()), "{fixture}: {streams:?}");
    }
}

#[test]
fn a_file_that_is_not_compound_is_refused() {
    assert!(root_streams(b"not a compound file at all, not even close to one").is_err());
}
