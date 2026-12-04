//! Excel 97-2003 workbooks protected with a password (RC4), and the password checks of every
//! format: a wrong password is told apart from a damaged file.

use std::io::Cursor;

use calamine::{Data, Reader, Xls};
use office_crypto::*;

mod utils;

/// The cells of the workbook's first sheet, as text.
fn cells(workbook: Vec<u8>) -> Vec<Vec<String>> {
    let mut xls = Xls::new(Cursor::new(workbook)).expect("a workbook calamine reads");
    let name = xls.sheet_names()[0].clone();
    let range = xls.worksheet_range(&name).expect("its first sheet");
    range
        .rows()
        .map(|row| {
            row.iter()
                .map(|cell| match cell {
                    Data::Empty => String::new(),
                    other => other.to_string(),
                })
                .collect()
        })
        .collect()
}

fn rows() -> Vec<Vec<String>> {
    [
        ["Name", "Email", "Outlet"],
        ["Ann Lee", "ann@example.com", "Daily Example"],
        ["Bo Chan", "bo@example.com", "Example FM"],
    ]
    .iter()
    .map(|row| row.iter().map(|cell| (*cell).to_owned()).collect())
    .collect()
}

#[test]
fn rc4_xls_opens_with_its_password() {
    let decrypted =
        decrypt_from_bytes(utils::read_test_file("testRC4.xls"), "fixture-only").unwrap();

    assert_eq!(cells(decrypted), rows());
}

#[test]
fn rc4_xls_encrypted_with_excels_default_password_opens_with_it() {
    let decrypted = decrypt_from_bytes(
        utils::read_test_file("testRC4VelvetSweatshop.xls"),
        "VelvetSweatshop",
    )
    .unwrap();

    assert_eq!(cells(decrypted), rows());
}

#[test]
fn a_wrong_password_is_invalid_in_every_format() {
    for file in [
        "testRC4.xls",
        "testAgileSha512.xlsx",
        "testStandard.docx",
        "testRC4CryptoAPI.doc",
        "testRC4CryptoAPI.ppt",
    ] {
        let refused = decrypt_from_bytes(utils::read_test_file(file), "not-the-password");

        assert!(
            matches!(refused, Err(DecryptError::InvalidPassword)),
            "{file}: {refused:?}"
        );
    }
}

#[test]
fn an_xls_without_a_password_is_not_encrypted() {
    let refused = decrypt_from_bytes(utils::read_test_file("plain.xls"), "fixture-only");

    assert!(
        matches!(refused, Err(DecryptError::NotEncrypted)),
        "{refused:?}"
    );
}
