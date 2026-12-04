//! Excel 97-2003 workbooks (.xls, BIFF8) protected with a password: RC4 and RC4 CryptoAPI.
//!
//! The workbook's records live in its `Workbook` stream. A FILEPASS record right after the
//! globals' BOF says how the records after it are encrypted ([MS-XLS] 2.4.117): every record's
//! data, never its 4-byte header, and never the data of BOF, FILEPASS, UsrExcl, FileLock,
//! InterfaceHdr, RRDInfo or RRDHead, nor the first 4 bytes of BoundSheet8, the stream offset of
//! its sheet (lbPlyPos). The RC4 key changes every 1024 bytes of the stream, so a byte's keystream
//! is fixed by its offset alone, whatever is encrypted around it ([MS-XLS] 2.2.10).
//!
//! The decrypted workbook keeps every record where it was, so the offsets BoundSheet8 holds stay
//! true: FILEPASS stays too, renamed to [`DECRYPTED_FILEPASS`], a record type no reader knows and
//! every reader skips, so none takes the workbook for an encrypted one.
//!
//! <https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-xls>

use crate::format::common::parse_rc4_cryptoapi_header;
use crate::method::rc4::{DocumentRC4, DocumentRC4CryptoAPI};
use crate::ole::OleFile;
use crate::validate;
use crate::DecryptError::{self, *};

const BOF: u16 = 0x0809;
const EOF: u16 = 0x000A;
const FILEPASS: u16 = 0x002F;
const USR_EXCL: u16 = 0x0194;
const FILE_LOCK: u16 = 0x0195;
const INTERFACE_HDR: u16 = 0x00E1;
const RRD_INFO: u16 = 0x0196;
const RRD_HEAD: u16 = 0x0138;
const BOUND_SHEET8: u16 = 0x0085;
/// Records whose data is never encrypted.
const NEVER_ENCRYPTED: [u16; 7] = [
    BOF,
    FILEPASS,
    USR_EXCL,
    FILE_LOCK,
    INTERFACE_HDR,
    RRD_INFO,
    RRD_HEAD,
];
/// What FILEPASS is renamed in the decrypted workbook: a type BIFF8 assigns no record.
pub const DECRYPTED_FILEPASS: u16 = 0x0FFF;
/// The bytes each RC4 key encrypts.
const BLOCK_SIZE: usize = 1024;
const WORKBOOK: &str = "Workbook";

/// How the workbook's records are encrypted.
enum Method {
    Rc4 { salt: Vec<u8> },
    Rc4CryptoApi { salt: Vec<u8>, key_size: u32 },
}

/// One BIFF record: its type, and where its data is in the stream.
struct Record {
    kind: u16,
    start: usize,
    data: std::ops::Range<usize>,
}

/// The records of the stream, in order; refused when one runs past its end.
fn records(stream: &[u8]) -> Result<Vec<Record>, DecryptError> {
    let mut found = Vec::new();
    let mut offset = 0;
    while offset + 4 <= stream.len() {
        let kind = u16::from_le_bytes([stream[offset], stream[offset + 1]]);
        let size = u16::from_le_bytes([stream[offset + 2], stream[offset + 3]]) as usize;
        let data = offset + 4..offset + 4 + size;
        validate!(data.end <= stream.len(), InvalidStructure)?;
        found.push(Record {
            kind,
            start: offset,
            data: data.clone(),
        });
        offset = data.end;
    }
    Ok(found)
}

/// The FILEPASS record of the workbook's globals, if it has one.
fn filepass<'s>(stream: &'s [u8], records: &[Record]) -> Option<&'s [u8]> {
    records
        .iter()
        .take_while(|record| record.kind != EOF)
        .find(|record| record.kind == FILEPASS)
        .map(|record| &stream[record.data.clone()])
}

/// How the workbook is encrypted, once `password` is checked against it.
fn method(filepass: &[u8], password: &str) -> Result<Method, DecryptError> {
    validate!(filepass.len() >= 2, InvalidStructure)?;
    match u16::from_le_bytes([filepass[0], filepass[1]]) {
        0x0000 => Err(Unimplemented("XOR obfuscation".to_owned())),
        0x0001 => {
            validate!(filepass.len() >= 6, InvalidStructure)?;
            let major = u16::from_le_bytes([filepass[2], filepass[3]]);
            let minor = u16::from_le_bytes([filepass[4], filepass[5]]);
            match (major, minor) {
                (1, 1) => {
                    // RC4 ([MS-OFFCRYPTO] 2.3.6.1): the salt, the encrypted verifier and its
                    // encrypted MD5, 16 bytes each.
                    let header = filepass.get(6..54).ok_or(InvalidStructure)?;
                    let (salt, verifier, verifier_hash) =
                        (&header[..16], &header[16..32], &header[32..48]);
                    validate!(
                        DocumentRC4::verify_password(password, salt, verifier, verifier_hash),
                        InvalidPassword
                    )?;
                    Ok(Method::Rc4 {
                        salt: salt.to_vec(),
                    })
                }
                (2..=4, 2) => {
                    let header = parse_rc4_cryptoapi_header(&filepass[2..])?;
                    validate!(
                        DocumentRC4CryptoAPI::verify_password(
                            password,
                            &header.salt,
                            header.key_size,
                            &header.encrypted_verifier,
                            &header.encrypted_verifier_hash,
                        ),
                        InvalidPassword
                    )?;
                    Ok(Method::Rc4CryptoApi {
                        salt: header.salt,
                        key_size: header.key_size,
                    })
                }
                (major, minor) => Err(Unimplemented(format!("Encryption version {major}.{minor}"))),
            }
        }
        other => Err(Unimplemented(format!("Encryption type {other}"))),
    }
}

/// The compound file with its Workbook stream decrypted (see the module); [`InvalidPassword`] when
/// `password` doesn't open it, [`NotEncrypted`] when nothing is encrypted.
pub fn decrypt_xls97(olefile: &mut OleFile, password: &str) -> Result<Vec<u8>, DecryptError> {
    let path = [WORKBOOK.to_owned()];
    let stream = olefile.open_stream(&path)?.stream;
    let records = records(&stream)?;
    let method = method(filepass(&stream, &records).ok_or(NotEncrypted)?, password)?;
    let decrypted = match &method {
        Method::Rc4 { salt } => DocumentRC4::decrypt(password, salt, &stream, BLOCK_SIZE),
        Method::Rc4CryptoApi { salt, key_size } => {
            DocumentRC4CryptoAPI::decrypt(password, salt, *key_size, &stream, BLOCK_SIZE)
        }
    };
    let mut plain = stream.clone();
    for record in &records {
        let encrypted = match record.kind {
            kind if NEVER_ENCRYPTED.contains(&kind) => None,
            // lbPlyPos, the sheet's offset, stays as it was written.
            BOUND_SHEET8 => Some(record.data.start + 4..record.data.end),
            _ => Some(record.data.clone()),
        };
        if let Some(range) = encrypted.filter(|range| range.start < range.end) {
            plain[range.clone()].copy_from_slice(&decrypted[range]);
        }
        if record.kind == FILEPASS {
            plain[record.start..record.start + 2]
                .copy_from_slice(&DECRYPTED_FILEPASS.to_le_bytes());
        }
    }
    olefile.write_stream(&path, &plain)?;
    olefile.to_bytes()
}
