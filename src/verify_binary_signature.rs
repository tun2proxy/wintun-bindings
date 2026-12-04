use std::ffi::OsStr;
use std::fs::File;
use std::iter::once;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CRYPT_E_SECURITY_SETTINGS, ERROR_SUCCESS, GetLastError, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
    CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgGetParam, CryptQueryObject,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

/// Verify the embedded signature of a PE file. ref:
/// https://learn.microsoft.com/en-us/windows/win32/seccrypto/example-c-program--verifying-the-signature-of-a-pe-file
///
/// When `file` is given, the file is read through that handle, which must be open on `source_file`.
pub fn verify_signature(source_file: &Path, file: Option<&File>) -> std::io::Result<()> {
    let pwsz_source_file = source_file
        .as_os_str()
        .encode_wide()
        .chain(once(0))
        .collect::<Vec<u16>>();

    let mut file_data = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as _,
        pcwszFilePath: pwsz_source_file.as_ptr(),
        hFile: file.map_or(null_mut(), File::as_raw_handle),
        pgKnownSubject: null_mut(),
    };

    let win_trust_data_0 = WINTRUST_DATA_0 { pFile: &mut file_data };

    let mut win_trust_data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as _,
        pPolicyCallbackData: null_mut(),
        pSIPClientData: null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: win_trust_data_0,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: 0 as _,
        pwszURLReference: null_mut(),
        dwProvFlags: 0 as _,
        dwUIContext: 0,
        pSignatureSettings: null_mut(),
    };

    let wvt_policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    let l_status = unsafe {
        WinVerifyTrust(
            0 as _,
            &wvt_policy_guid as *const _ as *mut _,
            &mut win_trust_data as *mut _ as *mut _,
        )
    };

    const _ERROR_SUCCESS: i32 = ERROR_SUCCESS as _;

    let res = match l_status {
        _ERROR_SUCCESS => Ok(()),
        TRUST_E_NOSIGNATURE => {
            let dw_last_error = unsafe { GetLastError() } as i32;
            let err = if dw_last_error == TRUST_E_NOSIGNATURE
                || dw_last_error == TRUST_E_SUBJECT_FORM_UNKNOWN
                || dw_last_error == TRUST_E_PROVIDER_UNKNOWN
            {
                "The file is not signed."
            } else {
                "An unknown error occurred trying to verify the signature of the file."
            };
            Err(std::io::Error::other(err))
        }
        TRUST_E_EXPLICIT_DISTRUST => Err(std::io::Error::other(
            "The signature is present, but specifically disallowed.",
        )),
        TRUST_E_SUBJECT_NOT_TRUSTED => Err(std::io::Error::other("The signature is present, but not trusted.")),
        CRYPT_E_SECURITY_SETTINGS => Err(std::io::Error::other(
            "The hash representing the subject or the publisher wasn't explicitly trusted by the admin and admin policy has disabled user trust. No signature, publisher or timestamp errors.",
        )),
        _ => Err(std::io::Error::from_raw_os_error(l_status)),
    };

    // Any hWVTStateData must be released by a call with close.
    win_trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _l_status = unsafe {
        WinVerifyTrust(
            0 as _,
            &wvt_policy_guid as *const _ as *mut _,
            &mut win_trust_data as *mut _ as *mut _,
        )
    };

    res
}

/// Get the signer name of a signed PE file. ref:
/// https://gist.github.com/dougpuob/1cb6c2f16c95d1e7f324d23e76c80f8e
pub fn get_signer_name<P>(source_file: P) -> std::io::Result<String>
where
    P: Into<PathBuf>,
{
    let pwsz_source_file = OsStr::new(&source_file.into())
        .encode_wide()
        .chain(once(0))
        .collect::<Vec<u16>>();

    let mut dw_encoding = 0;
    let mut dw_content_type = 0;
    let mut dw_format_type = 0;
    let mut h_store = 0 as _;
    let mut h_msg = 0 as _;
    let mut dw_signer_info = 0;

    let res = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            pwsz_source_file.as_ptr() as _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut dw_encoding,
            &mut dw_content_type,
            &mut dw_format_type,
            &mut h_store,
            &mut h_msg,
            null_mut(),
        )
    };
    if res == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let res = unsafe { CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, null_mut(), &mut dw_signer_info) };
    if res == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if dw_signer_info < size_of::<CMSG_SIGNER_INFO>() as u32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid signer info size.",
        ));
    }

    let mut p_signer_info = vec![0u8; dw_signer_info as usize];
    let res = unsafe {
        CryptMsgGetParam(
            h_msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            p_signer_info.as_mut_ptr() as _,
            &mut dw_signer_info,
        )
    };
    if res == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let p_signer_info = p_signer_info.as_ptr() as *const CMSG_SIGNER_INFO;

    let mut p_cert_info = vec![0u8; size_of::<CERT_INFO>()];
    let p_cert_info = p_cert_info.as_mut_ptr() as *mut CERT_INFO;
    unsafe { p_cert_info.as_mut().unwrap().Issuer = p_signer_info.as_ref().unwrap().Issuer };
    unsafe { p_cert_info.as_mut().unwrap().SerialNumber = p_signer_info.as_ref().unwrap().SerialNumber };

    let p_cert_context = unsafe {
        CertFindCertificateInStore(
            h_store,
            dw_encoding,
            0,
            CERT_FIND_SUBJECT_CERT,
            p_cert_info as _,
            null_mut(),
        )
    };
    if p_cert_context.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let dw_data = unsafe {
        CertGetNameStringW(
            p_cert_context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null_mut(),
            null_mut(),
            0,
        )
    };
    if dw_data == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut sz_name = vec![0u16; dw_data as usize];
    let res = unsafe {
        CertGetNameStringW(
            p_cert_context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null_mut(),
            sz_name.as_mut_ptr(),
            dw_data,
        )
    };
    if res == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let res = String::from_utf16(&sz_name[..sz_name.len() - 1])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid UTF-16 string."))?;

    unsafe { CertFreeCertificateContext(p_cert_context) };

    Ok(res)
}

/// Resolve an explicit filename before asking Windows to load an image.
pub(crate) fn resolve_dll_path(path: &Path) -> std::io::Result<PathBuf> {
    if !path.is_absolute() || path.file_name().is_none() || path.as_os_str().encode_wide().any(|c| c == 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a fully qualified DLL filename",
        ));
    }
    let path = if path.extension().is_none() {
        path.with_extension("dll")
    } else {
        path.to_owned()
    };
    Ok(path)
}

/// Deny writes and deletes through other handles during verification and loading.
pub(crate) fn open_locked(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

fn file_id(file: &File) -> std::io::Result<(u64, [u8; 16])> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};
    let mut info = FILE_ID_INFO::default();
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

pub(crate) unsafe fn load_verified(path: &Path) -> Result<super::Wintun, super::Error> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleW, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    let path = resolve_dll_path(path)?.canonicalize()?;
    if path.extension().is_none() {
        return Err("Resolved DLL filename has no extension".into());
    }
    let file = open_locked(&path)?;
    verify_signature(&path, Some(&file))?;
    if get_signer_name(&path)? != super::WINTUN_PROVIDER {
        return Err("Unexpected Wintun signer".into());
    }
    let mut marker = std::env::current_exe()?.into_os_string();
    marker.push(".local");
    if std::fs::exists(marker)? {
        return Err("Application-local DLL redirection is enabled".into());
    }
    let name: Vec<_> = path
        .file_name()
        .ok_or("Missing DLL filename")?
        .encode_wide()
        .chain(once(0))
        .collect();
    if !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null() {
        return Err("A module with this filename is already loaded".into());
    }
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(once(0)).collect();
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // Own the reference on every subsequent error path.
    let library = unsafe { libloading::os::windows::Library::from_raw(module as _) };
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len == buffer.len() {
        return Err(std::io::Error::last_os_error().into());
    }
    let loaded = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len]));
    if file_id(&file)? != file_id(&open_locked(&loaded)?)? {
        return Err("Loaded module path identifies a different file".into());
    }
    unsafe { super::load_from_library(library) }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    fn get_crate_dir(crate_name: &str) -> Result<std::path::PathBuf, BoxError> {
        let output = std::process::Command::new("cargo")
            .arg("metadata")
            .arg("--format-version=1")
            .output()?;

        let metadata = serde_json::from_slice::<serde_json::Value>(&output.stdout)?;
        let packages = metadata["packages"].as_array().ok_or("packages")?;

        let mut crate_dir = None;

        for package in packages {
            let name = package["name"].as_str().ok_or("name")?;
            if name == crate_name {
                let path = package["manifest_path"].as_str().ok_or("manifest_path")?;
                let path = std::path::PathBuf::from(path);
                crate_dir = Some(path.parent().ok_or("parent")?.to_path_buf());
                break;
            }
        }
        Ok(crate_dir.ok_or("crate_dir")?)
    }

    #[test]
    fn tests() {
        // The wintun crate's root directory
        let crate_dir = get_crate_dir("wintun-bindings").unwrap();

        // The path to the DLL file, relative to the crate root, depending on the target architecture
        let dll_path = get_wintun_bin_pattern_path().unwrap();
        let path = crate_dir.join(dll_path);

        // let path = get_wintun_bin_pattern_path().unwrap();
        verify_signature(&path, None).unwrap();
        let signer = get_signer_name(&path).unwrap();
        assert_eq!(signer, WINTUN_PROVIDER);
    }

    #[test]
    fn resolve_dll_path_tests() {
        let crate_dir = get_crate_dir("wintun-bindings").unwrap();
        let dll_path = crate_dir.join(get_wintun_bin_pattern_path().unwrap());
        assert_eq!(resolve_dll_path(&dll_path).unwrap(), dll_path);

        let relative = get_wintun_bin_pattern_path().unwrap();
        for path in [
            relative.as_path(),
            Path::new(r"\wintun.dll"),
            Path::new("C:wintun.dll"),
            Path::new(""),
            Path::new("C:\\bad\0name.dll"),
        ] {
            let err = resolve_dll_path(path).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{path:?}");
        }
    }

    #[test]
    fn open_locked_tests() {
        let crate_dir = get_crate_dir("wintun-bindings").unwrap();
        let source = crate_dir.join(get_wintun_bin_pattern_path().unwrap());
        let dir = std::env::temp_dir().join(format!("wintun-lock-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("lock.dll");
        std::fs::copy(source, &path).unwrap();

        let file = open_locked(&path).unwrap();
        verify_signature(&path, Some(&file)).unwrap();
        assert_eq!(get_signer_name(&path).unwrap(), WINTUN_PROVIDER);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        drop(file);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn load_from_path_tests() {
        // Load the signed fixture through its fully qualified name.
        let wintun =
            unsafe { load_from_path(std::fs::canonicalize(get_wintun_bin_pattern_path().unwrap()).unwrap()) }.unwrap();
        assert!(
            matches!(unsafe { load_from_path(std::fs::canonicalize(get_wintun_bin_pattern_path().unwrap()).unwrap()) }, Err(Error::String(msg)) if msg.contains("already loaded"))
        );
        drop(wintun);

        let dir = std::env::temp_dir().join(format!("wintun-bindings-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let unsigned = dir.join("wintun.dll");
        let mut bytes = std::fs::read(get_wintun_bin_pattern_path().unwrap()).unwrap();
        // Clear the PE certificate table directory without changing executable sections.
        let pe = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
        let optional = pe + 24;
        let directories = if bytes[optional + 1] == 2 { 112 } else { 96 };
        let cert = optional + directories + 4 * 8;
        bytes[cert..cert + 8].fill(0);
        std::fs::write(&unsigned, bytes).unwrap();
        assert!(matches!(unsafe { load_from_path(&unsigned) }, Err(Error::Io(_))));
        drop(unsafe { libloading::Library::new(&unsigned) }.unwrap());
        std::fs::remove_file(unsigned).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

#[cfg(test)]
#[test]
fn executable_sibling_and_local_redirection() {
    const CHILD: &str = "WINTUN_TEST_SIBLING_CHILD";
    if let Some(mode) = std::env::var_os(CHILD) {
        let result = unsafe { super::load() };
        if mode == "local" {
            assert!(matches!(result, Err(super::Error::String(msg)) if msg.contains("redirection")));
        } else {
            assert!(result.is_ok());
        }
        return;
    }
    let dir = std::env::temp_dir().join(format!("wintun-sibling-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("probe.exe");
    let dll = dir.join("wintun.dll");
    let marker = dir.join("probe.exe.local");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    std::fs::copy(super::get_wintun_bin_pattern_path().unwrap(), &dll).unwrap();
    for mode in ["sibling", "local"] {
        if mode == "local" {
            File::create_new(&marker).unwrap();
        }
        assert!(
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "verify_binary_signature::executable_sibling_and_local_redirection"
                ])
                .env(CHILD, mode)
                .status()
                .unwrap()
                .success()
        );
    }
    for path in [marker, dll, exe] {
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}
