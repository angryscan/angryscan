//! Windows DACL inspection and restricted ACL helpers (isolated `unsafe` boundary).

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    AclSizeInformation, AddAccessAllowedAceEx, DACL_SECURITY_INFORMATION, GetAce,
    GetAclInformation, GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS, GetFileInformationByHandle,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::key::{
    KeyProviderError, WINDOWS_SID_BUILTIN_ADMINS, WINDOWS_SID_LOCAL_SYSTEM, WindowsAceDescriptor,
    WindowsAceKind, WindowsDaclDescriptor,
};

struct LocalAllocGuard(HLOCAL);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
    wide.push(0);
    wide
}

fn str_to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

unsafe fn sid_to_string(sid: PSID) -> Result<String, KeyProviderError> {
    if sid.is_null() {
        return Err(KeyProviderError::InsecureKeyFilePermissions {
            path: None,
            reason: String::from("missing SID in security descriptor"),
        });
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return Err(KeyProviderError::Io {
            path: None,
            message: format!(
                "ConvertSidToStringSidW failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let _guard = LocalAllocGuard(wide_ptr.cast());
    let mut len = 0usize;
    unsafe {
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

fn current_process_token_user_bytes() -> Result<Vec<u64>, KeyProviderError> {
    let mut raw_token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
    if ok == 0 {
        return Err(KeyProviderError::Io {
            path: None,
            message: format!("OpenProcessToken failed: {}", io::Error::last_os_error()),
        });
    }
    let _token = HandleGuard(raw_token);

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(raw_token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
    }
    if (needed as usize) < size_of::<TOKEN_USER>() {
        return Err(KeyProviderError::Io {
            path: None,
            message: format!(
                "GetTokenInformation sizing failed: {}",
                io::Error::last_os_error()
            ),
        });
    }

    let word_len = (needed as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; word_len];
    let ok = unsafe {
        GetTokenInformation(
            raw_token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    if ok == 0 || (needed as usize) < size_of::<TOKEN_USER>() {
        return Err(KeyProviderError::Io {
            path: None,
            message: format!("GetTokenInformation failed: {}", io::Error::last_os_error()),
        });
    }
    Ok(buf)
}

pub(crate) fn current_user_sid() -> Result<String, KeyProviderError> {
    let buf = current_process_token_user_bytes()?;
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    unsafe { sid_to_string(token_user.User.Sid) }
}

pub(crate) fn inspect_file_dacl(
    path: &Path,
) -> Result<Option<WindowsDaclDescriptor>, KeyProviderError> {
    let wide = to_wide_null(path);
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!("GetNamedSecurityInfoW failed with error {status}"),
        });
    }
    let _sd_guard = LocalAllocGuard(sd);

    if dacl.is_null() {
        return Ok(None);
    }

    let owner_sid_str = unsafe { sid_to_string(owner_sid)? };

    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(12),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!("GetAclInformation failed: {}", io::Error::last_os_error()),
        });
    }

    let mut aces = Vec::with_capacity(size_info.AceCount as usize);
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut core::ffi::c_void = ptr::null_mut();
        let got = unsafe { GetAce(dacl, idx, &raw mut ace_ptr) };
        if got == 0 || ace_ptr.is_null() {
            return Err(KeyProviderError::Io {
                path: Some(path.to_path_buf()),
                message: format!("GetAce failed: {}", io::Error::last_os_error()),
            });
        }
        let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
        let ace_type = u32::from(header.AceType);
        if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            let allowed = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
            let sid_ptr = unsafe { (&raw mut (*allowed).SidStart).cast::<core::ffi::c_void>() };
            let sid = unsafe { sid_to_string(sid_ptr)? };
            aces.push(WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid,
            });
        } else if ace_type == ACCESS_DENIED_ACE_TYPE {
            let denied = ace_ptr.cast::<ACCESS_DENIED_ACE>();
            let sid_ptr = unsafe { (&raw mut (*denied).SidStart).cast::<core::ffi::c_void>() };
            let sid = unsafe { sid_to_string(sid_ptr)? };
            aces.push(WindowsAceDescriptor {
                kind: WindowsAceKind::Deny,
                sid,
            });
        } else {
            aces.push(WindowsAceDescriptor {
                kind: WindowsAceKind::Other,
                sid: String::new(),
            });
        }
    }

    Ok(Some(WindowsDaclDescriptor {
        owner_sid: owner_sid_str,
        aces,
    }))
}

/// Restricts the file DACL at `path` to the current user, `LocalSystem`, and `Administrators`.
pub fn set_restricted_file_dacl(path: &Path) -> Result<(), KeyProviderError> {
    let token_buf = current_process_token_user_bytes()?;
    let token_user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
    let user_sid = token_user.User.Sid;

    let system_wide = str_to_wide_null(WINDOWS_SID_LOCAL_SYSTEM);
    let admins_wide = str_to_wide_null(WINDOWS_SID_BUILTIN_ADMINS);
    let mut system_sid: PSID = ptr::null_mut();
    let mut admins_sid: PSID = ptr::null_mut();

    let ok_sys = unsafe { ConvertStringSidToSidW(system_wide.as_ptr(), &raw mut system_sid) };
    if ok_sys == 0 {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!(
                "ConvertStringSidToSidW failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let _sys_guard = LocalAllocGuard(system_sid);

    let ok_adm = unsafe { ConvertStringSidToSidW(admins_wide.as_ptr(), &raw mut admins_sid) };
    if ok_adm == 0 {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!(
                "ConvertStringSidToSidW failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let _adm_guard = LocalAllocGuard(admins_sid);

    let acl_size = unsafe {
        size_of::<ACL>()
            + 3 * (size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>())
            + GetLengthSid(user_sid) as usize
            + GetLengthSid(system_sid) as usize
            + GetLengthSid(admins_sid) as usize
    };
    let acl_size_aligned = (acl_size + 3) & !3;
    let mut acl_buf = vec![0u32; acl_size_aligned / size_of::<u32>()];
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    let init_ok = unsafe {
        InitializeAcl(
            acl_ptr,
            u32::try_from(acl_size_aligned).unwrap_or(u32::MAX),
            ACL_REVISION,
        )
    };
    if init_ok == 0 {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!("InitializeAcl failed: {}", io::Error::last_os_error()),
        });
    }

    for sid in [user_sid, system_sid, admins_sid] {
        let added =
            unsafe { AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, 0, FILE_ALL_ACCESS, sid) };
        if added == 0 {
            return Err(KeyProviderError::Io {
                path: Some(path.to_path_buf()),
                message: format!(
                    "AddAccessAllowedAceEx failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
    }

    let wide = to_wide_null(path);
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            user_sid,
            ptr::null_mut(),
            acl_ptr,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: format!("SetNamedSecurityInfoW failed with error {status}"),
        });
    }
    Ok(())
}

pub(crate) fn copy_file_dacl(src: &Path, dst: &Path) -> io::Result<()> {
    let src_wide = to_wide_null(src);
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            src_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    let _sd_guard = LocalAllocGuard(sd);

    if dacl.is_null() {
        return Ok(());
    }

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    let ctrl_ok = unsafe { GetSecurityDescriptorControl(sd, &raw mut control, &raw mut revision) };
    if ctrl_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let security_info = crate::masker::select_dacl_security_info(control);

    let dst_wide = to_wide_null(dst);
    let set_status = unsafe {
        SetNamedSecurityInfoW(
            dst_wide.as_ptr(),
            SE_FILE_OBJECT,
            security_info,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(set_status).unwrap_or(i32::MAX),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsFileInfo {
    pub(crate) n_number_of_links: u32,
    pub(crate) volume_serial_number: u32,
    pub(crate) file_index_high: u32,
    pub(crate) file_index_low: u32,
}

pub(crate) fn get_file_information_by_handle(file: &std::fs::File) -> io::Result<WindowsFileInfo> {
    use std::os::windows::io::AsRawHandle;

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let handle: HANDLE = file.as_raw_handle();
    let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(WindowsFileInfo {
        n_number_of_links: info.nNumberOfLinks,
        volume_serial_number: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}
