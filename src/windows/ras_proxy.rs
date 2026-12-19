use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
};
use windows::Win32::Globalization::{
    CSTR_EQUAL, CompareStringOrdinal, GetACP, IsDBCSLeadByteEx, MB_ERR_INVALID_CHARS,
    MultiByteToWideChar,
};
use winreg::{RegKey, RegValue, enums};

use super::{SUB_KEY, internet_settings_root};
use crate::Result;

type Values = BTreeMap<String, RegValue>;

pub(super) fn apply(
    name: &OsStr,
    connections: &[OsString],
    flags: u32,
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let Some(alias) = possible_alias(name, connections, unsafe { GetACP() }) else {
        return write();
    };
    let root = internet_settings_root()?;
    let path = format!("{SUB_KEY}\\Connections");
    apply_with_repair(&root, &path, name, &alias, flags, write)
}

fn apply_with_repair(
    root: &RegKey,
    path: &str,
    name: &OsStr,
    alias: &OsStr,
    flags: u32,
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let before = snapshot(root, path)?;
    write()?;
    let after = snapshot(root, path)?;
    let Some(blob) = confirmed_write(&before, &after, alias, flags) else {
        return Ok(());
    };

    // Recheck after opening for write access. Only update the authoritative name;
    // removing the alias could discard a value another writer now relies on.
    let key = root.open_subkey_with_flags(path, enums::KEY_QUERY_VALUE | enums::KEY_SET_VALUE)?;
    if key.enum_values().collect::<io::Result<Values>>()? != after {
        return Ok(());
    }
    key.set_raw_value(name, blob)?;
    Ok(())
}

fn snapshot(root: &RegKey, path: &str) -> io::Result<Values> {
    match root.open_subkey_with_flags(path, enums::KEY_QUERY_VALUE) {
        Ok(key) => key.enum_values().collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Values::new()),
        Err(error) => Err(error),
    }
}

fn possible_alias(name: &OsStr, connections: &[OsString], code_page: u32) -> Option<OsString> {
    let text = name.to_str()?;
    if text.is_ascii() || reserved(name) {
        return None;
    }

    // Some WinINet versions use the UTF-8 bytes as an ANSI value name on write.
    // This only nominates a candidate; the registry delta must confirm it.
    let alias = decode_ansi_value_name(text.as_bytes(), code_page)?;
    if same_name(name, &alias)
        || reserved(&alias)
        || connections.iter().any(|other| same_name(other, &alias))
    {
        return None;
    }
    Some(alias)
}

fn decode_ansi_value_name(bytes: &[u8], code_page: u32) -> Option<OsString> {
    let mut buffer = vec![0; bytes.len()];
    let mut decode = |bytes: &[u8]| unsafe {
        MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, bytes, Some(&mut buffer))
    };
    let mut len = decode(bytes);
    if len == 0 {
        let (&last, prefix) = bytes.split_last()?;
        // RegSetValueExA can drop an unpaired final DBCS lead byte instead of
        // rejecting the name. Accept this candidate only if the prefix decodes.
        if unsafe { IsDBCSLeadByteEx(code_page, last) }.is_ok() {
            len = decode(prefix);
        }
    }
    (len > 0).then(|| OsString::from_wide(&buffer[..len as usize]))
}

fn reserved(name: &OsStr) -> bool {
    name.is_empty()
        || [
            "DefaultConnectionSettings",
            "SavedLegacySettings",
            "WinHttpSettings",
        ]
        .iter()
        .any(|reserved| same_name(name, OsStr::new(reserved)))
}

fn same_name(left: &OsStr, right: &OsStr) -> bool {
    let left: Vec<_> = left.encode_wide().collect();
    let right: Vec<_> = right.encode_wide().collect();
    unsafe { CompareStringOrdinal(&left, &right, true) == CSTR_EQUAL }
}

fn confirmed_write<'a>(
    before: &Values,
    after: &'a Values,
    alias: &OsStr,
    flags: u32,
) -> Option<&'a RegValue> {
    let mut changed = after
        .iter()
        .filter(|(name, blob)| before.get(*name) != Some(*blob));
    let (name, blob) = changed.next()?;
    if changed.next().is_some()
        || before.keys().any(|name| !after.contains_key(name))
        || !same_name(OsStr::new(name), alias)
        || blob.vtype != enums::REG_BINARY
    {
        return None;
    }

    // Check the recognized WinINet header and the flags set by this call. The
    // rest of the value (including the server, bypass and PAC URL) stays opaque.
    if blob.bytes.len() < 24
        || !matches!(&blob.bytes[..4], [0x3c | 0x46, 0, 0, 0])
        || blob.bytes[8..12] != flags.to_le_bytes()
    {
        return None;
    }
    Some(blob)
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use windows::{
        Win32::{
            Networking::WinInet::{
                PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT,
                PROXY_TYPE_PROXY,
            },
            System::Registry::{HKEY, REG_BINARY, RegSetValueExA},
        },
        core::PCSTR,
    };

    use super::*;

    const NAME: &str = "Fixture 连接";
    const SINGLE_CHARACTER: &str = "Fixture 猫";
    const KEY: &str = "Connections";
    const GLOBAL: u32 = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY;
    const PAC: u32 = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT | PROXY_TYPE_AUTO_PROXY_URL;

    fn proxy_blob(flags: u32, server: &str, bypass: &str, pac: &str) -> RegValue {
        let mut bytes = [0x3cu32, 1, flags]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        for text in [server, bypass, pac] {
            bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
            bytes.extend_from_slice(text.as_bytes());
        }
        bytes.resize(bytes.len() + 32, 0);
        RegValue {
            vtype: enums::REG_BINARY,
            bytes,
        }
    }

    #[test]
    fn aliases_depend_on_the_code_page_and_cannot_shadow_a_connection() {
        let name = OsStr::new(NAME);
        let gbk = possible_alias(name, &[], 936);
        let western = possible_alias(name, &[], 1252);
        assert!(gbk.is_some());
        assert!(western.is_some());
        assert_ne!(gbk, western);
        assert!(possible_alias(name, &[], 65001).is_none());
        assert!(possible_alias(OsStr::new("Fixture ASCII"), &[], 936).is_none());
        let other = OsString::from(NAME.replace("连接", "杩炴帴").to_lowercase());
        assert_eq!(gbk.as_deref(), Some(OsStr::new("Fixture 杩炴帴")));
        assert_eq!(
            possible_alias(OsStr::new(SINGLE_CHARACTER), &[], 936).as_deref(),
            Some(OsStr::new("Fixture 鐚"))
        );
        assert!(possible_alias(name, &[other], 936).is_none());
        assert!(reserved(OsStr::new("defaultconnectionsettings")));
        assert!(reserved(OsStr::new("SAVEDLEGACYSETTINGS")));
    }

    #[test]
    fn windows_ansi_writes_are_repaired_in_an_application_hive() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = RegKey::load_app_key(fixture.path().join("registry.dat"), true)?;
        let code_page = unsafe { GetACP() };
        if code_page == 936 {
            exercise_ansi_write(&root, NAME, code_page)?;
            exercise_ansi_write(&root, SINGLE_CHARACTER, code_page)?;
        } else if code_page != 65001 {
            exercise_ansi_write(&root, "Fixture é", code_page)?;
        }
        Ok(())
    }

    fn exercise_ansi_write(root: &RegKey, text: &str, code_page: u32) -> Result<()> {
        let (key, _) = root.create_subkey(KEY)?;
        let name = OsStr::new(text);
        let ansi_name = CString::new(text).map_err(io::Error::other)?;
        let alias = possible_alias(name, &[], code_page)
            .ok_or_else(|| io::Error::other("ANSI fixture name did not produce an alias"))?;
        let lan = proxy_blob(GLOBAL, "lan.example.test:3128", "", "");
        key.set_raw_value("DefaultConnectionSettings", &lan)?;
        for (flags, blob) in [
            (
                GLOBAL,
                proxy_blob(GLOBAL, "proxy.example.test:3128", "localhost", ""),
            ),
            (
                PAC,
                proxy_blob(PAC, "", "", "https://proxy.example.test/fixture.pac"),
            ),
            (PROXY_TYPE_DIRECT, proxy_blob(PROXY_TYPE_DIRECT, "", "", "")),
        ] {
            apply_with_repair(root, KEY, name, &alias, flags, || {
                // Exercise Windows' actual ANSI registry conversion instead of
                // pre-populating the expected alias in the test.
                unsafe {
                    RegSetValueExA(
                        HKEY(key.raw_handle()),
                        PCSTR(ansi_name.as_ptr().cast()),
                        None,
                        REG_BINARY,
                        Some(&blob.bytes),
                    )
                    .ok()?;
                }
                assert_eq!(key.get_raw_value(&alias)?, blob);
                Ok(())
            })?;
            assert_eq!(key.get_raw_value(name)?, blob);
            assert_eq!(key.get_raw_value(&alias)?, blob);
            assert_eq!(key.get_raw_value("DefaultConnectionSettings")?, lan);
        }
        Ok(())
    }

    #[test]
    fn rejects_stale_unrelated_ambiguous_and_invalid_values() {
        let alias_name = "Fixture alias";
        let alias = OsStr::new(alias_name);
        let blob = || proxy_blob(GLOBAL, "proxy.example.test:3128", "", "");
        let empty = Values::new();
        let alias_only = Values::from([(alias_name.into(), blob())]);
        assert!(confirmed_write(&alias_only, &alias_only, alias, GLOBAL).is_none());
        assert!(confirmed_write(&empty, &alias_only, alias, PAC).is_none());
        for other in ["DefaultConnectionSettings", "Fixture other", NAME] {
            let mut other_only = Values::from([(other.into(), blob())]);
            assert!(confirmed_write(&empty, &other_only, alias, GLOBAL).is_none());
            other_only.insert(alias_name.into(), blob());
            assert!(confirmed_write(&empty, &other_only, alias, GLOBAL).is_none());
        }
        let malformed = Values::from([(
            alias_name.into(),
            RegValue {
                vtype: enums::REG_BINARY,
                bytes: vec![0x3c],
            },
        )]);
        assert!(confirmed_write(&empty, &malformed, alias, GLOBAL).is_none());
    }
}
