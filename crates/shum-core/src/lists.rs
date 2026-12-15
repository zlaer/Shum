use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::assets::{
    atomic_write_bytes, default_ipset_backup, DEFAULT_IPSET_ALL, DEFAULT_IPSET_EXCLUDE,
    DEFAULT_LIST_EXCLUDE, DEFAULT_LIST_GENERAL, DEFAULT_LIST_GOOGLE,
};
use crate::config::IpSetMode;
use crate::error::{Result, ShumError};

pub const DEFAULT_TG_CIDRS_V4: &[&str] = &[
    "91.108.56.0/22",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.16.0/22",
    "91.108.12.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "91.108.20.0/22",
    "185.76.151.0/24",
];

pub const DEFAULT_TG_CIDRS_V6: &[&str] = &[
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2a0a:f280::/32",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    ListGeneral,
    ListGeneralUser,
    ListAuto,
    ListGoogle,
    ListExclude,
    ListExcludeUser,
    IpsetAll,
    IpsetBackup,
    IpsetExclude,
    IpsetExcludeUser,
    TgCidrs,
}

impl ListKind {
    pub fn filename(self) -> &'static str {
        match self {
            ListKind::ListGeneral => "list-general.txt",
            ListKind::ListGeneralUser => "list-general-user.txt",
            ListKind::ListAuto => "list-auto.txt",
            ListKind::ListGoogle => "list-google.txt",
            ListKind::ListExclude => "list-exclude.txt",
            ListKind::ListExcludeUser => "list-exclude-user.txt",
            ListKind::IpsetAll => "ipset-all.txt",
            ListKind::IpsetBackup => "ipset-all.txt.backup",
            ListKind::IpsetExclude => "ipset-exclude.txt",
            ListKind::IpsetExcludeUser => "ipset-exclude-user.txt",
            ListKind::TgCidrs => "tg-cidrs.txt",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim() {
            "list-general" | "list-general.txt" | "list_general" => Some(ListKind::ListGeneral),
            "list-general-user" | "list-general-user.txt" | "list_general_user" => {
                Some(ListKind::ListGeneralUser)
            }
            "list-auto" | "list-auto.txt" | "list_auto" => Some(ListKind::ListAuto),
            "list-google" | "list-google.txt" | "list_google" => Some(ListKind::ListGoogle),
            "list-exclude" | "list-exclude.txt" | "list_exclude" => Some(ListKind::ListExclude),
            "list-exclude-user" | "list-exclude-user.txt" | "list_exclude_user" => {
                Some(ListKind::ListExcludeUser)
            }
            "ipset-all" | "ipset-all.txt" | "ipset_all" => Some(ListKind::IpsetAll),
            "ipset-all.txt.backup" | "ipset-backup" | "ipset_backup" => Some(ListKind::IpsetBackup),
            "ipset-exclude" | "ipset-exclude.txt" | "ipset_exclude" => {
                Some(ListKind::IpsetExclude)
            }
            "ipset-exclude-user" | "ipset-exclude-user.txt" | "ipset_exclude_user" => {
                Some(ListKind::IpsetExcludeUser)
            }
            "tg-cidrs" | "tg-cidrs.txt" | "tg_cidrs" => Some(ListKind::TgCidrs),
            _ => None,
        }
    }

    pub fn is_ip_list(self) -> bool {
        matches!(
            self,
            ListKind::IpsetAll
                | ListKind::IpsetBackup
                | ListKind::IpsetExclude
                | ListKind::IpsetExcludeUser
                | ListKind::TgCidrs
        )
    }

    pub fn all() -> &'static [ListKind] {
        &[
            ListKind::ListGeneral,
            ListKind::ListGeneralUser,
            ListKind::ListAuto,
            ListKind::ListGoogle,
            ListKind::ListExclude,
            ListKind::ListExcludeUser,
            ListKind::IpsetAll,
            ListKind::IpsetBackup,
            ListKind::IpsetExclude,
            ListKind::IpsetExcludeUser,
            ListKind::TgCidrs,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct ListManager {
    lists_dir: PathBuf,
}

impl ListManager {
    pub fn new(lists_dir: impl Into<PathBuf>) -> Self {
        Self {
            lists_dir: lists_dir.into(),
        }
    }

    pub fn lists_dir(&self) -> &PathBuf {
        &self.lists_dir
    }

    pub fn path_for(&self, kind: ListKind) -> PathBuf {
        self.lists_dir.join(kind.filename())
    }

    pub fn default_tg_cidrs_text() -> String {
        let mut lines = Vec::with_capacity(DEFAULT_TG_CIDRS_V4.len() + DEFAULT_TG_CIDRS_V6.len() + 2);
        lines.push("# Telegram official IPv4 and IPv6 CIDRs");
        lines.extend_from_slice(DEFAULT_TG_CIDRS_V4);
        lines.extend_from_slice(DEFAULT_TG_CIDRS_V6);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }

    pub fn ensure_defaults(&self) -> Result<()> {
        fs::create_dir_all(&self.lists_dir)?;

        let seeds: &[(ListKind, Option<&str>)] = &[
            (ListKind::ListGeneral, Some(DEFAULT_LIST_GENERAL)),
            (
                ListKind::ListGeneralUser,
                Some("# Never leave this file empty\ndomain.example.abc\n"),
            ),
            (ListKind::ListAuto, Some("")),
            (ListKind::ListGoogle, Some(DEFAULT_LIST_GOOGLE)),
            (ListKind::ListExclude, Some(DEFAULT_LIST_EXCLUDE)),
            (ListKind::ListExcludeUser, Some("domain.example.abc\n")),
            (ListKind::IpsetAll, Some(DEFAULT_IPSET_ALL)),
            (ListKind::IpsetBackup, None),
            (ListKind::IpsetExclude, Some(DEFAULT_IPSET_EXCLUDE)),
            (ListKind::IpsetExcludeUser, Some("203.0.113.113/32\n")),
            (ListKind::TgCidrs, None),
        ];

        for (kind, default_content) in seeds {
            let path = self.path_for(*kind);
            if !path.exists() {
                if let Some(text) = default_content {
                    atomic_write_bytes(&path, text.as_bytes())?;
                } else if *kind == ListKind::IpsetBackup {
                    atomic_write_bytes(&path, default_ipset_backup().as_bytes())?;
                } else {
                    let tg_default = Self::default_tg_cidrs_text();
                    atomic_write_bytes(&path, tg_default.as_bytes())?;
                }
            }
        }
        self.ensure_required_domains(
            ListKind::ListGeneral,
            &[
                "sprinthost.ru",
                "pclead.co.uk",
                "offshor.co.uk",
                "cakeisalie.co.uk",
                "noskomnadzor.co.uk",
                "lovetrue.co.uk",
                "sorokdva.co.uk",
                "pyatdesyatdva.co.uk",
                "kartoshka.co.uk",
                "sorokodin.co.uk",
                "pyatdesyatodin.co.uk",
                "notelega.co.uk",
                "ebally.co.uk",
                "nebally.co.uk",
                "havegreatday.co.uk",
                "pomogite.co.uk",
                "fixtelega.co.uk",
                "sadnews.co.uk",
                "onedaychamp.co.uk",
                "stopblocking.co.uk",
                "nothingthere.co.uk",
            ],
        )?;
        self.ensure_required_domains(
            ListKind::ListGoogle,
            &[
                "content-youtube.googleapis.com",
                "accounts.youtube.com",
                "withyoutube.com",
                "yt.be",
                "yt4.googleusercontent.com",
            ],
        )?;
        Ok(())
    }

    /// Ensures upgraded installations have required built-in domains appended
    /// without overwriting custom user edits.
    fn ensure_required_domains(&self, kind: ListKind, required: &[&str]) -> Result<()> {
        let path = self.path_for(kind);
        let Ok(existing) = fs::read_to_string(&path) else {
            return Ok(());
        };
        let mut seen = [false; 32];
        debug_assert!(required.len() <= seen.len());
        for line in existing.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            for (idx, req) in required.iter().enumerate() {
                if !seen[idx] && trimmed.eq_ignore_ascii_case(req) {
                    seen[idx] = true;
                }
            }
        }
        if required.iter().enumerate().all(|(idx, _)| seen[idx]) {
            return Ok(());
        }
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        for (idx, req) in required.iter().enumerate() {
            if !seen[idx] {
                updated.push_str(req);
                updated.push('\n');
            }
        }
        atomic_write_bytes(&path, updated.as_bytes())
    }

    pub fn read_list(&self, kind: ListKind) -> Result<String> {
        let path = self.path_for(kind);
        Ok(fs::read_to_string(path)?)
    }

    pub fn write_list(&self, kind: ListKind, content: &str) -> Result<()> {
        Self::validate_list(kind, content)?;
        let path = self.path_for(kind);
        atomic_write_bytes(&path, content.as_bytes())
    }

    pub fn validate_list(kind: ListKind, content: &str) -> Result<usize> {
        let mut count = 0usize;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with(';')
                || trimmed.starts_with('/')
            {
                continue;
            }

            if kind.is_ip_list() {
                let valid = if trimmed.contains('/') {
                    trimmed.parse::<IpNet>().is_ok()
                } else {
                    trimmed.parse::<IpAddr>().is_ok()
                };
                if !valid {
                    return Err(ShumError::InvalidListEntry {
                        kind: kind.filename().to_string(),
                        line: line_no,
                        message: format!("invalid IP or CIDR: '{trimmed}'"),
                    });
                }
            } else {
                validate_domain_entry(kind.filename(), line_no, trimmed)?;
            }
            count += 1;
        }

        Ok(count)
    }

    pub fn detect_ipset_mode(&self) -> Result<IpSetMode> {
        let content = self.read_list(ListKind::IpsetAll)?;
        Ok(detect_ipset_mode_from_str(&content))
    }

    pub fn set_ipset_mode(&self, mode: IpSetMode) -> Result<()> {
        let ipset_path = self.path_for(ListKind::IpsetAll);
        let backup_path = self.path_for(ListKind::IpsetBackup);

        match mode {
            IpSetMode::None | IpSetMode::Any => {
                match fs::read_to_string(&ipset_path) {
                    Ok(current) if detect_ipset_mode_from_str(&current) == IpSetMode::Loaded => {
                        atomic_write_bytes(&backup_path, current.as_bytes())?;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                let data: &[u8] = if mode == IpSetMode::None {
                    b"203.0.113.113/32\n"
                } else {
                    b""
                };
                atomic_write_bytes(&ipset_path, data)?;
            }
            IpSetMode::Loaded => {
                let backup = match fs::read_to_string(&backup_path) {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ShumError::MissingIpsetBackup(backup_path));
                    }
                    Err(e) => return Err(e.into()),
                };
                Self::validate_list(ListKind::IpsetAll, &backup)?;
                atomic_write_bytes(&ipset_path, backup.as_bytes())?;
            }
        }
        Ok(())
    }
}

fn detect_ipset_mode_from_str(content: &str) -> IpSetMode {
    let mut it = content.lines().map(str::trim).filter(|l| {
        !l.is_empty() && !l.starts_with('#') && !l.starts_with(';') && !l.starts_with('/')
    });
    match (it.next(), it.next()) {
        (None, _) => IpSetMode::Any,
        (Some("203.0.113.113/32"), None) => IpSetMode::None,
        _ => IpSetMode::Loaded,
    }
}

fn validate_domain_entry(kind: &str, line: usize, entry: &str) -> Result<()> {
    if entry.chars().any(char::is_whitespace) {
        return Err(ShumError::InvalidListEntry {
            kind: kind.to_string(),
            line,
            message: format!("whitespace inside domain entry: '{entry}'"),
        });
    }

    let domain = entry.trim_start_matches(['^', '!']);

    if domain.is_empty() || domain.len() > 253 {
        return Err(ShumError::InvalidListEntry {
            kind: kind.to_string(),
            line,
            message: format!("invalid domain length: '{entry}'"),
        });
    }

    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(ShumError::InvalidListEntry {
            kind: kind.to_string(),
            line,
            message: format!("malformed dots in domain: '{entry}'"),
        });
    }

    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ShumError::InvalidListEntry {
                kind: kind.to_string(),
                line,
                message: format!("invalid domain label '{label}' in '{entry}'"),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ShumError::InvalidListEntry {
                kind: kind.to_string(),
                line,
                message: format!("label cannot start or end with '-': '{label}'"),
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ShumError::InvalidListEntry {
                kind: kind.to_string(),
                line,
                message: format!("invalid character in domain '{entry}'"),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ensure_defaults_appends_required_google_domains() {
        let dir = std::env::temp_dir().join(format!("shum_lists_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lm = ListManager::new(&dir);
        atomic_write_bytes(&lm.path_for(ListKind::ListGoogle), b"youtube.com\ncustom.example.com\n").unwrap();
        lm.ensure_defaults().unwrap();
        let content = fs::read_to_string(lm.path_for(ListKind::ListGoogle)).unwrap();
        assert!(content.contains("custom.example.com"));
        assert!(content.contains("content-youtube.googleapis.com"));
        assert!(content.contains("accounts.youtube.com"));
        assert!(content.contains("yt.be"));
        let _ = fs::remove_dir_all(&dir);
    }
}
