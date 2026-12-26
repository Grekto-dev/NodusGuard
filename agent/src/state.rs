use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024; // o mesmo de contracts.py

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum StateError {
    #[error("Erro de I/O ao acessar pendências: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON inválido no arquivo de pendências: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingDecision {
    pub pending_id: String,
    pub kind: String,
    pub module_id: String,
    #[serde(default)]
    pub app_name: String,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub evidence: String,
    pub created_at: String,
    #[serde(default = "default_open_status")]
    pub status: String,
    #[serde(default)]
    pub fan_q_overflow: bool,
    #[serde(default)]
    pub affected_paths: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub incident_id: Option<String>,
    #[serde(default = "default_occurrences")]
    pub occurrences: u32,
    #[serde(default)]
    pub metadata: HashMap<String, Value>,
}

fn default_open_status() -> String {
    "open".to_string()
}

fn default_occurrences() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default, deserialize_with = "readable_items")]
    pub items: Vec<PendingDecision>,
}

/// Um item estragado não pode esconder os demais.
fn readable_items<'de, D: Deserializer<'de>>(source: D) -> Result<Vec<PendingDecision>, D::Error> {
    let items = Vec::<Value>::deserialize(source)?;
    Ok(items
        .into_iter()
        .filter_map(|item| serde_json::from_value(item).ok())
        .collect())
}

/// O Python escreve cada byte fora de UTF-8 de um nome de arquivo como `\udcXX`, que uma `String`
/// não aceita. Enquanto está na memória, o byte fica nesta faixa de uso privado do Unicode.
const RAW_BYTE_BASE: u32 = 0x10_FC00;

fn escape_at(json: &str, at: usize) -> Option<u32> {
    let digits = json.get(at..)?.strip_prefix("\\u")?.get(..4)?;
    u32::from_str_radix(digits, 16).ok()
}

fn hide_raw_bytes(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut at = 0;
    while let Some(found) = json[at..].find('\\') {
        out.push_str(&json[at..at + found]);
        at += found;
        let length = match escape_at(json, at) {
            Some(0xD800..=0xDBFF) if matches!(escape_at(json, at + 6), Some(0xDC00..=0xDFFF)) => 12,
            Some(code @ 0xDC80..=0xDCFF) => {
                out.extend(char::from_u32(RAW_BYTE_BASE + (code & 0xFF)));
                at += 6;
                continue;
            }
            Some(0xD800..=0xDFFF) => {
                out.push(char::REPLACEMENT_CHARACTER);
                at += 6;
                continue;
            }
            Some(_) => 6,
            None => 1 + json[at + 1..].chars().next().map_or(0, char::len_utf8),
        };
        out.push_str(&json[at..at + length]);
        at += length;
    }
    out.push_str(&json[at..]);
    out
}

fn restore_raw_bytes(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match (c as u32).checked_sub(RAW_BYTE_BASE) {
            Some(byte @ 0x80..=0xFF) => out.push_str(&format!("\\udc{byte:02x}")),
            _ => out.push(c),
        }
    }
    out
}

fn default_version() -> u32 {
    1
}

impl Default for PendingFile {
    fn default() -> Self {
        Self {
            version: 1,
            updated_at: Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
            items: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StateStore {
    path: PathBuf,
}

impl StateStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(xdg_state) = std::env::var("XDG_STATE_HOME") {
            let trimmed = xdg_state.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("mint-security-suite")
                    .join("pending.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(".local/state/mint-security-suite/pending.json");
            }
        }
        if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = xdg_rt.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("mint-security-suite")
                    .join("pending.json");
            }
        }
        PathBuf::from(format!(
            "/tmp/mint-security-suite-{}/pending.json",
            std::process::id()
        ))
    }

    pub fn load(&self) -> Result<PendingFile, StateError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PendingFile::default());
            }
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Caminho de pendências inválido ou symlink",
            )
            .into());
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Arquivo de pendências excede o limite de 16 MiB",
            )
            .into());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(PendingFile::default());
        }
        Ok(serde_json::from_str(&hide_raw_bytes(&raw))?)
    }

    pub fn save(&self, file: &PendingFile) -> Result<(), StateError> {
        if let Some(parent) = self.path.parent() {
            if let Ok(pm) = fs::symlink_metadata(parent) {
                if pm.file_type().is_symlink() || !pm.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Diretório de estado inválido ou symlink",
                    )
                    .into());
                }
            }
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if let Ok(target_meta) = fs::symlink_metadata(&self.path) {
            if target_meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Recusado gravar em symlink de pendências",
                )
                .into());
            }
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".pending.{}.{}.tmp", std::process::id(), seq);
        let tmp_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);

        let payload = restore_raw_bytes(&serde_json::to_string_pretty(file)?);
        let write_res: std::io::Result<()> = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(payload.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn add_or_group(
        &self,
        mut decision: PendingDecision,
        group_repeated: bool,
    ) -> Result<PendingDecision, StateError> {
        let mut file = self.load()?;
        if decision.pending_id.is_empty() {
            decision.pending_id = Uuid::new_v4().to_string();
        }
        if decision.created_at.is_empty() {
            decision.created_at =
                Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        }
        if decision.status.is_empty() {
            decision.status = "open".to_string();
        }
        if decision.occurrences == 0 {
            decision.occurrences = 1;
        }

        if group_repeated && !decision.app_name.is_empty() {
            for existing in &mut file.items {
                if existing.status == "open"
                    && existing.kind == decision.kind
                    && existing.module_id == decision.module_id
                    && existing.app_name == decision.app_name
                {
                    existing.occurrences = existing.occurrences.saturating_add(1);
                    existing.evidence = decision.evidence.clone();
                    existing.summary = decision.summary.clone();
                    existing.fan_q_overflow = existing.fan_q_overflow || decision.fan_q_overflow;
                    for p in &decision.affected_paths {
                        if !existing.affected_paths.contains(p) {
                            existing.affected_paths.push(p.clone());
                        }
                    }
                    for (k, v) in &decision.metadata {
                        existing.metadata.insert(k.clone(), v.clone());
                    }
                    let result = existing.clone();
                    file.updated_at =
                        Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
                    self.save(&file)?;
                    return Ok(result);
                }
            }
        }

        file.items.push(decision.clone());
        file.updated_at = Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        self.save(&file)?;
        Ok(decision)
    }

    pub fn resolve(&self, pending_id: &str, resolution: &str) -> Result<bool, StateError> {
        let mut file = self.load()?;
        let mut changed = false;
        for item in &mut file.items {
            if item.pending_id == pending_id {
                item.status = resolution.to_string();
                changed = true;
                break;
            }
        }
        if changed {
            file.updated_at = Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
            self.save(&file)?;
        }
        Ok(changed)
    }

    pub fn list_open(&self) -> Result<Vec<PendingDecision>, StateError> {
        let file = self.load()?;
        Ok(file
            .items
            .into_iter()
            .filter(|i| i.status == "open")
            .collect())
    }

    pub fn open_count(&self) -> Result<u32, StateError> {
        Ok(self.list_open()?.len() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_decision(app: &str, path: &str) -> PendingDecision {
        PendingDecision {
            pending_id: String::new(),
            kind: "paused_app".to_string(),
            module_id: "recovery".to_string(),
            app_name: app.to_string(),
            title: "Um aplicativo está pausado".to_string(),
            summary: "Alteração suspeita em canário".to_string(),
            evidence: "Canário modificado + cgroup exclusivo".to_string(),
            created_at: String::new(),
            status: "open".to_string(),
            fan_q_overflow: false,
            affected_paths: vec![path.to_string()],
            actions: vec!["keep_paused".to_string(), "resume".to_string()],
            incident_id: Some("inc-1".to_string()),
            occurrences: 1,
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn groups_repeated_open_alerts_for_same_app() {
        let dir = std::env::temp_dir().join(format!("mintsec-agent-test-{}", Uuid::new_v4()));
        let store = StateStore::new(dir.join("pending.json"));

        let d1 = store
            .add_or_group(sample_decision("suspeito-bin", "/tmp/a.txt"), true)
            .unwrap();
        let d2 = store
            .add_or_group(sample_decision("suspeito-bin", "/tmp/b.txt"), true)
            .unwrap();

        assert_eq!(d1.pending_id, d2.pending_id);
        assert_eq!(d2.occurrences, 2);
        assert_eq!(d2.affected_paths.len(), 2);
        assert_eq!(store.open_count().unwrap(), 1);

        assert!(store.resolve(&d1.pending_id, "terminated").unwrap());
        assert_eq!(store.open_count().unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_outside_utf8_survive_and_a_bad_item_hides_nothing() {
        let dir = std::env::temp_dir().join(format!("mintsec-agent-bytes-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pending.json");
        let name = r"/x/a\udcff\ud83d\ude00\\udc80\u00e7";
        let item = |id: &str| {
            format!(
                r#"{{"pending_id":"{id}","kind":"k","module_id":"m","title":"t","summary":"s",
                "created_at":"c","affected_paths":["{name}"],"metadata":{{"i":{{"{name}":[1]}}}}}}"#
            )
        };
        fs::write(&p, format!(r#"{{"items":[7,{{"kind":1}},{},{}]}}"#, item("a"), item("b"))).unwrap();
        let store = StateStore::new(p.clone());
        assert_eq!(store.open_count().unwrap(), 2);
        assert!(store.resolve("a", "ignored").unwrap());
        let saved = fs::read_to_string(&p).unwrap();
        assert_eq!(saved.matches(r"/x/a\udcff😀\\udc80ç").count(), 4);
        assert_eq!(store.open_count().unwrap(), 1);
        for broken in [r"\", r"\u", r"\ud83d", r"\ud83d\u0041", "\\é", r"\udcf"] {
            hide_raw_bytes(broken); // JSON inválido não pode derrubar o agente
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_python_pending_json_interoperably() {
        let dir = std::env::temp_dir().join(format!("mintsec-agent-interop-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pending.json");
        let python_json = r#"{
          "version": 1,
          "updated_at": "2026-11-21T10:30:00-03:00",
          "items": [
            {
              "pending_id": "abc-123",
              "kind": "quarantine_detection",
              "module_id": "antimalware",
              "app_name": "amostra.exe",
              "title": "Detecção em amostra.exe",
              "summary": "Assinatura Eicar encontrada",
              "evidence": "Assinatura: Eicar-Test-Signature",
              "created_at": "2026-11-21T10:30:00-03:00",
              "status": "open",
              "fan_q_overflow": false,
              "affected_paths": ["/home/user/Downloads/sample.exe"],
              "actions": ["quarantine", "ignore"],
              "incident_id": null,
              "occurrences": 1,
              "metadata": {}
            }
          ]
        }"#;
        fs::write(&p, python_json).unwrap();
        let store = StateStore::new(p);
        let items = store.list_open().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].pending_id, "abc-123");
        assert_eq!(items[0].module_id, "antimalware");
        let _ = fs::remove_dir_all(&dir);
    }
}
