//! Process configuration from the environment and an optional TOML file.

use std::collections::HashMap;

use serde::Deserialize;

pub fn load_vars() -> Result<HashMap<String, String>, String> {
    let mut vars = HashMap::new();
    if let Ok(path) = std::env::var("WATCHDOG_CONFIG") {
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("WATCHDOG_CONFIG could not be read: {error}"))?;
        let file = toml::from_str::<FileConfig>(&text)
            .map_err(|error| format!("WATCHDOG_CONFIG is not valid TOML: {error}"))?;
        vars.extend(file.vars);
    }
    for (key, value) in std::env::vars() {
        vars.insert(key, value);
    }
    let raw = match (
        vars.get("WATCHDOG_CATALOG_FILE"),
        vars.get("WATCHDOG_CATALOG"),
    ) {
        (Some(_), Some(_)) => return Err("choose WATCHDOG_CATALOG or WATCHDOG_CATALOG_FILE".into()),
        (Some(path), None) => {
            Some(std::fs::read_to_string(path).map_err(|e| format!("cannot read catalog: {e}"))?)
        }
        (None, raw) => raw.cloned(),
    };
    watchdog_core::catalog::configure(raw.as_deref())?;
    Ok(vars)
}

#[derive(Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub vars: HashMap<String, String>,
}
