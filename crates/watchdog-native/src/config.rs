//! Process configuration from the environment and an optional TOML file.

use std::collections::HashMap;

use serde::Deserialize;

pub fn load_vars() -> Result<HashMap<String, String>, String> {
    let config = std::env::var("WATCHDOG_CONFIG").ok();
    let vars = merge_vars(config.as_deref(), std::env::vars())?;
    watchdog_core::catalog::configure(
        catalog_source(&vars)?.as_deref(),
        watchdog_core::catalog::Runtime::Native,
    )?;
    Ok(vars)
}

/// The `[vars]` table of the file at `config`, overlaid with `env`. The
/// environment wins, so a secret can stay out of the file.
pub fn merge_vars(
    config: Option<&str>,
    env: impl IntoIterator<Item = (String, String)>,
) -> Result<HashMap<String, String>, String> {
    let mut vars = HashMap::new();
    if let Some(path) = config {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("WATCHDOG_CONFIG could not be read: {error}"))?;
        let file = toml::from_str::<FileConfig>(&text)
            .map_err(|error| format!("WATCHDOG_CONFIG is not valid TOML: {error}"))?;
        vars.extend(file.vars);
    }
    vars.extend(env);
    Ok(vars)
}

/// Re-reads `WATCHDOG_CATALOG_FILE` and installs it when the text validates.
/// An unchanged file and the bundled catalog report `false`. A file that
/// cannot be read, or a catalog that does not validate, leaves the running
/// catalog in place. `WATCHDOG_CATALOG` is the process environment, so it
/// cannot change here.
pub fn reload_catalog(vars: &HashMap<String, String>) -> Result<bool, String> {
    if vars.contains_key("WATCHDOG_CATALOG") {
        return Err(
            "WATCHDOG_CATALOG is fixed for this process; use WATCHDOG_CATALOG_FILE to reload"
                .into(),
        );
    }
    let Some(path) = vars.get("WATCHDOG_CATALOG_FILE") else {
        return Ok(false);
    };
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("cannot read catalog: {error}"))?;
    let before = watchdog_core::catalog::active_source();
    watchdog_core::catalog::reload(Some(&text), watchdog_core::catalog::Runtime::Native)?;
    Ok(watchdog_core::catalog::active_source().as_deref() != before.as_deref())
}

/// The catalog to install. A published stored revision wins. Otherwise the
/// choice is the file, the inline environment value, or the built-in catalog.
pub fn preferred_catalog(
    vars: &HashMap<String, String>,
    stored: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(document) = stored {
        if document.is_empty() {
            return Err("stored catalog revision is empty".into());
        }
        return Ok(Some(document.to_string()));
    }
    catalog_source(vars)
}

/// Re-reads the catalog that should be running. A stored revision replaces
/// the file. Without one, this is [`reload_catalog`].
pub fn reload_preferred(
    vars: &HashMap<String, String>,
    stored: Option<&str>,
) -> Result<bool, String> {
    if stored.is_none() {
        return reload_catalog(vars);
    }
    let before = watchdog_core::catalog::active_source();
    let base = catalog_source(vars)?;
    watchdog_core::catalog::reload_layered(
        stored,
        base.as_deref(),
        watchdog_core::catalog::Runtime::Native,
    )?;
    Ok(watchdog_core::catalog::active_source().as_deref() != before.as_deref())
}

/// The catalog JSON the configuration names: inline, from a file, or none
/// for the bundled catalog.
pub fn catalog_source(vars: &HashMap<String, String>) -> Result<Option<String>, String> {
    match (
        vars.get("WATCHDOG_CATALOG_FILE"),
        vars.get("WATCHDOG_CATALOG"),
    ) {
        (Some(_), Some(_)) => Err("choose WATCHDOG_CATALOG or WATCHDOG_CATALOG_FILE".into()),
        (Some(path), None) => std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("cannot read catalog: {e}")),
        (None, raw) => Ok(raw.cloned()),
    }
}

#[derive(Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub vars: HashMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file in a fresh directory that is removed when the test ends.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn file(name: &str, text: &str) -> (Self, String) {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("watchdog-config-{}-{n}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            (Self(dir), path.to_string_lossy().into_owned())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn the_environment_overrides_the_config_file() {
        let (_scratch, path) = Scratch::file(
            "watchdog.toml",
            "[vars]\nLISTEN_ADDR = \"127.0.0.1:8787\"\nOPERATOR_TOKEN = \"from-file\"\n",
        );

        let vars = merge_vars(
            Some(&path),
            env(&[("OPERATOR_TOKEN", "from-env"), ("ENABLE_SFS_WEB", "true")]),
        )
        .unwrap();

        assert_eq!(vars["LISTEN_ADDR"], "127.0.0.1:8787");
        assert_eq!(vars["OPERATOR_TOKEN"], "from-env");
        assert_eq!(vars["ENABLE_SFS_WEB"], "true");
        assert_eq!(vars.len(), 3);
    }

    #[test]
    fn the_environment_alone_is_a_complete_configuration() {
        let vars = merge_vars(None, env(&[("OPERATOR_TOKEN", "from-env")])).unwrap();
        assert_eq!(vars.len(), 1);

        // A file without a [vars] table adds nothing.
        let (_scratch, path) = Scratch::file("empty.toml", "");
        assert!(merge_vars(Some(&path), env(&[])).unwrap().is_empty());
    }

    #[test]
    fn a_config_file_that_is_missing_or_malformed_stops_startup() {
        let missing = merge_vars(Some("/nonexistent/watchdog.toml"), env(&[])).unwrap_err();
        assert!(
            missing.starts_with("WATCHDOG_CONFIG could not be read: "),
            "{missing}"
        );

        for text in ["[vars\n", "[vars]\nPORT = 8787\n", "vars = \"all\"\n"] {
            let (_scratch, path) = Scratch::file("broken.toml", text);
            let invalid = merge_vars(Some(&path), env(&[])).unwrap_err();
            assert!(
                invalid.starts_with("WATCHDOG_CONFIG is not valid TOML: "),
                "{text:?}: {invalid}"
            );
        }
    }

    #[test]
    fn the_catalog_comes_from_one_place() {
        let vars = |pairs: &[(&str, &str)]| env(pairs).into_iter().collect::<HashMap<_, _>>();
        let (_scratch, path) = Scratch::file("catalog.json", "{\"projects\":[]}");

        assert_eq!(catalog_source(&vars(&[])), Ok(None));
        assert_eq!(
            catalog_source(&vars(&[("WATCHDOG_CATALOG", "{}")])),
            Ok(Some("{}".to_string()))
        );
        assert_eq!(
            catalog_source(&vars(&[("WATCHDOG_CATALOG_FILE", &path)])),
            Ok(Some("{\"projects\":[]}".to_string()))
        );
        assert_eq!(
            catalog_source(&vars(&[
                ("WATCHDOG_CATALOG", "{}"),
                ("WATCHDOG_CATALOG_FILE", &path),
            ])),
            Err("choose WATCHDOG_CATALOG or WATCHDOG_CATALOG_FILE".to_string())
        );
        let unreadable = catalog_source(&vars(&[(
            "WATCHDOG_CATALOG_FILE",
            "/nonexistent/catalog.json",
        )]))
        .unwrap_err();
        assert!(
            unreadable.starts_with("cannot read catalog: "),
            "{unreadable}"
        );
    }

    #[test]
    fn a_stored_revision_wins_over_the_file() {
        let vars = |pairs: &[(&str, &str)]| env(pairs).into_iter().collect::<HashMap<_, _>>();
        let (_scratch, path) = Scratch::file("catalog.json", "{\"projects\":[]}");
        let stored = r#"{"version":1,"projects":[],"monitors":[]}"#;
        let chosen =
            preferred_catalog(&vars(&[("WATCHDOG_CATALOG_FILE", &path)]), Some(stored)).unwrap();
        assert_eq!(chosen.as_deref(), Some(stored));
        assert_eq!(
            preferred_catalog(&vars(&[]), Some("")).unwrap_err(),
            "stored catalog revision is empty"
        );
        assert_eq!(preferred_catalog(&vars(&[]), None).unwrap(), None);
    }
}
