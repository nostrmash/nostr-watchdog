//! Which catalog text the Worker installs. A published revision wins.

/// The catalog to install. A published stored revision wins over the
/// environment and the built-in catalog. An empty stored document is refused
/// so the caller does not fall through to `WATCHDOG_CATALOG`.
pub(crate) fn preferred_catalog<'a>(
    published: Option<&'a str>,
    environment: Option<&'a str>,
) -> Result<Option<&'a str>, &'static str> {
    match published {
        Some("") => Err("stored catalog revision is empty"),
        Some(document) => Ok(Some(document)),
        None => Ok(environment),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_published_revision_wins_over_the_environment() {
        let stored = r#"{"version":1}"#;
        let environment = r#"{"version":1,"projects":[]}"#;
        assert_eq!(
            preferred_catalog(Some(stored), Some(environment)).unwrap(),
            Some(stored)
        );
    }

    #[test]
    fn an_empty_published_revision_does_not_fall_through() {
        assert_eq!(
            preferred_catalog(Some(""), Some(r#"{"version":1}"#)).unwrap_err(),
            "stored catalog revision is empty"
        );
    }

    #[test]
    fn no_published_revision_uses_the_environment_or_the_built_in_catalog() {
        assert_eq!(
            preferred_catalog(None, Some("{\"version\":1}")).unwrap(),
            Some("{\"version\":1}")
        );
        assert_eq!(preferred_catalog(None, None).unwrap(), None);
    }
}
