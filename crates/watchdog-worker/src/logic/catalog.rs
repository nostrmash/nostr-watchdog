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

/// The body of `POST /v1/catalog` or `POST /v1/catalog/rollback`.
/// `document` is the JSON text, not a nested object.
pub(crate) struct CatalogCommand {
    pub rollback: Option<u64>,
    pub document: String,
    pub expected: Option<u64>,
}

pub(crate) fn parse_catalog_command(
    rollback: bool,
    body: &[u8],
) -> Result<CatalogCommand, &'static str> {
    let request: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "invalid_catalog_request")?;
    let expected = match request.get("expectedRevision") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Number(number)) => {
            Some(number.as_u64().ok_or("invalid_catalog_revision")?)
        }
        Some(_) => return Err("invalid_catalog_revision"),
    };
    if rollback {
        let revision = request
            .get("revision")
            .and_then(serde_json::Value::as_u64)
            .ok_or("invalid_catalog_revision")?;
        return Ok(CatalogCommand {
            rollback: Some(revision),
            document: String::new(),
            expected,
        });
    }
    let document = request
        .get("document")
        .and_then(serde_json::Value::as_str)
        .ok_or("catalog_document_must_be_text")?;
    Ok(CatalogCommand {
        rollback: None,
        document: document.to_string(),
        expected,
    })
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
    fn a_catalog_command_accepts_text_and_rejects_an_object() {
        let publish = parse_catalog_command(
            false,
            br#"{"document":"{\"version\":1}","expectedRevision":null}"#,
        )
        .unwrap();
        assert_eq!(publish.document, r#"{"version":1}"#);
        assert_eq!(publish.expected, None);
        assert!(parse_catalog_command(false, br#"{"document":{"version":1}}"#).is_err());
        let rollback =
            parse_catalog_command(true, br#"{"revision":1,"expectedRevision":2}"#).unwrap();
        assert_eq!(rollback.rollback, Some(1));
        assert_eq!(rollback.expected, Some(2));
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
