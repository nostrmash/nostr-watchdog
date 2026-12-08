//! A catalog file can replace the running catalog, and a file that does not
//! validate leaves that catalog in place. This is its own process because the
//! catalog is process-wide.

use std::collections::HashMap;
use std::fs;

use watchdog_core::catalog;

const EXAMPLE: &str = include_str!("../../../examples/orders/catalog.json");

#[test]
fn a_rejected_file_leaves_the_running_catalog() {
    let dir = std::env::temp_dir().join(format!("watchdog-reload-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("catalog.json");
    fs::write(&path, EXAMPLE).unwrap();
    let file = HashMap::from([(
        "WATCHDOG_CATALOG_FILE".to_string(),
        path.display().to_string(),
    )]);

    assert!(watchdog_native::config::reload_catalog(&file).unwrap());
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));
    assert!(!watchdog_native::config::reload_catalog(&file).unwrap());

    fs::write(&path, "{").unwrap();
    assert!(watchdog_native::config::reload_catalog(&file).is_err());
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));

    let inline = HashMap::from([("WATCHDOG_CATALOG".to_string(), EXAMPLE.to_string())]);
    let error = watchdog_native::config::reload_catalog(&inline).unwrap_err();
    assert!(error.contains("WATCHDOG_CATALOG_FILE"), "{error}");

    assert!(!watchdog_native::config::reload_catalog(&HashMap::new()).unwrap());
    let _ = fs::remove_dir_all(dir);
}
