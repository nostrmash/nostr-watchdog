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
    let error = watchdog_native::config::reload_catalog(&file).unwrap_err();
    assert!(!error.contains(EXAMPLE), "{error}");
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));

    // A pasted key is an invalid binding. The refusal names the rule, not the key.
    let secret = "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    fs::write(&path, EXAMPLE.replace("ORDERS_BOT_NSEC", secret)).unwrap();
    let error = watchdog_native::config::reload_catalog(&file).unwrap_err();
    assert!(!error.contains("nsec1"), "{error}");
    assert!(!error.contains(secret), "{error}");
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));

    fs::write(&path, EXAMPLE.replace("\"version\": 1", "\"version\": 2")).unwrap();
    let error = watchdog_native::config::reload_catalog(&file).unwrap_err();
    assert_eq!(
        error,
        "catalog requires version 1 and nonempty projects and monitors"
    );
    assert!(catalog::monitors()
        .iter()
        .any(|monitor| monitor.id == "orders-api"));

    let inline = HashMap::from([("WATCHDOG_CATALOG".to_string(), EXAMPLE.to_string())]);
    let error = watchdog_native::config::reload_catalog(&inline).unwrap_err();
    assert!(error.contains("WATCHDOG_CATALOG_FILE"), "{error}");

    assert!(!watchdog_native::config::reload_catalog(&HashMap::new()).unwrap());
    let _ = fs::remove_dir_all(dir);
}
