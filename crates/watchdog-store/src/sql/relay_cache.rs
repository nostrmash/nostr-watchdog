//! Cached NIP-17 inbox relay lists, one row per recipient.

statements! {
    /// Stores the inbox relay list found for a recipient, or the fact that none was found.
    SAVE = "INSERT INTO relay_list_cache (pubkey, relays_json, fetched_at, expires_at, negative)
VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT(pubkey) DO UPDATE SET
  relays_json = excluded.relays_json,
  fetched_at = excluded.fetched_at,
  expires_at = excluded.expires_at,
  negative = excluded.negative";

    /// The cached relay list for a recipient, when it has not expired.
    FRESH = "SELECT relays_json, negative FROM relay_list_cache WHERE pubkey = ?1 AND expires_at > ?2";

    /// The last relay list found for a recipient, whether or not it has expired.
    REMEMBERED = "SELECT relays_json FROM relay_list_cache WHERE pubkey = ?1 AND negative = 0";

    /// Removes expired records that a recipient has no relay list.
    PRUNE_NEGATIVE = "DELETE FROM relay_list_cache WHERE negative = 1 AND expires_at < ?1";
}
