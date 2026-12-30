# Active Directory inventory and identity lifecycle

The discovery preview is read-only. An Operator can select computer objects and explicitly request import.

Before import, the server performs a new Active Directory discovery using the configured search base and stale-account policy. Browser-supplied computer names, distinguished names, and operating-system values are not trusted; the selected AD object GUIDs are matched against the fresh result.

## Identity protections

The SQLite inventory stores the AD object GUID, distinguished name, and the AD operatingSystemVersion value when available. The version string is searchable and included in inventory CSV output; it is not treated as independently verified endpoint build evidence. Import protects identity in both directions:

- If a hostname already belongs to a different non-empty AD object GUID, import reports a conflict and does not replace the existing identity.
- If an AD object GUID is already assigned to a different hostname, import reports a conflict and does not move it automatically.
- Re-importing the same hostname with the same AD object GUID refreshes its AD metadata.
- A legacy inventory row with no AD GUID has its prior scan state and network metadata cleared when an AD identity is first associated. It is not treated as independently verified endpoint identity.

Hostname reuse follows the desktop safety model: a different AD object GUID is refused until an Administrator explicitly retires the currently recorded identity. Retirement requires the expected current GUID as a concurrency precondition, is audited, marks the prior identity as Retired, and clears patch status, last scan time, IP and subnet data. The administrator must then refresh AD discovery and explicitly import the replacement identity. The previous identity remains in the identity-history table. No automatic replacement occurs.

Administrators can view the current and retired AD identities from the inventory. Administrators can also save, load and delete shared inventory filter views; each view records its creator and the combined hostname/IP, OS, subnet, patch-status and identity-status filters. Users with the Viewer role can export the currently filtered inventory to UTF-8 CSV. Exported fields include AD object GUID and identity status, but not the distinguished name; formula-like cells are neutralized and each export is audited. The history records AD object identity evidence only; it does not prove the physical endpoint identity. Independent endpoint verification, including hardware UUID evidence and dummy OEM UUID rejection, remains a separate unfinished gate.

## Boundaries

The import does not contact endpoints, verify endpoint identity over the network, scan for updates, or deploy patches. An imported endpoint remains in the Discovered state and its identity status means only that the AD object identity matched.

Schema migration version 2 creates the device_identity_history table and backfills current AD identity records from version 1 inventory rows. Migration runs in a SQLite write transaction and is idempotent.
