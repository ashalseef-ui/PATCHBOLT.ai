# Active Directory inventory import

The discovery preview is read-only. An Operator can select computer objects and explicitly request import.

Before import, the server performs a new Active Directory discovery using the configured search base and stale-account policy. Browser-supplied computer names, distinguished names, and operating-system values are not trusted; the selected AD object GUIDs are matched against the fresh result.

The SQLite inventory stores the AD object GUID and distinguished name. Import protects identity in both directions:

- If a hostname already belongs to a different AD object GUID, the import reports a conflict and does not overwrite it.
- If an AD object GUID is already assigned to a different hostname, the import reports a conflict and does not move it automatically.
- Re-importing the same hostname with the same AD object GUID refreshes its AD metadata.

The import does not contact endpoints, verify endpoint identity over the network, scan for updates, or deploy patches. An imported endpoint remains in the Discovered state and its identity status means only that the AD object identity matched.

The inventory schema adds object_guid, distinguished_name, last_discovered_utc, and identity_status columns to the existing devices table. Existing rows are retained and default to Unverified; no existing scan state is discarded.
