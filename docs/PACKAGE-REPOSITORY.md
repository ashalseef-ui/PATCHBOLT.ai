# Central package repository

## Scope

The package library is a central, content-addressed store. Operators can upload approved package file types (MSU, CAB, MSI, MSP and EXE) and review recent metadata. The server streams the upload to a unique staging file, computes SHA-256, compares it with the operator-supplied digest, and only then moves the content into its SHA-256-addressed location. Duplicate content is stored once.

A matching SHA-256 proves that the uploaded bytes match the supplied digest. It does **not** prove who published the file, that the file is safe, or that it is suitable for a particular endpoint. Every new artifact remains `Pending`; package upload does not authorize execution. The operator package library also exposes an on-demand stored-content recheck: it recomputes the on-disk SHA-256 and size, reports missing or altered bytes as an integrity failure, and writes an audit event. This check proves file integrity against the recorded digest only; it does not establish publisher identity or Authenticode trust. There is no package download or deployment endpoint in this milestone.

## Upload

The authenticated Operator API is:

```http
POST /api/packages?fileName=windows-update.msu&sha256=<64-hex-character-digest>
Content-Type: application/octet-stream

<raw package bytes>
```

The browser UI exposes the same operation. Obtain the digest from a trusted source, for example on a controlled Windows admin workstation:

```powershell
Get-FileHash -LiteralPath .\windows-update.msu -Algorithm SHA256
```

The application rejects empty bodies, unsupported or path-like filenames, invalid digests, and uploads larger than 4 GiB minus 1 byte. The server computes the digest independently; a mismatch leaves no package metadata and removes the staging file. The package repository's lower-level storage limit is 8 GiB, but the HTTP upload limit is constrained by IIS request filtering.

## IIS and filesystem configuration

The published IIS site's request-filtering configuration must allow the application upload limit. In the site's `web.config`, the relevant configuration is:

```xml
<system.webServer>
  <security>
    <requestFiltering>
      <requestLimits maxAllowedContentLength="4294967295" />
    </requestFiltering>
  </security>
</system.webServer>
```

Merge this setting into the ASP.NET Core publish-generated `web.config`; do not replace the generated `aspNetCore` process configuration. Verify that the IIS configuration section is unlocked and test a small upload before enabling larger files. Reverse proxies and network security appliances may impose a lower body-size limit.

Set `PatchBolt:PackageDirectory` to a dedicated data volume where practical. Grant write access only to the PatchBolt application-pool identity and Administrators; grant read access only to identities that need backup or controlled inspection. Do not place package storage under the web root or a user-writable directory. Back up package files and SQLite metadata together, and verify hashes after restore.

## Publisher policy decision rules

The application layer now has a pure, fail-closed publisher policy decision component. It requires a successful operating-system Authenticode trust result, an exact certificate thumbprint (40- or 64-hex form), an explicitly configured non-empty allowlist entry, and an exact allowed package extension. Wildcards, malformed entries, unsupported extensions and an empty allowlist reject the package. A malformed allowlist entry invalidates the policy rather than being silently ignored.

This component does not perform Authenticode verification, extract the signer, check revocation/timestamp, or change a package from Pending. The Windows trust verifier and its Windows integration tests are still required before the policy can be applied to uploaded files.

## Required next trust gates

Before any package can be selected for deployment:

1. Implement Windows Authenticode verification using the platform trust APIs, not certificate extraction alone.
2. Enforce an explicit, administrator-controlled publisher allowlist with exact certificate thumbprints and documented subject matching policy.
3. Record signer identity, thumbprint, timestamp, trust-chain/revocation result, verification time and rejection reason.
4. Re-verify the on-disk file hash before signature assessment and before any future deployment.
5. Keep unknown, expired, untrusted, revoked, tampered, unsigned and policy-mismatched packages rejected by default.
6. Review MSI/MSP and EXE publisher policies with the desktop project's existing installer safety controls before enabling deployment.
7. Add signature-policy tests and Windows integration tests using controlled test certificates.

Never add broad EDR exclusions. Package storage and signature verification must not silently alter endpoint services, firewall rules, GPOs or security controls.
