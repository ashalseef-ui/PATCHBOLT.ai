const byId = id => document.getElementById(id);
let currentSession = null;
let currentDiscovery = [];
let currentHistoryHostname = null;
let currentIdentityGuid = null;
let currentSavedViews = [];
const selectedScanTargets = new Map();
let antiforgeryToken = null;
async function getAntiforgeryToken() {
  if (antiforgeryToken) return antiforgeryToken;
  const response = await fetch('/api/antiforgery/token');
  if (!response.ok) throw new Error('Unable to obtain an antiforgery token: ' + response.status);
  const result = await response.json();
  antiforgeryToken = result.requestToken;
  if (!antiforgeryToken) throw new Error('The server did not issue an antiforgery token.');
  return antiforgeryToken;
}
async function fetchWithAntiforgery(url, options) {
  const requestOptions = { ...(options || {}) };
  const method = (requestOptions.method || 'GET').toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS', 'TRACE'].includes(method)) return fetch(url, requestOptions);

  const send = async () => {
    const headers = new Headers(requestOptions.headers || {});
    headers.set('RequestVerificationToken', await getAntiforgeryToken());
    return fetch(url, { ...requestOptions, headers });
  };

  let response = await send();
  if (response.status === 400) {
    let antiforgeryRejected = false;
    try {
      antiforgeryRejected = (await response.clone().json()).error ===
        'A valid same-origin antiforgery token is required.';
    } catch { }
    if (antiforgeryRejected) {
      antiforgeryToken = null;
      response = await send();
    }
  }
  return response;
}
async function json(url, options) {
  const response = await fetchWithAntiforgery(url, options);
  if (!response.ok) {
    let detail = '';
    try { detail = (await response.json()).error || ''; } catch { }
    throw new Error(detail || (response.status === 403 ? 'Your domain account is not assigned the required PatchBolt role.' : 'Request failed: ' + response.status));
  }
  return response.json();
}
function updateSelection() {
  const selected = document.querySelectorAll('.discovery-select:checked').length;
  byId('selection-count').textContent = selected + ' selected';
  byId('import-selected').disabled = selected === 0 || !currentSession?.canOperate;
}
async function loadDevices() {
  const params = new URLSearchParams();
  const values = { search: byId('inventory-search').value, operatingSystem: byId('inventory-os').value,
    subnet: byId('inventory-subnet').value, role: byId('inventory-role').value, build: byId('inventory-build').value,
    edition: byId('inventory-edition').value, lifecycleStatus: byId('inventory-lifecycle').value, status: byId('inventory-status').value,
    identityStatus: byId('inventory-identity').value,
    scanState: byId('inventory-scan-state').value,
    scanAge: byId('inventory-scan-age').value };
  for (const [key, value] of Object.entries(values)) if (value.trim()) params.set(key, value.trim());
  const devices = await json('/api/devices?' + params.toString());
  byId('device-count').textContent = devices.length + ' MATCHING DEVICES';
  const body = byId('devices'); body.replaceChildren();
  if (!devices.length) {
    const row = document.createElement('tr'), cell = document.createElement('td');
    cell.colSpan = 10; cell.className = 'empty'; cell.textContent = 'No devices match these filters.';
    row.append(cell); body.append(row); return;
  }
  const groupBy = byId('inventory-group').value;
  const grouped = new Map();
  if (groupBy) {
    for (const device of devices) {
      const groupName = device[groupBy] || 'Unknown / not recorded';
      if (!grouped.has(groupName)) grouped.set(groupName, []);
      grouped.get(groupName).push(device);
    }
  } else {
    grouped.set('', devices);
  }
  const groupNames = [...grouped.keys()].sort((a, b) => a.localeCompare(b));
  for (const groupName of groupNames) {
    if (groupBy) {
      const groupRow = document.createElement('tr');
      groupRow.className = 'inventory-group-row';
      const groupCell = document.createElement('td');
      groupCell.colSpan = 10;
      groupCell.textContent = groupName + ' · ' + grouped.get(groupName).length + ' endpoint(s)';
      groupRow.append(groupCell); body.append(groupRow);
    }
    for (const device of grouped.get(groupName)) {
      const row = document.createElement('tr');
      for (const value of [device.hostname, device.role || 'Unknown', device.operatingSystemVersion ? device.operatingSystem + ' · ' + device.operatingSystemVersion : device.operatingSystem]) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const lifecycleCell = document.createElement('td');
      const lifecycleLabels = {
        Supported: 'Supported',
        EndOfSupport: 'End of support',
        ExtendedSecurityUpdatesUnverified: 'ESU unverified',
        SpecialLifecycleReview: 'Special lifecycle review',
        Unknown: 'Unknown'
      };
      const lifecycleStatus = device.lifecycleStatus || 'Unknown';
      const lifecycleDate = device.lifecycleSupportEndDate
        ? (lifecycleStatus === 'EndOfSupport' ? ' · ended ' : ' · through ') + device.lifecycleSupportEndDate
        : '';
      lifecycleCell.textContent = (lifecycleLabels[lifecycleStatus] || 'Unknown') + lifecycleDate + ' · AD-reported';
      lifecycleCell.title = (device.lifecycleMessage || 'Lifecycle assessment unavailable') + ' ' +
        (device.lifecycleEvidence || 'Based on AD-reported OS data; live endpoint verification is pending.');
      row.append(lifecycleCell);
      for (const value of [device.ipAddress, device.status,
        device.lastScanUtc ? new Date(device.lastScanUtc).toISOString().replace('T',' ').replace('Z','') : '—']) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const scanCell = document.createElement('td');
      const scanButton = document.createElement('button');
      scanButton.type = 'button'; scanButton.className = 'history-button';
      scanButton.textContent = device.lastSuccessfulScanId ? 'View latest scan' : 'No scan report';
      scanButton.disabled = !device.lastSuccessfulScanId;
      if (device.lastSuccessfulScanId) scanButton.addEventListener('click', () => loadLatestScan(device.hostname));
      scanCell.append(scanButton); row.append(scanCell);
      const historyCell = document.createElement('td');
      if (currentSession?.isAdministrator) {
        const historyButton = document.createElement('button');
        historyButton.type = 'button'; historyButton.className = 'history-button';
        historyButton.textContent = 'View history';
        historyButton.addEventListener('click', () => loadIdentityHistory(device.hostname));
        historyCell.append(historyButton);
      } else {
        historyCell.textContent = 'Admin only';
      }
      row.append(historyCell);
      const queueCell = document.createElement('td');
      const queueButton = document.createElement('button');
      queueButton.type = 'button'; queueButton.className = 'history-button';
      const canSelect = currentSession?.canOperate && device.objectGuid;
      queueButton.disabled = !canSelect;
      queueButton.textContent = selectedScanTargets.has(device.hostname) ? 'Remove from scan' : canSelect ? 'Add to scan' : 'Identity unavailable';
      if (canSelect) queueButton.addEventListener('click', () => toggleScanTarget(device));
      queueCell.append(queueButton); row.append(queueCell);
      body.append(row);
    }
  }
}
function updateScanSelection() {
  const count = selectedScanTargets.size;
  byId('scan-selection-count').textContent = count + ' endpoint(s) selected';
  byId('queue-scan').disabled = count === 0 || !currentSession?.canOperate;
  byId('clear-scan-selection').disabled = count === 0;
  byId('scan-queue-message').textContent = count
    ? [...selectedScanTargets.keys()].join(', ')
    : 'Use the “Add to scan” action in the endpoint inventory to select targets.';
}
function toggleScanTarget(device) {
  if (!device?.hostname || !device.objectGuid) return;
  if (selectedScanTargets.has(device.hostname)) selectedScanTargets.delete(device.hostname);
  else selectedScanTargets.set(device.hostname, device.objectGuid);
  updateScanSelection();
  loadDevices();
}
async function queueManualScan() {
  if (!currentSession?.canOperate || selectedScanTargets.size === 0) return;
  const type = byId('scan-type').value;
  const targets = [...selectedScanTargets].map(([hostname, adObjectGuid]) => ({ hostname, adObjectGuid }));
  if (!confirm('Create a ' + (type === 'OnlineScan' ? 'online' : 'offline') +
      ' scan request for ' + targets.length + ' endpoint(s)? Microsoft lifecycle data will be refreshed first. No endpoint execution is currently enabled.')) return;
  const button = byId('queue-scan');
  button.disabled = true; button.textContent = 'Queuing…';
  byId('scan-queue-message').textContent = 'Refreshing Microsoft lifecycle data and validating endpoint identities before recording the request…';
  try {
    const result = await json('/api/jobs/manual-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, targets })
    });
    selectedScanTargets.clear();
    updateScanSelection();
    byId('scan-queue-message').textContent = 'Request recorded: ' + result.id +
      ' · ' + result.targetCount + ' endpoint(s). ' + result.message;
    await loadJobs();
  } catch (error) {
    byId('scan-queue-message').textContent = 'Scan request was not queued: ' + error.message;
  } finally {
    button.textContent = 'Queue scan request';
    updateScanSelection();
  }
}
async function loadLatestScan(hostname) {
  const panel = byId('latest-scan-panel');
  const message = byId('latest-scan-message');
  const updatesBody = byId('latest-scan-updates');
  panel.hidden = false;
  byId('latest-scan-title').textContent = 'Latest successful scan · ' + hostname;
  message.textContent = 'Loading persisted scan result and lifecycle provenance…';
  updatesBody.replaceChildren();
  byId('latest-scan-summary').replaceChildren();
  byId('latest-scan-policy').textContent = 'Update policy evidence not loaded.';
  try {
    const report = await json('/api/devices/' + encodeURIComponent(hostname) + '/latest-scan');
    const result = report.result;
    const summary = [
      ['Collected (UTC)', new Date(report.collectedUtc).toISOString()],
      ['Persisted (UTC)', new Date(report.persistedUtc).toISOString()],
      ['Scan mode', report.scanMode],
      ['Operating system', result.operatingSystem + ' · ' + result.edition],
      ['Version / build', result.version + ' · ' + result.build],
      ['Pending reboot', result.pendingReboot ? 'Yes' : 'No'],
      ['Missing updates', String(result.updates.length)],
      ['Lifecycle assessment', report.lifecycleStatus + ' · ' + (report.lifecycleSupportEndDate || 'no support end date')],
      ['Catalogue snapshot', report.lifecycleSnapshotId + ' · SHA-256 ' + report.lifecycleSnapshotSha256],
      ['Catalogue retrieved (UTC)', new Date(report.lifecycleSnapshotRetrievedUtc).toISOString()],
      ['Catalogue source', report.lifecycleSnapshotSourceUrl]
    ];
    for (const [label, value] of summary) {
      const row = document.createElement('tr');
      const heading = document.createElement('th'); heading.textContent = label;
      const cell = document.createElement('td'); cell.textContent = value || '—';
      row.append(heading, cell); byId('latest-scan-summary').append(row);
    }
    const policy = result.updatePolicy;
    byId('latest-scan-policy').textContent = policy
      ? 'Status: ' + policy.status + ' · Windows Update service: ' + policy.serviceState +
        ' (' + policy.serviceStartMode + ') · WSUS: ' + (policy.useWsus == null ? 'unknown' : policy.useWsus ? 'enabled' : 'not configured') +
        ' · Execution identity: ' + policy.executionIdentity +
        ' · Elevated: ' + (policy.executionTokenElevated == null ? 'unknown' : policy.executionTokenElevated ? 'yes' : 'no') +
        ' · Automatic updates disabled: ' + (policy.automaticUpdatesDisabled == null ? 'unknown' : policy.automaticUpdatesDisabled ? 'yes' : 'no') +
        ' · Windows Update access disabled: ' + (policy.windowsUpdateAccessDisabled == null ? 'unknown' : policy.windowsUpdateAccessDisabled ? 'yes' : 'no')
      : 'No Windows Update policy snapshot was included in this scan.';
    for (const update of result.updates.slice(0, 100)) {
      const row = document.createElement('tr');
      for (const value of [update.knowledgeBase || '—', update.title, update.severity || '—']) {
        const cell = document.createElement('td'); cell.textContent = value; row.append(cell);
      }
      updatesBody.append(row);
    }
    if (!result.updates.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 3; cell.className = 'empty'; cell.textContent = 'No missing updates were reported by this scan.';
      row.append(cell); updatesBody.append(row);
    }
    message.textContent = result.updates.length > 100
      ? 'Showing the first 100 of ' + result.updates.length + ' missing updates. This is a persisted successful scan report, not a live endpoint query.'
      : result.updates.length + ' missing update(s) · persisted successful scan report, not a live endpoint query.';
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    message.textContent = error.message === 'Request failed: 404'
      ? 'No successful scan report is available for this endpoint.'
      : error.message;
  }
}
async function loadIdentityHistory(hostname) {
  const panel = byId('identity-history-panel');
  const message = byId('identity-history-message');
  panel.hidden = false;
  byId('identity-history-title').textContent = 'Identity history · ' + hostname;
  message.textContent = 'Loading identity history…';
  const body = byId('identity-history-events'); body.replaceChildren();
  try {
    const events = await json('/api/devices/' + encodeURIComponent(hostname) + '/identity-history');
    currentHistoryHostname = hostname;
    const currentIdentity = events.find(item => item.lifecycleState === 'Current');
    currentIdentityGuid = currentIdentity?.objectGuid || null;
    byId('retire-identity').hidden = !currentIdentityGuid;
    for (const item of events) {
      const row = document.createElement('tr');
      const values = [item.objectGuid, item.distinguishedName, item.operatingSystem,
        new Date(item.firstSeenUtc).toISOString().replace('T',' ').replace('Z',''),
        new Date(item.lastSeenUtc).toISOString().replace('T',' ').replace('Z',''),
        item.retiredUtc ? new Date(item.retiredUtc).toISOString().replace('T',' ').replace('Z','') : '—',
        item.lifecycleState];
      for (const value of values) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      body.append(row);
    }
    if (!events.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 7; cell.className = 'empty'; cell.textContent = 'No AD identity history recorded for this hostname.';
      row.append(cell); body.append(row);
    }
    message.textContent = events.length + ' identity record(s) · newest first · history is directory identity evidence only.';
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    message.textContent = error.message;
  }
}
async function retireCurrentIdentity() {
  if (!currentHistoryHostname || !currentIdentityGuid) return;
  const hostname = currentHistoryHostname;
  const expectedObjectGuid = currentIdentityGuid;
  const confirmed = confirm(
    'Retire the current AD identity for ' + hostname + '?\n\n' +
    'This is an explicit administrative action. Existing scan state and network metadata will be cleared. ' +
    'The old AD identity will remain in history. You must re-run AD discovery and explicitly import the replacement. ' +
    'This does not prove the physical endpoint identity.'
  );
  if (!confirmed) return;
  const button = byId('retire-identity');
  button.disabled = true; button.textContent = 'Retiring…';
  try {
    await json('/api/inventory/retire-identity', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostname, expectedObjectGuid })
    });
    await loadDevices();
    await loadIdentityHistory(hostname);
    byId('identity-history-message').textContent =
      'Previous identity retired. Refresh AD discovery, then explicitly import the replacement identity.';
  } catch (error) {
    byId('identity-history-message').textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Retire current identity';
  }
}
async function loadSavedViews() {
  if (!currentSession?.isAdministrator) return;
  const controls = byId('saved-view-controls');
  controls.hidden = false;
  const views = await json('/api/inventory/views');
  currentSavedViews = views;
  const select = byId('saved-inventory-views');
  const selected = select.value;
  select.replaceChildren();
  const placeholder = document.createElement('option');
  placeholder.value = ''; placeholder.textContent = 'Select a shared view…'; select.append(placeholder);
  for (const view of views) {
    const option = document.createElement('option');
    option.value = view.id;
    option.textContent = view.name + ' · ' + view.createdBy;
    select.append(option);
  }
  select.value = views.some(view => view.id === selected) ? selected : '';
  byId('delete-inventory-view').disabled = !select.value;
}
function applySavedInventoryView(id) {
  const view = currentSavedViews.find(item => item.id === id);
  byId('delete-inventory-view').disabled = !view;
  if (!view) return;
  const filter = view.filter;
  byId('inventory-search').value = filter.search || '';
  byId('inventory-os').value = filter.operatingSystem || '';
  byId('inventory-subnet').value = filter.subnet || '';
  byId('inventory-build').value = filter.build || '';
  byId('inventory-edition').value = filter.edition || '';
  byId('inventory-lifecycle').value = filter.lifecycleStatus || '';
  byId('inventory-role').value = filter.role || '';
  byId('inventory-status').value = filter.status || '';
  byId('inventory-identity').value = filter.identityStatus || '';
  byId('inventory-scan-state').value = filter.scanState || '';
  byId('inventory-scan-age').value = filter.scanAge || '';
  loadDevices();
}
async function saveInventoryView() {
  const name = byId('saved-view-name').value.trim();
  if (name.length < 2 || name.length > 64) {
    byId('saved-view-name').focus();
    byId('saved-view-name').setCustomValidity('Enter a name between 2 and 64 characters.');
    byId('saved-view-name').reportValidity();
    return;
  }
  byId('saved-view-name').setCustomValidity('');
  const button = byId('save-inventory-view');
  button.disabled = true; button.textContent = 'Saving…';
  try {
    const saved = await json('/api/inventory/views', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        search: byId('inventory-search').value,
        operatingSystem: byId('inventory-os').value,
        subnet: byId('inventory-subnet').value,
        build: byId('inventory-build').value,
        edition: byId('inventory-edition').value,
        lifecycleStatus: byId('inventory-lifecycle').value,
        role: byId('inventory-role').value,
        status: byId('inventory-status').value,
        identityStatus: byId('inventory-identity').value,
        scanState: byId('inventory-scan-state').value,
        scanAge: byId('inventory-scan-age').value
      })
    });
    byId('saved-view-name').value = '';
    await loadSavedViews();
    byId('saved-inventory-views').value = saved.id;
    applySavedInventoryView(saved.id);
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false; button.textContent = 'Save shared view';
  }
}
async function deleteInventoryView() {
  const id = byId('saved-inventory-views').value;
  const view = currentSavedViews.find(item => item.id === id);
  if (!view || !confirm('Delete the shared inventory view "' + view.name + '" for all administrators?')) return;
  const button = byId('delete-inventory-view');
  button.disabled = true; button.textContent = 'Deleting…';
  try {
    await json('/api/inventory/views/' + encodeURIComponent(id), { method: 'DELETE' });
    await loadSavedViews();
  } catch (error) {
    alert(error.message);
  } finally {
    button.textContent = 'Delete selected view';
    button.disabled = !byId('saved-inventory-views').value;
  }
}
async function loadPackages() {
  if (!currentSession?.canOperate) return;
  const message = byId('package-message');
  message.textContent = 'Loading central package library…';
  try {
    const artifacts = await json('/api/packages?take=100');
    const body = byId('package-events'); body.replaceChildren();
    for (const artifact of artifacts) {
      const row = document.createElement('tr');
      const values = [
        artifact.fileName,
        formatBytes(artifact.sizeBytes),
        artifact.sha256,
        artifact.importedBy,
        new Date(artifact.importedUtc).toISOString().replace('T',' ').replace('Z',''),
        artifact.signatureStatus === 'Verified' ? 'Verified' : artifact.signatureStatus === 'Rejected' ? 'Rejected' : 'Pending'
      ];
      for (const value of values) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const integrityCell = document.createElement('td');
      const integrityButton = document.createElement('button');
      integrityButton.type = 'button'; integrityButton.textContent = 'Recheck hash';
      integrityButton.addEventListener('click', () => verifyPackageIntegrity(artifact.id, integrityButton));
      integrityCell.append(integrityButton); row.append(integrityCell);

      const actionCell = document.createElement('td');
      if (currentSession.isAdministrator) {
        const signatureButton = document.createElement('button');
        signatureButton.type = 'button';
        signatureButton.textContent = artifact.signatureStatus === 'Verified' ? 'Reverify Authenticode' : 'Verify Authenticode';
        signatureButton.title = 'Run administrator-only Windows Authenticode and publisher-policy verification.';
        signatureButton.addEventListener('click', () => verifyPackageSignature(artifact.id, signatureButton));
        actionCell.append(signatureButton);
      } else {
        actionCell.textContent = 'Administrator only';
      }
      row.append(actionCell); body.append(row);
    }
    if (!artifacts.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 8; cell.className = 'empty'; cell.textContent = 'No package artifacts have been uploaded.';
      row.append(cell); body.append(row);
    }
    message.textContent = artifacts.length + ' package(s) shown · SHA-256 integrity can be rechecked; administrators can run Authenticode verification. Verified packages are not automatically approved for deployment.';
  } catch (error) {
    message.textContent = error.message;
  }
}
async function verifyPackageIntegrity(id, button) {
  button.disabled = true; button.textContent = 'Checking…';
  const message = byId('package-message');
  try {
    const response = await fetchWithAntiforgery('/api/packages/' + encodeURIComponent(id) + '/verify-integrity', {
      method: 'POST'
    });
    const result = await response.json();
    if (!response.ok || !result.isIntact) {
      message.textContent = 'INTEGRITY CHECK FAILED · ' + (result.actualSha256 || 'file missing') +
        ' · expected ' + result.expectedSha256 + '. Do not use this package.';
      return;
    }
    message.textContent = 'Integrity check passed: stored bytes match the recorded SHA-256. Authenticode trust is evaluated separately; passing either check does not authorize deployment.';
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Recheck hash';
  }
}
async function verifyPackageSignature(id, button) {
  if (!currentSession?.isAdministrator) return;
  button.disabled = true; button.textContent = 'Verifying…';
  const message = byId('package-message');
  try {
    const response = await fetchWithAntiforgery('/api/packages/' + encodeURIComponent(id) + '/verify-signature', {
      method: 'POST'
    });
    const result = await response.json();
    await loadPackages();
    const evidence = [
      'Authenticode result: ' + (result.signatureStatus || 'Unknown'),
      result.code || '',
      result.message || result.error || '',
      'OS trust: ' + (result.operatingSystemTrustValid ? 'valid' : 'not valid'),
      'Package bytes unchanged: ' + (result.artifactBytesUnchanged ? 'yes' : 'no'),
      'Publisher policy: ' + (result.publisherPolicyAccepted ? 'accepted' : 'not accepted'),
      result.signerSubject ? 'Signer: ' + result.signerSubject : 'Signer: unavailable',
      result.signerThumbprint ? 'Thumbprint: ' + result.signerThumbprint : '',
      result.checkedUtc ? 'Checked (UTC): ' + new Date(result.checkedUtc).toISOString() : ''
    ].filter(Boolean).join(' · ');
    message.textContent = response.ok && result.signatureStatus === 'Verified'
      ? evidence + ' · This does not approve or enable deployment.'
      : evidence + ' · Package remains blocked from deployment.';
  } catch (error) {
    message.textContent = 'Authenticode verification could not be completed: ' + error.message;
  } finally {
    button.disabled = false; button.textContent = 'Verify Authenticode';
  }
}
function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  const units = ['B','KB','MB','GB'];
  let value = bytes, unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return value.toFixed(unit ? 1 : 0) + ' ' + units[unit];
}
async function uploadPackage(event) {
  event.preventDefault();
  const file = byId('package-file').files[0];
  const digest = byId('package-sha256').value.trim();
  if (!file || !/^[a-f0-9]{64}$/i.test(digest)) {
    byId('package-message').textContent = 'Choose a package file and enter its 64-character SHA-256 digest.';
    return;
  }
  if (file.size > 4294967295) {
    byId('package-message').textContent = 'The web upload limit is 4 GiB minus 1 byte. Use an approved offline import process for larger files.';
    return;
  }
  const button = byId('upload-package');
  button.disabled = true; button.textContent = 'Uploading…';
  byId('package-message').textContent = 'Uploading package and calculating SHA-256 on the server. Do not close this page.';
  try {
    const query = new URLSearchParams({ fileName: file.name, sha256: digest });
    const saved = await json('/api/packages?' + query.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file
    });
    byId('package-message').textContent =
      saved.fileName + ' stored successfully. SHA-256 matched. Signature status is Pending; it is not approved for deployment.';
    byId('package-upload').reset();
    await loadPackages();
  } catch (error) {
    byId('package-message').textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Upload and verify hash';
  }
}
async function cancelManualJob(jobId) {
  if (!jobId) return;
  if (!confirm('Cancel this queued job or request that its worker stop? No endpoint action is currently enabled.')) return;
  try {
    const result = await json('/api/jobs/' + encodeURIComponent(jobId) + '/cancel', { method: 'POST' });
    byId('jobs-message').textContent = result.outcome;
    await loadJobs();
  } catch (error) {
    byId('jobs-message').textContent = error.message;
  }
}
async function loadJobs() {
  if (!currentSession?.canOperate) return;
  const message = byId('jobs-message');
  message.textContent = 'Loading your recent manual job records…';
  try {
    const jobs = await json('/api/jobs?take=50');
    const body = byId('job-events'); body.replaceChildren();
    for (const job of jobs) {
      const row = document.createElement('tr');
      const targets = job.targets || [];
      const progress = targets.length
        ? Math.round(targets.reduce((sum, target) => sum + (target.progressPercent || 0), 0) / targets.length)
        : 0;
      const values = [
        new Date(job.createdUtc).toISOString().replace('T',' ').replace('Z',''),
        job.id,
        job.type,
        job.state,
        job.requestedBy,
        targets.length + ' target(s) · ' + progress + '% reported',
        job.outcome || 'Queue record only'
      ];
      for (const value of values) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const actionCell = document.createElement('td');
      const viewTargets = document.createElement('button');
      viewTargets.type = 'button'; viewTargets.className = 'history-button';
      viewTargets.textContent = 'View targets';
      const targetRow = document.createElement('tr');
      targetRow.hidden = true;
      const targetCell = document.createElement('td');
      targetCell.colSpan = 8;
      const targetTable = document.createElement('table');
      targetTable.className = 'nested-table';
      const targetHead = document.createElement('thead');
      const targetHeader = document.createElement('tr');
      for (const label of ['ENDPOINT', 'STATE', 'PROGRESS', 'MESSAGE', 'OUTCOME']) {
        const heading = document.createElement('th'); heading.textContent = label; targetHeader.append(heading);
      }
      targetHead.append(targetHeader);
      const targetBody = document.createElement('tbody');
      for (const target of targets) {
        const targetLine = document.createElement('tr');
        for (const value of [target.hostname, target.state,
          (target.progressPercent || 0) + '%',
          target.progressMessage || '—',
          target.outcome || '—']) {
          const cell = document.createElement('td'); cell.textContent = value; targetLine.append(cell);
        }
        targetBody.append(targetLine);
      }
      targetTable.append(targetHead, targetBody);
      targetCell.append(targetTable);
      targetRow.append(targetCell);
      viewTargets.addEventListener('click', () => {
        targetRow.hidden = !targetRow.hidden;
        viewTargets.textContent = targetRow.hidden ? 'View targets' : 'Hide targets';
      });
      actionCell.append(viewTargets);
      if (job.state === 'Queued' || job.state === 'Running') {
        const stop = document.createElement('button');
        stop.type = 'button'; stop.className = 'history-button';
        stop.textContent = job.state === 'Queued' ? 'Cancel queued job' : 'Request stop';
        stop.addEventListener('click', () => cancelManualJob(job.id));
        actionCell.append(stop);
      } else if (job.state === 'StopRequested') {
        const status = document.createElement('div'); status.textContent = 'Stop requested'; actionCell.append(status);
      }
      row.append(actionCell);
      body.append(row, targetRow);
    }
    if (!jobs.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 8; cell.className = 'empty'; cell.textContent = 'No manual job records found.';
      row.append(cell); body.append(row);
    }
    message.textContent = jobs.length + ' job(s) shown · maximum 50 · newest first. Queue records do not indicate endpoint execution.';
  } catch (error) {
    message.textContent = error.message;
  }
}
function formatJobTime(value) {
  return value ? new Date(value).toISOString().replace('T', ' ').replace('Z', '') : '—';
}
let adminJobFilters = null;
let adminJobNextSkip = null;
function readAdminJobFilters() {
  const from = byId('admin-job-from').value;
  const to = byId('admin-job-to').value;
  if (from && !/^\d{4}-\d{2}-\d{2}$/.test(from)) throw new Error('Enter a valid start date.');
  if (to && !/^\d{4}-\d{2}-\d{2}$/.test(to)) throw new Error('Enter a valid end date.');
  if (from && to && from > to) throw new Error('The start date must be on or before the end date.');
  return {
    search: byId('admin-job-search').value.trim(),
    type: byId('admin-job-type').value,
    state: byId('admin-job-state').value,
    actor: byId('admin-job-actor').value.trim(),
    target: byId('admin-job-target').value.trim(),
    from, to
  };
}
async function loadAdminJobs(options = {}) {
  if (!currentSession?.isAdministrator) return;
  const append = options.append === true;
  const message = byId('admin-jobs-message');
  if (!append) {
    try { adminJobFilters = readAdminJobFilters(); }
    catch (error) { message.textContent = error.message; return; }
    adminJobNextSkip = 0;
  }
  if (append && adminJobNextSkip == null) return;
  message.textContent = append ? 'Loading more persisted jobs…' : 'Loading persisted manual jobs…';
  const params = new URLSearchParams({ take: '100', skip: String(append ? adminJobNextSkip : 0) });
  for (const [key, value] of Object.entries(adminJobFilters || {})) if (value) params.set(key, value);
  const older = byId('load-more-admin-jobs');
  older.disabled = true;
  try {
    const page = await json('/api/admin/manual-jobs?' + params.toString());
    const jobs = page.jobs || [];
    const body = byId('admin-job-events');
    if (!append) body.replaceChildren();
    for (const job of jobs) {
      const row = document.createElement('tr');
      const values = [formatJobTime(job.createdUtc), job.id, job.type, job.state, job.requestedBy,
        String((job.targets || []).length), job.outcome || (job.state === 'Failed' ? 'Failed; no reason recorded' : 'No outcome recorded')];
      for (let index = 0; index < values.length; index++) {
        const cell = document.createElement('td');
        cell.textContent = values[index] || '—';
        if (index === 3) cell.className = 'job-state job-state-' + String(job.state).toLowerCase();
        row.append(cell);
      }
      const actions = document.createElement('td');
      const details = document.createElement('button');
      details.type = 'button'; details.className = 'history-button'; details.textContent = 'Details';
      details.addEventListener('click', () => loadAdminJobDetails(job.id));
      actions.append(details);
      if (job.state === 'Queued' || job.state === 'Running') {
        const cancel = document.createElement('button');
        cancel.type = 'button'; cancel.className = 'history-button';
        cancel.textContent = job.state === 'Queued' ? 'Cancel queued' : 'Request stop';
        cancel.addEventListener('click', () => cancelAdminJob(job.id, job.state));
        actions.append(cancel);
      }
      row.append(actions); body.append(row);
    }
    if (!append && !jobs.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 8; cell.className = 'empty'; cell.textContent = 'No manual jobs match the selected filters.';
      row.append(cell); body.append(row);
    }
    adminJobNextSkip = page.hasMore ? page.nextSkip : null;
    older.hidden = !page.hasMore;
    message.textContent = jobs.length + ' job(s) loaded in this page · ' +
      (page.hasMore ? 'more matching jobs are available' : 'all matching jobs are shown') +
      '. Persisted workflow state only; no endpoint execution is performed.';
  } catch (error) {
    message.textContent = 'Unable to load administrator job records: ' + error.message;
  } finally {
    older.disabled = false;
  }
}
async function loadAdminJobDetails(jobId) {
  if (!currentSession?.isAdministrator || !jobId) return;
  const panel = byId('admin-job-detail');
  panel.hidden = false;
  byId('admin-job-detail-title').textContent = 'Manual job · ' + jobId;
  byId('admin-job-detail-message').textContent = 'Loading persisted job details…';
  byId('admin-job-summary').replaceChildren();
  byId('admin-job-targets').replaceChildren();
  try {
    const job = await json('/api/admin/manual-jobs/' + encodeURIComponent(jobId));
    const summary = [
      ['Job ID', job.id], ['Type', job.type], ['Current state', job.state],
      ['Requesting administrator', job.requestedBy], ['Created (UTC)', formatJobTime(job.createdUtc)],
      ['Started (UTC)', formatJobTime(job.startedUtc)], ['Finished (UTC)', formatJobTime(job.finishedUtc)],
      ['Correlation ID', job.correlationId], ['Recorded outcome', job.outcome || 'No outcome recorded'],
      ['Execution evidence', job.evidenceStatus]
    ];
    for (const [name, value] of summary) {
      const row = document.createElement('tr');
      const heading = document.createElement('th'); heading.textContent = name;
      const cell = document.createElement('td'); cell.textContent = value || '—';
      row.append(heading, cell); byId('admin-job-summary').append(row);
    }
    const historyBody = byId('admin-job-history');
    historyBody.replaceChildren();
    for (const event of job.history || []) {
      const row = document.createElement('tr');
      for (const value of [event.id, formatJobTime(event.occurredUtc), event.actor, event.action, event.outcome]) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      historyBody.append(row);
    }
    if (!(job.history || []).length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 5; cell.className = 'empty'; cell.textContent = 'No job-scoped audit events recorded.';
      row.append(cell); historyBody.append(row);
    }
    const body = byId('admin-job-targets');
    for (const target of job.targets || []) {
      const row = document.createElement('tr');
      const message = [target.progressMessage, target.outcome].filter(Boolean).join(' · ') || 'No target outcome recorded';
      for (const value of [target.hostname, target.state, formatJobTime(target.createdUtc),
        formatJobTime(target.startedUtc), formatJobTime(target.finishedUtc),
        (target.progressPercent || 0) + '% · persisted', message]) {
        const cell = document.createElement('td'); cell.textContent = value; row.append(cell);
      }
      body.append(row);
    }
    if (!(job.targets || []).length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 7; cell.className = 'empty'; cell.textContent = 'No targets are recorded for this job.';
      row.append(cell); body.append(row);
    }
    byId('admin-job-detail-message').textContent = 'Details loaded from SQLite. Target progress is persisted application data, not independently verified live endpoint status.';
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    byId('admin-job-detail-message').textContent = 'Unable to load job details: ' + error.message;
  }
}
async function cancelAdminJob(jobId, state) {
  if (!currentSession?.isAdministrator || !jobId) return;
  const action = state === 'Queued' ? 'cancel this queued job' : 'request a stop for this running job';
  if (!confirm('Do you want to ' + action + '? A running job is not reported as cancelled until a worker confirms a safe stop. No endpoint command is sent by this console.')) return;
  try {
    await json('/api/jobs/' + encodeURIComponent(jobId) + '/cancel', { method: 'POST' });
    await loadAdminJobs();
    await loadAdminJobDetails(jobId);
  } catch (error) {
    byId('admin-jobs-message').textContent = 'Lifecycle request was not recorded: ' + error.message;
  }
}
function clearAdminJobFilters() {
  for (const id of ['admin-job-search', 'admin-job-type', 'admin-job-state', 'admin-job-actor',
    'admin-job-target', 'admin-job-from', 'admin-job-to']) byId(id).value = '';
  loadAdminJobs();
}

async function load() {
  try {
    currentSession = await json('/api/session');
    byId('username').textContent = currentSession.name || 'Authenticated user';
    byId('auth').textContent = currentSession.isAdministrator ? 'PatchBolt administrator' :
      currentSession.canOperate ? 'PatchBolt operator' : currentSession.canView ? 'PatchBolt viewer' : 'Authenticated · no assigned role';
    byId('discovery-nav').hidden = !currentSession.canOperate;
    byId('preview-discovery').hidden = !currentSession.canOperate;
    byId('import-selected').hidden = !currentSession.canOperate;
    byId('audit-nav').hidden = !currentSession.isAdministrator;
    byId('deployment-nav').hidden = !currentSession.canApprove && !currentSession.canOperate && !currentSession.isAdministrator;
    byId('deployment-request-form').hidden = !currentSession.canOperate;
    byId('deployment').hidden = !currentSession.canApprove;
    byId('deployment-review-form').hidden = !currentSession.isAdministrator;
    byId('jobs-nav').hidden = !currentSession.canOperate;
    byId('admin-jobs-nav').hidden = !currentSession.isAdministrator;
    byId('admin-jobs').hidden = !currentSession.isAdministrator;
    byId('scan-center-nav').hidden = !currentSession.canOperate;
    byId('scan-center').hidden = !currentSession.canOperate;
    byId('packages-nav').hidden = !currentSession.canOperate;
    byId('publisher-allowlist-nav').hidden = !currentSession.isAdministrator;
    byId('publisher-allowlist').hidden = !currentSession.isAdministrator;
    byId('lifecycle-nav').hidden = !currentSession.isAdministrator;
    byId('lifecycle').hidden = !currentSession.isAdministrator;
    byId('packages').hidden = !currentSession.canOperate;
    byId('jobs').hidden = !currentSession.canOperate;
    byId('audit').hidden = !currentSession.isAdministrator;
    if (currentSession.canApprove || currentSession.isAdministrator) await loadDeploymentRequests();
    if (currentSession.isAdministrator) await loadSavedViews();
    if (currentSession.isAdministrator) await loadAudit();
    if (currentSession.canOperate) await loadJobs();
    if (currentSession.isAdministrator) await loadAdminJobs();
    if (currentSession.canOperate) await loadPackages();
    if (currentSession.isAdministrator) await loadPublisherAllowlist();
    if (currentSession.isAdministrator) await loadLifecycleCatalog();
    if (!currentSession.canView) {
      byId('discovery-message').textContent = 'Your account is authenticated but has no Viewer role. Ask a PatchBolt administrator for access.';
      return;
    }
    const summary = await json('/api/dashboard/summary');
    byId('total').textContent = summary.totalDevices;
    byId('compliant').textContent = summary.compliantDevices;
    byId('missing').textContent = summary.devicesWithMissingPatches;
    byId('failed').textContent = summary.failedDevices;
    await loadDevices();
  } catch (error) {
    byId('username').textContent = 'Authentication / API unavailable';
    byId('auth').textContent = error.message;
  }
}
async function previewDiscovery() {
  const button = byId('preview-discovery');
  const message = byId('discovery-message');
  button.disabled = true; button.textContent = 'Scanning directory…';
  message.textContent = 'Reading computer objects from the configured Active Directory search base. No endpoint connections or changes are made.';
  try {
    const result = await json('/api/discovery/preview');
    currentDiscovery = result.computers;
    message.textContent = result.totalWindowsComputers + ' Windows computer objects · ' +
      result.workstations + ' workstations · ' + result.servers + ' member servers · ' +
      result.domainControllers + ' domain controllers · ' + result.skippedStaleOrUnsupported +
      ' stale or unsupported records skipped. Select computers to import; AD is re-queried before import.';
    const body = byId('discovered'); body.replaceChildren();
    for (const pc of currentDiscovery) {
      const row = document.createElement('tr');
      const selectCell = document.createElement('td');
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox'; checkbox.className = 'discovery-select';
      checkbox.value = pc.objectGuid; checkbox.disabled = !pc.objectGuid;
      checkbox.addEventListener('change', updateSelection); selectCell.append(checkbox); row.append(selectCell);
      const lastLogon = pc.lastLogonUtc ? new Date(pc.lastLogonUtc).toISOString().replace('T',' ').replace('Z','') : 'Unknown';
      for (const value of [pc.name, pc.operatingSystem, pc.role, lastLogon]) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      body.append(row);
    }
    if (!currentDiscovery.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 5; cell.className = 'empty'; cell.textContent = 'No eligible computer objects found.';
      row.append(cell); body.append(row);
    }
    byId('select-all').checked = false;
    updateSelection();
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Preview discovery';
  }
}
async function importSelected() {
  const selected = [...document.querySelectorAll('.discovery-select:checked')].map(x => x.value);
  if (!selected.length) return;
  if (!confirm('Import ' + selected.length + ' selected Active Directory computer(s) into the central inventory?')) return;
  const button = byId('import-selected');
  button.disabled = true; button.textContent = 'Importing…';
  try {
    const result = await json('/api/inventory/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ objectGuids: selected })
    });
    byId('discovery-message').textContent = 'Import complete: ' + result.imported + ' added, ' +
      result.updated + ' updated, ' + result.conflicts.length + ' identity conflict(s). ' +
      (result.conflicts.length ? result.conflicts.join(' ') : '');
    await load();
  } catch (error) {
    byId('discovery-message').textContent = error.message;
  } finally {
    button.textContent = 'Import selected to inventory';
    updateSelection();
  }
}
async function loadPublisherAllowlist() {
  if (!currentSession?.isAdministrator) return;
  const message = byId('publisher-allowlist-message');
  message.textContent = 'Loading publisher allowlist…';
  try {
    const entries = await json('/api/publisher-allowlist');
    const body = byId('publisher-allowlist-events'); body.replaceChildren();
    for (const entry of entries) {
      const row = document.createElement('tr');
      const thumbCell = document.createElement('td');
      const thumb = document.createElement('input');
      thumb.type = 'text'; thumb.maxLength = 128; thumb.value = entry.thumbprint;
      thumb.setAttribute('aria-label', 'Certificate thumbprint'); thumb.disabled = !!entry.revokedUtc;
      thumbCell.append(thumb); row.append(thumbCell);
      const extCell = document.createElement('td');
      const ext = document.createElement('select'); ext.multiple = true; ext.size = 5;
      for (const value of ['.exe','.msi','.msp','.cab','.msu']) {
        const option = document.createElement('option'); option.value = value; option.textContent = value.toUpperCase();
        option.selected = entry.allowedExtensions.includes(value); ext.append(option);
      }
      ext.disabled = !!entry.revokedUtc; extCell.append(ext); row.append(extCell);
      for (const value of [entry.addedBy, new Date(entry.updatedUtc).toISOString().replace('T',' ').replace('Z',''),
        entry.revokedUtc ? 'Revoked' : 'Active']) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const actions = document.createElement('td');
      if (!entry.revokedUtc) {
        const update = document.createElement('button'); update.type = 'button'; update.className = 'history-button';
        update.textContent = 'Save changes';
        update.addEventListener('click', async () => {
          update.disabled = true;
          try {
            await json('/api/publisher-allowlist/' + encodeURIComponent(entry.id), {
              method: 'PUT', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ thumbprint: thumb.value, allowedExtensions: [...ext.selectedOptions].map(x => x.value) })
            });
            message.textContent = 'Publisher entry updated and audited.';
            await loadPublisherAllowlist();
          } catch (error) { message.textContent = error.message; update.disabled = false; }
        });
        const revoke = document.createElement('button'); revoke.type = 'button'; revoke.className = 'history-button';
        revoke.textContent = 'Revoke';
        revoke.addEventListener('click', async () => {
          if (!confirm('Revoke this publisher certificate approval?')) return;
          revoke.disabled = true;
          try {
            await json('/api/publisher-allowlist/' + encodeURIComponent(entry.id) + '/revoke', { method: 'POST' });
            message.textContent = 'Publisher entry revoked and audited.';
            await loadPublisherAllowlist();
          } catch (error) { message.textContent = error.message; revoke.disabled = false; }
        });
        actions.append(update, revoke);
      }
      row.append(actions); body.append(row);
    }
    if (!entries.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 6; cell.className = 'empty'; cell.textContent = 'No publisher certificates have been allowlisted.';
      row.append(cell); body.append(row);
    }
    message.textContent = entries.length + ' publisher entry/entries · configuration only; package approval remains disabled.';
  } catch (error) { message.textContent = error.message; }
}
async function addPublisherAllowlistEntry(event) {
  event.preventDefault();
  if (!currentSession?.isAdministrator) return;
  const thumbprint = byId('publisher-thumbprint').value.trim();
  const allowedExtensions = [...byId('publisher-extensions').selectedOptions].map(x => x.value);
  const button = byId('publisher-add');
  button.disabled = true;
  try {
    await json('/api/publisher-allowlist', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ thumbprint, allowedExtensions })
    });
    byId('publisher-allowlist-form').reset();
    byId('publisher-allowlist-message').textContent = 'Publisher entry added and audited. It does not approve or enable deployment of packages.';
    await loadPublisherAllowlist();
  } catch (error) {
    byId('publisher-allowlist-message').textContent = error.message;
  } finally { button.disabled = false; }
}
async function loadLifecycleCatalog() {
  if (!currentSession?.isAdministrator) return;
  const message = byId('lifecycle-message');
  try {
    const status = await json('/api/lifecycle-catalog/status');
    const body = byId('lifecycle-status'); body.replaceChildren();
    const activeAt = status.snapshotRetrievedUtc
      ? new Date(status.snapshotRetrievedUtc).toISOString().replace('T',' ').replace('Z','')
      : 'No active snapshot';
    const lastAt = status.lastSyncCompletedUtc
      ? new Date(status.lastSyncCompletedUtc).toISOString().replace('T',' ').replace('Z','')
      : status.lastSyncStartedUtc
        ? new Date(status.lastSyncStartedUtc).toISOString().replace('T',' ').replace('Z','') + ' · running'
        : 'Never';
    const values = [
      activeAt,
      status.recordCount ?? '—',
      status.windowsRecordCount ?? '—',
      lastAt,
      status.lastSyncOutcome || 'Not synced',
      status.sha256 ? status.sha256.slice(0, 16) + '…' : '—'
    ];
    const row = document.createElement('tr');
    for (const value of values) {
      const cell = document.createElement('td'); cell.textContent = String(value); row.append(cell);
    }
    body.append(row);
    if (status.hasActiveSnapshot) {
      message.textContent = 'Last-known-good snapshot is active. ' + status.recordCount +
        ' product/edition/release rows (' + status.windowsRecordCount + ' Windows rows). Retrieved ' +
        activeAt + '. Source: ' + status.sourceUrl + '.';
    } else {
      message.textContent = 'No validated Microsoft snapshot is active. Existing AD-reported lifecycle values remain provisional; no endpoint scan or live OS verification is implied.';
    }
    if (status.lastSyncOutcome === 'Failed' || status.lastSyncOutcome === 'Cancelled') {
      message.textContent += ' Latest sync ' + status.lastSyncOutcome.toLowerCase() + ': ' +
        (status.lastSyncMessage || 'No additional details.') + ' The active snapshot was not replaced.';
    } else if (status.lastSyncOutcome === 'Running') {
      message.textContent += ' A sync is currently running.';
    }
  } catch (error) {
    message.textContent = 'Unable to read lifecycle sync status: ' + error.message;
  }
}
async function syncLifecycleCatalog() {
  if (!currentSession?.isAdministrator) return;
  const button = byId('sync-lifecycle');
  const message = byId('lifecycle-message');
  button.disabled = true; button.textContent = 'Syncing…';
  message.textContent = 'Downloading the official Microsoft export, validating workbook schema and Windows coverage, then staging a database snapshot. The active snapshot will not change unless all checks pass.';
  try {
    await json('/api/lifecycle-catalog/sync', { method: 'POST' });
    await loadLifecycleCatalog();
    message.textContent = 'Microsoft lifecycle export validated and activated. ' + message.textContent;
  } catch (error) {
    message.textContent = 'Sync failed. The previous active snapshot, if any, was retained. ' + error.message;
    await loadLifecycleCatalog();
  } finally {
    button.disabled = false; button.textContent = '↻ Sync from Microsoft';
  }
}
async function uploadLifecycleCatalog(event) {
  event.preventDefault();
  if (!currentSession?.isAdministrator) return;
  const file = byId('lifecycle-file').files[0];
  if (!file) return;
  const button = byId('upload-lifecycle');
  const message = byId('lifecycle-message');
  const data = new FormData();
  data.append('file', file);
  button.disabled = true; button.textContent = 'Validating…';
  message.textContent = 'Validating the uploaded Microsoft workbook and staging a new snapshot. The active snapshot changes only after all coverage checks pass.';
  try {
    const response = await fetchWithAntiforgery('/api/lifecycle-catalog/upload', { method: 'POST', body: data });
    if (!response.ok) {
      let detail = '';
      try { const problem = await response.json(); detail = problem.detail || problem.error || ''; } catch { }
      throw new Error(detail || 'Upload failed: ' + response.status);
    }
    await loadLifecycleCatalog();
    message.textContent = 'Uploaded Microsoft lifecycle export validated and activated. ' + message.textContent;
    byId('lifecycle-upload').reset();
  } catch (error) {
    message.textContent = 'Upload rejected. The previous active snapshot was retained. ' + error.message;
    await loadLifecycleCatalog();
  } finally {
    button.disabled = false; button.textContent = 'Upload validated export';
  }
}
// Filters that produced the rows currently on screen. Export and "load older"
// use this snapshot, never unsubmitted input values, so the CSV always matches the table.
let appliedAuditFilters = {};
let auditNextBeforeId = null;
let auditShownCount = 0;
const AUDIT_PAGE_SIZE = 100;
const AUDIT_EXPORT_LIMIT = 5000;
function nextUtcDay(dateValue) {
  const date = new Date(dateValue + 'T00:00:00Z');
  date.setUTCDate(date.getUTCDate() + 1);
  return date.toISOString();
}
function readAuditFilters() {
  const filters = {};
  const actor = byId('audit-actor').value.trim();
  const action = byId('audit-action').value.trim();
  const outcome = byId('audit-outcome').value.trim();
  const resource = byId('audit-resource').value.trim();
  const from = byId('audit-from').value;
  const to = byId('audit-to').value;
  if (from && !/^\d{4}-\d{2}-\d{2}$/.test(from)) throw new Error('Enter a valid "From" date.');
  if (to && !/^\d{4}-\d{2}-\d{2}$/.test(to)) throw new Error('Enter a valid "To" date.');
  if (from && to && from > to) throw new Error('The "From" date must be on or before the "To" date.');
  if (actor) filters.actor = actor;
  if (action) filters.action = action;
  if (outcome) filters.outcome = outcome;
  if (resource) filters.resource = resource;
  if (from) filters.from = from + 'T00:00:00Z';
  if (to) filters.to = nextUtcDay(to);
  return filters;
}
function auditExportHref() {
  const query = new URLSearchParams({ take: String(AUDIT_EXPORT_LIMIT), ...appliedAuditFilters });
  return '/api/audit/export?' + query.toString();
}
function describeAuditFilters() {
  const parts = [];
  if (appliedAuditFilters.actor) parts.push('actor “' + appliedAuditFilters.actor + '”');
  if (appliedAuditFilters.action) parts.push('action “' + appliedAuditFilters.action + '”');
  if (appliedAuditFilters.outcome) parts.push('result “' + appliedAuditFilters.outcome + '”');
  if (appliedAuditFilters.resource) parts.push('resource “' + appliedAuditFilters.resource + '”');
  if (appliedAuditFilters.from) parts.push('from ' + appliedAuditFilters.from.slice(0, 10));
  if (appliedAuditFilters.to) { const d = new Date(appliedAuditFilters.to); d.setUTCDate(d.getUTCDate() - 1); parts.push('to ' + d.toISOString().slice(0, 10)); }
  return parts.length ? 'Filtered by ' + parts.join(', ') : 'No filters';
}
function auditRow(event) {
  const row = document.createElement('tr');
  const id = document.createElement('td'); id.className = 'audit-id'; id.textContent = event.id; row.append(id);
  for (const value of [new Date(event.occurredUtc).toISOString().replace('T', ' ').replace('Z', ''), event.actor, event.action, event.resource]) {
    const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
  }
  const outcome = document.createElement('td'); outcome.className = 'audit-outcome';
  const text = event.outcome || '—';
  if (text.length > 160) {
    const details = document.createElement('details'), summary = document.createElement('summary');
    summary.textContent = text.slice(0, 160) + '…';
    const full = document.createElement('div'); full.textContent = text;
    details.append(summary, full); outcome.append(details);
  } else outcome.textContent = text;
  row.append(outcome);
  return row;
}

let selectedDeploymentRequestId = null;
async function submitDeploymentRequest(event) {
  event.preventDefault();
  if (!currentSession?.canOperate) return;
  const parseList = id => byId(id).value.split(/[\r\n,;]+/).map(value => value.trim()).filter(Boolean);
  const targets = parseList('deployment-targets');
  const updates = parseList('deployment-updates');
  if (!targets.length || !updates.length) {
    byId('deployment-message').textContent = 'Select at least one endpoint and one update identifier.';
    return;
  }
  if (new Set(targets.map(x => x.toUpperCase())).size !== targets.length ||
      new Set(updates.map(x => x.toUpperCase())).size !== updates.length) {
    byId('deployment-message').textContent = 'Duplicate endpoint or update identifiers are not allowed.';
    return;
  }
  const button = byId('submit-deployment-request');
  button.disabled = true; button.textContent = 'Evaluating…';
  try {
    const request = await json('/api/deployment-requests', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        packageArtifactId: byId('deployment-package-id').value.trim(),
        targets, updates
      })
    });
    byId('deployment-message').textContent = 'Preflight result: ' + request.state +
      ' · ' + (request.blockers?.length || 0) + ' blocker(s). ' +
      (request.blockers || []).join('; ') +
      ' · No installer was executed and no endpoint was contacted.';
    if (currentSession?.canApprove || currentSession?.isAdministrator) await loadDeploymentRequests();
  } catch (error) {
    byId('deployment-message').textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Run preflight & submit for approval';
  }
}
async function approveDeploymentRequest(requestId) {
  if (!currentSession?.canApprove || !confirm('Approve this request? Approval records authorization only; no installer or endpoint action will run.')) return;
  try {
    await json('/api/deployment-requests/' + encodeURIComponent(requestId) + '/approve', { method: 'POST' });
    byId('deployment-message').textContent = 'Approval recorded. No deployment was executed.';
    await loadDeploymentRequests();
  } catch (error) { byId('deployment-message').textContent = error.message; }
}
async function rejectDeploymentRequest(requestId) {
  if (!currentSession?.isAdministrator) return;
  const reason = prompt('Enter a rejection reason (1–1000 characters):');
  if (reason === null) return;
  if (!reason.trim()) { byId('deployment-message').textContent = 'A rejection reason is required.'; return; }
  try {
    await json('/api/deployment-requests/' + encodeURIComponent(requestId) + '/reject', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason })
    });
    byId('deployment-message').textContent = 'Request rejected and audit event recorded.';
    await loadDeploymentRequests();
  } catch (error) { byId('deployment-message').textContent = error.message; }
}
async function loadDeploymentRequests() {
  if (!currentSession?.canApprove && !currentSession?.isAdministrator) return;
  const message = byId('deployment-message');
  message.textContent = 'Loading deployment requests…';
  try {
    const requests = await json('/api/deployment-requests?take=100');
    const body = byId('deployment-requests'); body.replaceChildren();
    for (const request of requests) {
      const row = document.createElement('tr');
      for (const value of [new Date(request.requestedUtc).toISOString().replace('T',' ').replace('Z',''), request.id,
        request.packageArtifactId, request.requestedBy, request.state, (request.blockers || []).join('; ') || 'None recorded']) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      const actionCell = document.createElement('td');
      if (currentSession.isAdministrator) {
        const history = document.createElement('button'); history.type = 'button'; history.className = 'history-button';
        history.textContent = 'Review history'; history.addEventListener('click', () => loadDeploymentReviews(request.id));
        actionCell.append(history);
      }
      if (request.state === 'PendingApproval' && currentSession.canApprove) {
        const approve = document.createElement('button'); approve.type = 'button'; approve.className = 'history-button';
        approve.textContent = 'Approve'; approve.addEventListener('click', () => approveDeploymentRequest(request.id));
        actionCell.append(approve);
      }
      if (currentSession.isAdministrator && !['Approved', 'Rejected'].includes(request.state)) {
        const reject = document.createElement('button'); reject.type = 'button'; reject.className = 'history-button';
        reject.textContent = 'Reject'; reject.addEventListener('click', () => rejectDeploymentRequest(request.id));
        actionCell.append(reject);
      }
      row.append(actionCell); body.append(row);
    }
    if (!requests.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 7; cell.className = 'empty'; cell.textContent = 'No deployment requests found.';
      row.append(cell); body.append(row);
    }
    message.textContent = requests.length + ' request(s) · approvals require every server-side gate to pass; approval never executes deployment.';
  } catch (error) { message.textContent = error.message; }
}
async function loadDeploymentReviews(requestId = selectedDeploymentRequestId) {
  if (!currentSession?.isAdministrator || !requestId) return;
  selectedDeploymentRequestId = requestId;
  byId('deployment-review-panel').hidden = false;
  byId('deployment-review-title').textContent = 'Administrator review history · ' + requestId;
  const message = byId('deployment-review-message'); message.textContent = 'Loading immutable review history…';
  try {
    const reviews = await json('/api/deployment-requests/' + encodeURIComponent(requestId) + '/reviews?take=100');
    const body = byId('deployment-review-events'); body.replaceChildren();
    for (const review of reviews) {
      const row = document.createElement('tr');
      for (const value of [new Date(review.createdUtc).toISOString().replace('T',' ').replace('Z',''), review.actor,
        review.outcome, review.message, review.suggestedAction || '—']) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      body.append(row);
    }
    if (!reviews.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 5; cell.className = 'empty'; cell.textContent = 'No administrator reviews recorded.';
      row.append(cell); body.append(row);
    }
    message.textContent = reviews.length + ' immutable review record(s). New notes append to history and do not change request state.';
  } catch (error) { message.textContent = error.message; }
}
async function submitDeploymentReview(event) {
  event.preventDefault();
  if (!currentSession?.isAdministrator || !selectedDeploymentRequestId) return;
  const button = byId('submit-deployment-review'); button.disabled = true;
  try {
    await json('/api/deployment-requests/' + encodeURIComponent(selectedDeploymentRequestId) + '/reviews', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ outcome: byId('deployment-review-outcome').value,
        message: byId('deployment-review-message-input').value,
        suggestedAction: byId('deployment-review-suggestion').value || null })
    });
    byId('deployment-review-message-input').value = '';
    byId('deployment-review-suggestion').value = '';
    byId('deployment-review-message').textContent = 'Review recorded. Request state and deployment authorization were not changed.';
    await loadDeploymentReviews();
  } catch (error) { byId('deployment-review-message').textContent = error.message; }
  finally { button.disabled = false; }
}

async function loadAudit(options = {}) {
  if (!currentSession?.isAdministrator) return;
  const append = options.append === true;
  const message = byId('audit-message');
  const older = byId('load-older-audit');
  if (!append) {
    try { appliedAuditFilters = readAuditFilters(); }
    catch (error) { message.textContent = error.message; return; }
  }
  message.textContent = append ? 'Loading older audit events…' : 'Loading audit events…';
  older.disabled = true;
  try {
    const params = new URLSearchParams({ take: String(AUDIT_PAGE_SIZE), ...appliedAuditFilters });
    if (append && auditNextBeforeId) params.set('beforeId', String(auditNextBeforeId));
    const page = await json('/api/audit?' + params.toString());
    const body = byId('audit-events');
    if (!append) { body.replaceChildren(); auditShownCount = 0; }
    for (const event of page.events) body.append(auditRow(event));
    auditShownCount += page.events.length;
    auditNextBeforeId = page.hasMore ? page.nextBeforeId : null;
    older.hidden = !page.hasMore;
    if (!auditShownCount) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 6; cell.className = 'empty'; cell.textContent = 'No matching audit events.';
      row.append(cell); body.append(row);
    }
    byId('export-audit').href = auditExportHref();
    message.textContent = describeAuditFilters() + ' · ' + auditShownCount + ' event(s) shown' +
      (page.hasMore ? ' · older events available' : ' · all matching events shown') +
      ' · CSV export includes up to ' + AUDIT_EXPORT_LIMIT.toLocaleString() + ' newest matching events.';
  } catch (error) { message.textContent = error.message; }
  finally { older.disabled = false; }
}
function clearAuditFilters() {
  for (const id of ['audit-actor', 'audit-action', 'audit-resource', 'audit-outcome', 'audit-from', 'audit-to']) byId(id).value = '';
  loadAudit();
}
byId('refresh-deployment').addEventListener('click', loadDeploymentRequests);
byId('deployment-request-form').addEventListener('submit', submitDeploymentRequest);
byId('refresh-deployment-reviews').addEventListener('click', () => loadDeploymentReviews());
byId('deployment-review-form').addEventListener('submit', submitDeploymentReview);
byId('refresh-audit').addEventListener('click', () => loadAudit());
byId('load-older-audit').addEventListener('click', () => loadAudit({ append: true }));
byId('clear-audit-filter').addEventListener('click', clearAuditFilters);
byId('audit-filter-form').addEventListener('submit', event => { event.preventDefault(); loadAudit(); });
byId('refresh-jobs').addEventListener('click', loadJobs);
byId('refresh-admin-jobs').addEventListener('click', loadAdminJobs);
byId('load-more-admin-jobs').addEventListener('click', () => loadAdminJobs({ append: true }));
byId('admin-job-filter-form').addEventListener('submit', event => { event.preventDefault(); loadAdminJobs(); });
byId('clear-admin-job-filters').addEventListener('click', clearAdminJobFilters);
byId('close-admin-job-detail').addEventListener('click', () => { byId('admin-job-detail').hidden = true; });
byId('refresh-scan-center').addEventListener('click', loadJobs);
byId('queue-scan').addEventListener('click', queueManualScan);
byId('clear-scan-selection').addEventListener('click', () => { selectedScanTargets.clear(); updateScanSelection(); loadDevices(); });
byId('refresh-packages').addEventListener('click', loadPackages);
byId('refresh-publisher-allowlist').addEventListener('click', loadPublisherAllowlist);
byId('publisher-allowlist-form').addEventListener('submit', addPublisherAllowlistEntry);
byId('sync-lifecycle').addEventListener('click', syncLifecycleCatalog);
byId('lifecycle-upload').addEventListener('submit', uploadLifecycleCatalog);
byId('package-upload').addEventListener('submit', uploadPackage);
byId('close-latest-scan').addEventListener('click', () => { byId('latest-scan-panel').hidden = true; });
byId('close-identity-history').addEventListener('click', () => { byId('identity-history-panel').hidden = true; });
byId('retire-identity').addEventListener('click', retireCurrentIdentity);
byId('saved-inventory-views').addEventListener('change', event => applySavedInventoryView(event.target.value));
byId('save-inventory-view').addEventListener('click', saveInventoryView);
byId('saved-view-name').addEventListener('input', () => byId('saved-view-name').setCustomValidity(''));
byId('delete-inventory-view').addEventListener('click', deleteInventoryView);
byId('export-inventory').addEventListener('click', () => {
  const query = new URLSearchParams();
  const values = {
    search: byId('inventory-search').value,
    operatingSystem: byId('inventory-os').value,
    subnet: byId('inventory-subnet').value,
    build: byId('inventory-build').value,
    edition: byId('inventory-edition').value,
    lifecycleStatus: byId('inventory-lifecycle').value,
    role: byId('inventory-role').value,
    status: byId('inventory-status').value,
    identityStatus: byId('inventory-identity').value,
    scanState: byId('inventory-scan-state').value,
    scanAge: byId('inventory-scan-age').value
  };
  for (const [key, value] of Object.entries(values)) if (value.trim()) query.set(key, value.trim());
  byId('export-inventory').href = '/api/devices/export?' + query.toString();
});
byId('refresh').addEventListener('click', load);
byId('inventory-search').addEventListener('input', () => { clearTimeout(window.inventoryFilterTimer); window.inventoryFilterTimer = setTimeout(loadDevices, 250); });
for (const id of ['inventory-os','inventory-subnet','inventory-build','inventory-edition','inventory-lifecycle','inventory-role','inventory-status','inventory-identity','inventory-scan-state','inventory-scan-age','inventory-group']) byId(id).addEventListener('change', loadDevices);
byId('clear-inventory-filters').addEventListener('click', () => {
  for (const id of ['inventory-search','inventory-os','inventory-subnet','inventory-build','inventory-edition','inventory-lifecycle','inventory-role','inventory-status','inventory-identity','inventory-scan-state','inventory-scan-age','inventory-group']) byId(id).value = '';
  byId('saved-inventory-views').value = '';
  byId('delete-inventory-view').disabled = true;
  loadDevices();
});
byId('preview-discovery').addEventListener('click', previewDiscovery);
byId('import-selected').addEventListener('click', importSelected);
byId('select-all').addEventListener('change', event => {
  document.querySelectorAll('.discovery-select:not(:disabled)').forEach(box => { box.checked = event.target.checked; });
  updateSelection();
});
load();
