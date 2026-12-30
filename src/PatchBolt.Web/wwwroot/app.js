const byId = id => document.getElementById(id);
let currentSession = null;
async function json(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(response.status === 403 ? 'Your domain account is not assigned the required PatchBolt role.' : 'Request failed: ' + response.status);
  return response.json();
}
async function load() {
  try {
    currentSession = await json('/api/session');
    byId('username').textContent = currentSession.name || 'Authenticated user';
    byId('auth').textContent = currentSession.isAdministrator ? 'PatchBolt administrator' :
      currentSession.canOperate ? 'PatchBolt operator' : currentSession.canView ? 'PatchBolt viewer' : 'Authenticated · no assigned role';
    byId('discovery-nav').hidden = !currentSession.canOperate;
    byId('preview-discovery').hidden = !currentSession.canOperate;
    if (!currentSession.canView) {
      byId('discovery-message').textContent = 'Your account is authenticated but has no Viewer role. Ask a PatchBolt administrator for access.';
      return;
    }
    const [summary, devices] = await Promise.all([json('/api/dashboard/summary'), json('/api/devices')]);
    byId('total').textContent = summary.totalDevices;
    byId('compliant').textContent = summary.compliantDevices;
    byId('missing').textContent = summary.devicesWithMissingPatches;
    byId('failed').textContent = summary.failedDevices;
    byId('device-count').textContent = devices.length + ' DEVICES';
    const body = byId('devices');
    body.replaceChildren();
    if (!devices.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 5; cell.className = 'empty'; cell.textContent = 'No endpoints have been inventoried yet.';
      row.append(cell); body.append(row); return;
    }
    for (const device of devices) {
      const row = document.createElement('tr');
      for (const value of [device.hostname, device.operatingSystem, device.ipAddress, device.status,
        device.lastScanUtc ? new Date(device.lastScanUtc).toISOString().replace('T',' ').replace('Z','') : '—']) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      body.append(row);
    }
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
    message.textContent = result.totalWindowsComputers + ' Windows computer objects · ' +
      result.workstations + ' workstations · ' + result.servers + ' member servers · ' +
      result.domainControllers + ' domain controllers · ' + result.skippedStaleOrUnsupported +
      ' stale or unsupported records skipped. Preview only; nothing imported.';
    const body = byId('discovered'); body.replaceChildren();
    for (const pc of result.computers) {
      const row = document.createElement('tr');
      const lastLogon = pc.lastLogonUtc ? new Date(pc.lastLogonUtc).toISOString().replace('T',' ').replace('Z','') : 'Unknown';
      for (const value of [pc.name, pc.operatingSystem, pc.role, lastLogon]) {
        const cell = document.createElement('td'); cell.textContent = value || '—'; row.append(cell);
      }
      body.append(row);
    }
    if (!result.computers.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 4; cell.className = 'empty'; cell.textContent = 'No eligible computer objects found.';
      row.append(cell); body.append(row);
    }
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false; button.textContent = 'Preview discovery';
  }
}
byId('refresh').addEventListener('click', load);
byId('preview-discovery').addEventListener('click', previewDiscovery);
load();
