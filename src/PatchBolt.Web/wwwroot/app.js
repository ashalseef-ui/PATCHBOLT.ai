const byId = id => document.getElementById(id);
async function load() {
  try {
    const [sessionResponse, summaryResponse, devicesResponse] = await Promise.all([
      fetch('/api/session'), fetch('/api/dashboard/summary'), fetch('/api/devices')
    ]);
    if (!sessionResponse.ok || !summaryResponse.ok || !devicesResponse.ok) throw new Error('API request failed');
    const session = await sessionResponse.json();
    const summary = await summaryResponse.json();
    const devices = await devicesResponse.json();
    byId('username').textContent = session.name || 'Authenticated user';
    byId('auth').textContent = session.authenticationType || 'Windows authentication';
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
    byId('auth').textContent = 'Check IIS Windows Authentication and server logs';
  }
}
byId('refresh').addEventListener('click', load);
load();
