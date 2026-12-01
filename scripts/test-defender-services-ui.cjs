// Installed Windows services are never contacted: a real renderer uses HTTP fixtures.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const root = path.resolve(__dirname, '..');
if (!process.versions.electron) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'clamshield-defender-ui-'));
  const env = { ...process.env, CLAMSHIELD_DEFENDER_UI: profile }; delete env.ELECTRON_RUN_AS_NODE;
  const run = require('node:child_process').spawnSync(require('electron'), [__filename], { cwd: root, env, windowsHide: true, stdio: 'inherit', timeout: 60000 });
  console.log('Defender settings screenshots:', profile);
  if (run.error) console.error(run.error.message);
  process.exit(run.status ?? 1);
}
const { app, BrowserWindow } = require('electron');
const http = require('node:http');
const { buildSync } = require('esbuild');
const language = require('../public/localization-runtime.cjs').englishPack;
app.setPath('userData', path.join(process.env.CLAMSHIELD_DEFENDER_UI, 'profile'));
app.on('window-all-closed', () => {});
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(fn, label) { const end = Date.now() + 10000; while (!await fn()) { if (Date.now() > end) throw Error('Timed out: ' + label); await delay(30); } }
app.whenReady().then(async () => {
  let win, server;
  const settings = { autoDisableDefender: true, defenderKeepAntivirusServiceStopped: false, defenderKeepCoreServiceStopped: false,
    defenderKeepNetworkServiceStopped: false, defenderEnforceIntervalMinutes: 5 };
  const choices = { WinDefend: 'defenderKeepAntivirusServiceStopped', WdNisSvc: 'defenderKeepNetworkServiceStopped', MDCoreSvc: 'defenderKeepCoreServiceStopped' };
  const services = Object.keys(choices).map(Name => ({ Name, Status: 'Running', StartMode: 'Auto', LastError: null }));
  const requests = [], errors = [];
  try {
    const js = buildSync({ stdin: { contents: `import React from 'react';import {createRoot} from 'react-dom/client';import Settings from './modules/settings/ui/Settings';createRoot(document.getElementById('root')).render(<Settings/>);`, resolveDir: root, loader: 'tsx' }, bundle: true, write: false, format: 'iife', define: { 'process.env.NODE_ENV': '"production"' } }).outputFiles[0].text;
    const css = fs.readdirSync(path.join(root, 'dist/assets')).find(name => name.endsWith('.css'));
    server = http.createServer(async (req, res) => {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname === '/bundle.js') { res.setHeader('Content-Type', 'text/javascript'); return res.end(js); }
      if (url.pathname === '/style.css') { res.setHeader('Content-Type', 'text/css'); return res.end(fs.readFileSync(path.join(root, 'dist/assets', css))); }
      if (url.pathname.startsWith('/api/')) {
        res.setHeader('Content-Type', 'application/json');
        if (url.pathname === '/api/defender-status') return res.end(JSON.stringify({ IsTamperProtected: false, RealTimeProtectionEnabled: true, Services: services }));
        if (url.pathname === '/api/languages') return res.end(JSON.stringify({ languages: [language.language], selected: 'en' }));
        if (url.pathname === '/api/languages/current') return res.end(JSON.stringify(language));
        if (req.method === 'POST') {
          let raw = ''; for await (const chunk of req) raw += chunk;
          const patch = JSON.parse(raw || '{}'); requests.push({ url: url.pathname, patch });
          if (url.pathname === '/api/restore-defender') {
            settings.autoDisableDefender = false;
            for (const key of Object.values(choices)) settings[key] = false;
            for (const service of services) Object.assign(service, { Status: 'Running', StartMode: 'Auto', LastError: null });
            return res.end(JSON.stringify({ success: true, Success: true, settings }));
          }
          Object.assign(settings, patch);
          const changed = services.filter(service => Object.hasOwn(patch, choices[service.Name]));
          for (const service of changed) {
            if (service.Name === 'WinDefend' && settings[choices[service.Name]]) Object.assign(service, { Status: 'Running', LastError: 'Fixture: protected service denied the change' });
            else Object.assign(service, { Status: settings[choices[service.Name]] ? 'Stopped' : 'Running', StartMode: settings[choices[service.Name]] ? 'Disabled' : 'Auto', LastError: null });
          }
          return res.end(JSON.stringify({ success: true, settings, defenderServices: { Success: changed.every(service => !service.LastError), Services: changed.map(service => ({ ...service, Success: !service.LastError, Error: service.LastError })) } }));
        }
        return res.end(JSON.stringify({ settings, virusTotalCloud: {} }));
      }
      res.setHeader('Content-Type', 'text/html'); res.end('<html><head><link rel="stylesheet" href="/style.css"></head><body style="background:#020617"><div id="root" style="height:100vh;overflow:auto"></div><script src="/bundle.js"></script></body></html>');
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    win = new BrowserWindow({ show: false, width: 1180, height: 840, webPreferences: { contextIsolation: true, nodeIntegration: false } });
    win.webContents.on('render-process-gone', (_event, data) => errors.push(data));
    const evaluate = expression => win.webContents.executeJavaScript(expression);
    await win.loadURL('http://127.0.0.1:' + server.address().port + '/settings');
    await until(() => evaluate('Boolean(document.querySelector("[data-defender-services]"))'), 'service controls');
    await evaluate('document.querySelector("input[aria-label=WinDefend]").click()');
    await until(() => evaluate('document.body.innerText.includes("protected service denied") && !document.querySelector("input[aria-label=WinDefend]").disabled'), 'protected-service refusal');
    assert.equal(await evaluate('document.querySelector("[data-service-state=WinDefend]").textContent'), 'Running');
    assert.equal(await evaluate('document.querySelector("input[aria-label=WinDefend]").checked'), true);
    await evaluate('document.querySelector("input[aria-label=MDCoreSvc]").click()');
    await until(() => evaluate('document.querySelector("[data-service-state=MDCoreSvc]").textContent.includes("startup disabled")'), 'verified off service');
    assert.deepEqual(requests[0].patch, { defenderKeepAntivirusServiceStopped: true });
    assert.deepEqual(requests[1].patch, { defenderKeepCoreServiceStopped: true });
    await until(() => evaluate('!document.querySelector("input[aria-label=MDCoreSvc]").disabled'), 'completed service request');
    await evaluate('document.querySelector("[data-defender-services]").scrollIntoView({block:"center",behavior:"instant"})');
    await delay(150);
    assert.ok(await evaluate('(()=>{const box=document.querySelector("[data-defender-services]").getBoundingClientRect();return box.top>=0&&box.bottom<=innerHeight})()'), 'service controls fit the viewport');
    win.showInactive(); await delay(250);
    fs.writeFileSync(path.join(process.env.CLAMSHIELD_DEFENDER_UI, 'services.png'), (await win.webContents.capturePage()).toPNG());
    await evaluate('[...document.querySelectorAll("button")].find(button=>button.textContent.trim()==="Restore Defender").click()');
    await until(() => evaluate('![...document.querySelectorAll("[data-defender-services] input")].some(input=>input.checked) && !document.querySelector("[data-defender-services] [role=alert]")'), 'restore clears stop choices and errors');
    assert.ok(!requests.some(request => /install|update|scan|quarantine/.test(request.url)));
    assert.equal(errors.length, 0);
    console.log('PASS: actual Settings renderer distinguishes saved intent, blocked Running and verified Off; Restore clears stop choices and stale errors.');
    win.destroy(); server.close(); app.exit(0);
  } catch (error) { console.error(error); win?.destroy(); server?.close(); app.exit(1); }
});
