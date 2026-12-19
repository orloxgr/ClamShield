// Real React dialog against a loopback fixture. No sample or external upload.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const root = path.resolve(__dirname, '..');
if (!process.versions.electron) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'clamshield-clamsubmit-ui-'));
  const env = { ...process.env, CLAMSHIELD_CLAMSUBMIT_UI_DIR: directory }; delete env.ELECTRON_RUN_AS_NODE;
  const result = require('node:child_process').spawnSync(require('electron'), [__filename], { cwd: root, env, windowsHide: true, stdio: 'inherit', timeout: 60000 });
  console.log('ClamAV report screenshots:', directory);
  if (result.error) console.error(result.error.message);
  process.exit(result.status ?? 1);
}
const { app, BrowserWindow } = require('electron');
const http = require('node:http');
const { buildSync } = require('esbuild');
const profile = process.env.CLAMSHIELD_CLAMSUBMIT_UI_DIR;
app.setPath('userData', path.join(profile, 'profile'));
app.setPath('sessionData', path.join(profile, 'session'));
app.on('window-all-closed', () => {});
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(predicate, label) { const end = Date.now() + 8000; while (!await predicate()) { if (Date.now() > end) throw new Error('Timed out: ' + label); await pause(25); } }
app.whenReady().then(async () => {
  let server, win, submissions = 0, contactReads = 0, fail = false, failContact = false;
  let contact = { name: '', email: '' }, report = {};
  const errors = [];
  try {
    const routingFile=path.join(profile,'routing-fixture.cjs');
    fs.writeFileSync(routingFile,buildSync({stdin:{contents:`export {getFalsePositiveProvider} from './modules/exceptions/server/reports';export {getSignatureProvider} from './shared/signatureProviders';export {updateReportStatus} from './modules/exceptions/server/reporting';`,resolveDir:root,loader:'ts'},bundle:true,platform:'node',format:'cjs',write:false}).outputFiles[0].text);
    const {getFalsePositiveProvider,getSignatureProvider,updateReportStatus}=require(routingFile);
    const bundle = buildSync({ stdin: { contents: `
      import React,{StrictMode,useState} from 'react';import {createRoot} from 'react-dom/client';
      import Dialog from './src/components/ExceptionReportDialog';import ExceptionsPage from './modules/exceptions/ui/Exceptions';import {applyLanguage} from './src/lib/i18n';
      window.fixtureLanguage=applyLanguage;
      function Fixture(){const [mode,setMode]=useState(null);const [item,setItem]=useState({path:'C:\\\\Test\\\\sample.zip',kind:'file',origin:'scan',providerName:'ClamAV',addedAt:1,report:{engine:'ClamAV',threatName:'Win.Test',sha256:'a'.repeat(64)}});
      window.fixtureReset=(report)=>{setMode(null);setItem(old=>({...old,report}));};
      window.fixtureExceptions=()=>setMode('page');
      return mode==='page'?<ExceptionsPage/>:<><button onClick={()=>setMode('report')}>Report</button><button onClick={()=>setMode('details')}>Details</button>{mode&&<Dialog item={item} detailsOnly={mode==='details'} onClose={()=>setMode(null)} onUpdate={(path,report)=>{window.fixtureUpdated=report;setItem(old=>({...old,report}));}}/>}</>}
      createRoot(document.getElementById('root')).render(<StrictMode><Fixture/></StrictMode>);
    `, resolveDir: root, loader: 'tsx' }, bundle: true, write: false, format: 'iife', define: { 'process.env.NODE_ENV': '"development"' } }).outputFiles[0].text;
    const css = fs.readdirSync(path.join(root, 'dist/assets')).find(f => f.endsWith('.css'));
    server = http.createServer(async (req, res) => {
      if (req.url === '/bundle.js') { res.setHeader('Content-Type', 'text/javascript'); return res.end(bundle); }
      if (req.url === '/style.css') { res.setHeader('Content-Type', 'text/css'); return res.end(fs.readFileSync(path.join(root, 'dist/assets', css))); }
      if (req.url.startsWith('/api/')) {
        res.setHeader('Content-Type', 'application/json');
        if (req.url.startsWith('/api/exceptions/reporting?')) {
          const provider=new URL(req.url,'http://localhost').searchParams.get('provider');
          const fixtures=[{path:'C:\\Test\\vt.exe',addedAt:1,kind:'file',origin:'scan',providerName:'VirusTotal',report:{engine:'VirusTotal',threatName:'VirusTotal: 1 detection',sha256:'a'.repeat(64)}},
            {path:'C:\\Test\\local.exe',addedAt:2,kind:'file',origin:'scan',providerName:'ClamAV',report:{engine:'ClamAV',threatName:'Win.Test'}},
            {path:'C:\\Test\\securiteinfo.zip',addedAt:3,kind:'file',origin:'scan',report:{engine:'ClamAV',threatName:'YARA.SecuriteInfo_Suspicious_Phishing_Mail_1.UNOFFICIAL',sha256:'a'.repeat(64)}}]
            .map(item=>({...item,providerName:getSignatureProvider(item.report)}));
          const items=fixtures.filter(item=>provider==='all'||item.providerName===provider);
          return res.end(JSON.stringify({items,total:items.length,totalAll:3,page:1}));
        }
        if (req.url === '/api/exceptions/report-false-positive') return res.end(JSON.stringify({success:true,provider:getFalsePositiveProvider(report),report,subject:'unused',details:'unused'}));
        if (req.url === '/api/exceptions/report-status') {
          let raw='';for await(const chunk of req)raw+=chunk;
          report=updateReportStatus(report,JSON.parse(raw).action);
          return res.end(JSON.stringify({success:true,report,reportStatus:report.reportStatus,reportSentAt:report.reportSentAt||null}));
        }
        if (req.url === '/api/exceptions/clamsubmit-contact') {
          contactReads++;
          if (failContact) { res.statusCode=500; return res.end(JSON.stringify({error:'Contact fixture failed'})); }
          return res.end(JSON.stringify({success:true,contact}));
        }
        if (req.url === '/api/exceptions/clamsubmit') {
          let raw='';for await (const chunk of req) raw+=chunk;
          const body=JSON.parse(raw);assert.equal(typeof body.path,'string');
          submissions++;contact=body.contact;await pause(60);
          if (fail) { res.statusCode=400;return res.end(JSON.stringify({error:'The ClamAV website blocked clamsubmit. Submission was not confirmed. Try again later.',diagnostic:{code:'CLAMSUBMIT_HTTP_403',stage:'REPORT_FORM',exitCode:1,httpStatus:403}})); }
          report={...report,reportStatus:'submitted',reportSentAt:Date.now(),clamSubmitSubmittedAt:Date.now()};
          return res.end(JSON.stringify({success:true,report}));
        }
        res.statusCode=404; return res.end('{}');
      }
      res.setHeader('Content-Type','text/html');res.end('<html><head><link rel="stylesheet" href="/style.css"></head><body style="background:#020617;color:white"><div id="root"></div><script src="/bundle.js"></script></body></html>');
    });
    await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
    win=new BrowserWindow({show:false,width:1050,height:760,webPreferences:{contextIsolation:true,nodeIntegration:false}});
    win.webContents.on('render-process-gone',(_e,info)=>errors.push(info));
    win.webContents.on('console-message',event=>{if(event.level==='error' && !event.message.includes('favicon') && !event.message.includes('status of 400') && !event.message.includes('status of 500')) errors.push(event.message);});
    const js=code=>win.webContents.executeJavaScript(code);
    const click=async(label,inside=false)=>{
      const find=`(()=>{const root=${inside?"document.querySelector('[role=dialog]')":"document"};return root&&[...root.querySelectorAll('button')].find(b=>b.textContent.trim()===${JSON.stringify(label)});})()`;
      await until(()=>js(`(()=>{const b=${find};return Boolean(b&&!b.disabled);})()`),'enabled button '+label);
      await js(`(${find}).click()`);
    };
    const open=()=>click('Report');
    const close=()=>js(`document.querySelector('[role=dialog] button[aria-label]').click()`);
    const reset=async(engine='ClamAV',threatName='Win.Test')=>{
      report={engine,threatName,sha256:'a'.repeat(64)};
      await js(`window.fixtureReset(${JSON.stringify(report)})`); await pause(30);
    };
    const screenshot=async name=>{
      await js('new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))');
      fs.writeFileSync(path.join(profile,name+'.png'),(await win.webContents.capturePage()).toPNG());
    };
    await win.loadURL('http://127.0.0.1:'+server.address().port);
    await until(()=>js(`typeof window.fixtureReset==='function'`),'renderer');await reset();
    await js(`window.fixtureUrls=[];window.fixtureCopies=[];window.clamshieldDesktop={openExternal:async url=>{window.fixtureUrls.push(url);}};Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.fixtureCopies.push(text);}},configurable:true});void 0;`);
    await click('Details'); await until(()=>js(`Boolean(document.querySelector('[role=dialog]'))`),'details');
    assert.equal(submissions,0); assert.equal(contactReads,0); await close();
    const preview=async()=>{await open();await until(()=>js(`Boolean(document.getElementById('report-subject'))`),'manual report preview');};
    const direct=()=>click('Direct submit',true);
    await preview(); await pause(100);
    assert.equal(submissions,0,'Opening the report preview never uploads');assert.equal(contactReads,0,'Preview does not load direct-submit contact');
    assert.equal(await js(`(()=>{const buttons=[...document.querySelectorAll('[role=dialog] button')];const open=buttons.find(b=>b.textContent.trim()==='Open report form');const direct=buttons.find(b=>b.textContent.trim()==='Direct submit');return Boolean(open&&direct&&open.nextElementSibling===direct);})()`),true,'Form and Direct submit are adjacent');
    await js(`(()=>{const e=document.getElementById('report-body');Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(e,'Edited report fixture');e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
    await click('Copy report details',true);await until(()=>js(`document.body.textContent.includes('Submission unconfirmed')`),'copied report is unconfirmed');
    assert.deepEqual(await js('window.fixtureCopies'),['Edited report fixture']);assert.equal(submissions,0);
    await click('Open report form',true);await until(()=>js('window.fixtureUrls.length===1'),'manual form opens');
    assert.deepEqual(await js('window.fixtureUrls'),['https://www.clamav.net/reports/fp']);assert.equal(submissions,0);assert.equal(contactReads,0);
    await click('Mark as sent',true);await until(()=>js(`document.body.textContent.includes('Reported by you')`),'manual confirmation');assert.equal(report.reportStatus,'sent');assert.equal(report.clamSubmitSubmittedAt,undefined);
    await click('Reset report status',true);await until(()=>js(`document.body.textContent.includes('Not reported')`),'manual reset');
    await js(`[...document.querySelectorAll('[role=dialog] button')].find(b=>b.textContent.trim()==='Direct submit').scrollIntoView({block:'nearest'})`);
    await screenshot('clamav-manual-report');
    await direct();await until(()=>js(`Boolean(document.getElementById('clamsubmit-email'))`),'first direct-submit contact');
    assert.equal(submissions,0);
    await click('Direct submit',true); await pause(80); assert.equal(submissions,0,'Native validation keeps incomplete contact unsent');
    await js(`for(const [id,value] of [['clamsubmit-name','Test Person'],['clamsubmit-email','test@example.invalid']]){const e=document.getElementById(id);Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,value);e.dispatchEvent(new Event('input',{bubbles:true}));}`);
    await screenshot('first-contact');
    await click('Direct submit',true);
    await until(()=>js(`document.body.textContent.includes('Report submitted to Cisco Talos.')`),'confirmation');
    assert.equal(submissions,1); assert.equal(await js(`window.fixtureUpdated.reportStatus`),'submitted');
    assert.equal(await js(`Boolean(document.getElementById('report-subject'))`),false);
    assert.equal(await js(`document.body.textContent.includes('No file has been sent')||document.body.textContent.includes('Mark as sent')||document.body.textContent.includes('Open report form')`),false);
    await screenshot('confirmed');
    await click('Back to report',true);await until(()=>js(`Boolean(document.getElementById('report-subject'))`),'back to manual report');
    assert.equal(await js(`document.getElementById('report-body').value`),'Edited report fixture','Switching views preserves the edited report');
    assert.equal(await js(`document.body.textContent.includes('Submitted to Cisco Talos')`),true);
    await click('Open report form',true);await until(()=>js('window.fixtureUrls.length===2'),'form after confirmed direct submission');
    assert.equal(report.reportStatus,'submitted');assert.ok(report.clamSubmitSubmittedAt);assert.equal(submissions,1);
    await close();await preview();await pause(100);assert.equal(submissions,1,'Reopening a confirmed report preview must not upload');
    await direct();await until(()=>js(`document.body.textContent.includes('Report submitted to Cisco Talos.')`),'existing direct receipt');assert.equal(submissions,1);await close();
    await reset(); await preview();assert.equal(submissions,1,'Saved contact never auto-submits a report preview');await direct();
    await until(()=>submissions===2,'stored contact automatically submits');
    await until(()=>js(`document.body.textContent.includes('Report submitted to Cisco Talos.')`),'automatic confirmation');
    await close();
    fail=true;await reset();await preview();await direct();await until(()=>js(`document.body.textContent.includes('The ClamAV website blocked clamsubmit.')`),'visible failure');
    assert.equal(submissions,3);await pause(200);assert.equal(submissions,3,'No automatic retry loop');
    assert.equal(report.reportStatus,undefined,'An HTTP failure must never mark the report submitted');
    assert.equal(await js(`document.querySelector('[role=dialog] details')?.open`),false,'Technical details start collapsed');
    assert.deepEqual(await js(`JSON.parse(document.querySelector('[role=dialog] details pre').textContent)`),{code:'CLAMSUBMIT_HTTP_403',stage:'REPORT_FORM',exitCode:1,httpStatus:403});
    await js(`document.querySelector('[role=dialog] details').open=true`);await screenshot('clamsubmit-website-blocked');
    assert.equal(await js(`Boolean(document.getElementById('clamsubmit-email'))`),true);
    await click('Back to report',true);await until(()=>js(`Boolean(document.getElementById('report-body'))`),'back after direct failure');
    await click('Open report form',true);await until(()=>js('window.fixtureUrls.length===3'),'manual form remains usable after direct failure');
    assert.equal(submissions,3);assert.equal(report.reportStatus,'unconfirmed');assert.equal(report.clamSubmitSubmittedAt,undefined);
    await direct();await until(()=>submissions===4,'new explicit direct-submit attempt');await until(()=>js(`document.body.textContent.includes('The ClamAV website blocked clamsubmit.')`),'second visible failure');
    fail=false;await click('Retry',true);await until(()=>js(`document.body.textContent.includes('Report submitted to Cisco Talos.')`),'retry confirmation');assert.equal(submissions,5);
    assert.equal(await js(`Boolean(document.querySelector('[role=dialog] details'))`),false,'Successful retry clears failure diagnostics');await close();
    failContact=true;await reset();await preview();assert.equal(submissions,5);await direct();await until(()=>js(`document.body.textContent.includes('Contact fixture failed')`),'contact error');assert.equal(submissions,5);
    failContact=false;await click('Retry',true);await until(()=>submissions===6,'contact retry');await until(()=>js(`document.body.textContent.includes('Report submitted to Cisco Talos.')`),'contact retry confirmation');await close();
    await reset('ClamAV','YARA.SecuriteInfo_Suspicious_Phishing_Mail_1.UNOFFICIAL');await open();
    await until(()=>js(`document.getElementById('report-to')?.value==='webmaster@securiteinfo.com'`),'SecuriteInfo signature uses its provider email, not clamsubmit');
    assert.equal(submissions,6);await close();
    await reset('VirusTotal','VirusTotal: 1 detection');
    report.virusTotalDetections=[{engine:'Vendor A',result:'Test.Detection'}];
    const readsBefore=contactReads;
    await js(`window.fixtureUrls=[];window.clamshieldDesktop={openExternal:async url=>{window.fixtureUrls.push(url);}};void 0;`);
    await open();await until(()=>js(`document.body.textContent.includes("Open this file's VirusTotal report.")`),'VirusTotal reporting');
    assert.equal(submissions,6);assert.equal(contactReads,readsBefore,'VT must never load clamsubmit contact or submit');
    assert.equal(await js(`document.body.textContent.includes('Vendor A')||document.body.textContent.includes('Test.Detection')||document.body.textContent.includes('Vendor contacts')`),false);
    await click('Open VT report',true);
    assert.deepEqual(await js('window.fixtureUrls'),['https://www.virustotal.com/gui/file/'+ 'a'.repeat(64)+'/detection']);
    assert.equal(report.reportStatus,undefined,'Opening a VT report must not claim submission');await screenshot('virustotal-report');await close();
    await reset('ClamAV','VirusTotal: 1 detection');await open();await until(()=>js(`document.body.textContent.includes("Open this file's VirusTotal report.")`),'legacy VT reporting');
    assert.equal(submissions,6);await close();
    await reset('VirusTotal','VirusTotal: 1 detection');report.sha256='';await open();await until(()=>js(`document.body.textContent.includes('This record has no file hash.')`),'missing VT hash');
    assert.equal(await js(`Boolean([...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Open VT report'))`),false);
    assert.equal(submissions,6);await close();
    await js(`window.fixtureLanguage(${JSON.stringify(JSON.parse(fs.readFileSync(path.join(root,'languages/el.json'),'utf8')))})`);
    contact={name:'',email:''};await reset();await open();await until(()=>js(`Boolean(document.getElementById('report-body'))`),'Greek manual report');
    await js(`[...document.querySelectorAll('[role=dialog] button')].find(b=>b.textContent.trim()==='Άμεση υποβολή').scrollIntoView({block:'nearest'})`);
    await screenshot('greek-manual-report');await click('Άμεση υποβολή',true);await until(()=>js(`Boolean(document.getElementById('clamsubmit-email'))`),'Greek contact');
    assert.equal(await js(`document.querySelector('label[for="clamsubmit-name"]').textContent`),'Όνομα');
    assert.equal(await js(`document.querySelector('[role=dialog]').scrollWidth>document.querySelector('[role=dialog]').clientWidth`),false);
    await screenshot('greek-contact');
    await close();await js(`window.fixtureLanguage(${JSON.stringify(JSON.parse(fs.readFileSync(path.join(root,'languages/en.json'),'utf8')))})`);
    await js('window.fixtureExceptions()');
    await until(()=>js(`document.body.textContent.includes('vt.exe')&&document.body.textContent.includes('local.exe')`),'Exceptions list');
    await js(`document.querySelector('button[aria-label="Filter exceptions: Provider"]').click()`);
    assert.equal(await js(`Boolean([...document.querySelectorAll('[role=option]')].find(o=>o.textContent.trim()==='VirusTotal'))`),true);
    await screenshot('provider-filter');await js(`[...document.querySelectorAll('[role=option]')].find(o=>o.textContent.trim()==='VirusTotal').click()`);
    await until(()=>js(`document.body.textContent.includes('vt.exe')&&!document.body.textContent.includes('local.exe')`),'VirusTotal filter selection');
    await click('Open VT report');
    await until(()=>js('window.fixtureUrls.length===2'),'one-click VT report');
    assert.equal(await js(`Boolean(document.querySelector('[role=dialog]'))`),false,'VT report opens directly, without another dialog');
    await js(`document.querySelector('button[aria-label="Filter exceptions: Provider"]').click()`);
    await js(`[...document.querySelectorAll('[role=option]')].find(o=>o.textContent.trim()==='SecuriteInfo').click()`);
    await until(()=>js(`document.body.textContent.includes('securiteinfo.zip')&&!document.body.textContent.includes('local.exe')&&!document.body.textContent.includes('vt.exe')`),'SecuriteInfo filter finds the ClamAV-scanned YARA signature');
    report={engine:'ClamAV',threatName:'YARA.SecuriteInfo_Suspicious_Phishing_Mail_1.UNOFFICIAL',sha256:'a'.repeat(64)};
    await click('Report false positive');
    await until(()=>js(`document.getElementById('report-to')?.value==='webmaster@securiteinfo.com'`),'Filtered SecuriteInfo report');
    assert.equal(submissions,6);assert.equal(await js(`document.body.textContent.includes('clamsubmit accepts')`),false);
    assert.equal(await js(`Boolean([...document.querySelectorAll('[role=dialog] button')].find(b=>b.textContent.trim()==='Direct submit'))`),false,'Third-party signatures must never offer direct submission to ClamAV');
    await screenshot('securiteinfo-signature-provider');await close();
    await js(`document.querySelector('button[aria-label="Filter exceptions: Provider"]').click()`);
    await js(`[...document.querySelectorAll('[role=option]')].find(o=>o.textContent.trim()==='ClamAV').click()`);
    await until(()=>js(`document.body.textContent.includes('local.exe')&&!document.body.textContent.includes('vt.exe')&&!document.body.textContent.includes('securiteinfo.zip')`),'ClamAV filter excludes third-party signatures and VirusTotal');
    assert.equal(submissions,6);
    assert.deepEqual(errors,[]);
    console.log('Exception reporting UI passed: restored ClamAV manual form and copy controls; explicit optional Direct submit only; manual and confirmed statuses remain distinct; error/retry and return to report; VirusTotal stays one provider; signature-provider routing and filters; Greek layout.');
  } finally {
    if(win&&!win.isDestroyed())win.destroy();
    if(server)await new Promise(resolve=>{server.close(resolve);server.closeAllConnections();});
    app.quit();
  }
}).catch(error=>{console.error(error);app.exit(1);});
