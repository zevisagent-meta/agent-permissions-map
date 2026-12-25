// UI contract regression tests, synthetic fixtures only.
// Run: node --test ui.acceptance.mjs (requires Playwright + Chromium).
import {test, before, after} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {dirname,join} from 'node:path';
import {createRequire} from 'node:module';
const {chromium}=createRequire(import.meta.url)('playwright');
const dir=dirname(fileURLToPath(import.meta.url));
let server,browser,base;
const t0='2026-12-23T00:00:00.000Z';
const t1='2026-12-24T12:00:00.000Z';
const t2='2026-12-25T12:00:00.000Z';
const t3='2026-12-26T12:00:00.000Z';
const row=(overrides={})=>({agentId:'agent-alpha',provider:'gmail',resourceType:'mailbox',resourceId:'main-mail',capability:'read',scope:'selected',sensitivity:'sensitive',destination:'internal',evidenceKind:'provider',observedAt:t1,expiresAt:null,status:'granted',sourceId:'demo-source',...overrides});
const snapshot=(observations=[],overrides={})=>({schemaVersion:1,sourceId:'demo-source',evidenceKind:'provider',coverageId:'demo-v1',collectedAt:t1,state:'complete',observations,...overrides});
before(async()=>{
  server=createServer(async(req,res)=>{
    const files={'/':'index.html','/demo/index.html':'demo/index.html','/core.mjs':'core.mjs','/evidence-ledger.mjs':'evidence-ledger.mjs'};
    const file=files[req.url]; if(!file){res.writeHead(404);res.end();return;}
    try{const data=await readFile(join(dir,file));res.writeHead(200,{'content-type':file.endsWith('.html')?'text/html; charset=utf-8':'text/javascript; charset=utf-8','cache-control':'no-store','content-security-policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'none'; img-src 'self' data:"});res.end(data);}catch{res.writeHead(500);res.end();}
  });
  await new Promise((resolve,reject)=>{server.on('error',reject);server.listen(0,'127.0.0.1',resolve)});
  base='http://127.0.0.1:'+server.address().port;
  browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{}),args:['--no-sandbox','--disable-dev-shm-usage']});
});
after(async()=>{await browser?.close();if(server?.listening)await new Promise(resolve=>server.close(resolve));});
async function withPage(fn,viewport={width:1280,height:800},path='/',touch=false){
 const ctx=await browser.newContext({viewport,...(touch?{isMobile:true,hasTouch:true,deviceScaleFactor:2}:{})});
 const page=await ctx.newPage(),errors=[];
 page.on('pageerror',e=>errors.push(String(e)));
 await page.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort());
 try{
  await page.goto(base+path);await page.locator('#grid .card').first().waitFor();
  await fn(page);assert.deepEqual(errors,[]);
 }finally{await ctx.close();}
}
const body=page=>page.locator('body').innerText();
async function sourceLine(page,source,coverage){
 const lines=(await page.locator('#meta').textContent()).split('\n');
 const line=lines.find(row=>row.startsWith(`${source} · ${coverage} · `));
 assert.ok(line,`missing ${source} / ${coverage}`);return line;
}
async function importSnapshot(page,s){await page.locator('#paste').fill(typeof s==='string'?s:JSON.stringify(s));await page.locator('#importBtn').click();}
test('A: Complete demo renders fictional agent cards and evidence metadata',()=>withPage(async p=>{
 const text=await body(p);for(const s of ['agent-alpha','agent-beta','agent-gamma','Last attempt: '+t0,'Last success: '+t0,'Coverage: complete','evidence: provider'])assert.ok(text.includes(s),s);
 assert.equal(await p.locator('#grid .card').count(),3);
}));
test('B: sensitive read + external send is a potential combination, not a leak diagnosis',()=>withPage(async p=>{
 const text=await p.locator('#alerts').innerText();assert.match(text,/Sensitive read \+ external send/);assert.match(text,/not proof of a leak/);
}));
test('C: self-report remains UNKNOWN',()=>withPage(async p=>{
 const text=await p.locator('#grid').innerText();assert.match(text,/unknown/i);assert.match(text,/self-report only — not independently verified/);
}));
test('D: failed and partial scan preserve prior rows and last success',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([],{state:'error'}));let text=await body(p);
 assert.ok(text.includes('Last success: '+t0));assert.match(text,/Coverage: error/);assert.match(text,/previous evidence and last-success time are retained/);assert.match(text,/agent-beta/);
 await importSnapshot(p,snapshot([row({resourceId:'partial-only',observedAt:t2})],{state:'partial',collectedAt:t2}));text=await body(p);
 assert.match(text,/Coverage: partial/);assert.ok(text.includes('Last success: '+t0));assert.ok(text.includes('agent-beta'));assert.ok(!(await p.locator('#grid').innerText()).includes('partial-only'));assert.match(await p.locator('#pending').innerText(),/partial-only/);
}));
test('E: complete empty differs from failure and preserves not-observed history',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([]));const text=await body(p);
 assert.match(text,/Complete scan with zero observations/);assert.match(text,/Coverage: complete/);assert.match(text,/not observed in latest complete scan/);assert.match(text,/not proof of revocation/);
}));
test('F: selected→all produces a widened-scope alert',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({scope:'all'})]));assert.match(await p.locator('#changes').innerText(),/Scope widened.*selected → all/);
}));
test('G: reject payload, invalid JSON, and unknown fields without injecting markup or losing prior state',()=>withPage(async p=>{
 for(const s of ['{invalid',snapshot([row({agentId:'<script>throw 1</script>'})]),snapshot([row({secret:'synthetic-value'})])]){
  await importSnapshot(p,s);assert.ok((await p.locator('#error').innerText()).length>0);assert.match(await p.locator('#grid').innerText(),/agent-beta/);
 }
 assert.equal(await p.locator('#grid script').count(),0);
}));
test('H: 360px viewport has no horizontal document overflow',()=>withPage(async p=>{
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
 assert.equal(await p.locator('#meta').isVisible(),true);
},{width:360,height:800}));
// Additional acceptance guardrails identified in review. These must pass before real permissions are imported.
test('I: failed first check for a new evidence source is not called a successful empty scan',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([],{sourceId:'new-source',state:'error'}));const text=await body(p);
 assert.match(text,/Last success: never/);assert.match(text,/Coverage: error/);assert.doesNotMatch(text,/Complete scan with zero observations/);
}));
test('J: two successive complete snapshots retain earlier not-observed history',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row()]));assert.match(await p.locator('#grid').innerText(),/agent-beta — not observed/);
 await importSnapshot(p,snapshot([row({observedAt:t2})],{collectedAt:t2}));
 assert.match(await p.locator('#grid').innerText(),/agent-beta — not observed/);
}));
test('K: pasted JSON cannot self-assert provider-verified evidence',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({agentId:'demo-imported',resourceId:'alias-imported'})]));
 const card=p.locator('#grid .card').filter({has:p.getByRole('heading',{name:'🤖 demo-imported',exact:true})});
 assert.equal(await card.count(),1);
 // A paste carries data, not proof of source authentication.
 assert.match(await card.innerText(),/unverified import|claimed provider|not independently verified|manual import/i);
}));

test('M: multi-source errors keep each source baseline and last success separate',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({agentId:'agent-a',resourceId:'record-a',sourceId:'source-a'})],{sourceId:'source-a',coverageId:'coverage-a',collectedAt:t1}));
 await importSnapshot(p,snapshot([],{sourceId:'source-b',coverageId:'coverage-b',state:'error',collectedAt:t2}));
 await importSnapshot(p,snapshot([],{sourceId:'source-a',coverageId:'coverage-a',state:'error',collectedAt:t3}));
 assert.match(await p.locator('#grid').innerText(),/record-a/);
 const a=await sourceLine(p,'source-a','coverage-a');
 assert.ok(a.includes(`Last attempt: ${t3} · Last success: ${t1} · Coverage: error`));
 const b=await sourceLine(p,'source-b','coverage-b');
 assert.ok(b.includes(`Last attempt: ${t2} · Last success: never · Coverage: error`));
}));
test('N: stale complete snapshot cannot clear pending or error state',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({resourceId:'partial-only'})],{state:'partial',collectedAt:t1}));
 await importSnapshot(p,snapshot([],{state:'error',collectedAt:t3}));
 await importSnapshot(p,snapshot([],{state:'complete',collectedAt:t2}));
 assert.match(await p.locator('#error').innerText(),/Non-monotonic attempt/);
 assert.match(await p.locator('#pending').innerText(),/partial-only/);
 const line=await sourceLine(p,'demo-source','demo-v1');
 assert.ok(line.includes(`Last attempt: ${t3} · Last success: ${t0} · Coverage: error`));
 assert.doesNotMatch(await p.locator('#grid').innerText(),/Complete scan with zero observations/);
}));


test('L: partial import stays pending UNKNOWN through failed refresh and clears on complete',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({resourceId:'partial-only'})],{state:'partial'}));
 assert.match(await p.locator('#pending').textContent(),/status: UNKNOWN/);
 assert.doesNotMatch(await p.locator('#grid').textContent(),/partial-only/);
 await importSnapshot(p,snapshot([],{state:'error',collectedAt:t2}));
 assert.match(await p.locator('#pending').textContent(),/partial-only/);
 await importSnapshot(p,snapshot([row({observedAt:t3})],{collectedAt:t3}));
 assert.match(await p.locator('#pending').textContent(),/No incomplete reports pending/);
}));
test('O: manual import distinct from fixture',()=>withPage(async p=>{
 await importSnapshot(p,snapshot([row({agentId:'agent-manual',resourceId:'record-manual',sourceId:'source-manual'})],{sourceId:'source-manual',coverageId:'coverage-manual'}));
 assert.match(await sourceLine(p,'demo-source','demo-v1'),/demo fixture/);
 assert.match(await sourceLine(p,'source-manual','coverage-manual'),/manual import \(unverified\)/);
 const card=p.locator('#grid .card').filter({has:p.getByRole('heading',{name:'🤖 agent-manual',exact:true})});
 assert.match(await card.innerText(),/status: UNKNOWN/);
}));
test('R: actual phone demo, 360px touch: widen → fail → reset',()=>withPage(async p=>{
 const widened='2026-12-24T00:00:00.000Z',failed='2026-12-25T12:00:00.000Z';
 const meta=()=>p.locator('#meta').textContent();
 const grid=()=>p.locator('#grid').textContent();
 async function check(){
  assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  assert.match(await p.locator('#pending').textContent(),/docs-demo.*status: UNKNOWN/s);
  assert.doesNotMatch(await grid(),/docs-demo/);
  assert.doesNotMatch(await p.locator('#alerts').textContent(),/docs-demo/);
 }
 await check();assert.ok((await meta()).includes('Last success: '+t0));
 await p.locator('#widen').tap();await check();
 assert.match(await p.locator('#changes').textContent(),/Scope widened.*selected → all/);
 assert.ok((await meta()).includes('Last success: '+widened));
 await p.locator('#fail').tap();await check();
 assert.ok((await meta()).includes('Last attempt: '+failed));
 assert.ok((await meta()).includes('Last success: '+widened));
 assert.match(await meta(),/Coverage: error/);assert.match(await grid(),/github · write repo-demo \(all\)/);
 await p.locator('#reset').tap();await check();
 assert.ok((await meta()).includes('Last success: '+t0));
 assert.match(await meta(),/Coverage: complete/);assert.match(await grid(),/github · write repo-demo \(selected\)/);
 assert.ok(await p.locator('#widen').isEnabled());assert.ok(await p.locator('#fail').isEnabled());
},{width:360,height:800},'/demo/index.html',true));

test('W-browser: root file input valid, invalid, read error and same-name retry',()=>withPage(async p=>{
 const input=p.locator('#file');
 const data=(record,collectedAt)=>JSON.stringify(snapshot([row({resourceId:record,observedAt:collectedAt})],{collectedAt}));
 const choose=buffer=>input.setInputFiles({name:'fictional.json',mimeType:'application/json',buffer:Buffer.from(buffer)});
 await choose(data('valid-file',t1));
 await p.waitForFunction(()=>document.querySelector('#grid').textContent.includes('valid-file'));
 assert.match(await p.locator('#grid').textContent(),/status: UNKNOWN/);
 assert.equal(await input.inputValue(),'');
 const prior=await p.locator('#meta').textContent();
 await choose('{invalid');await p.waitForFunction(()=>document.querySelector('#error').textContent.includes('Not valid JSON'));
 assert.equal(await p.locator('#meta').textContent(),prior);
 assert.equal(await input.inputValue(),'');
 // Inject one synthetic read failure via the actual input event; no real file/path.
 await p.evaluate(()=>{const original=File.prototype.text;File.prototype.text=function(){File.prototype.text=original;return Promise.reject(new Error('fictional read failure'));};});
 await choose(data('retry-file',t2));await p.waitForFunction(()=>document.querySelector('#error').textContent.includes('Could not read snapshot file'));
 assert.equal(await p.locator('#meta').textContent(),prior);
 assert.equal(await input.inputValue(),'');
 await choose(data('retry-file',t2));await p.waitForFunction(()=>document.querySelector('#grid').textContent.includes('retry-file'));
 assert.equal(await p.locator('#error').textContent(),'');
 assert.equal(await p.locator('#fileStatus').textContent(),'');
 assert.equal(await input.inputValue(),'');
 assert.ok((await sourceLine(p,'demo-source','demo-v1')).includes('Last success: '+t2));
},{width:390,height:844},'/',true));

