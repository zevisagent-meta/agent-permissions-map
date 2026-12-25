// Dependency-free DOM-contract smoke checks against the exact index.html script.
// These check rendering/interaction logic only, not actual browser layout/events.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import * as core from './core.mjs';
import * as ledger from './evidence-ledger.mjs';
const src=readFileSync(new URL('./index.html',import.meta.url),'utf8');
const script=src.match(/<script type="module">([\s\S]*?)<\/script>/)[1].replace(/^\s*import\s+[^;]+;/gm,'');
class Node {
  constructor(tag){this.tag=tag;this.children=[];this._text='';this.listeners={};this.value='';this.className='';}
  set textContent(v){this._text=String(v??'');this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent).join('\n');}
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;this._text='';}
  addEventListener(name,fn){this.listeners[name]=fn;}
  click(){this.listeners.click?.();}
  set innerHTML(_v){throw Error('unsafe innerHTML used');}
}
function app(start=t1){
 let time=Date.parse(start),tick;
 class TestDate extends Date {constructor(...args){super(...(args.length?args:[time]));}static now(){return time;}}
 const nodes=new Map(['meta','alerts','grid','pending','changes','paste','importBtn','file','error','fileStatus'].map(id=>[id,new Node(id)]));
 const document={createElement:tag=>new Node(tag),getElementById:id=>{if(!nodes.has(id))throw Error('Unexpected DOM id '+id);return nodes.get(id)}};
 vm.runInNewContext(script,{...core,...ledger,document,Date:TestDate,setInterval(fn,ms){assert.equal(ms,60_000);tick=fn;}},{timeout:1000});
 return {advance(iso){time=Date.parse(iso);tick();},text:id=>nodes.get(id).textContent,card:agent=>nodes.get('grid').children.find(n=>n.children[0]?.textContent==='🤖 '+agent)?.textContent||'',import(value){nodes.get('paste').value=typeof value==='string'?value:JSON.stringify(value);nodes.get('importBtn').click();},file(f){const input=nodes.get('file');input.files=f?[f]:[];input.value=f?'fictional.json':'';return input.listeners.change({target:input});},fileValue(){return nodes.get('file').value;}};
}
const t0='2026-12-23T00:00:00.000Z',t1='2026-12-24T12:00:00.000Z',t2='2026-12-25T12:00:00.000Z',t3='2026-12-26T12:00:00.000Z';
const row=(overrides={})=>({agentId:'agent-alpha',provider:'gmail',resourceType:'mailbox',resourceId:'main-mail',capability:'read',scope:'selected',sensitivity:'sensitive',destination:'internal',evidenceKind:'provider',observedAt:t1,expiresAt:null,status:'granted',sourceId:'demo-source',...overrides});
const snap=(observations=[],overrides={})=>({schemaVersion:1,sourceId:'demo-source',evidenceKind:'provider',coverageId:'demo-v1',collectedAt:t1,state:'complete',observations,...overrides});
test('A: fictional cards, evidence and correct initial times',()=>{const a=app();for(const x of ['agent-alpha','agent-beta','agent-gamma','evidence: provider'])assert.ok(a.text('grid').includes(x),x);assert.match(a.text('meta'),/Last success: 2026-12-23T00:00:00.000Z/);});
test('B: potential combination, not leak diagnosis',()=>{const a=app();assert.match(a.text('alerts'),/Sensitive read \+ external send/);assert.match(a.text('alerts'),/not proof of a leak/);});
test('C: UNKNOWN self report',()=>{const a=app();assert.match(a.text('grid'),/unknown.*self-report/s);});
test('D: failed/partial retain evidence and timestamp',()=>{const a=app();a.import(snap([],{state:'error'}));assert.ok(a.text('meta').includes('Last success: '+t0));assert.match(a.text('meta'),/Coverage: error/);assert.match(a.text('grid'),/agent-beta/);assert.match(a.text('changes'),/no evidence of revocation/);assert.doesNotMatch(a.text('changes'),/nothing was revoked/);a.import(snap([row({resourceId:'partial-only',observedAt:t2})],{state:'partial',collectedAt:t2}));assert.match(a.text('meta'),/Coverage: partial/);assert.match(a.text('grid'),/agent-beta/);assert.doesNotMatch(a.text('grid'),/partial-only/);});
test('E: complete empty and not observed history',()=>{const a=app();a.import(snap([]));assert.match(a.text('grid'),/Complete scan with zero observations/);assert.match(a.text('grid'),/not observed in latest complete scan/);assert.match(a.text('changes'),/not proof of revocation/);});
test('F: scope expansion selected→all',()=>{const a=app();a.import(snap([row({scope:'all'})]));assert.match(a.text('changes'),/Scope widened.*selected → all/);});
test('G: invalid/hostile inputs rejected without clearing prior state',()=>{const a=app();for(const s of ['{invalid',snap([row({agentId:'<script>throw 1</script>'})]),snap([row({secret:'fictional'})])]){a.import(s);assert.ok(a.text('error'));assert.match(a.text('grid'),/agent-beta/);}});
test('I: failed first source is not displayed as successful empty',()=>{const a=app();a.import(snap([],{sourceId:'new-source',state:'error'}));assert.match(a.text('meta'),/Last success: never/);assert.match(a.text('meta'),/Coverage: error/);assert.doesNotMatch(a.text('grid'),/Complete scan with zero observations/);});
test('J: history survives two complete scans',()=>{const a=app();a.import(snap([row()]));assert.match(a.text('grid'),/agent-beta — not observed/);a.import(snap([row({observedAt:t2})],{collectedAt:t2}));assert.match(a.text('grid'),/agent-beta — not observed/);});
test('K: pasted record cannot prove its own provider verification',()=>{const a=app();a.import(snap([row({agentId:'demo-imported',resourceId:'alias-imported'})]));assert.match(a.card('demo-imported'),/demo-imported/);assert.match(a.card('demo-imported'),/unverified import|claimed provider|not independently verified|manual import/i);});

test('L: partial report renders only as pending UNKNOWN, survives failure, clears on complete',()=>{
 const a=app();
 a.import(snap([row({resourceId:'partial-only'})],{state:'partial'}));
 assert.match(a.text('pending'),/partial-only/);
 assert.match(a.text('pending'),/status: UNKNOWN/);
 assert.match(a.text('pending'),/not evidence of effective access/);
 assert.doesNotMatch(a.text('grid'),/partial-only/);
 a.import(snap([],{state:'error',collectedAt:t2}));
 assert.match(a.text('pending'),/partial-only/);
 a.import(snap([row({observedAt:t2})],{collectedAt:'2026-12-26T12:00:00.000Z'}));
 assert.match(a.text('pending'),/No incomplete reports pending/);
});

test('M: multi-source errors keep each source baseline and last success separate',()=>{
 const a=app();
 // complete record for source A at t1, error for source B at t2, error for source A at t3
 a.import(snap([row({agentId:'agent-a',resourceId:'record-a',sourceId:'source-a'})],{sourceId:'source-a',coverageId:'coverage-a',collectedAt:t1}));
 a.import(snap([],{sourceId:'source-b',coverageId:'coverage-b',state:'error',collectedAt:t2}));
 a.import(snap([],{sourceId:'source-a',coverageId:'coverage-a',state:'error',collectedAt:t3}));
 assert.match(a.text('grid'),/record-a/);
 assert.match(a.text('meta'),new RegExp('source-a[^\\n]*Last attempt: '+t3+'[^\\n]*Last success: '+t1+'[^\\n]*Coverage: error'));
 assert.doesNotMatch(a.text('meta'),/source-a[^\n]*Last success: never/);
 assert.match(a.text('meta'),/source-b[^\n]*Last success: never[^\n]*Coverage: error/);
 assert.match(a.text('grid'),/agent-beta/); // demo fixture partition untouched
});
test('N: stale complete snapshot is rejected and cannot clear pending or error state',()=>{
 const a=app();
 // partial pending at t1, error at t3, then a late empty complete snapshot from t2
 a.import(snap([row({resourceId:'partial-only'})],{state:'partial',collectedAt:t1}));
 a.import(snap([],{state:'error',collectedAt:t3}));
 a.import(snap([],{state:'complete',collectedAt:t2}));
 assert.match(a.text('error'),/Non-monotonic attempt/);
 assert.match(a.text('pending'),/partial-only/);
 assert.match(a.text('pending'),/status: UNKNOWN/);
 assert.match(a.text('meta'),new RegExp('demo-source[^\\n]*Last attempt: '+t3+'[^\\n]*Last success: '+t0+'[^\\n]*Coverage: error'));
 assert.doesNotMatch(a.text('grid'),/Complete scan with zero observations/);
 assert.match(a.text('grid'),/agent-beta/);
});
test('O: demo fixture and manual import stay clearly separate',()=>{
 const a=app();
 a.import(snap([row({agentId:'agent-manual',resourceId:'record-manual',sourceId:'source-manual'})],{sourceId:'source-manual',coverageId:'coverage-manual',collectedAt:t1}));
 assert.match(a.text('meta'),/demo-source[^\n]*demo fixture/);
 assert.match(a.text('meta'),/source-manual[^\n]*manual import \(unverified\)/);
 assert.match(a.card('agent-manual'),/status: UNKNOWN/);
 assert.match(a.card('agent-manual'),/manual import/);
 assert.match(a.text('alerts'),/Demo fixture:.*Sensitive read \+ external send/s);
});


test('P: viewer time ages imported observations without importing again',()=>{
 const a=app(t1);
 a.import(snap([row({agentId:'agent-a',resourceId:'record-a',sourceId:'source-a'})],{sourceId:'source-a',coverageId:'coverage-a'}));
 assert.match(a.card('agent-a'),/ · fresh · source: source-a/);
 const meta=a.text('meta');
 a.advance(t3);
 assert.match(a.card('agent-a'),/ · stale · source: source-a/);
 assert.equal(a.text('meta'),meta);
 assert.match(a.card('agent-beta'),/demo fixture · fresh/);
});
test('Q: unrelated reported attempt cannot set the viewer clock',()=>{
 const a=app(t1);
 a.import(snap([row({agentId:'agent-a',resourceId:'record-a',sourceId:'source-a'})],{sourceId:'source-a',coverageId:'coverage-a'}));
 a.import(snap([],{sourceId:'source-b',coverageId:'coverage-b',state:'error',collectedAt:t3}));
 assert.match(a.card('agent-a'),/ · fresh · source: source-a/);
 assert.match(a.text('meta'),/source-b[^\n]*Coverage: error/);
});

test('W: file read failure is visible, no raw error, same-file retry succeeds',async()=>{
 const a=app(),before=a.text('meta');let fail=true;
 const f={text:async()=>{if(fail)throw Error('fictional private path');return JSON.stringify(snap([row({resourceId:'file-retry'})]));}};
 await a.file(f);assert.match(a.text('error'),/could not read/i);assert.doesNotMatch(a.text('error'),/private path/);
 assert.equal(a.text('meta'),before);assert.equal(a.fileValue(),'');
 fail=false;await a.file(f);assert.equal(a.text('error'),'');assert.match(a.text('grid'),/file-retry/);assert.equal(a.fileValue(),'');
});
test('X: a newer selected file wins even if an earlier read completes last',async()=>{
 const a=app();let resolve;
 const pending=a.file({text:()=>new Promise(r=>{resolve=r;})});
 await a.file({text:async()=>JSON.stringify(snap([row({resourceId:'new-file',observedAt:t2})],{collectedAt:t2}))});
 resolve(JSON.stringify(snap([row({resourceId:'old-file',observedAt:t3})],{collectedAt:t3})));await pending;
 assert.match(a.text('grid'),/new-file/);assert.doesNotMatch(a.text('grid'),/old-file/);assert.equal(a.text('error'),'');
});
test('Y: paste supersedes pending file, which cannot replace results or error',async()=>{
 const a=app();let reject;
 const pending=a.file({text:()=>new Promise((_,r)=>{reject=r;})});
 a.import(snap([row({resourceId:'paste-wins'})]));reject(Error('fictional read error'));await pending;
 assert.match(a.text('grid'),/paste-wins/);assert.equal(a.text('error'),'');
});

