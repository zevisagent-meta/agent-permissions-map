import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import vm from 'node:vm';
import * as core from './core.mjs';
const pageURL=new URL('./demo/index.html',import.meta.url);
const html=readFileSync(pageURL,'utf8');
const script=html.match(/<script type="module">([\s\S]*?)<\/script>/)[1].replace(/^\s*import\s+[^;]+;/,'');
class Node {
 constructor(){this.children=[];this._text='';this.listeners={};this.disabled=false;}
 set textContent(v){this._text=String(v??'');this.children=[];}
 get textContent(){return this._text+this.children.map(c=>c.textContent).join('\n');}
 append(...nodes){this.children.push(...nodes);}
 replaceChildren(...nodes){this.children=nodes;this._text='';}
 addEventListener(name,fn){this.listeners[name]=fn;}
 click(){if(!this.disabled)this.listeners.click?.();}
 set innerHTML(_v){throw Error('unsafe HTML');}
}
function app(){
 const nodes=new Map(['meta','alerts','grid','pending','changes','widen','fail','reset'].map(id=>[id,new Node()]));
 const document={createElement:()=>new Node(),getElementById:id=>{if(!nodes.has(id))throw Error('Unexpected DOM id '+id);return nodes.get(id)}};
 vm.runInNewContext(script,{...core,document},{timeout:1000});
 return {text:id=>nodes.get(id).textContent,disabled:id=>nodes.get(id).disabled,click:id=>nodes.get(id).click()};
}
const base='2026-12-23T00:00:00.000Z',widened='2026-12-24T00:00:00.000Z',failed='2026-12-25T12:00:00.000Z';
test('fixture-only demo: no import, external requests, or account connection',()=>{
 assert.doesNotMatch(html,/<input|<textarea|fetch\(|localStorage|sessionStorage|XMLHttpRequest|<script[^>]*src=/);
 assert.match(html,/fictional simulations/);assert.match(app().text('grid'),/simulated evidence/);
});
test('widen increases exactly one scope and retains all agents',()=>{
 const a=app();a.click('widen');assert.match(a.text('meta'),new RegExp('Last success: '+widened));
 assert.match(a.text('changes'),/Scope widened.*github write repo-demo.*selected → all/);
 assert.match(a.text('grid'),/agent-beta/);assert.match(a.text('grid'),/agent-gamma/);assert.match(a.text('grid'),/github · write repo-demo \(all\)/);
 assert.equal(a.disabled('widen'),true);
});
test('failed refresh retains widened grant and previous success timestamp',()=>{
 const a=app();a.click('widen');a.click('fail');assert.match(a.text('meta'),new RegExp('Last attempt: '+failed));
 assert.match(a.text('meta'),new RegExp('Last success: '+widened));assert.match(a.text('meta'),/Coverage: error/);
 assert.match(a.text('changes'),/previous evidence and last-success time are retained; this is no evidence of revocation/);assert.doesNotMatch(a.text('changes'),/nothing was revoked/);
 assert.match(a.text('grid'),/github · write repo-demo \(all\)/);assert.match(a.text('grid'),/agent-beta/);assert.match(a.text('grid'),/stale/);
});
test('failure from initial and reset are repeatable',()=>{
 const a=app();a.click('fail');assert.match(a.text('meta'),new RegExp('Last success: '+base));assert.match(a.text('meta'),/Coverage: error/);
 a.click('reset');assert.match(a.text('meta'),/Coverage: complete/);assert.match(a.text('grid'),/github · write repo-demo \(selected\)/);
 assert.equal(a.disabled('widen'),false);assert.equal(a.disabled('fail'),false);a.click('widen');assert.match(a.text('changes'),/Scope widened/);
});


test('pending view: incomplete self-report is pending UNKNOWN only, survives widen and failed refresh',()=>{
 const a=app();
 assert.match(a.text('pending'),/Pending|incomplete report/);
 assert.match(a.text('pending'),/agent-alpha · drive · claimed read docs-demo \(all\) · status: UNKNOWN \(claimed granted\)/);
 assert.match(a.text('pending'),/not evidence of effective access/);
 assert.doesNotMatch(a.text('grid'),/docs-demo/);
 assert.doesNotMatch(a.text('alerts'),/docs-demo/);
 a.click('widen');assert.match(a.text('pending'),/docs-demo/);assert.match(a.text('pending'),/status: UNKNOWN/);
 a.click('fail');assert.match(a.text('pending'),/docs-demo/);assert.match(a.text('pending'),/status: UNKNOWN/);
 assert.doesNotMatch(a.text('grid'),/docs-demo/);
 a.click('reset');assert.match(a.text('pending'),/docs-demo/);assert.match(a.text('pending'),/status: UNKNOWN/);
});

test('demo module import resolves relative to the actual deployed page',()=>{
 const source=html.match(/<script type="module">[\s\S]*?from ['"]([^'"]+)['"]/)[1];
 assert.equal(source,'../core.mjs');
 assert.ok(existsSync(new URL(source,pageURL)));
});

test('fictional failure qualifies stale potential combination using its simulated clock',()=>{
 const a=app();assert.match(a.text('alerts'),/potential combination; effective access must be verified/);
 a.click('widen');a.click('fail');
 assert.match(a.text('alerts'),/needs recheck; current overlap not established/);
 a.click('reset');assert.doesNotMatch(a.text('alerts'),/needs recheck/);
});
