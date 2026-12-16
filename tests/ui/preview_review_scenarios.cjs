'use strict';
// Exercise shipped functions. Only DOM, time and HTTP boundaries are controlled.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../..');
const main = fs.readFileSync(path.join(root, 'static/js/main.js'), 'utf8');
const domain = fs.readFileSync(path.join(root, 'templates/domain.html'), 'utf8');
const history = fs.readFileSync(path.join(root, 'templates/history.html'), 'utf8');
const between = (text, start, end) => text.slice(text.indexOf(start), text.indexOf(end, text.indexOf(start)));

async function setup(rtl = false) {
  const {Marked} = await import('marked');
  const elements = new Map(), callbacks = {}, queue = [], calls = [], errors = [], successes = [], downloads = [];
  class Element {
    constructor(tag = 'div', id = '') {
      this.tagName = tag.toUpperCase(); this.id = id; this.style = {}; this.children = [];
      this.attributes = {}; this.disabled = false; this.parentNode = null;
      this.classList = {add() {}, remove() {}};
    }
    set innerHTML(value) { this._html = value; this._text = ''; this.children = []; }
    get innerHTML() { return this._html || ''; }
    set textContent(value) { this._text = String(value); this._html = ''; this.children = []; }
    get textContent() { return (this._text || this.innerHTML.replace(/<[^>]+>/g, '')) + this.children.map(c => c.textContent).join(' '); }
    appendChild(child) { child.parentNode = this; this.children.push(child); if(child.id) elements.set(child.id, child); return child; }
    insertBefore(child, next) {
      const at = this.children.indexOf(next); child.parentNode = this;
      this.children.splice(at < 0 ? this.children.length : at, 0, child);
      if(child.id) elements.set(child.id, child); return child;
    }
    setAttribute(key, value) { this.attributes[key] = value; }
    getAttribute(key) { return this.attributes[key] || null; }
    querySelectorAll() { return []; }
  }
  const body = new Element('body');
  for(const id of ['strategy-form','publishability-strip','artifact-status-bar','artifact-status-icon','artifact-status-label',
    'btn-mark-final','btn-review-strategy','policy-publishability-strip','btn-review-policy']) {
    const el = new Element(id.startsWith('btn-') ? 'button' : 'div', id);
    el.style.display = 'none'; body.appendChild(el);
  }
  const document = {body, head:new Element('head'), documentElement:new Element('html'),
    getElementById:id => elements.get(id) || null, createElement:tag => new Element(tag),
    querySelectorAll:() => [], addEventListener:(name, fn) => {callbacks[name] = fn;}};
  const context = {document, isRtl:rtl, lang:rtl?'ar':'en', marked:new Marked(),
    currentDomain:'Cyber Security', currentStrategyContent:'Strategy content '.repeat(30), currentPolicyContent:'Policy content '.repeat(30),
    currentAuditContent:'',currentRiskContent:'', _advisoryMode:'consulting', strategyData:{vision:'Strategy vision'},
    _lastStrategyId:21, _lastPolicyId:22, console:{log(){},warn(){},error(){}},
    FormData:class {get(key){return {domain:'Cyber Security',language:rtl?'ar':'en'}[key] || '';}},
    setTimeout:() => 1, clearTimeout(){}, setInterval:() => 1, clearInterval(){},
    validateDocument:async () => null,
    downloadFile:(...args) => downloads.push(args),
    fetch(url, options){
      calls.push({url,options}); assert.ok(queue.length, 'Unexpected HTTP request: '+url);
      const item = queue.shift();
      if(item.reject) return Promise.reject(new Error(item.reject));
      if(item.promise) return item.promise;
      return Promise.resolve({status:item.status || 200, ok:(item.status || 200)<400,
        headers:{get:() => ''}, json:async () => item.body});
    }
  };
  context.window = context;
  vm.createContext(context);
  vm.runInContext(main, context);
  context.Toast.error = message => errors.push(message);
  context.Toast.success = message => successes.push(message);
  callbacks.DOMContentLoaded();
  vm.runInContext(between(domain, '/* Review and export feedback:', 'function downloadPolicy'), context);
  vm.runInContext(between(domain, '/* ── Document Review', '/* ── Coaching Panel'), context);
  vm.runInContext(between(domain, '/* ── Generic publishability review', '/* ── Universal Document Validation'), context);
  async function flush(){for(let i=0;i<24;i++) await Promise.resolve();}
  return {context,elements,calls,errors,successes,downloads,queue,flush,
    add:(body,status=200) => queue.push({body,status}),
    reject:message => queue.push({reject:message}),
    feedback:() => elements.get('strategy-export-feedback'),
    finalVisible:() => elements.get('btn-mark-final').style.display !== 'none'};
}
const review = (score=60, status='reviewed') => ({success:true,review_valid:true,overall_score:score,
  recommendation:'management_review',summary:'Cloud responsibility evidence needs clarification.',
  issues:[{section:'CCC',issue:'Missing shared responsibility evidence.',suggestion:'Add the approved responsibility matrix.'}],
  artifact_status:status,can_mark_final:status==='publishable'&&score>=70,
  next_action:status==='publishable'?'mark_final':'revise_and_review'});
const cases = {
  async draft_denial() {
    for(const rtl of [false,true]) {
      const e=await setup(rtl);
      e.add({allowed:false,status:'draft',score:44,reason:'Export blocked — document has not been reviewed.'});
      e.context.downloadStrategy('docx');await e.flush();
      assert.equal(e.downloads.length,0);assert.equal(e.finalVisible(),false);
      assert.ok(!/Review complete|تمت المراجعة|Mark Final|تعيين كنهائي/.test(e.errors[0]));
      const action=e.feedback().children.find(x=>x.tagName==='BUTTON');
      assert.ok(action,'The denial must expose a real Quality Review action');
      e.add(review());await action.onclick();await e.flush();
      assert.equal(e.calls.length,2);assert.equal(e.calls[1].url,'/api/review-document-v2');
      assert.ok(!e.calls.some(c=>c.options&&c.options.method==='PATCH'),'Review must not guess or PATCH a state');
    }
  },
  async reviewed_not_publishable() {
    const e=await setup(true);e.add(review());await e.context.runStrategyReview();
    assert.equal(e.finalVisible(),false);
    assert.ok(e.elements.get('publishability-strip').innerHTML.includes('Missing shared responsibility evidence.'));
    assert.ok(e.elements.get('publishability-strip').innerHTML.includes('Add the approved responsibility matrix.'));
    e.add({allowed:false,status:'reviewed',artifact_status:'reviewed',score:60,next_action:'revise_and_review',can_mark_final:false});
    e.context.downloadStrategy('pdf');await e.flush();
    assert.equal(e.downloads.length,0);assert.ok(!e.errors[0].includes('تعيين كنهائي'));
    assert.ok(e.feedback().textContent.includes('عالج ملاحظات المراجعة'));
    assert.ok(e.feedback().children.some(x=>x.tagName==='BUTTON'));
  },
  async final_action_and_failure() {
    const e=await setup();e.add(review(80,'publishable'));await e.context.runStrategyReview();
    assert.equal(e.finalVisible(),true);assert.equal(e.calls.length,1);
    e.add({success:false,error:'Quality state changed; review again.',artifact_status:'reviewed',can_mark_final:false},422);
    await e.context.markArtifactFinal();
    assert.equal(e.finalVisible(),false);assert.equal(e.successes.length,0);
    assert.ok(e.feedback().textContent.includes('Quality state changed'));
    e.context.renderArtifactStatusBar('publishable',{can_mark_final:true});
    e.add({success:true,status:'final',artifact_status:'final',can_mark_final:false});
    await e.context.markArtifactFinal();
    assert.equal(e.elements.get('artifact-status-label').textContent,'Final');assert.equal(e.finalVisible(),false);
  },
  async authoritative_state() {
    const e=await setup();
    e.context.renderPublishabilityStrip({...review(92),artifact_status:'reviewed',can_mark_final:false});
    assert.equal(e.finalVisible(),false);assert.equal(e.calls.length,0);
    e.context.renderPublishabilityStrip({...review(92),artifact_status:undefined,can_mark_final:undefined});
    assert.equal(e.finalVisible(),false);assert.equal(e.calls.length,0);
  },
  async invalid_review() {
    const e=await setup();
    e.context.renderArtifactStatusBar('draft',{});
    e.add({success:false,review_valid:false,error:'The review report was incomplete. Try again.'},502);
    await e.context.runStrategyReview();
    assert.equal(e.elements.get('artifact-status-label').textContent,'Draft');assert.equal(e.finalVisible(),false);
    assert.equal(e.calls.length,1);assert.ok(e.feedback().textContent.includes('incomplete'));
    e.context.renderPublishabilityStrip({...review(),summary:'{"overall_score": 87, "issues": ['});
    assert.equal(e.elements.get('publishability-strip').style.display,'none');
    assert.ok(!e.feedback().textContent.includes('60'));
    assert.ok(e.feedback().children.some(x=>x.tagName==='BUTTON'));
  },
  async sample_review() {
    const e=await setup();
    e.context.renderArtifactStatusBar('draft',{});
    e.context.renderPublishabilityStrip({
      review_valid:true,review_coverage:'section_samples',can_mark_final:false,
      overall_score:99,recommendation:'board_ready',summary:'Sample only',
      issues:[{section:'Roadmap',issue:'<script>late defect</script>',suggestion:'Verify owner'}],
    });
    const html=e.elements.get('publishability-strip').innerHTML;
    assert.ok(html.includes('Sample review, no final score'));
    assert.ok(html.includes('Roadmap') && html.includes('&lt;script&gt;'));
    assert.ok(!html.includes('Board-Ready') && !html.includes('99') && !html.includes('<script>'));
    assert.equal(e.finalVisible(),false);assert.equal(e.calls.length,0);
  },
  async remediation_case_controls() {
    for(const rtl of [false,true]){
      const e=await setup(rtl);
      const elements = {
        'gaps-input':{value:'  DR-01 restore evidence missing  \n\n IAM-02 owner unknown '},
        'remediation-generate':{disabled:false},
        'remediation-error':{textContent:'',classList:{add(){},remove(){}}},
        'remediation-output':{shown:false,classList:{
          add(){elements['remediation-output'].shown=false;},
          remove(){elements['remediation-output'].shown=true;},
        }},
        'remediation-content':{innerHTML:''},
        'remediation-purpose':{value:'   '}, 'remediation-context':{value:''},
        'remediation-framework':{value:''}, 'remediation-budget':{value:''},
        'remediation-include-budget':{checked:false},
      };
      for(const [id,value] of Object.entries(elements)) e.elements.set(id,value);
      e.context.showLoading=()=>{};
      e.context.hideLoading=()=>{};
      e.context.grcMarkdownToHTML=value=>value;
      e.context.cleanAILeaks=value=>value;
      const start=domain.indexOf('async function generateRemediationPlan(){');
      const end=domain.indexOf('\n}',start)+2;
      assert.ok(start>=0 && end>start);
      vm.runInContext(domain.slice(start,end),e.context);
      e.add({success:true,remediation_plan:'First plan'});
      await e.context.generateRemediationPlan();
      assert.deepEqual(JSON.parse(e.calls[0].options.body),{
        gaps:['DR-01 restore evidence missing','IAM-02 owner unknown'],
        domain:'Cyber Security',language:rtl?'ar':'en',
      });
      assert.equal(elements['remediation-output'].shown,true);
      elements['remediation-purpose'].value=' Decide funding ';
      elements['remediation-context'].value=' Restore team ';
      elements['remediation-framework'].value=' NCA ECC ';
      elements['remediation-budget'].value=' 2000 SAR ';
      elements['remediation-include-budget'].checked=true;
      e.add({success:false,error:'Case evidence required'},422);
      await e.context.generateRemediationPlan();
      const second=JSON.parse(e.calls[1].options.body);
      assert.equal(second.purpose,'Decide funding');
      assert.equal(second.operating_context,'Restore team');
      assert.equal(second.framework,'NCA ECC');
      assert.equal(second.budget,'2000 SAR');
      assert.equal(second.include_budget,true);
      assert.equal(elements['remediation-output'].shown,false);
      assert.equal(elements['remediation-error'].textContent,'Case evidence required');
      assert.equal(elements['remediation-generate'].disabled,false);
    }
  },
  async safe_findings() {
    const e=await setup();const d=review();d.summary='<img src=x onerror=alert(1)>';
    d.issues=[{issue:'<script>bad()</script>',suggestion:'<b>Keep evidence</b>'}];
    e.context.renderPublishabilityStrip(d);
    const html=e.elements.get('publishability-strip').innerHTML;
    assert.ok(html.includes('&lt;img'));assert.ok(html.includes('&lt;script&gt;'));
    assert.ok(!html.includes('<img'));assert.ok(!html.includes('<script>'));
  },
  async restored_state() {
    const e=await setup();
    e.add({success:true,status:'publishable',artifact_status:'publishable',score:80,can_mark_final:true});
    await e.context.refreshArtifactStatus(21,{});
    assert.equal(e.finalVisible(),true);assert.equal(e.calls[0].options,undefined);
    assert.ok(e.calls[0].url.includes('artifact_id=21'));
    let resolve;e.queue.push({promise:new Promise(r=>{resolve=r;})});
    const old=e.context.refreshArtifactStatus(21,{});
    e.context._lastStrategyId=22;
    resolve({json:async()=>({success:true,artifact_status:'publishable',can_mark_final:true})});await old;
    assert.equal(e.finalVisible(),false,'Stale artifact status must not enable finalization');
    e.reject('offline');await e.context.refreshArtifactStatus(22,{});
    assert.equal(e.finalVisible(),false);assert.ok(e.feedback().textContent.includes('could not be loaded'));
  },
  async gate_network_error() {
    const e=await setup();e.reject('offline');e.context.downloadStrategy('docx');await e.flush();
    assert.equal(e.downloads.length,0);assert.equal(e.successes.length,0);assert.equal(e.errors.length,1);
    e.reject('offline');await e.context._gatedDownload('policy',22,'content','policy','pdf');
    assert.equal(e.downloads.length,0);assert.equal(e.errors.length,2);
  },
  async structural_findings() {
    const e=await setup();
    e.add({allowed:false,status:'draft',next_action:'revise_and_review',can_mark_final:false,
      issues:['Missing cloud evidence','Missing roadmap owners']});
    e.context.downloadStrategy('docx');await e.flush();
    assert.equal(e.downloads.length,0);assert.equal(e.finalVisible(),false);
    assert.ok(e.feedback().textContent.includes('Missing cloud evidence'));
    assert.ok(e.feedback().textContent.includes('Missing roadmap owners'));
  },
  async allowed_export() {
    const e=await setup();e.add({allowed:true,status:'publishable',can_mark_final:true});
    e.context.downloadStrategy('docx');await e.flush();assert.equal(e.downloads.length,1);
  },
  async generic_review() {
    const e=await setup();e.add(review());await e.context.runDocReview('policy');
    assert.equal(e.calls.length,1);assert.ok(e.elements.get('policy-publishability-strip').innerHTML.includes('Missing shared'));
    assert.equal(e.elements.get('publishability-strip').style.display,'none');
  },
  async preview_history() {
    const input=JSON.parse(fs.readFileSync(0,'utf8'));
    const e=await setup(input.language==='ar');let savedHTML='';
    e.context.open=()=>({document:{write:part=>{savedHTML+=part;},close(){} }});
    vm.runInContext(between(history,'function viewDocument','/* Delete document */'),e.context);
    e.add({success:true,content:input.markdown,language:input.language || 'ar'});
    e.context.viewDocument('strategy',21);await e.flush();
    assert.ok(savedHTML.includes('<div id="doc-body">'));
    const normalized=e.context.preprocessGRCMarkdown(input.markdown);
    process.stdout.write(JSON.stringify({html:savedHTML,normalized,joined:e.context.joinDetachedTableBody(input.markdown),
      secondPass:e.context.preprocessGRCMarkdown(normalized),parser:'marked 17.0.5'}));
  }
};
(async()=>{
  const name=process.argv[2];assert.ok(cases[name],'Unknown scenario: '+name);
  await cases[name]();if(name!=='preview_history') console.log('PASS '+name);
})().catch(error=>{console.error(error);process.exitCode=1;});
