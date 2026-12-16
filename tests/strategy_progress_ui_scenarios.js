'use strict';
// Run the shipped browser code with controlled time and network responses.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
const main = fs.readFileSync(path.join(root, 'static/js/main.js'), 'utf8');
const template = fs.readFileSync(path.join(root, 'templates/domain.html'), 'utf8');
const progressStart = main.indexOf('const Progress = {');
const progressCode = main.slice(progressStart, main.indexOf('\n};', progressStart) + 3);
const helperCode = template.slice(template.indexOf('// Strategy progress is owned'), template.indexOf('var fileArea='));
const formCode = template.slice(template.indexOf('/* Strategy Form */'), template.indexOf('/* Policy Form */'));
const clarificationCode = template.slice(template.indexOf('function showStrategyClarification('),
    template.indexOf('async function checkDrafts('));
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}
function setup(rtl = false) {
  let now = 0, timerId = 0;
  const timers = new Map(), elements = new Map(), calls = [], queue = [];
  const successes = [], errors = [];
  function element(id) {
    const classes = new Set();
    const el = {id, style: {}, dataset: {}, children: [], events: {}, parentNode: null,
      textContent: '', disabled: false, offsetHeight: 10,
      classList: {add: (...xs) => xs.forEach(x => classes.add(x)),
        remove: (...xs) => xs.forEach(x => classes.delete(x)), contains: x => classes.has(x)},
      addEventListener(name, callback) { this.events[name] = callback; },
      setAttribute() {},
      querySelectorAll(selector) { return selector === 'li' ? this.children : []; },
      appendChild(child) { child.parentNode = this; this.children.push(child); elements.set(child.id, child); },
      removeChild(child) {
        this.children = this.children.filter(x => x !== child);
        child.parentNode = null;
        elements.delete(child.id);
        if(child.id === 'strategy-pending-banner') {
          for(const key of elements.keys()) if(key.startsWith('strategy-pending-banner-')) elements.delete(key);
        }
      }
    };
    Object.defineProperty(el, 'innerHTML', {get() { return this._html || ''; }, set(value) {
      this._html = value;
      if(this.id === 'progress-stages') {
        this.children = [...value.matchAll(/<li\b/g)].map((_, i) => element('stage-' + i));
      }
      for(const m of value.matchAll(/\bid="([^"]+)"/g)) {
        if(!elements.has(m[1])) elements.set(m[1], element(m[1]));
      }
    }});
    return el;
  }
  for(const id of ['loading','progress-stages','progress-bar-fill','progress-percent',
    'progress-subtitle','strategy-form','strategy-output','strategy-enhancement-banner','strategy-content']) {
    elements.set(id, element(id));
  }
  for (const id of ['strategy-clarification','strategy-clarification-question',
    'strategy-clarification-state','strategy-clarification-resume']) {
    const el = element(id);el.hidden=true;elements.set(id,el);
  }
  const challenge = {value:'', focus(){this.focused=true;}};
  elements.get('strategy-form').querySelector = selector =>
    selector === 'textarea[name="challenges"]' ? challenge : null;
  const body = element('body');
  const document = {body, getElementById: id => elements.get(id) || null,
    createElement: () => element(''),
    querySelectorAll: selector => selector === '#progress-stages li' ? elements.get('progress-stages').children : []};
  function schedule(fn, delay, repeat) {
    const id = ++timerId;
    timers.set(id, {fn, at: now + Number(delay || 0), repeat});
    return id;
  }
  const context = {document, isRtl: rtl, lang: rtl ? 'ar' : 'en', currentDomain: 'cybersecurity',
    _advisoryMode: 'drafting', _diagnosticId: null,
    performance: {now: () => now}, console: {log() {}, warn() {}, error() {}},
    setTimeout: (fn, delay) => schedule(fn, delay, 0), clearTimeout: id => timers.delete(id),
    setInterval: (fn, delay) => schedule(fn, delay, Number(delay)), clearInterval: id => timers.delete(id),
    Toast: {success: message => successes.push(message), error: message => errors.push(message)},
    checkSession: response => response.status !== 401,
    refreshUsageCounts() {}, refreshArtifactStatus() {}, cleanAILeaks: text => text, normalizeSectionMD: text => text,
    grcMarkdownToHTML: text => text ? '<p>' + text + '</p>' : '', mergeFragmentedPreviewTables() {}, wrapOutputTables() {},
    FormData: class {
      get(key) {return {domain:'cybersecurity',language:rtl?'ar':'en',org_name:'Synthetic entity',sector:'government'}[key] || '';}
      getAll(key) {return key === 'frameworks' ? ['NCA ECC','NCA DCC','NCA CCC'] : [];}
    },
    fetch(url, options) {
      calls.push({url, options});
      assert.ok(queue.length, 'Unexpected fetch: ' + url);
      const item = queue.shift();
      if(item.promise) return item.promise;
      return Promise.resolve(response(item.body, item.status));
    }
  };
  context.window = context;
  vm.createContext(context);
  vm.runInContext(progressCode + '\nwindow.Progress=Progress;', context);
  vm.runInContext(helperCode, context);
  vm.runInContext(clarificationCode, context);
  vm.runInContext(formCode, context);
  async function flush() {for(let i=0;i<24;i++) await Promise.resolve();}
  async function advance(ms) {
    const target = now + ms;
    let count = 0;
    while(true) {
      let selected;
      for(const entry of timers) if(entry[1].at <= target && (!selected || entry[1].at < selected[1].at)) selected = entry;
      if(!selected) break;
      assert.ok(++count < 10000, 'Timer loop');
      now = Math.max(now, selected[1].at);
      if(selected[1].repeat) selected[1].at += selected[1].repeat;
      else timers.delete(selected[0]);
      selected[1].fn();
      await flush();
    }
    now = target;
    await flush();
  }
  function add(body, status = 200) {queue.push({body, status});}
  function hold() {const d = deferred();queue.push(d);return d;}
  async function submit() {
    await elements.get('strategy-form').events.submit({preventDefault() {}, target: elements.get('strategy-form')});
    await flush();
  }
  return {context, elements, challenge, timers, calls, queue, errors, successes, add, hold, submit, advance, flush,
    percent: () => elements.get('progress-percent').textContent,
    subtitle: () => elements.get('progress-subtitle').textContent,
    active: () => elements.get('loading').classList.contains('active')};
}
function response(body, status = 200) {return {status, ok: status >= 200 && status < 300, json: async () => body};}
const result = {success:true, strategy_id:12, sections:{vision:'Strategy vision'}};
const done = {status:'done', result};
async function begin(env, task='task-A') {env.add({task_id:task});await env.submit();}
async function recoverPending(env) {
  await begin(env);
  env.add({status:'pending', elapsed_s:1500, idle_s:0, progress_percent:85});
  env.add({status:'pending', task_id:'task-A', stage:'convergence', stage_label_en:'Reviewing content',
    stage_label_ar:'مراجعة المحتوى', elapsed_seconds:1501, progress_percent:87, eta_seconds:20});
  await env.advance(4000);
}
const cases = {
  async manual_progress() {
    const e=setup();e.context.showProgress('strategy');await e.advance(15000);
    assert.equal(e.percent(),'0%');assert.equal(e.context.Progress._interval,null);
    assert.equal(e.elements.get('progress-bar-fill').style.animation,'none');
    assert.equal(e.subtitle(),'Starting generation… · Elapsed: 0:15');
  },
  async elapsed_eta() {
    for(const rtl of [false,true]) {
      const e=setup(rtl);e.context.showProgress('strategy');
      e.context.updateStrategyProgressFromPoll({elapsed_s:120,progress_percent:40,eta_seconds:900,
        stage:'convergence',stage_label_en:'Reviewing',stage_label_ar:'مراجعة'});
      await e.advance(3000);
      e.context.updateStrategyProgressFromPoll({elapsed_s:3,progress_percent:15,eta_seconds:1});
      assert.equal(e.percent(),'40%');assert.ok(e.subtitle().includes('2:03'));
      assert.ok(!e.subtitle().includes('remaining')&&!e.subtitle().includes('متبقية'));
      assert.ok(e.subtitle().startsWith(rtl?'مراجعة':'Reviewing'));
      e.context.updateStrategyProgressFromPoll({progress_percent:100,eta_seconds:0});
      assert.equal(e.percent(),'99%');
    }
  },
  async phase_telemetry() {
    const e=setup();e.context.showProgress('strategy');
    for(const [stage,phase] of [['final_audit',2],['ai_provider_call',2],['ai_provider_call_done',2],
      ['artifact_contract',3],['release_validation',3],['unknown_worker_phase',3]]) {
      e.context.updateStrategyProgressFromPoll({stage,progress_percent:90});
      assert.equal(e.elements.get('progress-stages').children.findIndex(x=>x.classList.contains('active')),phase);
    }
    assert.notEqual(e.percent(),'100%');
  },
  async invalid_telemetry() {
    const e=setup();e.context.showProgress('strategy');
    for(const value of [NaN,Infinity,-Infinity,-22,null,'700']) e.context.updateStrategyProgressFromPoll({elapsed_s:value,progress_percent:value});
    assert.equal(e.percent(),'0%');assert.ok(!/NaN|Infinity/.test(e.subtitle()));
  },
  async done_success() {
    const e=setup();await begin(e);e.add(done);await e.advance(4000);
    assert.equal(e.percent(),'100%');assert.equal(e.errors.length,0);
    assert.ok(e.elements.get('strategy-content').innerHTML.includes('Strategy vision'));
    await e.advance(4000);assert.equal(e.active(),false);assert.equal(e.calls.length,2);
    assert.equal(e.context._strategyProgressTimer,null);
  },
  async backend_error() {
    const e=setup();await begin(e);e.add({status:'pending',progress_percent:68,elapsed_s:200,idle_s:0});
    await e.advance(4000);e.add({status:'error',error:'coverage blocked: CCC'});await e.advance(3000);
    assert.equal(e.percent(),'68%');assert.equal(e.active(),false);
    assert.deepEqual(e.errors,['Error: coverage blocked: CCC']);
    await e.advance(10000);assert.equal(e.calls.length,3);assert.equal(e.context._strategyProgressTimer,null);
  },
  async done_unsuccessful() {
    const e=setup();await begin(e);e.add({status:'done',result:{success:false,error:'quality failure'}});
    await e.advance(4000);assert.notEqual(e.percent(),'100%');assert.equal(e.successes.length,0);
    assert.deepEqual(e.errors,['Error: quality failure']);assert.equal(e.active(),false);
  },
  async done_empty() {
    const e=setup();await begin(e);e.add({status:'done',result:{success:true,sections:{vision:'   '}}});
    await e.advance(4000);assert.notEqual(e.percent(),'100%');assert.equal(e.successes.length,0);
    assert.equal(e.errors.length,1);assert.equal(e.context._strategyProgressTimer,null);
  },
  async preview_failure() {
    const e=setup();await begin(e);e.elements.delete('strategy-content');e.add(done);await e.advance(4000);
    assert.notEqual(e.percent(),'100%');assert.equal(e.successes.length,0);assert.equal(e.errors.length,1);
    await e.advance(10000);assert.equal(e.calls.length,2);
  },
  async start_error() {
    const e=setup();e.add({success:false,error:'invalid frameworks'},422);await e.submit();
    assert.equal(e.calls.length,1);assert.deepEqual(e.errors,['invalid frameworks']);
    assert.notEqual(e.percent(),'100%');assert.equal(e.context._strategyProgressTimer,null);
  },
  async strategy_clarification_is_not_error_or_automatic_retry() {
    for(const rtl of [true,false]) {
      const e=setup(rtl);const question=rtl?'ما الذي تريد أن يقيسه المستهدف «٩٠٪»؟':'What should the target 90% measure?';
      e.add({success:false,status:'needs_clarification',question,field:'challenges',draft_saved:true,reason:'unscoped_user_target'},422);
      await e.submit();
      assert.equal(e.elements.get('strategy-clarification').hidden,false);
      assert.equal(e.elements.get('strategy-clarification-question').textContent,question);
      assert.equal(e.elements.get('strategy-clarification-resume').hidden,false);
      assert.ok(e.challenge.focused);
      assert.match(e.elements.get('strategy-clarification-state').textContent,
                   rtl ? /ما تقيسه النسبة/ : /what the percentage measures/);
      assert.equal(e.active(),false);
      assert.deepEqual(e.errors,[]);
      await e.advance(15000);
      assert.equal(e.calls.length,1);
      assert.notEqual(e.percent(),'100%');
    }
  },
  async reopen_advisory_inputs_without_starting_work() {
    const e=setup(false);
    const f=e.elements.get('strategy-form');
    const mode={value:'consulting'};
    const org={value:'default'}, challenge={value:'',focus(){this.focused=true;}};
    const frameworks=[{value:'NCA CCC',checked:false},{value:'NCA DCC',checked:true}];
    const opts=[{value:'board',checked:false,dispatchEvent(){}},
                {value:'technical',checked:true,dispatchEvent(){}}];
    f.elements={namedItem: name => ({org_name:org,challenges:challenge})[name]};
    f.querySelector=selector => selector.startsWith('.mode-btn')?mode:challenge;
    f.querySelectorAll=selector => selector.includes('frameworks')?frameworks:
      selector.includes('doc_subtype')?opts:[];
    e.context.Event=class {};
    let selectedMode='';
    e.context.setAdvisoryMode=(m, b) => {selectedMode=m;assert.equal(b,mode);};
    e.add({success:true,draft:{org_name:'Synthetic case',doc_subtype:'board',
        generation_mode:'consulting',frameworks:['NCA CCC'],diagnostic_id:41,
        _clarification:{question:'What should 90% measure?',reason:'unscoped_user_target',language:'en'}}});
    await e.context.resumeStrategyClarification();
    assert.equal(e.calls.length,1);
    assert.ok(e.calls[0].url.includes('form_type=strategy_clarification'));
    assert.equal(org.value,'Synthetic case');
    assert.equal(selectedMode,'consulting');
    assert.ok(frameworks[0].checked&&!frameworks[1].checked);
    assert.ok(opts[0].checked&&!opts[1].checked);
    assert.ok(challenge.focused);
    assert.equal(e.elements.get('strategy-clarification').hidden,false);
    assert.equal(e.elements.get('strategy-clarification-question').textContent,'What should 90% measure?');
    assert.match(e.elements.get('strategy-clarification-state').textContent,/what the percentage measures/);
    assert.equal(e.context._diagnosticId,41);
    assert.deepEqual(Object.keys(e.context._diagnosticAnswers),[]);
    challenge.value='The target is 90% of the systems in the approved register.';
    e.add({task_id:'restored-intake-task'});
    await e.submit();
    const requests=e.calls.filter(c=>c.url==='/api/generate-strategy-async');
    assert.equal(requests.length,1);
    assert.equal(JSON.parse(requests[0].options.body).diagnostic_id,41);
  },
  async start_session_expired() {
    const e=setup();e.add({},401);await e.submit();
    assert.equal(e.calls.length,1);assert.notEqual(e.percent(),'100%');assert.equal(e.active(),false);
  },
  async sync_fallback() {
    const e=setup();e.add({},404);e.add(result);await e.submit();
    assert.equal(e.calls[1].url,'/api/generate-strategy');assert.equal(e.percent(),'100%');
    assert.equal(e.context._strategyProgressTimer,null);
  },
  async html_async_unavailable() {
    const e=setup();const unavailable=e.hold();e.add(result);const submitting=e.submit();
    unavailable.resolve({status:404,ok:false,json:async()=>{throw new SyntaxError('HTML 404 page');}});
    await submitting;assert.equal(e.calls[1].url,'/api/generate-strategy');assert.equal(e.percent(),'100%');
  },
  async render_metadata_error() {
    const e=setup();await begin(e);e.add({status:'done',result:{...result,content_json:'invalid json'}});
    await e.advance(4000);assert.notEqual(e.percent(),'100%');assert.equal(e.successes.length,0);
    assert.equal(e.errors.length,1);await e.advance(6000);assert.equal(e.calls.length,2);
  },
  async stale_start_response() {
    const e=setup();const previous=e.hold();const previousSubmit=e.submit();await e.flush();
    await begin(e,'task-B');previous.resolve(response({task_id:'task-A'}));await previousSubmit;
    e.add(done);await e.advance(4000);assert.equal(e.calls.length,3);
    assert.equal(e.calls[2].url,'/api/strategy-status/task-B');assert.equal(e.errors.length,0);
  },
  async stale_poll_response() {
    const e=setup();await begin(e);const previous=e.hold();await e.advance(4000);
    await begin(e,'task-B');previous.resolve(response({status:'error',error:'old failure'}));await e.flush();
    assert.equal(e.errors.length,0);assert.equal(e.percent(),'0%');assert.equal(e.active(),true);
    e.add(done);await e.advance(4000);assert.equal(e.calls.length,4);assert.equal(e.percent(),'100%');
  },
  async stale_network_failure() {
    const e=setup();await begin(e);const previous=e.hold();await e.advance(4000);
    await begin(e,'task-B');previous.reject(new Error('old connection'));await e.flush();
    e.add(done);await e.advance(6000);assert.equal(e.calls.length,4);assert.equal(e.errors.length,0);
  },
  async stale_poll_timer() {
    const e=setup();await begin(e);await e.advance(1000);await begin(e,'task-B');
    e.add(done);await e.advance(4000);assert.equal(e.calls.length,3);
    assert.equal(e.calls[2].url,'/api/strategy-status/task-B');
  },
  async recovery_pending() {
    for(const rtl of [false,true]) {
      const e=setup(rtl);await recoverPending(e);
      assert.notEqual(e.percent(),'100%');assert.equal(e.active(),false);
      assert.ok(e.elements.get('strategy-pending-banner-msg').textContent.includes('25:01'));
      await e.advance(2000);
      const text=e.elements.get('strategy-pending-banner-msg').textContent;
      assert.ok(text.includes('25:03'));assert.ok(!text.includes('ETA')&&!text.includes('المتبقي'));
      assert.ok(text.includes(rtl?'مراجعة المحتوى':'Reviewing content'));
      e.add(done);e.elements.get('strategy-pending-banner-refresh').events.click();await e.flush();
      assert.equal(e.elements.has('strategy-pending-banner'),false);assert.equal(e.percent(),'100%');
      assert.equal(e.context._strategyProgressTimer,null);
    }
  },
  async recovery_terminal_error() {
    const e=setup();await begin(e);e.add({status:'pending',elapsed_s:1501,idle_s:0});
    e.add({status:'error',error:'real final gate'});await e.advance(4000);
    assert.equal(e.calls.length,3);assert.deepEqual(e.errors,['Error: real final gate']);
    assert.notEqual(e.percent(),'100%');assert.equal(e.active(),false);
  },
  async recovery_completed_task() {
    const e=setup();await begin(e);e.add({status:'pending',elapsed_s:1501,idle_s:0});e.add(done);
    await e.advance(4000);assert.equal(e.calls.length,3);assert.equal(e.percent(),'100%');
    assert.ok(!e.calls.some(x=>x.url.includes('/latest')));
  },
  async recovery_active_task() {
    for(const status of ['pending','running']) {
      const e=setup();await begin(e);
      e.add({status:'pending',elapsed_s:1501,idle_s:0,progress_percent:91});
      e.add({status,elapsed_s:1502,idle_s:0,progress_percent:91});
      // This is what /latest would return when a prior strategy exists.
      e.add({success:true,strategy_id:5,sections:{vision:'OLDER DOCUMENT'}});
      await e.advance(4000);
      assert.equal(e.calls.length,3);assert.equal(e.queue.length,1);
      assert.ok(!e.calls.some(x=>x.url.includes('/latest')));
      assert.notEqual(e.percent(),'100%');assert.equal(e.successes.length,0);
      assert.equal(e.errors.length,0);assert.equal(e.active(),false);
      assert.equal(e.elements.get('strategy-pending-banner').dataset.taskId,'task-A');
      assert.ok(e.elements.get('strategy-pending-banner-msg').textContent.includes('25:02'));
      assert.ok(!e.elements.get('strategy-content').innerHTML.includes('OLDER DOCUMENT'));
      assert.notEqual(e.context._strategyProgressTimer,null);
    }
  },
  async stale_recovery_response() {
    const e=setup();await begin(e);e.add({status:'pending',elapsed_s:1501,idle_s:0});
    e.add({status:'not_found'});const old=e.hold();await e.advance(4000);
    await begin(e,'task-B');old.resolve(response(result));await e.flush();
    assert.equal(e.percent(),'0%');assert.equal(e.successes.length,0);
    e.add(done);await e.advance(4000);assert.equal(e.percent(),'100%');
  },
  async stale_manual_refresh() {
    const e=setup();await recoverPending(e);const old=e.hold();
    e.elements.get('strategy-pending-banner-refresh').events.click();await e.flush();
    await begin(e,'task-B');old.resolve(response({status:'error',error:'old error'}));await e.flush();
    assert.equal(e.errors.length,0);assert.equal(e.elements.has('strategy-pending-banner'),false);
    e.add(done);await e.advance(4000);assert.equal(e.percent(),'100%');
  },
  async idle_probe_success() {
    const e=setup();await begin(e);e.add({status:'pending',elapsed_s:200,idle_s:181});e.add(done);
    await e.advance(4000);assert.equal(e.percent(),'100%');assert.equal(e.calls.length,3);
    await e.advance(4000);assert.equal(e.calls.length,3);assert.equal(e.context._strategyProgressTimer,null);
  },
  async hide_show_race() {
    const e=setup();e.context.showProgress('policy');e.context.hideLoading();await e.advance(100);
    e.context.showProgress('strategy');await e.advance(800);
    assert.equal(e.active(),true);assert.equal(e.percent(),'0%');assert.equal(e.context.Progress._hideTimeout,null);
  },
  async legacy_progress() {
    const e=setup();e.context.showProgress('policy');await e.advance(700);
    assert.equal(e.percent(),'4%');e.context.hideLoading();assert.equal(e.percent(),'100%');
    await e.advance(400);assert.equal(e.active(),false);
  }
};
(async () => {
  const name=process.argv[2];assert.ok(cases[name], 'Unknown case: '+name);
  await cases[name]();process.stdout.write(name+' passed\n');
})().catch(error => {console.error(error);process.exitCode=1;});
