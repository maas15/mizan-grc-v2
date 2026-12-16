'use strict';
// Execute the shipped popup. The captured POST enters the real Flask routes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const template = fs.readFileSync(path.join(__dirname, '../../templates/history.html'), 'utf8');
const start = template.indexOf('function viewDocument(');
const end = template.indexOf('/* Delete document */', start);
assert.ok(start >= 0 && end > start);
let html = '';
const popup = {document: {write: value => { html += value; }, close() {}}};
const reads = [];
const page = {
  console,
  window: {open: () => popup},
  fetch: async url => {
    reads.push(url);
    return {headers: {get: name => name === 'X-CSRFToken' ? input.csrf : null},
      json: async () => input.document};
  }
};
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
(async () => {
  vm.createContext(page);
  vm.runInContext(template.slice(start, end), page);
  page.viewDocument('strategy', input.id);
  await flush();
  assert.deepEqual(reads, ['/api/document/strategy/' + input.id]);
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1, 'History must emit exactly one popup script');
  const calls = [], alerts = [];
  const context = {
    window: popup,
    alert: value => alerts.push(value),
    setTimeout: () => 1,
    fetch: async (url, options) => {
      calls.push({url, method: options.method, credentials: options.credentials,
        headers: options.headers, payload: JSON.parse(options.body)});
      return {status: 200, json: async () => ({task_id: 'offline-export-task'})};
    }
  };
  vm.createContext(context);
  vm.runInContext(scripts[0][1], context);
  context.downloadDoc('docx');
  context.downloadDoc('pdf');
  await flush();
  assert.deepEqual(alerts, []);
  assert.equal(calls.length, 2);
  process.stdout.write(JSON.stringify({calls, popupScript: scripts[0][1], popupHtml: html}));
})().catch(error => { console.error(error); process.exitCode = 1; });
