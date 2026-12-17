// Renders markdown from stdin with static/js/grc-markdown.js and prints the HTML.
const fs = require('fs'), vm = require('vm'), path = require('path');
const ctx = { window: {}, console, document: { createElement: () => ({ innerHTML: '', textContent: '' }) } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, '..', '..', 'static', 'js', 'grc-markdown.js'), 'utf8'), ctx);
const fn = ctx.grcMarkdownToHTML || ctx.window.grcMarkdownToHTML;
process.stdout.write(fn(fs.readFileSync(0, 'utf8')));
