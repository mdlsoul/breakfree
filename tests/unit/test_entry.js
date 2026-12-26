'use strict';

const assert = require('assert');
const entry = require('../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/entry.js');

// Valid entries
assert.strictEqual(entry.classify('# comment').kind, 'skip');
assert.strictEqual(entry.classify('').kind, 'skip');
assert.deepStrictEqual(entry.classify('geosite:openai'), { kind: 'geosite', tag: 'openai' });
assert.deepStrictEqual(entry.classify('geosite:google@cn'), { kind: 'geosite', tag: 'google@cn' });
assert.deepStrictEqual(entry.classify('geoip:private'), { kind: 'geoip', tag: 'private' });
assert.deepStrictEqual(entry.classify('domain:example.com'), { kind: 'domain', value: 'example.com', dnscrypt: 'example.com' });
assert.deepStrictEqual(entry.classify('full:api.example.com'), { kind: 'full', value: 'api.example.com', dnscrypt: '=api.example.com' });
assert.deepStrictEqual(entry.classify('cidr:192.0.2.0/24'), { kind: 'cidr', value: '192.0.2.0/24' });
assert.deepStrictEqual(entry.classify('2001:db8::/32'), { kind: 'cidr', value: '2001:db8::/32' });
assert.deepStrictEqual(entry.classify('openai'), { kind: 'substr', value: 'openai', dnscrypt: '*openai*' });
assert.deepStrictEqual(entry.classify('*.cdn[0-9].example.com'), { kind: 'raw', dnscrypt: '*.cdn[0-9].example.com' });

// Rejected / unsafe entries
assert.strictEqual(entry.classify('regexp:.*').kind, 'error');
assert.strictEqual(entry.classify('keyword:test').kind, 'error');
assert.strictEqual(entry.classify('rule-set:foo').kind, 'error');
assert.strictEqual(entry.classify('domain:org').kind, 'error');      // matches 4 canaries
assert.strictEqual(entry.classify('*').kind, 'error');               // match-all
assert.strictEqual(entry.classify('*.*').kind, 'error');             // match-all
assert.strictEqual(entry.classify('a').kind, 'error');               // too broad
assert.strictEqual(entry.classify('ads[z-a].com').kind, 'error');    // reversed range
assert.strictEqual(entry.classify('ads[.com').kind, 'error');        // unclosed class
assert.strictEqual(entry.classify('a=b.com').kind, 'error');         // '=' not first
assert.strictEqual(entry.classify('cidr:999.1.1.1/24').kind, 'error');

// Single canary allowed
assert.strictEqual(entry.classify('domain:wikipedia.org').kind, 'domain');

console.log('test_entry.js: all assertions passed');
