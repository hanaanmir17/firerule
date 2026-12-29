'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const ACL = require('../acl.js');

// ---------------------------------------------------------------------
// IPv4 / CIDR: ipToInt, isValidIp
// ---------------------------------------------------------------------

test('ipToInt converts a normal address correctly', () => {
  // 10.0.0.1 -> 10*2^24 + 0 + 0 + 1 = 167772161
  assert.equal(ACL.ipToInt('10.0.0.1'), 167772161);
});

test('ipToInt handles 255.255.255.255 as the max unsigned 32-bit value', () => {
  assert.equal(ACL.ipToInt('255.255.255.255'), 4294967295);
});

test('ipToInt returns null for an invalid address', () => {
  assert.equal(ACL.ipToInt('999.1.1.1'), null);
  assert.equal(ACL.ipToInt('not.an.ip.addr'), null);
  assert.equal(ACL.ipToInt('10.0.0'), null);
});

test('isValidIp accepts valid addresses and rejects invalid ones', () => {
  assert.equal(ACL.isValidIp('192.168.1.1'), true);
  assert.equal(ACL.isValidIp('0.0.0.0'), true);
  assert.equal(ACL.isValidIp('255.255.255.255'), true);
  assert.equal(ACL.isValidIp('256.1.1.1'), false);
  assert.equal(ACL.isValidIp('1.2.3'), false);
  assert.equal(ACL.isValidIp('1.2.3.4.5'), false);
  assert.equal(ACL.isValidIp('any'), false);
});

// ---------------------------------------------------------------------
// ipInCidr: the core bitwise containment check
// ---------------------------------------------------------------------

test('ipInCidr: "any" matches every address', () => {
  assert.equal(ACL.ipInCidr('1.2.3.4', 'any'), true);
  assert.equal(ACL.ipInCidr('255.255.255.255', 'any'), true);
  assert.equal(ACL.ipInCidr('0.0.0.0', 'any'), true);
});

test('ipInCidr: /32 matches only the exact host', () => {
  assert.equal(ACL.ipInCidr('10.0.0.5', '10.0.0.5/32'), true);
  assert.equal(ACL.ipInCidr('10.0.0.6', '10.0.0.5/32'), false);
  // a bare address with no prefix is implicitly /32
  assert.equal(ACL.ipInCidr('10.0.0.5', '10.0.0.5'), true);
  assert.equal(ACL.ipInCidr('10.0.0.6', '10.0.0.5'), false);
});

test('ipInCidr: /0 matches every address (equivalent to any)', () => {
  assert.equal(ACL.ipInCidr('8.8.8.8', '0.0.0.0/0'), true);
  assert.equal(ACL.ipInCidr('255.255.255.255', '0.0.0.0/0'), true);
});

test('ipInCidr: /24 network containment', () => {
  // 192.168.1.0/24 covers 192.168.1.0 - 192.168.1.255
  assert.equal(ACL.ipInCidr('192.168.1.0', '192.168.1.0/24'), true);
  assert.equal(ACL.ipInCidr('192.168.1.255', '192.168.1.0/24'), true);
  assert.equal(ACL.ipInCidr('192.168.1.200', '192.168.1.0/24'), true);
  assert.equal(ACL.ipInCidr('192.168.2.1', '192.168.1.0/24'), false);
});

test('ipInCidr: /25 sub-split boundary is respected (bit math, not string match)', () => {
  // 10.0.0.0/25 = 10.0.0.0 - 10.0.0.127
  // 10.0.0.128/25 = 10.0.0.128 - 10.0.0.255
  assert.equal(ACL.ipInCidr('10.0.0.127', '10.0.0.0/25'), true);
  assert.equal(ACL.ipInCidr('10.0.0.128', '10.0.0.0/25'), false);
  assert.equal(ACL.ipInCidr('10.0.0.128', '10.0.0.128/25'), true);
  assert.equal(ACL.ipInCidr('10.0.0.200', '10.0.0.128/25'), true);
});

test('ipInCidr: address outside a /16 block is rejected even though string prefix matches', () => {
  // 172.16.0.0/16 covers 172.16.0.0 - 172.16.255.255
  // 172.17.0.1 shares "172.1" as a string prefix but is NOT in the block -
  // this specifically guards against naive string-based matching bugs.
  assert.equal(ACL.ipInCidr('172.17.0.1', '172.16.0.0/16'), false);
  assert.equal(ACL.ipInCidr('172.16.255.255', '172.16.0.0/16'), true);
});

test('ipInCidr returns false for malformed CIDR or IP input', () => {
  assert.equal(ACL.ipInCidr('10.0.0.1', '10.0.0.0/33'), false);
  assert.equal(ACL.ipInCidr('not-an-ip', '10.0.0.0/24'), false);
});

// ---------------------------------------------------------------------
// isSubsetCidr: subnet-containment relation used by shadow/redundant analysis
// ---------------------------------------------------------------------

test('isSubsetCidr: a /32 host is a subset of its containing /24', () => {
  assert.equal(ACL.isSubsetCidr('192.168.1.55/32', '192.168.1.0/24'), true);
});

test('isSubsetCidr: a /24 is NOT a subset of a /32 host inside it (wrong direction)', () => {
  assert.equal(ACL.isSubsetCidr('192.168.1.0/24', '192.168.1.55/32'), false);
});

test('isSubsetCidr: a /24 is a subset of the containing /16', () => {
  assert.equal(ACL.isSubsetCidr('10.1.2.0/24', '10.1.0.0/16'), true);
});

test('isSubsetCidr: adjacent, same-size subnets are not subsets of each other', () => {
  // 10.0.0.0/24 and 10.0.1.0/24 are disjoint sibling networks
  assert.equal(ACL.isSubsetCidr('10.0.0.0/24', '10.0.1.0/24'), false);
  assert.equal(ACL.isSubsetCidr('10.0.1.0/24', '10.0.0.0/24'), false);
});

test('isSubsetCidr: "any" is a subset only of "any" (/0), never of a narrower block', () => {
  assert.equal(ACL.isSubsetCidr('any', '10.0.0.0/8'), false);
  assert.equal(ACL.isSubsetCidr('any', 'any'), true);
});

test('isSubsetCidr: every block is a subset of "any"', () => {
  assert.equal(ACL.isSubsetCidr('192.168.1.55/32', 'any'), true);
  assert.equal(ACL.isSubsetCidr('10.0.0.0/8', 'any'), true);
});

test('isSubsetCidr: identical network/prefix is a subset of itself', () => {
  assert.equal(ACL.isSubsetCidr('10.0.0.0/24', '10.0.0.0/24'), true);
});

test('isSubsetCidr: overlapping but not-contained ranges are rejected', () => {
  // 10.0.0.0/23 spans 10.0.0.0-10.0.1.255; 10.0.1.0/24 (10.0.1.0-10.0.1.255)
  // IS fully inside it, but 10.0.2.0/24 is not.
  assert.equal(ACL.isSubsetCidr('10.0.1.0/24', '10.0.0.0/23'), true);
  assert.equal(ACL.isSubsetCidr('10.0.2.0/24', '10.0.0.0/23'), false);
});

// ---------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------

test('parsePortSpec parses single ports, ranges, and any', () => {
  assert.deepEqual(ACL.parsePortSpec('443'), { min: 443, max: 443 });
  assert.deepEqual(ACL.parsePortSpec('1000-2000'), { min: 1000, max: 2000 });
  assert.deepEqual(ACL.parsePortSpec('any'), { min: 0, max: 65535 });
});

test('parsePortSpec rejects an inverted or out-of-range spec', () => {
  assert.equal(ACL.parsePortSpec('2000-1000'), null);
  assert.equal(ACL.parsePortSpec('70000'), null);
  assert.equal(ACL.parsePortSpec('abc'), null);
});

test('portMatches checks a concrete port against a spec', () => {
  assert.equal(ACL.portMatches(443, '443'), true);
  assert.equal(ACL.portMatches(80, '443'), false);
  assert.equal(ACL.portMatches(1500, '1000-2000'), true);
  assert.equal(ACL.portMatches(2500, '1000-2000'), false);
  assert.equal(ACL.portMatches(1, 'any'), true);
});

test('isPortSubset checks range containment for analysis purposes', () => {
  assert.equal(ACL.isPortSubset('443', 'any'), true);
  assert.equal(ACL.isPortSubset('1000-2000', '500-3000'), true);
  assert.equal(ACL.isPortSubset('500-3000', '1000-2000'), false);
  assert.equal(ACL.isPortSubset('443', '443'), true);
});

// ---------------------------------------------------------------------
// Protocol matching
// ---------------------------------------------------------------------

test('protocolMatches: any rule protocol matches every packet protocol', () => {
  assert.equal(ACL.protocolMatches('any', 'tcp'), true);
  assert.equal(ACL.protocolMatches('any', 'icmp'), true);
});

test('protocolMatches: specific protocols only match themselves', () => {
  assert.equal(ACL.protocolMatches('tcp', 'tcp'), true);
  assert.equal(ACL.protocolMatches('tcp', 'udp'), false);
  assert.equal(ACL.protocolMatches('icmp', 'tcp'), false);
});

// ---------------------------------------------------------------------
// Single rule vs packet matching (ruleMatchesPacket)
// ---------------------------------------------------------------------

test('ruleMatchesPacket: full tcp match on subnet + port', () => {
  const rule = { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' };
  const packet = { protocol: 'tcp', sourceIp: '10.0.0.5', destIp: '8.8.8.8', destPort: 443 };
  assert.equal(ACL.ruleMatchesPacket(rule, packet), true);
});

test('ruleMatchesPacket: port mismatch fails the rule', () => {
  const rule = { action: 'permit', protocol: 'tcp', source: 'any', destination: 'any', port: '443' };
  const packet = { protocol: 'tcp', sourceIp: '1.2.3.4', destIp: '5.6.7.8', destPort: 80 };
  assert.equal(ACL.ruleMatchesPacket(rule, packet), false);
});

test('ruleMatchesPacket: icmp packets ignore the port field entirely', () => {
  const rule = { action: 'permit', protocol: 'icmp', source: 'any', destination: 'any', port: 'any' };
  const packet = { protocol: 'icmp', sourceIp: '10.0.0.1', destIp: '10.0.0.2', destPort: null };
  assert.equal(ACL.ruleMatchesPacket(rule, packet), true);
});

test('ruleMatchesPacket: mismatched protocol never matches regardless of other fields', () => {
  const rule = { action: 'permit', protocol: 'udp', source: 'any', destination: 'any', port: 'any' };
  const packet = { protocol: 'tcp', sourceIp: '1.1.1.1', destIp: '2.2.2.2', destPort: 53 };
  assert.equal(ACL.ruleMatchesPacket(rule, packet), false);
});

// ---------------------------------------------------------------------
// evaluate(): first-match-wins order correctness + implicit deny
// ---------------------------------------------------------------------

test('evaluate: first matching rule wins even when a later rule also matches', () => {
  const rules = [
    { action: 'deny', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: 'any' },
    { action: 'permit', protocol: 'tcp', source: 'any', destination: 'any', port: 'any' }
  ];
  const packet = { protocol: 'tcp', sourceIp: '10.0.0.5', destIp: '1.2.3.4', destPort: 80 };
  const result = ACL.evaluate(rules, packet);
  assert.equal(result.decision, 'deny');
  assert.equal(result.matchedIndex, 0);
  assert.equal(result.implicitDeny, false);
});

test('evaluate: falls through to a later, more specific rule when earlier rules do not match', () => {
  const rules = [
    { action: 'deny', protocol: 'tcp', source: '192.168.0.0/24', destination: 'any', port: 'any' },
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' }
  ];
  const packet = { protocol: 'tcp', sourceIp: '10.0.0.9', destIp: '8.8.8.8', destPort: 443 };
  const result = ACL.evaluate(rules, packet);
  assert.equal(result.decision, 'permit');
  assert.equal(result.matchedIndex, 1);
});

test('evaluate: implicit deny applies when no rule matches', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' }
  ];
  const packet = { protocol: 'udp', sourceIp: '1.2.3.4', destIp: '5.6.7.8', destPort: 53 };
  const result = ACL.evaluate(rules, packet);
  assert.equal(result.decision, 'deny');
  assert.equal(result.matchedRule, null);
  assert.equal(result.matchedIndex, -1);
  assert.equal(result.implicitDeny, true);
});

test('evaluate: implicit deny applies on an empty rule list', () => {
  const result = ACL.evaluate([], { protocol: 'tcp', sourceIp: '1.1.1.1', destIp: '2.2.2.2', destPort: 80 });
  assert.equal(result.decision, 'deny');
  assert.equal(result.implicitDeny, true);
});

test('evaluateBatch: evaluates each packet independently against the same rule list', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' }
  ];
  const packets = [
    { protocol: 'tcp', sourceIp: '10.0.0.5', destIp: '8.8.8.8', destPort: 443 },
    { protocol: 'tcp', sourceIp: '192.168.1.5', destIp: '8.8.8.8', destPort: 443 }
  ];
  const results = ACL.evaluateBatch(rules, packets);
  assert.equal(results.length, 2);
  assert.equal(results[0].result.decision, 'permit');
  assert.equal(results[1].result.decision, 'deny');
  assert.equal(results[1].result.implicitDeny, true);
});

// ---------------------------------------------------------------------
// Batch packet line parsing
// ---------------------------------------------------------------------

test('parsePacketLine parses a well-formed tcp/udp line', () => {
  const p = ACL.parsePacketLine('tcp 10.0.0.5 192.168.1.10 443');
  assert.deepEqual(p, { protocol: 'tcp', sourceIp: '10.0.0.5', destIp: '192.168.1.10', destPort: 443 });
});

test('parsePacketLine parses an icmp line without a port', () => {
  const p = ACL.parsePacketLine('icmp 10.0.0.5 8.8.8.8');
  assert.deepEqual(p, { protocol: 'icmp', sourceIp: '10.0.0.5', destIp: '8.8.8.8', destPort: null });
});

test('parsePacketLine ignores blank lines and comments', () => {
  assert.equal(ACL.parsePacketLine(''), null);
  assert.equal(ACL.parsePacketLine('   '), null);
  assert.equal(ACL.parsePacketLine('# a comment'), null);
});

test('parsePacketLine throws on a malformed line', () => {
  assert.throws(() => ACL.parsePacketLine('tcp 10.0.0.5'));
  assert.throws(() => ACL.parsePacketLine('bogus 10.0.0.5 8.8.8.8 80'));
  assert.throws(() => ACL.parsePacketLine('tcp not-an-ip 8.8.8.8 80'));
});

test('parsePacketBatch collects successfully parsed packets and per-line errors separately', () => {
  const text = [
    'tcp 10.0.0.5 8.8.8.8 443',
    '',
    '# comment',
    'udp 10.0.0.6 8.8.4.4 53',
    'bogus line here'
  ].join('\n');
  const { packets, errors } = ACL.parsePacketBatch(text);
  assert.equal(packets.length, 2);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].lineNumber, 5);
});

// ---------------------------------------------------------------------
// Shadowed-rule detection
// ---------------------------------------------------------------------

test('shadow detection: an earlier "permit any any any" shadows a later, contradicting deny rule', () => {
  const rules = [
    { action: 'permit', protocol: 'any', source: 'any', destination: 'any', port: 'any' },
    { action: 'deny', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '22' }
  ];
  const shadowed = ACL.findShadowedRules(rules);
  assert.equal(shadowed.length, 1);
  assert.equal(shadowed[0].index, 1);
  assert.equal(shadowed[0].coveredByIndex, 0);
});

test('shadow detection: an earlier "deny any any any" shadows a later, contradicting permit rule', () => {
  const rules = [
    { action: 'deny', protocol: 'any', source: 'any', destination: 'any', port: 'any' },
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' }
  ];
  const shadowed = ACL.findShadowedRules(rules);
  assert.equal(shadowed.length, 1);
  assert.equal(shadowed[0].index, 1);
});

test('shadow detection: a /32 host rule is shadowed by an earlier broader /24 rule with a different action', () => {
  const rules = [
    { action: 'deny', protocol: 'tcp', source: '192.168.1.0/24', destination: 'any', port: 'any' },
    { action: 'permit', protocol: 'tcp', source: '192.168.1.55/32', destination: 'any', port: '22' }
  ];
  const shadowed = ACL.findShadowedRules(rules);
  assert.equal(shadowed.length, 1);
  assert.equal(shadowed[0].index, 1);
  assert.equal(shadowed[0].coveredByIndex, 0);
});

test('shadow detection is order-sensitive: a broad rule placed AFTER a narrow rule does not shadow it', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '192.168.1.55/32', destination: 'any', port: '22' },
    { action: 'deny', protocol: 'tcp', source: '192.168.1.0/24', destination: 'any', port: 'any' }
  ];
  const shadowed = ACL.findShadowedRules(rules);
  assert.equal(shadowed.length, 0);
});

test('shadow detection: disjoint subnets produce no false positive', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
    { action: 'deny', protocol: 'tcp', source: '192.168.0.0/24', destination: 'any', port: '443' }
  ];
  assert.equal(ACL.findShadowedRules(rules).length, 0);
});

test('shadow detection: same subnet but non-overlapping ports produce no false positive', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
    { action: 'deny', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '22' }
  ];
  assert.equal(ACL.findShadowedRules(rules).length, 0);
});

test('shadow detection: a clean, well-ordered ruleset (specific-before-general) has no shadows', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '22' },
    { action: 'deny', protocol: 'any', source: 'any', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findShadowedRules(rules).length, 0);
  assert.equal(ACL.findRedundantRules(rules).length, 0);
});

// ---------------------------------------------------------------------
// Redundant-rule detection
// ---------------------------------------------------------------------

test('redundancy detection: an exact duplicate rule is flagged redundant', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' }
  ];
  const redundant = ACL.findRedundantRules(rules);
  assert.equal(redundant.length, 1);
  assert.equal(redundant[0].index, 1);
  assert.equal(redundant[0].coveredByIndex, 0);
});

test('redundancy detection: a later, narrower rule with the SAME action as a covering earlier rule is redundant, not shadowed', () => {
  const rules = [
    { action: 'permit', protocol: 'any', source: '10.0.0.0/16', destination: 'any', port: 'any' },
    { action: 'permit', protocol: 'tcp', source: '10.0.1.0/24', destination: 'any', port: '443' }
  ];
  const findings = ACL.analyzeUnreachableRules(rules);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].type, 'redundant');
  assert.equal(ACL.findShadowedRules(rules).length, 0);
});

test('redundancy detection: no false positive when the later rule is broader than the earlier one', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.1.0/24', destination: 'any', port: '443' },
    { action: 'permit', protocol: 'any', source: '10.0.0.0/16', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findRedundantRules(rules).length, 0);
});

// ---------------------------------------------------------------------
// Overly-permissive rule warning
// ---------------------------------------------------------------------

test('overly-permissive detection: flags source=any, destination=any, port=any', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: 'any', destination: 'any', port: 'any' }
  ];
  const findings = ACL.findOverlyPermissiveRules(rules);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].index, 0);
});

test('overly-permissive detection: recognises other ways of writing "any"', () => {
  const rule = { action: 'permit', protocol: 'tcp', source: '0.0.0.0/0', destination: '0.0.0.0/0' };
  ['any', '', '0-65535', '1-65535'].forEach((port) => {
    assert.equal(ACL.findOverlyPermissiveRules([{ ...rule, port }]).length, 1, `port "${port}"`);
  });
});

test('overly-permissive detection: a rule with an invalid address is NOT flagged', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: 'nonsense', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findOverlyPermissiveRules(rules).length, 0);
});

test('overly-permissive detection: a rule with a specific port is NOT flagged', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: 'any', destination: 'any', port: '443' }
  ];
  assert.equal(ACL.findOverlyPermissiveRules(rules).length, 0);
});

test('overly-permissive detection: a rule with a specific source subnet is NOT flagged', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findOverlyPermissiveRules(rules).length, 0);
});

test('overly-permissive detection: an icmp rule with any/any is flagged (port treated as not-applicable/any)', () => {
  const rules = [
    { action: 'permit', protocol: 'icmp', source: 'any', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findOverlyPermissiveRules(rules).length, 1);
});

test('overly-permissive detection applies regardless of action (deny any/any/any is also flagged for review)', () => {
  const rules = [
    { action: 'deny', protocol: 'any', source: 'any', destination: 'any', port: 'any' }
  ];
  assert.equal(ACL.findOverlyPermissiveRules(rules).length, 1);
});

// ---------------------------------------------------------------------
// validateRule
// ---------------------------------------------------------------------

test('validateRule accepts a well-formed rule', () => {
  const rule = { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' };
  assert.deepEqual(ACL.validateRule(rule), []);
});

test('validateRule reports multiple problems on a malformed rule', () => {
  const rule = { action: 'allow', protocol: 'ipx', source: '999.1.1.1', destination: 'any', port: '70000' };
  const errors = ACL.validateRule(rule);
  assert.ok(errors.length >= 4);
});

test('validateRule does not require a port for icmp rules', () => {
  const rule = { action: 'permit', protocol: 'icmp', source: 'any', destination: 'any', port: 'irrelevant-garbage' };
  assert.deepEqual(ACL.validateRule(rule), []);
});

// ---------------------------------------------------------------------
// Worked realistic scenario, exercised end-to-end
// ---------------------------------------------------------------------

test('realistic ruleset: permits internal HTTPS, denies everything else, with correct matched rule reporting', () => {
  const rules = [
    { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
    { action: 'deny', protocol: 'any', source: 'any', destination: 'any', port: 'any' }
  ];

  const allowed = ACL.evaluate(rules, { protocol: 'tcp', sourceIp: '10.0.0.42', destIp: '93.184.216.34', destPort: 443 });
  assert.equal(allowed.decision, 'permit');
  assert.equal(allowed.matchedIndex, 0);

  const wrongPort = ACL.evaluate(rules, { protocol: 'tcp', sourceIp: '10.0.0.42', destIp: '93.184.216.34', destPort: 8080 });
  assert.equal(wrongPort.decision, 'deny');
  assert.equal(wrongPort.matchedIndex, 1);
  assert.equal(wrongPort.implicitDeny, false);

  const outsideSubnet = ACL.evaluate(rules, { protocol: 'tcp', sourceIp: '203.0.113.5', destIp: '93.184.216.34', destPort: 443 });
  assert.equal(outsideSubnet.decision, 'deny');
  assert.equal(outsideSubnet.matchedIndex, 1);
});
