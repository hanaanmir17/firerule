/*
 * FireRule - ACL evaluation and analysis engine.
 *
 * This file contains ONLY pure, side-effect-free functions that operate on
 * plain JavaScript objects (rules, packets). It has no DOM dependencies so
 * it can run both as a browser <script> (exposing a global `ACL` object)
 * and under Node (via `require('./acl.js')`), which is what the test
 * suite in tests/ uses.
 *
 * Data model
 * ----------
 * Rule:
 *   {
 *     action: 'permit' | 'deny',
 *     protocol: 'tcp' | 'udp' | 'icmp' | 'any',
 *     source: string,        // IPv4 address, CIDR ("10.0.0.0/24"), or "any"
 *     destination: string,   // IPv4 address, CIDR, or "any"
 *     port: string           // "443", "1000-2000", or "any" (ignored for icmp)
 *   }
 *
 * Packet:
 *   {
 *     protocol: 'tcp' | 'udp' | 'icmp',
 *     sourceIp: string,      // plain IPv4 address
 *     destIp: string,        // plain IPv4 address
 *     destPort: number|null  // null/omitted for icmp
 *   }
 */
(function (root, factory) {
  if (typeof module === 'object' && typeof module.exports === 'object') {
    module.exports = factory();
  } else {
    root.ACL = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------------
  // IPv4 / CIDR primitives
  // ---------------------------------------------------------------------

  var IPV4_OCTET_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  /**
   * Validate a plain IPv4 address string (no prefix, no "any").
   */
  function isValidIp(ip) {
    if (typeof ip !== 'string') return false;
    var m = IPV4_OCTET_RE.exec(ip.trim());
    if (!m) return false;
    for (var i = 1; i <= 4; i++) {
      var v = Number(m[i]);
      if (v < 0 || v > 255) return false;
    }
    return true;
  }

  /**
   * Convert a valid IPv4 string into an unsigned 32-bit integer.
   * Returns null if the address is invalid.
   */
  function ipToInt(ip) {
    if (!isValidIp(ip)) return null;
    var parts = ip.trim().split('.').map(Number);
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  }

  /**
   * Build a 32-bit netmask (as unsigned int) for a given prefix length (0-32).
   */
  function maskForPrefix(prefix) {
    if (prefix <= 0) return 0 >>> 0;
    if (prefix >= 32) return 0xffffffff >>> 0;
    return (0xffffffff << (32 - prefix)) >>> 0;
  }

  /**
   * Parse a source/destination match field: "any", a bare IPv4 address
   * (treated as /32), or a CIDR string "a.b.c.d/nn".
   *
   * Returns { network: <uint32>, prefix: <0-32> } or null if invalid.
   */
  function parseCidrOrAny(str) {
    if (typeof str !== 'string') return null;
    var s = str.trim();
    if (s.toLowerCase() === 'any') return { network: 0 >>> 0, prefix: 0 };

    var slash = s.indexOf('/');
    var ipPart = slash === -1 ? s : s.slice(0, slash);
    var prefixPart = slash === -1 ? '32' : s.slice(slash + 1);

    if (!isValidIp(ipPart)) return null;
    if (!/^\d{1,2}$/.test(prefixPart)) return null;
    var prefix = Number(prefixPart);
    if (prefix < 0 || prefix > 32) return null;

    var ipInt = ipToInt(ipPart);
    var mask = maskForPrefix(prefix);
    var network = (ipInt & mask) >>> 0;
    return { network: network, prefix: prefix };
  }

  /**
   * True if `field` is a syntactically valid match value: "any", a plain
   * IPv4 address, or a CIDR block.
   */
  function isValidCidrOrAny(str) {
    return parseCidrOrAny(str) !== null;
  }

  /**
   * Does the IPv4 address `ip` fall inside the source/destination match
   * field `cidrOrAny` ("any", a host address, or a CIDR block)?
   */
  function ipInCidr(ip, cidrOrAny) {
    var ipInt = ipToInt(ip);
    var parsed = parseCidrOrAny(cidrOrAny);
    if (ipInt === null || parsed === null) return false;
    var mask = maskForPrefix(parsed.prefix);
    return ((ipInt & mask) >>> 0) === ((parsed.network & mask) >>> 0);
  }

  /**
   * True if the address space described by `innerStr` is fully contained
   * within (a subset of, or equal to) the address space described by
   * `outerStr`. Both accept "any", a host address, or a CIDR block.
   *
   * Subnet containment rule: inner is a subset of outer iff
   *   outer.prefix <= inner.prefix   (outer's block is the same size or bigger)
   *   AND the inner network, masked down to outer's prefix length, equals
   *       outer's network.
   */
  function isSubsetCidr(innerStr, outerStr) {
    var inner = parseCidrOrAny(innerStr);
    var outer = parseCidrOrAny(outerStr);
    if (inner === null || outer === null) return false;

    if (outer.prefix > inner.prefix) return false; // outer block is smaller/narrower -> can't contain inner
    var outerMask = maskForPrefix(outer.prefix);
    return ((inner.network & outerMask) >>> 0) === ((outer.network & outerMask) >>> 0);
  }

  // ---------------------------------------------------------------------
  // Port primitives
  // ---------------------------------------------------------------------

  var MIN_PORT = 0;
  var MAX_PORT = 65535;

  /**
   * Parse a port match field: "any", a single port "443", or a range
   * "1000-2000". Returns { min, max } or null if invalid.
   */
  function parsePortSpec(str) {
    if (typeof str !== 'string') return null;
    var s = str.trim();
    if (s.toLowerCase() === 'any' || s === '') return { min: MIN_PORT, max: MAX_PORT };

    var rangeMatch = /^(\d{1,5})\s*-\s*(\d{1,5})$/.exec(s);
    if (rangeMatch) {
      var min = Number(rangeMatch[1]);
      var max = Number(rangeMatch[2]);
      if (min > max) return null;
      if (min < MIN_PORT || max > MAX_PORT) return null;
      return { min: min, max: max };
    }

    if (/^\d{1,5}$/.test(s)) {
      var v = Number(s);
      if (v < MIN_PORT || v > MAX_PORT) return null;
      return { min: v, max: v };
    }

    return null;
  }

  function isValidPortSpec(str) {
    return parsePortSpec(str) !== null;
  }

  /**
   * Does a concrete port number fall inside a port match field?
   */
  function portMatches(port, portSpecStr) {
    var spec = parsePortSpec(portSpecStr);
    if (spec === null || typeof port !== 'number') return false;
    return port >= spec.min && port <= spec.max;
  }

  /**
   * Is the port range described by `innerStr` fully contained within the
   * port range described by `outerStr`?
   */
  function isPortSubset(innerStr, outerStr) {
    var inner = parsePortSpec(innerStr);
    var outer = parsePortSpec(outerStr);
    if (inner === null || outer === null) return false;
    return outer.min <= inner.min && outer.max >= inner.max;
  }

  // ---------------------------------------------------------------------
  // Protocol primitives
  // ---------------------------------------------------------------------

  /**
   * Does a rule's protocol field match a concrete packet protocol?
   */
  function protocolMatches(ruleProtocol, packetProtocol) {
    if (typeof ruleProtocol !== 'string' || typeof packetProtocol !== 'string') return false;
    var r = ruleProtocol.toLowerCase();
    var p = packetProtocol.toLowerCase();
    return r === 'any' || r === p;
  }

  /**
   * Does the protocol condition `outer` cover the protocol condition
   * `inner`, i.e. is every packet matched by `inner` also matched by
   * `outer`? Used for static (rule-vs-rule) analysis, not packet matching.
   */
  function protocolCovers(outer, inner) {
    if (typeof outer !== 'string' || typeof inner !== 'string') return false;
    var o = outer.toLowerCase();
    var i = inner.toLowerCase();
    return o === 'any' || o === i;
  }

  // ---------------------------------------------------------------------
  // Rule validation
  // ---------------------------------------------------------------------

  var VALID_ACTIONS = ['permit', 'deny'];
  var VALID_PROTOCOLS = ['tcp', 'udp', 'icmp', 'any'];

  /**
   * Validate a single rule object. Returns an array of human-readable
   * error strings; empty array means the rule is valid.
   */
  function validateRule(rule) {
    var errors = [];
    if (!rule || typeof rule !== 'object') {
      return ['Rule must be an object.'];
    }
    if (VALID_ACTIONS.indexOf(rule.action) === -1) {
      errors.push('Action must be "permit" or "deny".');
    }
    if (VALID_PROTOCOLS.indexOf(rule.protocol) === -1) {
      errors.push('Protocol must be one of tcp, udp, icmp, any.');
    }
    if (!isValidCidrOrAny(rule.source)) {
      errors.push('Source must be "any", an IPv4 address, or a CIDR block.');
    }
    if (!isValidCidrOrAny(rule.destination)) {
      errors.push('Destination must be "any", an IPv4 address, or a CIDR block.');
    }
    if (rule.protocol !== 'icmp') {
      if (!isValidPortSpec(rule.port)) {
        errors.push('Port must be "any", a single port, or a port range (e.g. 1000-2000).');
      }
    }
    return errors;
  }

  // ---------------------------------------------------------------------
  // Packet evaluation (first-match-wins)
  // ---------------------------------------------------------------------

  /**
   * Does a single rule match a concrete packet?
   */
  function ruleMatchesPacket(rule, packet) {
    if (!protocolMatches(rule.protocol, packet.protocol)) return false;
    if (!ipInCidr(packet.sourceIp, rule.source)) return false;
    if (!ipInCidr(packet.destIp, rule.destination)) return false;

    if (packet.protocol.toLowerCase() !== 'icmp') {
      var port = packet.destPort;
      if (!portMatches(port, rule.port)) return false;
    }
    // for icmp packets, port is not applicable and is ignored entirely
    return true;
  }

  /**
   * Evaluate a packet against an ordered rule list using first-match-wins
   * semantics, exactly like a real router/firewall ACL. If no rule
   * matches, the implicit-deny fallback applies.
   *
   * Returns:
   *   {
   *     decision: 'permit' | 'deny',
   *     matchedRule: Rule | null,
   *     matchedIndex: number,   // -1 when implicit deny
   *     implicitDeny: boolean
   *   }
   */
  function evaluate(rules, packet) {
    if (!Array.isArray(rules)) rules = [];
    for (var i = 0; i < rules.length; i++) {
      if (ruleMatchesPacket(rules[i], packet)) {
        return {
          decision: rules[i].action,
          matchedRule: rules[i],
          matchedIndex: i,
          implicitDeny: false
        };
      }
    }
    return {
      decision: 'deny',
      matchedRule: null,
      matchedIndex: -1,
      implicitDeny: true
    };
  }

  /**
   * Evaluate a batch of packets against the same rule list.
   * Returns an array the same length as `packets`, each entry being
   * { packet, result } where result is the evaluate() output.
   */
  function evaluateBatch(rules, packets) {
    return packets.map(function (packet) {
      return { packet: packet, result: evaluate(rules, packet) };
    });
  }

  /**
   * Parse one line of the batch-test mini-language:
   *   "<protocol> <sourceIp> <destIp> [<destPort>]"
   * e.g. "tcp 10.0.0.5 192.168.1.10 443"  or  "icmp 10.0.0.5 8.8.8.8"
   *
   * Blank lines and lines starting with '#' are ignored (returns null).
   * Throws an Error with a descriptive message on malformed non-blank lines.
   */
  function parsePacketLine(line) {
    var trimmed = line.trim();
    if (trimmed === '' || trimmed.indexOf('#') === 0) return null;

    var parts = trimmed.split(/\s+/);
    if (parts.length < 3 || parts.length > 4) {
      throw new Error('Expected "<protocol> <sourceIp> <destIp> [<destPort>]", got: "' + line + '"');
    }
    var protocol = parts[0].toLowerCase();
    if (['tcp', 'udp', 'icmp'].indexOf(protocol) === -1) {
      throw new Error('Unknown protocol "' + parts[0] + '" in line: "' + line + '"');
    }
    var sourceIp = parts[1];
    var destIp = parts[2];
    if (!isValidIp(sourceIp)) throw new Error('Invalid source IP "' + sourceIp + '" in line: "' + line + '"');
    if (!isValidIp(destIp)) throw new Error('Invalid destination IP "' + destIp + '" in line: "' + line + '"');

    var destPort = null;
    if (protocol !== 'icmp') {
      if (parts.length !== 4) {
        throw new Error('Missing destination port in line: "' + line + '"');
      }
      if (!/^\d{1,5}$/.test(parts[3])) {
        throw new Error('Invalid destination port "' + parts[3] + '" in line: "' + line + '"');
      }
      destPort = Number(parts[3]);
      if (destPort > MAX_PORT) {
        throw new Error('Destination port out of range in line: "' + line + '"');
      }
    }

    return { protocol: protocol, sourceIp: sourceIp, destIp: destIp, destPort: destPort };
  }

  /**
   * Parse a full batch-test text block (one packet spec per line).
   * Returns { packets: Packet[], errors: [{ line, lineNumber, message }] }
   */
  function parsePacketBatch(text) {
    var lines = String(text).split(/\r?\n/);
    var packets = [];
    var errors = [];
    lines.forEach(function (line, idx) {
      try {
        var packet = parsePacketLine(line);
        if (packet) packets.push(packet);
      } catch (e) {
        errors.push({ line: line, lineNumber: idx + 1, message: e.message });
      }
    });
    return { packets: packets, errors: errors };
  }

  // ---------------------------------------------------------------------
  // Static analysis: shadowed / redundant / overly-permissive rules
  // ---------------------------------------------------------------------

  /**
   * Does the condition space of `earlier` fully cover the condition space
   * of `later`, i.e. every packet that `later` could ever match is also
   * matched by `earlier`? This check is deliberately action-irrelevant:
   * it only compares protocol/source/destination/port, because that is
   * what determines whether `later` is reachable at all once `earlier`
   * sits ahead of it in the list.
   */
  function ruleConditionsCover(earlier, later) {
    if (!protocolCovers(earlier.protocol, later.protocol)) return false;
    if (!isSubsetCidr(later.source, earlier.source)) return false;
    if (!isSubsetCidr(later.destination, earlier.destination)) return false;

    // Ports are not applicable to ICMP traffic, so if the *later* rule's
    // effective protocol is icmp-only, port comparison is skipped.
    if (later.protocol !== 'icmp') {
      if (!isPortSubset(later.port, earlier.port)) return false;
    }
    return true;
  }

  /**
   * Find every rule that can never be reached because an earlier rule's
   * condition space fully covers it (action-irrelevant coverage, see
   * ruleConditionsCover). For each unreachable rule this reports the
   * *first* earlier rule responsible, and classifies the finding as:
   *   - 'redundant' when the covering earlier rule has the SAME action
   *     (the rule is dead weight but harmless: it would have decided the
   *     same way as the rule that already intercepts the traffic)
   *   - 'shadowed' when the covering earlier rule has a DIFFERENT action
   *     (the rule is dead AND its intent is being silently overridden -
   *     this is the dangerous case worth flagging loudly)
   *
   * Returns an array of:
   *   { index, rule, coveredByIndex, coveredByRule, type: 'shadowed'|'redundant' }
   */
  function analyzeUnreachableRules(rules) {
    if (!Array.isArray(rules)) return [];
    var findings = [];
    for (var j = 0; j < rules.length; j++) {
      for (var i = 0; i < j; i++) {
        if (ruleConditionsCover(rules[i], rules[j])) {
          findings.push({
            index: j,
            rule: rules[j],
            coveredByIndex: i,
            coveredByRule: rules[i],
            type: rules[i].action === rules[j].action ? 'redundant' : 'shadowed'
          });
          break; // first covering rule is the one that actually matters
        }
      }
    }
    return findings;
  }

  /**
   * Convenience wrapper: just the shadowed subset of analyzeUnreachableRules.
   */
  function findShadowedRules(rules) {
    return analyzeUnreachableRules(rules).filter(function (f) { return f.type === 'shadowed'; });
  }

  /**
   * Convenience wrapper: just the redundant subset of analyzeUnreachableRules.
   */
  function findRedundantRules(rules) {
    return analyzeUnreachableRules(rules).filter(function (f) { return f.type === 'redundant'; });
  }

  /**
   * Flag any rule whose source, destination, and port are ALL "any",
   * including equivalent spellings such as 0.0.0.0/0 and ports 0-65535.
   * This is a strong "review this rule" signal regardless of protocol or
   * action, per the spec: source=any AND destination=any AND port=any.
   * For icmp rules (where port is not applicable) the port condition is
   * treated as trivially "any".
   *
   * Returns an array of { index, rule }.
   */
  function findOverlyPermissiveRules(rules) {
    if (!Array.isArray(rules)) return [];
    var findings = [];
    rules.forEach(function (rule, index) {
      var sourceIsAny = isSubsetCidr('any', rule.source);
      var destIsAny = isSubsetCidr('any', rule.destination);
      // Port 0 is reserved, so 1-65535 already covers all real traffic.
      var portIsAny = rule.protocol === 'icmp' || isPortSubset('1-65535', rule.port);
      if (sourceIsAny && destIsAny && portIsAny) {
        findings.push({ index: index, rule: rule });
      }
    });
    return findings;
  }

  /**
   * Run all static analysis checks at once. Convenience for the UI.
   */
  function analyzeRuleSet(rules) {
    return {
      shadowed: findShadowedRules(rules),
      redundant: findRedundantRules(rules),
      overlyPermissive: findOverlyPermissiveRules(rules)
    };
  }

  // ---------------------------------------------------------------------
  // Public API
  // ---------------------------------------------------------------------

  return {
    // IP / CIDR
    isValidIp: isValidIp,
    ipToInt: ipToInt,
    maskForPrefix: maskForPrefix,
    parseCidrOrAny: parseCidrOrAny,
    isValidCidrOrAny: isValidCidrOrAny,
    ipInCidr: ipInCidr,
    isSubsetCidr: isSubsetCidr,

    // Ports
    parsePortSpec: parsePortSpec,
    isValidPortSpec: isValidPortSpec,
    portMatches: portMatches,
    isPortSubset: isPortSubset,

    // Protocol
    protocolMatches: protocolMatches,
    protocolCovers: protocolCovers,

    // Validation
    validateRule: validateRule,

    // Evaluation
    ruleMatchesPacket: ruleMatchesPacket,
    evaluate: evaluate,
    evaluateBatch: evaluateBatch,
    parsePacketLine: parsePacketLine,
    parsePacketBatch: parsePacketBatch,

    // Static analysis
    ruleConditionsCover: ruleConditionsCover,
    analyzeUnreachableRules: analyzeUnreachableRules,
    findShadowedRules: findShadowedRules,
    findRedundantRules: findRedundantRules,
    findOverlyPermissiveRules: findOverlyPermissiveRules,
    analyzeRuleSet: analyzeRuleSet
  };
});
