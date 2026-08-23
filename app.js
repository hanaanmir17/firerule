/*
 * FireRule UI layer.
 *
 * This file is intentionally "dumb": all ACL matching/evaluation/analysis
 * logic lives in acl.js as pure functions. This file only wires the DOM
 * to that engine (state, rendering, event handlers).
 */
(function () {
  'use strict';

  /** @type {Array<Object>} */
  var rules = [];

  var dragFromIndex = null;

  // -----------------------------------------------------------------
  // Example data
  // -----------------------------------------------------------------

  function exampleRules() {
    return [
      { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '443' },
      { action: 'permit', protocol: 'tcp', source: '10.0.0.0/24', destination: 'any', port: '80' },
      { action: 'permit', protocol: 'icmp', source: '10.0.0.0/24', destination: 'any', port: 'any' },
      { action: 'deny', protocol: 'any', source: 'any', destination: 'any', port: 'any' }
    ];
  }

  var EXAMPLE_BATCH = [
    'tcp 10.0.0.42 93.184.216.34 443',
    'tcp 10.0.0.42 93.184.216.34 8080',
    'icmp 10.0.0.7 8.8.8.8',
    'tcp 203.0.113.5 93.184.216.34 443',
    'udp 10.0.0.9 8.8.8.8 53'
  ].join('\n');

  // -----------------------------------------------------------------
  // Rule builder: add / remove / reorder
  // -----------------------------------------------------------------

  var ruleForm = document.getElementById('rule-form');
  var ruleFormError = document.getElementById('rule-form-error');
  var ruleListEl = document.getElementById('rule-list');
  var ruleListEmptyEl = document.getElementById('rule-list-empty');

  ruleForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var rule = {
      action: document.getElementById('f-action').value,
      protocol: document.getElementById('f-protocol').value,
      source: document.getElementById('f-source').value.trim() || 'any',
      destination: document.getElementById('f-destination').value.trim() || 'any',
      port: document.getElementById('f-port').value.trim() || 'any'
    };

    var errors = ACL.validateRule(rule);
    if (errors.length > 0) {
      ruleFormError.textContent = errors.join(' ');
      return;
    }
    ruleFormError.textContent = '';
    rules.push(rule);
    renderAll();

    // reset free-text fields but keep the dropdowns for fast repeated entry
    document.getElementById('f-source').value = 'any';
    document.getElementById('f-destination').value = 'any';
    document.getElementById('f-port').value = 'any';
    document.getElementById('f-source').focus();
  });

  document.getElementById('load-example-btn').addEventListener('click', function () {
    rules = exampleRules();
    renderAll();
  });

  document.getElementById('clear-rules-btn').addEventListener('click', function () {
    rules = [];
    renderAll();
  });

  function moveRule(index, direction) {
    var target = index + direction;
    if (target < 0 || target >= rules.length) return;
    var tmp = rules[index];
    rules[index] = rules[target];
    rules[target] = tmp;
    renderAll();
  }

  function removeRule(index) {
    rules.splice(index, 1);
    renderAll();
  }

  function fieldCell(label, value) {
    var div = document.createElement('div');
    div.className = 'field-val';
    var lbl = document.createElement('span');
    lbl.className = 'lbl';
    lbl.textContent = label;
    div.appendChild(lbl);
    div.appendChild(document.createTextNode(value));
    return div;
  }

  function renderRuleList() {
    ruleListEl.innerHTML = '';
    ruleListEmptyEl.style.display = rules.length === 0 ? 'block' : 'none';

    var analysis = ACL.analyzeRuleSet(rules);
    var findingsByIndex = {};
    analysis.shadowed.forEach(function (f) {
      findingsByIndex[f.index] = findingsByIndex[f.index] || [];
      findingsByIndex[f.index].push({ type: 'shadowed', coveredByIndex: f.coveredByIndex });
    });
    analysis.redundant.forEach(function (f) {
      findingsByIndex[f.index] = findingsByIndex[f.index] || [];
      findingsByIndex[f.index].push({ type: 'redundant', coveredByIndex: f.coveredByIndex });
    });
    analysis.overlyPermissive.forEach(function (f) {
      findingsByIndex[f.index] = findingsByIndex[f.index] || [];
      findingsByIndex[f.index].push({ type: 'permissive' });
    });

    rules.forEach(function (rule, index) {
      var li = document.createElement('li');
      li.className = 'rule-row action-' + rule.action;
      li.draggable = true;
      li.dataset.index = String(index);

      var handle = document.createElement('div');
      handle.className = 'drag-handle';
      handle.title = 'Drag to reorder';
      handle.textContent = '☰';
      li.appendChild(handle);

      var idx = document.createElement('div');
      idx.className = 'idx';
      idx.textContent = '#' + (index + 1);
      li.appendChild(idx);

      var actionBadge = document.createElement('div');
      var badgeSpan = document.createElement('span');
      badgeSpan.className = 'badge ' + rule.action;
      badgeSpan.textContent = rule.action;
      actionBadge.appendChild(badgeSpan);
      li.appendChild(actionBadge);

      li.appendChild(fieldCell('proto/src', rule.protocol + ' · ' + rule.source));
      li.appendChild(fieldCell('dest', rule.destination));
      li.appendChild(fieldCell('port', rule.protocol === 'icmp' ? 'n/a' : rule.port));

      var flagsWrap = document.createElement('div');
      flagsWrap.className = 'flags';
      (findingsByIndex[index] || []).forEach(function (f) {
        var flag = document.createElement('span');
        flag.className = 'flag ' + f.type;
        if (f.type === 'shadowed') {
          flag.textContent = 'shadowed';
          flag.title = 'Unreachable: fully covered by rule #' + (f.coveredByIndex + 1) + ', which has a different action.';
        } else if (f.type === 'redundant') {
          flag.textContent = 'redundant';
          flag.title = 'Unreachable but harmless: fully covered by rule #' + (f.coveredByIndex + 1) + ' with the same action.';
        } else {
          flag.textContent = 'too open';
          flag.title = 'source, destination, and port are all "any" - review this rule.';
        }
        flagsWrap.appendChild(flag);
      });
      li.appendChild(flagsWrap);

      var ops = document.createElement('div');
      ops.className = 'ops';

      var upBtn = document.createElement('button');
      upBtn.type = 'button';
      upBtn.className = 'btn-icon';
      upBtn.textContent = '↑';
      upBtn.title = 'Move up';
      upBtn.disabled = index === 0;
      upBtn.addEventListener('click', function () { moveRule(index, -1); });
      ops.appendChild(upBtn);

      var downBtn = document.createElement('button');
      downBtn.type = 'button';
      downBtn.className = 'btn-icon';
      downBtn.textContent = '↓';
      downBtn.title = 'Move down';
      downBtn.disabled = index === rules.length - 1;
      downBtn.addEventListener('click', function () { moveRule(index, 1); });
      ops.appendChild(downBtn);

      var delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn-icon';
      delBtn.textContent = '✕';
      delBtn.title = 'Delete rule';
      delBtn.addEventListener('click', function () { removeRule(index); });
      ops.appendChild(delBtn);

      li.appendChild(ops);

      // Drag and drop reordering
      li.addEventListener('dragstart', function () {
        dragFromIndex = index;
        li.classList.add('dragging');
      });
      li.addEventListener('dragend', function () {
        li.classList.remove('dragging');
      });
      li.addEventListener('dragover', function (e) {
        e.preventDefault();
        li.classList.add('drag-over');
      });
      li.addEventListener('dragleave', function () {
        li.classList.remove('drag-over');
      });
      li.addEventListener('drop', function (e) {
        e.preventDefault();
        li.classList.remove('drag-over');
        if (dragFromIndex === null || dragFromIndex === index) return;
        var moved = rules.splice(dragFromIndex, 1)[0];
        rules.splice(index, 0, moved);
        dragFromIndex = null;
        renderAll();
      });

      ruleListEl.appendChild(li);
    });
  }

  // -----------------------------------------------------------------
  // Analysis summary panel
  // -----------------------------------------------------------------

  var analysisSummaryEl = document.getElementById('analysis-summary');

  function renderAnalysisSummary() {
    var analysis = ACL.analyzeRuleSet(rules);
    analysisSummaryEl.innerHTML = '';

    var items = [];
    analysis.shadowed.forEach(function (f) {
      items.push({
        cls: 'shadowed',
        html: 'Rule <b>#' + (f.index + 1) + '</b> is <b>shadowed</b> &mdash; unreachable because rule <b>#' +
          (f.coveredByIndex + 1) + '</b> already matches everything it would match, with a different action.'
      });
    });
    analysis.redundant.forEach(function (f) {
      items.push({
        cls: 'redundant',
        html: 'Rule <b>#' + (f.index + 1) + '</b> is <b>redundant</b> &mdash; already fully covered by rule <b>#' +
          (f.coveredByIndex + 1) + '</b> with the same action.'
      });
    });
    analysis.overlyPermissive.forEach(function (f) {
      items.push({
        cls: 'permissive',
        html: 'Rule <b>#' + (f.index + 1) + '</b> is <b>overly permissive</b> &mdash; source, destination, and port are all "any". Worth a second look.'
      });
    });

    if (items.length === 0) {
      var clean = document.createElement('div');
      clean.className = 'analysis-clean';
      clean.textContent = rules.length === 0
        ? 'Add rules to see quality checks.'
        : 'No shadowed, redundant, or overly permissive rules detected.';
      analysisSummaryEl.appendChild(clean);
      return;
    }

    items.forEach(function (item) {
      var row = document.createElement('div');
      row.className = 'analysis-item ' + item.cls;
      var dot = document.createElement('div');
      dot.className = 'dot';
      var body = document.createElement('div');
      body.className = 'body';
      body.innerHTML = item.html;
      row.appendChild(dot);
      row.appendChild(body);
      analysisSummaryEl.appendChild(row);
    });
  }

  // -----------------------------------------------------------------
  // Single packet tester
  // -----------------------------------------------------------------

  var packetForm = document.getElementById('packet-form');
  var packetFormError = document.getElementById('packet-form-error');
  var decisionWrap = document.getElementById('decision-panel-wrap');
  var pProtocolSelect = document.getElementById('p-protocol');
  var pPortField = document.getElementById('p-port-field');
  var pPortInput = document.getElementById('p-port');

  pProtocolSelect.addEventListener('change', function () {
    var isIcmp = pProtocolSelect.value === 'icmp';
    pPortField.style.display = isIcmp ? 'none' : 'flex';
    if (isIcmp) pPortInput.value = '';
  });

  function describeRule(rule) {
    return 'action: ' + rule.action + '\n' +
      'protocol: ' + rule.protocol + '\n' +
      'source: ' + rule.source + '\n' +
      'destination: ' + rule.destination + '\n' +
      'port: ' + (rule.protocol === 'icmp' ? 'n/a' : rule.port);
  }

  packetForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var protocol = pProtocolSelect.value;
    var sourceIp = document.getElementById('p-source').value.trim();
    var destIp = document.getElementById('p-dest').value.trim();
    var portRaw = pPortInput.value.trim();

    if (!ACL.isValidIp(sourceIp)) {
      packetFormError.textContent = 'Source IP must be a valid IPv4 address (e.g. 10.0.0.42).';
      return;
    }
    if (!ACL.isValidIp(destIp)) {
      packetFormError.textContent = 'Destination IP must be a valid IPv4 address.';
      return;
    }
    var destPort = null;
    if (protocol !== 'icmp') {
      if (!/^\d{1,5}$/.test(portRaw) || Number(portRaw) > 65535) {
        packetFormError.textContent = 'Destination port must be a number from 0-65535.';
        return;
      }
      destPort = Number(portRaw);
    }
    packetFormError.textContent = '';

    var packet = { protocol: protocol, sourceIp: sourceIp, destIp: destIp, destPort: destPort };
    var result = ACL.evaluate(rules, packet);
    renderDecision(packet, result);
  });

  function renderDecision(packet, result) {
    decisionWrap.innerHTML = '';
    var panel = document.createElement('div');
    panel.className = 'decision-panel';

    var banner = document.createElement('div');
    banner.className = 'decision-banner';
    var pill = document.createElement('span');
    pill.className = 'decision-pill ' + result.decision;
    pill.textContent = result.decision;
    banner.appendChild(pill);

    var reason = document.createElement('span');
    reason.className = 'decision-reason';
    if (result.implicitDeny) {
      reason.innerHTML = 'No rule matched &mdash; <b>implicit deny</b> applied.';
    } else {
      reason.innerHTML = 'Matched rule <b>#' + (result.matchedIndex + 1) + '</b>.';
    }
    banner.appendChild(reason);
    panel.appendChild(banner);

    var packetLine = document.createElement('div');
    packetLine.className = 'decision-reason';
    packetLine.style.marginBottom = '10px';
    packetLine.textContent = 'Packet: ' + packet.protocol + ' ' + packet.sourceIp + ' → ' + packet.destIp +
      (packet.destPort !== null ? ':' + packet.destPort : '');
    panel.appendChild(packetLine);

    if (result.matchedRule) {
      var pre = document.createElement('div');
      pre.className = 'decision-rule-detail';
      pre.textContent = describeRule(result.matchedRule);
      panel.appendChild(pre);
    }

    decisionWrap.appendChild(panel);
  }

  // -----------------------------------------------------------------
  // Batch tester
  // -----------------------------------------------------------------

  var batchInput = document.getElementById('batch-input');
  var batchErrorsWrap = document.getElementById('batch-errors-wrap');
  var batchTable = document.getElementById('batch-results-table');
  var batchBody = document.getElementById('batch-results-body');

  document.getElementById('load-batch-example-btn').addEventListener('click', function () {
    batchInput.value = EXAMPLE_BATCH;
  });

  document.getElementById('run-batch-btn').addEventListener('click', function () {
    var parsed = ACL.parsePacketBatch(batchInput.value);
    batchErrorsWrap.innerHTML = '';

    if (parsed.errors.length > 0) {
      var errBox = document.createElement('div');
      errBox.className = 'batch-errors';
      errBox.innerHTML = parsed.errors.map(function (e) {
        return 'Line ' + e.lineNumber + ': ' + e.message;
      }).join('<br>');
      batchErrorsWrap.appendChild(errBox);
    }

    batchBody.innerHTML = '';
    if (parsed.packets.length === 0) {
      batchTable.style.display = 'none';
      return;
    }
    batchTable.style.display = 'table';

    var results = ACL.evaluateBatch(rules, parsed.packets);
    results.forEach(function (entry, i) {
      var tr = document.createElement('tr');

      var cells = [
        String(i + 1),
        entry.packet.protocol,
        entry.packet.sourceIp,
        entry.packet.destIp,
        entry.packet.destPort === null ? 'n/a' : String(entry.packet.destPort)
      ];
      cells.forEach(function (c) {
        var td = document.createElement('td');
        td.textContent = c;
        tr.appendChild(td);
      });

      var decisionTd = document.createElement('td');
      decisionTd.className = 'decision-cell ' + entry.result.decision;
      decisionTd.textContent = entry.result.decision.toUpperCase();
      tr.appendChild(decisionTd);

      var matchedTd = document.createElement('td');
      matchedTd.textContent = entry.result.implicitDeny ? 'implicit deny' : ('#' + (entry.result.matchedIndex + 1));
      tr.appendChild(matchedTd);

      batchBody.appendChild(tr);
    });
  });

  // -----------------------------------------------------------------
  // Render orchestration
  // -----------------------------------------------------------------

  function renderAll() {
    renderRuleList();
    renderAnalysisSummary();
  }

  renderAll();
})();
