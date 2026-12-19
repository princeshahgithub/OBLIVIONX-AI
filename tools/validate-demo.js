'use strict';
const fs = require('fs');
const path = require('path');

const obxRoot = path.join(__dirname, '..');
const obxHtmlPath = path.join(obxRoot, 'docs', 'index.html');
const obxHtml = fs.readFileSync(obxHtmlPath, 'utf8');
let obxChecks = 0;
let obxFailures = 0;

function obxCheck(obxName, obxOk) {
  obxChecks += 1;
  if (obxOk) {
    console.log('ok - ' + obxName);
  } else {
    obxFailures += 1;
    console.log('FAIL - ' + obxName);
  }
}

function obxBand(obxValue) {
  if (obxValue < 0.4) { return 'Safe'; }
  if (obxValue < 0.7) { return 'Suspicious'; }
  return 'High Risk';
}

obxCheck('branded background #0b1220 present', obxHtml.includes('#0b1220'));
obxCheck('branded card #111827 present', obxHtml.includes('#111827'));
obxCheck('branded accent #22d3ee present', obxHtml.includes('#22d3ee'));
obxCheck('OBLIVIONX-AI title present', obxHtml.includes('OBLIVIONX'));
obxCheck('synthetic sample label present', obxHtml.includes('Synthetic sample only'));
obxCheck('Streamlit Pages limitation stated', obxHtml.includes('Streamlit cannot run on GitHub Pages'));
obxCheck('static recreation stated', obxHtml.includes('static recreation'));
obxCheck('no real identity provider stated', obxHtml.includes('no real identity provider'));
obxCheck('no live ingestion stated', obxHtml.includes('no live login ingestion'));
obxCheck('simulated MFA and IP blocking stated', obxHtml.includes('simulated recommendations only'));
obxCheck('KPI cards present', obxHtml.includes('Total Logins') && obxHtml.includes('obx-kpi-high'));
obxCheck('map panel present', obxHtml.includes('id="obx-map"'));
obxCheck('high-risk table present', obxHtml.includes('High-risk logins') && obxHtml.includes('id="obx-high-body"'));
obxCheck('band thresholds stated', obxHtml.includes('Safe below 0.4') && obxHtml.includes('High Risk at 0.7 and above'));
obxCheck('weights 0.4 0.3 0.2 0.1 present', obxHtml.includes('model: 0.4') && obxHtml.includes('geo: 0.3') && obxHtml.includes('device: 0.2') && obxHtml.includes('brute: 0.1'));
obxCheck('weights sum to 1', Math.abs(0.4 + 0.3 + 0.2 + 0.1 - 1) < 1e-9);
obxCheck('no external http references', !/https?:\/\//.test(obxHtml));
obxCheck('no external script or stylesheet', !/<script[^>]+src=/.test(obxHtml) && !/<link[^>]+href=/.test(obxHtml));
obxCheck('no html comments', !obxHtml.includes('<' + '!--'));
obxCheck('no block comments', !obxHtml.includes('/' + '*'));
obxCheck('ascii only', /^[\x00-\x7F]*$/.test(obxHtml));
obxCheck('script wrapped in IIFE', obxHtml.includes('(function () {'));
obxCheck('strict mode in demo script', obxHtml.includes("'use strict';"));

const obxEventPattern = /model: ([0-9]+\.[0-9]{2}), geo: ([0-9]+\.[0-9]{2}), device: ([0-9]+\.[0-9]{2}), brute: ([0-9]+\.[0-9]{2})/g;
const obxCounts = { Safe: 0, Suspicious: 0, 'High Risk': 0 };
let obxEventCount = 0;
let obxAllInRange = true;
let obxMatch = obxEventPattern.exec(obxHtml);
while (obxMatch) {
  const obxParts = [Number(obxMatch[1]), Number(obxMatch[2]), Number(obxMatch[3]), Number(obxMatch[4])];
  obxParts.forEach(function (obxPart) {
    if (!(obxPart >= 0 && obxPart <= 1)) { obxAllInRange = false; }
  });
  const obxScore = 0.4 * obxParts[0] + 0.3 * obxParts[1] + 0.2 * obxParts[2] + 0.1 * obxParts[3];
  if (!(obxScore >= 0 && obxScore <= 1)) { obxAllInRange = false; }
  obxCounts[obxBand(obxScore)] += 1;
  obxEventCount += 1;
  obxMatch = obxEventPattern.exec(obxHtml);
}
obxCheck('sample event count is 12', obxEventCount === 12);
obxCheck('all components and scores in range 0 to 1', obxAllInRange);
obxCheck('band counts Safe 5 Suspicious 4 High Risk 3', obxCounts.Safe === 5 && obxCounts.Suspicious === 4 && obxCounts['High Risk'] === 3);
obxCheck('band boundary 0.4 is Suspicious', obxBand(0.4) === 'Suspicious');
obxCheck('band boundary 0.7 is High Risk', obxBand(0.7) === 'High Risk');
obxCheck('band below 0.4 is Safe', obxBand(0.399) === 'Safe');

console.log(obxChecks + ' checks, ' + obxFailures + ' failures');
if (obxFailures > 0) { process.exit(1); }
