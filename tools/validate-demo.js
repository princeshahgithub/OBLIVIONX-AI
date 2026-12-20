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

function obxOrder(obxMarkers) {
  let obxLast = -1;
  return obxMarkers.every(function (obxMarker) {
    const obxIndex = obxHtml.indexOf(obxMarker);
    if (obxIndex === -1 || obxIndex <= obxLast) { return false; }
    obxLast = obxIndex;
    return true;
  });
}

obxCheck('page title is original Login Anomaly Detection', obxHtml.includes('<title>Login Anomaly Detection</title>'));
obxCheck('no navbar absent from reference zip', !obxHtml.includes('class="navbar"'));
obxCheck('Admin Login heading from reference app', obxHtml.includes('<h1>Admin Login</h1>') && obxHtml.includes('Authorized access only'));
obxCheck('dashboard header from reference', obxHtml.includes('<h1 style="margin:0">Login Security Dashboard</h1>') && obxHtml.includes('Real-time monitoring of anomalous login attempts'));
obxCheck('video shield logo recreated svg no external asset', obxHtml.includes('obx-brand-mark') && obxHtml.includes('OBLIVIONX shield logo') && !obxHtml.includes('data:image/png;base64,'));
obxCheck('Secure Access heading present', obxHtml.includes('<h2>Secure Access</h2>'));
obxCheck('login subtitle original', obxHtml.includes('Login to view the dashboard'));
obxCheck('username placeholder original', obxHtml.includes('placeholder="Enter username"'));
obxCheck('password placeholder original', obxHtml.includes('placeholder="Enter password"'));
obxCheck('Login button original no Cancel', obxHtml.includes('>Login</button>') && !obxHtml.includes('>Cancel</button>'));
obxCheck('sidebar present', obxHtml.includes('class="obx-sidebar"'));
obxCheck('video sidebar OBLIVIONX wordmark', obxHtml.includes('obx-brand-name">OBLIVIONX</div>') && obxHtml.includes('Login Security</div>'));
obxCheck('Data Source section original', obxHtml.includes('<h3>Data Source</h3>'));
obxCheck('Upload login CSV original enabled', obxHtml.includes('Upload login CSV') && obxHtml.includes('id="obx-upload" type="file" accept=".csv,text/csv"') && !obxHtml.includes('id="obx-upload" type="file" accept=".csv" disabled'));
obxCheck('csv parser quoted flexible headers caps validation', obxHtml.includes('function obxParseCsv') && obxHtml.includes('function obxHeaderKey') && obxHtml.includes('5000 login rows') && obxHtml.includes('2 * 1024 * 1024') && obxHtml.includes('Skipped '));
obxCheck('csv reference and feature columns supported', ['user_id','timestamp','country','city','latitude','longitude','ip_address','device_type','risk_score','risk_category','geo_anomaly_score','device_novelty_score','brute_force_score','failed_attempts_30min','is_odd_hour','frequency_anomaly_score'].every(function (obxCol) { return obxHtml.includes(obxCol); }));
obxCheck('csv missing risk computed and dataset rerenders', obxHtml.includes("obxGet('riskScore') === '' ? obxScore(obxEvent)") && obxHtml.includes('function obxSetDataset') && obxHtml.includes('obxRender();') && obxHtml.includes("obxSelectEvent(obxSelectedEvent, obxSource || 'Uploaded CSV')") && obxHtml.includes("'Sample dataset')"));
obxCheck('csv privacy reset and template', obxHtml.includes('not sent to a server or stored') && obxHtml.includes('Reset to sample dataset') && obxHtml.includes('Download sample CSV template') && obxHtml.includes('login_upload_template.csv'));
obxCheck('uploaded strings escaped in table select popup', obxHtml.includes('function obxEscape') && obxHtml.includes('obxEscape(obxEvent.user)') && obxHtml.includes('obxEscape(obxUser)'));
obxCheck('video use uploaded data toggle behavior', obxHtml.includes('id="obx-use-uploaded" disabled') && obxHtml.includes('Use uploaded data') && obxHtml.includes('obxUploadedDataset') && obxHtml.includes("obxSetDataset(obxUploadedDataset, obxUploadedMessage, 'Uploaded CSV')"));
obxCheck('Filters header original', obxHtml.includes('<h2>Filters</h2>'));
obxCheck('Date Range filter original', obxHtml.includes('Date Range'));
obxCheck('Risk Levels filter original', obxHtml.includes('Risk Levels'));
obxCheck('branded background #0b1220 present', obxHtml.includes('#0b1220'));
obxCheck('branded card #111827 present', obxHtml.includes('#111827'));
obxCheck('branded accent #22d3ee present', obxHtml.includes('#22d3ee'));
obxCheck('KPI card class original', obxHtml.includes('class="kpi-card kpi-total"'));
obxCheck('KPI labels original order', obxOrder(['>Total Logins</div>', '>Safe</div>', '>Suspicious</div>', '>High Risk</div>']));
obxCheck('metric value size original', obxHtml.includes('.obx-metric-value { font-size: 2rem; font-weight: 700;'));
obxCheck('section order matches original dashboard', obxOrder([
  'Risk Level Distribution',
  'Risk Score Distribution',
  'Login Activity Timeline by Risk Level',
  'id="obx-map"',
  'Device Type Distribution',
  'Risk Level by Device Type',
  'High-Risk Login Attempts',
  'User Analysis',
  'Select User',
  'Feature Importance (Correlation with Risk Score)'
]));
obxCheck('high-risk table columns original', obxHtml.includes('<th>user_id</th><th>timestamp</th><th>country</th><th>ip_address</th><th>device_type</th><th>risk_score</th><th>risk_category</th>'));
obxCheck('no high-risk info text original', obxHtml.includes('No high-risk logins found.'));
obxCheck('user chart titles original', obxHtml.includes('Risk Distribution for ') && obxHtml.includes('Risk Score Timeline for '));
obxCheck('feature names original', obxHtml.includes('geo_anomaly_score') && obxHtml.includes('device_novelty_score') && obxHtml.includes('brute_force_score') && obxHtml.includes('failed_attempts_30min') && obxHtml.includes('is_odd_hour') && obxHtml.includes('frequency_anomaly_score'));
obxCheck('risk colors vibrant', obxHtml.includes("Safe: '#00e676'") && obxHtml.includes("Suspicious: '#ffab00'") && obxHtml.includes("'High Risk': '#ff1744'"));
obxCheck('map marker colors vibrant', obxHtml.includes("var obxMapColors = { Safe: '#00e676', Suspicious: '#ffab00', 'High Risk': '#ff1744' };"));
obxCheck('synthetic sample label present', obxHtml.includes('Static synthetic demo'));
obxCheck('Streamlit Pages limitation stated', obxHtml.includes('Streamlit cannot run on GitHub Pages'));
obxCheck('no credentials checked stated', obxHtml.includes('no credentials are checked or stored'));
obxCheck('no real identity provider stated', obxHtml.includes('no real identity provider'));
obxCheck('weights 0.4 0.3 0.2 0.1 present', obxHtml.includes('model: 0.4') && obxHtml.includes('geo: 0.3') && obxHtml.includes('device: 0.2') && obxHtml.includes('brute: 0.1'));
obxCheck('redesigned demo sections removed', !obxHtml.includes('Filter by risk band') && !obxHtml.includes('How the score is computed') && !obxHtml.includes('Event detail') && !obxHtml.includes('Geographic map (sample points)') && !obxHtml.includes('static synthetic sample-predictions demo'));
obxCheck('leaflet css pinned with integrity', obxHtml.includes('https://unpkg.com/leaflet@1.9.4/dist/leaflet.css') && obxHtml.includes('sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY='));
obxCheck('leaflet js pinned with integrity', obxHtml.includes('https://unpkg.com/leaflet@1.9.4/dist/leaflet.js') && obxHtml.includes('sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo='));
obxCheck('esri tiles replace blocked osm endpoint', obxHtml.includes('https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}') && obxHtml.includes('Tiles &copy; Esri') && !obxHtml.includes('tile.openstreetmap.org'));
obxCheck('fallback charts hidden unless plotly fails', (obxHtml.match(/<svg class="obx-chart"[^>]* hidden>/g) || []).length === 8 && obxHtml.includes("obxSvg.style.display = 'none'") && obxHtml.includes("obxSvg.style.display = 'block'"));
obxCheck('selection sync rerenders user charts centrally', obxHtml.includes('obxSyncingSelection') && obxHtml.includes('obxRenderUser(obxCurrentRows);\n      obxPlotUser(obxCurrentRows);'));
obxCheck('hover tooltip readable dark', obxHtml.includes("hoverlabel: { bgcolor: '#111827', bordercolor: '#00e5ff', font: { color: '#ffffff'") && obxHtml.includes('.obx-map-tooltip { background: #111827; color: #ffffff;'));
obxCheck('map popup autopan keep in view one popup tooltip closes', obxHtml.includes('keepInView: true') && obxHtml.includes('autoPanPaddingTopLeft: [48, 64]') && obxHtml.includes('autoPanPaddingBottomRight: [48, 48]') && obxHtml.includes("obxMarker.on('popupopen'") && obxHtml.includes('obxLeafletMap.closePopup()') && obxHtml.includes('obxMarker.closeTooltip()'));
obxCheck('login fields stacked full width button', obxHtml.includes('.obx-login-grid { display: grid; grid-template-columns: minmax(0, 1fr);') && obxHtml.includes('max-width: 560px'));
obxCheck('stale clicked titles cleared on filter render', obxHtml.includes('function obxRender() {\n    obxSyncRiskPills();\n    obxClickedTitles = {};'));
obxCheck('responsive chart grid no overlap safeguards', obxHtml.includes('grid-template-columns: repeat(2, minmax(0, 1fr))') && obxHtml.includes('.obx-cols > section { min-width: 0; overflow: hidden; }') && obxHtml.includes('@media (max-width: 1050px)') && obxHtml.includes('obx-plot-compact'));
obxCheck('timeline hourly bars markers zero elsewhere no step hold', obxHtml.includes('obxHour < 24') && obxHtml.includes("type: 'bar'") && obxHtml.includes("mode: 'markers'") && obxHtml.includes("barmode: 'group'") && !obxHtml.includes("shape: 'hv'") && obxHtml.includes('range: [0, obxTimelineMax + 0.35], dtick: 1'));
obxCheck('pie domains and horizontal legends prevent crowding', obxHtml.includes('domain: { x: [0.10, 0.90], y: [0.12, 0.94] }') && obxHtml.includes("orientation: 'h'"));
obxCheck('dynamic map fills column aspect no grey bands', obxHtml.includes('.obx-map { width: 100%; min-width: 0; height: 648px; background: #aad3df;') && obxHtml.includes('maxBoundsViscosity: 1') && obxHtml.includes('minZoom: 2') && obxHtml.includes('fitBounds(obxBounds, { padding: [42, 42], maxZoom: 5 })'));
obxCheck('map center average zoom 2 original', obxHtml.includes('setView([obxAvgLat, obxAvgLon], 2)'));
obxCheck('circle markers vibrant radius fill opacity', obxHtml.includes('window.L.circleMarker([obxEvent.lat, obxEvent.lon]') && obxHtml.includes('radius: 7') && obxHtml.includes('fillOpacity: 0.7'));
obxCheck('marker popup original fields plus precise place', obxHtml.includes("'User: ' + obxEscape(obxEvent.user)") && obxHtml.includes("<br>Risk: ' + obxEscape(obxEvent.riskCategory)") && obxHtml.includes("<br>Score: ' + obxEvent.riskScore.toFixed(3)") && obxHtml.includes("<br>Country: ' + obxEscape(obxEvent.country)") && obxHtml.includes("<br>Coordinates: ' + obxEvent.lat.toFixed(4)"));
obxCheck('marker tooltip dynamic', obxHtml.includes('bindTooltip(obxEvent.user'));
obxCheck('map fit bounds on filter update', obxHtml.includes('obxLeafletMap.fitBounds(obxBounds, { padding: [42, 42], maxZoom: 5 })') && obxHtml.includes('window.setTimeout(obxFit, 0)'));
obxCheck('map pan zoom world copy', obxHtml.includes('worldCopyJump: true') && obxHtml.includes('invalidateSize()'));
obxCheck('map fallback svg and note labeled', obxHtml.includes('id="obx-map-fallback"') && obxHtml.includes('Dynamic map tiles unavailable. Showing the fallback sample map'));
obxCheck('map fallback on missing leaflet or tile errors', obxHtml.includes("typeof window.L === 'undefined'") && obxHtml.includes("obxTiles.on('tileerror'") && obxHtml.includes('obxShowMapFallback(true)'));
obxCheck('user select focuses map marker', obxHtml.includes('obxFocusMapUser(obxRows') && obxHtml.includes('obxMarker.openPopup()'));
obxCheck('no html comments', !obxHtml.includes('<' + '!--'));
obxCheck('no block comments', !obxHtml.includes('/' + '*'));
obxCheck('ascii only', /^[\x00-\x7F]*$/.test(obxHtml));
obxCheck('script wrapped in IIFE', obxHtml.includes('(function () {'));
obxCheck('strict mode in demo script', obxHtml.includes("'use strict';"));

obxCheck('plotly pinned cdn', obxHtml.includes('https://cdn.plot.ly/plotly-2.35.2.min.js'));
obxCheck('plotly page scroll safe no scroll zoom locked ranges', obxHtml.includes('responsive: true') && obxHtml.includes('scrollZoom: false') && !obxHtml.includes('scrollZoom: true') && obxHtml.includes('dragmode: false') && (obxHtml.match(/fixedrange: true/g) || []).length >= 3 && obxHtml.includes('displaylogo: false'));
obxCheck('plotly react dynamic redraw', obxHtml.includes('window.Plotly.react(obxDiv, obxTraces, obxLayout, obxPlotlyConfig)'));
obxCheck('eight plotly chart containers', ['risk-pie','risk-hist','timeline','device-pie','device-bar','user-pie','user-scatter','feature-bar'].every(function (obxKey) { return obxHtml.includes('id="obx-plot-' + obxKey + '"'); }));
obxCheck('risk pie percent label inside original', obxHtml.includes("textposition: 'inside'") && obxHtml.includes("textinfo: 'percent+label'") && obxHtml.includes("obxPlotLayout(obxTitleWithClicked('risk-pie', 'Risk Level Distribution')"));
obxCheck('histogram readable bins overlay', obxHtml.includes('xbins: { start: 0, end: 1, size: 0.05 }') && obxHtml.includes("barmode: 'overlay'") && obxHtml.includes("obxAxis('Risk Score'") && obxHtml.includes("obxAxis('Frequency'"));
obxCheck('timeline bars markers clean hover summary', obxHtml.includes("type: 'bar'") && obxHtml.includes("mode: 'markers'") && obxHtml.includes("hovertemplate: '%{customdata[3]}<extra></extra>'") && obxHtml.includes("obxAxis('Time'") && obxHtml.includes("obxAxis('Number of Logins'"));
obxCheck('device pie video four types vibrant colors', ['Mobile','Tablet','Desktop','Laptop'].every(function (obxDevice) { return obxHtml.includes("deviceType: '" + obxDevice + "'"); }) && obxHtml.includes("Mobile: '#ff4081'") && obxHtml.includes("Tablet: '#ffab00'") && obxHtml.includes("Desktop: '#00e5ff'") && obxHtml.includes("Laptop: '#7c4dff'") && obxHtml.includes("obxPlotLayout(obxTitleWithClicked('device-pie', 'Device Type Distribution')"));
obxCheck('device bar stacked relative original', obxHtml.includes("barmode: 'relative'") && obxHtml.includes("obxPlotLayout(obxTitleWithClicked('device-bar', 'Risk Level by Device Type')") && obxHtml.includes("obxAxis('device_type')") && obxHtml.includes("obxAxis('count'"));
obxCheck('user pie and scatter titles dynamic original', obxHtml.includes("obxPlotLayout(obxTitleWithClicked('user-pie', 'Risk Distribution for ' + obxSelected)") && obxHtml.includes("obxPlotLayout(obxTitleWithClicked('user-scatter', 'Risk Score Timeline for ' + obxSelected)") && obxHtml.includes("document.getElementById('obx-title-user-pie').textContent = obxTitleWithClicked('user-pie', 'Risk Distribution for ' + obxSelected)") && obxHtml.includes("document.title = obxTitle + ' | Login Security Dashboard'") && obxHtml.includes("mode: 'markers'"));
obxCheck('feature bar labels aligned reduced bottom margin', obxHtml.includes("tickangle: -45, automargin: true") && obxHtml.includes("margin: { l: 60, r: 30, t: 54, b: 112 }") && obxHtml.includes("standoff: 42") && obxHtml.includes('viewBox="0 0 1060 392"') && obxHtml.includes('height: 452px') && obxHtml.includes("obxAxis('Importance Score'") && obxHtml.includes("marker: { color: ['#00e5ff', '#7c4dff', '#ff4081', '#ffea00', '#00e676', '#ff6d00']"));
obxCheck('hover templates on traces', (obxHtml.match(/hovertemplate:/g) || []).length >= 8);
obxCheck('legend risk category original', obxHtml.includes("legend: { title: { text: 'risk_category' }"));
obxCheck('chart fallback labeled svg kept', obxHtml.includes('Dynamic Plotly chart unavailable. Showing the fallback sample chart with the same data.') && obxHtml.includes("typeof window.Plotly === 'undefined'"));
obxCheck('charts redraw on filters and user', obxHtml.includes('obxPlotRiskPie(obxRows)') && obxHtml.includes('obxPlotTimeline(obxRows)') && obxHtml.includes('obxPlotDevice(obxRows)') && obxHtml.includes('obxPlotFeatures(obxRows)') && (obxHtml.match(/obxPlotUser\(obxRows\)/g) || []).length >= 2);
obxCheck('plotly resize responsive handler', obxHtml.includes('window.Plotly.Plots.resize(obxDiv)'));

obxCheck('explicit dynamic clicked title bar', obxHtml.includes('id="obx-clicked-title-bar"') && obxHtml.includes('Dynamic Clicked Title') && obxHtml.includes('Selected: user_009 | High Risk | Score 0.933 | Beijing, China | 2026-01-01 03:00') && obxHtml.includes('aria-live="polite"'));
obxCheck('clicked title updates document title', obxHtml.includes("document.title = obxTitle + ' | Login Security Dashboard'"));
obxCheck('plotly click rebound after every react rerender', obxHtml.includes("obxDiv.removeAllListeners('plotly_click')") && obxHtml.includes("obxDiv.on('plotly_click'") && obxHtml.includes('obxPlotClickBound[obxKey] = (obxPlotClickBound[obxKey] || 0) + 1') && ['risk-pie','risk-hist','timeline','device-pie','device-bar','user-pie','user-scatter','feature-bar'].every(function (obxKey) { return obxHtml.includes("obxKey === '" + obxKey + "'"); }));
obxCheck('clicked chart titles dynamic', obxHtml.includes('obxClickedTitles') && obxHtml.includes("obxTitleWithClicked('risk-pie'") && obxHtml.includes("obxTitleWithClicked('feature-bar'") && obxHtml.includes("'title.text': obxTitle"));
obxCheck('map marker click updates title', obxHtml.includes("obxSelectEvent(obxEvent, 'Geographic Map')") && obxHtml.includes('obxMarker.openPopup()'));
obxCheck('table row click updates title', obxHtml.includes("'<tr data-obx-user=") && obxHtml.includes('obxHandleFallbackClick(obxTarget)'));
obxCheck('fallback svg click targets', obxHtml.includes('data-obx-slice=') && obxHtml.includes('data-obx-band=') && obxHtml.includes('data-obx-feature=') && obxHtml.includes('class="obx-clickable"'));
obxCheck('select user and filters update clicked title', obxHtml.includes("obxSelectEvent(obxRows.filter") && obxHtml.includes("'Select User'") && obxHtml.includes("'Current filters'"));
obxCheck('vibrant KPI gradients glow', obxHtml.includes('kpi-safe') && obxHtml.includes('kpi-suspicious') && obxHtml.includes('kpi-high') && obxHtml.includes('box-shadow: 0 0 26px rgba(255,23,68,.38)'));
obxCheck('vibrant feature palette', obxHtml.includes("['#00e5ff', '#7c4dff', '#ff4081', '#ffea00', '#00e676', '#ff6d00']"));

obxCheck('timeline click representative syncs user title analysis', obxHtml.includes('Array.isArray(obxPoint.customdata)') && obxHtml.includes('obxTimelineParts') && obxHtml.includes('obxRow.user === obxRepresentative') && obxHtml.includes("obxSelectEvent(obxEvent, 'Login Activity Timeline'"));
obxCheck('reset source label sample not uploaded', obxHtml.includes("obxSetDataset(obxSampleEvents") && obxHtml.includes("'Sample dataset')") && obxHtml.includes("obxSetDataset(obxUploadedDataset, obxUploadedMessage, 'Uploaded CSV')") && obxHtml.includes("document.getElementById('obx-use-uploaded').checked = false"));
obxCheck('user timeline wider window unique hourly ticks', obxHtml.includes('obxScatterStart') && obxHtml.includes('3 * 3600000') && obxHtml.includes('dtick: 3600000') && obxHtml.includes('tickangle: -30'));
obxCheck('cache version meta and one time version reload guard', obxHtml.includes('Cache-Control') && obxHtml.includes('no-cache, no-store, must-revalidate') && obxHtml.includes("obxDemoVersion = '13'") && obxHtml.includes("sessionStorage.getItem('obx-demo-version')") && obxHtml.includes('window.location.replace'));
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

const obxCoordPattern = /city: '([^']+)', lat: (-?[0-9]+\.[0-9]{4}), lon: (-?[0-9]+\.[0-9]{4})/g;
const obxCoords = [];
let obxCoordMatch = obxCoordPattern.exec(obxHtml);
while (obxCoordMatch) {
  obxCoords.push({ city: obxCoordMatch[1], lat: Number(obxCoordMatch[2]), lon: Number(obxCoordMatch[3]) });
  obxCoordMatch = obxCoordPattern.exec(obxHtml);
}
obxCheck('precise coordinates for all 12 events', obxCoords.length === 12);
obxCheck('all coordinates in valid ranges', obxCoords.every(function (obxCoord) { return obxCoord.lat >= -90 && obxCoord.lat <= 90 && obxCoord.lon >= -180 && obxCoord.lon <= 180; }));
obxCheck('precise city coordinates present', obxHtml.includes("city: 'Mumbai', lat: 19.0760, lon: 72.8777") && obxHtml.includes("city: 'Berlin', lat: 52.5200, lon: 13.4050") && obxHtml.includes("city: 'Beijing', lat: 39.9042, lon: 116.4074") && obxHtml.includes("city: 'Moscow', lat: 55.7558, lon: 37.6173") && obxHtml.includes("city: 'Abuja', lat: 9.0765, lon: 7.3986"));

obxCheck('hover clean summaries not raw fields', !obxHtml.includes('risk_category=%{label}') && !obxHtml.includes('device_type=%{label}') && !obxHtml.includes('timestamp=%{x}') && obxHtml.includes('%{value} logins (%{percent})'));

obxCheck('video drag drop upload browse limit csv', obxHtml.includes('id="obx-dropzone"') && obxHtml.includes('Drag and drop file here') && obxHtml.includes('Limit 200MB per file') && obxHtml.includes('Browse files') && obxHtml.includes("obxDropzone.addEventListener('drop'") && obxHtml.includes('obxStageUploadedFile'));
obxCheck('video date range start end inputs', obxHtml.includes('Start date') && obxHtml.includes('End date') && obxHtml.includes('id="obx-date-start" type="date"') && obxHtml.includes('id="obx-date-end" type="date"'));
obxCheck('risk pills color coded green orange red', obxHtml.includes('.obx-risk-pill[data-risk="Safe"].obx-pill-on') && obxHtml.includes('#00c853') && obxHtml.includes('.obx-risk-pill[data-risk="Suspicious"].obx-pill-on') && obxHtml.includes('#ff9100') && obxHtml.includes('.obx-risk-pill[data-risk="High Risk"].obx-pill-on') && obxHtml.includes('data-risk="Safe"') && obxHtml.includes('data-risk="Suspicious"') && obxHtml.includes('data-risk="High Risk"'));
obxCheck('total KPI share label no arrow', obxHtml.includes('100.0% of filtered logins') && !obxHtml.includes('&#9650; 100.0%'));
obxCheck('map fit padding 42 both paths', (obxHtml.match(/padding: \[42, 42\]/g) || []).length === 2);
obxCheck('video risk levels red pills multiselect', (obxHtml.match(/obx-risk-pill obx-pill-on/g) || []).length === 3 && obxHtml.includes('Risk Levels multi-select') && obxHtml.includes('.obx-risk-pill.obx-pill-on') && obxHtml.includes('#ff1744') && obxHtml.includes('function obxSyncRiskPills'));
obxCheck('video KPI percentages all cards', obxHtml.includes('id="obx-kpi-total-delta"') && obxHtml.includes('100.0%') && obxHtml.includes('obx-kpi-safe-delta') && obxHtml.includes('obx-kpi-suspicious-delta') && obxHtml.includes('obx-kpi-high-delta'));
obxCheck('video map title and risk legend', obxHtml.includes('Login Locations Map') && obxHtml.includes('Map risk legend') && obxHtml.includes('obx-map-dot'));
obxCheck('uploaded device types preserved four ways', obxHtml.includes("? 'Tablet'") && obxHtml.includes("? 'Laptop'") && obxHtml.includes("? 'Mobile' : 'Desktop'"));
console.log(obxChecks + ' checks, ' + obxFailures + ' failures');
if (obxFailures > 0) { process.exit(1); }

