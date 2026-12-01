// Shared by the static report (inlined by sunshine.py) and by the live page (index.html).
// The page must define DAG_ELEMENTS_LIMIT before loading this file.
var myChart, myChartVuln;
function dagSeries(nodes, links, filtered) {
  return {
    type: 'graph',
    layout: 'none',
    roam: true,
    edgeSymbol: ['none', 'arrow'],
    edgeSymbolSize: 5,
    data: nodes,
    links: links,
    lineStyle: {color: '#999', opacity: filtered ? 0.7 : 0.25, width: filtered ? 1.5 : 1, curveness: 0.1},
    labelLayout: {hideOverlap: true},
    label: {show: filtered, position: 'right', formatter: function(params) { return params.data.text; }},
    emphasis: {
      focus: 'adjacency',
      label: {show: true, formatter: function(params) { return params.data.text; }},
      lineStyle: {opacity: 1, width: 2}
    }
  };
}

const ECO_COLORS = {pypi: '#8e6bbf', npm: '#26a69a', nix: '#8d6e63', deb: '#f06292', maven: '#5c6bc0', golang: '#00acc1', cargo: '#c49a3a', generic: '#78909c'};
const ECO_OTHER_COLOR = '#9aa5b1';
const dagCharts = {};

function nodeColor(node) {
  return node.clean ? (ECO_COLORS[node.eco] || ECO_OTHER_COLOR) : node.itemStyle.color;
}

// Replace the chosen group nodes by their members, so every member is drawn on its own
function expandGroups(full, expanded) {
  var replacement = {};
  var nodes = [];
  full.nodes.forEach(function(node) {
    if (node.members && (expanded === 'all' || expanded.has(node.name))) {
      replacement[node.name] = node.members.map(function(member, i) {
        return Object.assign({}, member, {name: node.name + ':' + i, size: 7, parentGroup: node.name, dependents: 0});
      });
      nodes = nodes.concat(replacement[node.name]);
    } else {
      nodes.push(node);
    }
  });
  var links = [];
  full.links.forEach(function(link) {
    (replacement[link.source] || [{name: link.source}]).forEach(function(source) {
      (replacement[link.target] || [{name: link.target}]).forEach(function(target) {
        links.push({source: source.name, target: target.name});
      });
    });
  });
  return {nodes: nodes, links: links};
}

function neighbours(links) {
  var forward = {}, backward = {};
  links.forEach(function(link) {
    (forward[link.source] = forward[link.source] || []).push(link.target);
    (backward[link.target] = backward[link.target] || []).push(link.source);
  });
  return {forward: forward, backward: backward};
}

function reachableFrom(start, adjacency) {
  var seen = new Set(start);
  var stack = Array.from(seen);
  while (stack.length) {
    (adjacency[stack.pop()] || []).forEach(function(next) {
      if (!seen.has(next)) { seen.add(next); stack.push(next); }
    });
  }
  return seen;
}

// Layered left-to-right layout; it only runs when the set of drawn nodes changes
function layoutDag(nodes, links, withLabels) {
  var graph = new dagre.graphlib.Graph();
  graph.setGraph({rankdir: 'LR', nodesep: withLabels ? 6 : 4, ranksep: withLabels ? 260 : 90, acyclicer: 'greedy'});
  graph.setDefaultEdgeLabel(function() { return {}; });
  nodes.forEach(function(node) {
    graph.setNode(node.name, {width: node.size, height: withLabels ? 18 : node.size + 2});
  });
  links.forEach(function(link) { graph.setEdge(link.source, link.target); });
  dagre.layout(graph);
  var size = graph.graph();
  // Stretch the ranks horizontally so the drawing follows the screen's aspect ratio
  var screenAspect = (window.innerWidth - 80) / (0.9 * window.innerHeight - 20);
  var stretch = Math.min(8, Math.max(1, size.height * screenAspect / size.width));
  nodes.forEach(function(node) {
    var placed = graph.node(node.name);
    node.x = placed.x * stretch;
    node.y = placed.y;
  });
}

// Work out which nodes are drawn (filter, expanded groups, size limit) and lay them out
function rebuildDag(chart) {
  var full = chart.fullData;
  var text = document.getElementById('dag-filter').value.trim().toLowerCase();
  var scope = document.getElementById('dag-filter-scope').value;
  var expanded = text || !document.getElementById('dag-group').checked ? 'all' : chart.expanded;
  var graph = expandGroups(full, expanded);
  var targets = new Set();
  if (text) {
    graph.nodes.forEach(function(node) {
      if (node.label.toLowerCase().includes(text)) { targets.add(node.name); }
    });
    if (targets.size > 0) {
      var adjacency = neighbours(graph.links);
      var keep = new Set(targets);
      if (scope !== 'dependents') { reachableFrom(targets, adjacency.forward).forEach(function(name) { keep.add(name); }); }
      if (scope !== 'dependencies') { reachableFrom(targets, adjacency.backward).forEach(function(name) { keep.add(name); }); }
      graph = {nodes: graph.nodes.filter(function(node) { return keep.has(node.name); }),
               links: graph.links.filter(function(link) { return keep.has(link.source) && keep.has(link.target); })};
    }
  }
  var filtered = targets.size > 0;
  if (text && !filtered) { graph = expandGroups(full, document.getElementById('dag-group').checked ? chart.expanded : 'all'); }
  chart.view = {nodes: graph.nodes.map(function(node) { return Object.assign({}, node); }), links: graph.links, filtered: filtered, targets: targets, tooBig: false};
  chart.view.tooBig = !chart.forced && graph.nodes.length + graph.links.length > DAG_ELEMENTS_LIMIT;
  chart.overlay.style.display = chart.view.tooBig ? 'flex' : 'none';
  if (chart.view.tooBig) {
    chart.overlay.querySelector('.dag-size').textContent = graph.nodes.length + ' components and ' + graph.links.length + ' dependencies';
  } else {
    layoutDag(chart.view.nodes, chart.view.links, filtered);
  }
  if (!chart.view.nodes.some(function(node) { return node.name === chart.selected; })) { chart.selected = null; }
  drawDag(chart, true);
}

// Apply selection and highlight styles; cheap enough to run on every click
function drawDag(chart, resetView) {
  var view = chart.view;
  if (view.tooBig) {
    chart.setOption({series: [{type: 'graph', data: [], links: []}]}, {replaceMerge: ['series']});
    updatePanel(chart);
    return;
  }
  var related = null;
  if (chart.selected) {
    var adjacency = neighbours(view.links);
    related = reachableFrom([chart.selected], adjacency.forward);
    reachableFrom([chart.selected], adjacency.backward).forEach(function(name) { related.add(name); });
  }
  var nodes = view.nodes.map(function(node) {
    var dimmed = related && !related.has(node.name);
    var highlighted = node.name === chart.selected || view.targets.has(node.name);
    return {
      name: node.name, text: node.label, tip: node.tip, x: node.x, y: node.y,
      symbol: node.members ? 'roundRect' : 'circle',
      symbolSize: node.size + (highlighted ? 6 : 0),
      itemStyle: {color: nodeColor(node), borderColor: highlighted ? '#0d6efd' : '#ffffff', borderWidth: highlighted ? 4 : 1, opacity: dimmed ? 0.12 : 1},
      label: {show: view.filtered || (related ? related.has(node.name) : node.dependents >= 5 || !!node.members)}
    };
  });
  var links = view.links.map(function(link) {
    var dimmed = related && !(related.has(link.source) && related.has(link.target));
    return {source: link.source, target: link.target, lineStyle: {opacity: dimmed ? 0.03 : (related || view.filtered ? 0.6 : 0.15)}};
  });
  var series = {
    type: 'graph',
    layout: 'none',
    roam: true,
    edgeSymbol: ['none', 'arrow'],
    edgeSymbolSize: 5,
    data: nodes,
    links: links,
    lineStyle: {color: 'source', width: 1, curveness: 0.1},
    labelLayout: {hideOverlap: true},
    label: {position: 'right', width: 220, overflow: 'truncate', fontSize: 11, color: '#333', formatter: function(params) { return params.data.text; }},
    emphasis: {
      focus: 'adjacency',
      label: {show: true},
      lineStyle: {opacity: 1, width: 2}
    }
  };
  chart.setOption({series: [series]}, resetView ? {replaceMerge: ['series']} : {});
  updatePanel(chart);
}

function selectDagNode(chartId, name) {
  var chart = dagCharts[chartId];
  var node = chart.view.nodes.find(function(candidate) { return candidate.name === name; });
  if (node && node.members) {
    chart.expanded.add(name);
    chart.selected = null;
    rebuildDag(chart);
  } else {
    chart.selected = name;
    drawDag(chart, false);
  }
}

function collapseDagGroup(chartId, name) {
  var chart = dagCharts[chartId];
  chart.expanded.delete(name);
  chart.selected = null;
  rebuildDag(chart);
}

// Side panel with the details of the selected component and links to its neighbours
function updatePanel(chart) {
  var panel = chart.panel;
  var node = chart.view.nodes.find(function(candidate) { return candidate.name === chart.selected; });
  if (!node) { panel.style.display = 'none'; return; }
  var labels = {};
  chart.view.nodes.forEach(function(other) { labels[other.name] = other.label; });
  panel.innerHTML = '';
  function add(html) { var div = document.createElement('div'); div.innerHTML = html; panel.appendChild(div); return div; }
  var close = add('<button type="button" class="btn-close float-end" aria-label="Close"></button>');
  close.firstChild.onclick = function() { chart.selected = null; drawDag(chart, false); };
  add('<span class="badge" style="background:' + (ECO_COLORS[node.eco] || ECO_OTHER_COLOR) + '">' + node.eco + '</span>');
  add(node.tip);
  if (node.parentGroup) {
    var collapse = add('<button type="button" class="btn btn-sm btn-outline-secondary mt-2">Collapse group</button>');
    collapse.firstChild.onclick = function() { collapseDagGroup(chart.chartId, node.parentGroup); };
  }
  [['Depends on', 'target', 'source'], ['Required by', 'source', 'target']].forEach(function(spec) {
    var names = chart.view.links.filter(function(link) { return link[spec[2]] === node.name; }).map(function(link) { return link[spec[1]]; });
    if (names.length === 0) { return; }
    var list = add('<b>' + spec[0] + ' (' + names.length + ')</b><ul class="mb-1 ps-3"></ul>').querySelector('ul');
    names.forEach(function(name) {
      var item = document.createElement('li');
      var anchor = document.createElement('a');
      anchor.href = '#';
      anchor.textContent = labels[name];
      anchor.onclick = function(event) { event.preventDefault(); selectDagNode(chart.chartId, name); };
      item.appendChild(anchor);
      list.appendChild(item);
    });
  });
  panel.style.display = 'block';
}

function createDagChart(domId, data) {
  var dom = document.getElementById(domId);
  var previous = echarts.getInstanceByDom(dom);
  if (previous) { previous.dispose(); }
  var chart = echarts.init(dom, null, {
    renderer: 'canvas',
    useDirtyRect: false
  });
  dagCharts[domId] = chart;
  chart.chartId = domId;
  chart.fullData = data;
  chart.forced = false;
  chart.selected = null;
  chart.expanded = new Set();
  chart.overlay = document.createElement('div');
  chart.overlay.className = 'alert alert-warning flex-column align-items-center justify-content-center text-center';
  chart.overlay.style.cssText = 'display: none; position: absolute; inset: 10px;';
  chart.overlay.innerHTML = '<div>This chart has <b class="dag-size"></b>. Drawing it may be slow and hard to read.</div>' +
    '<div class="mt-2">Use the filter to show only some of them, or draw everything anyway.</div>' +
    '<button type="button" class="btn btn-warning mt-3">Draw anyway</button>';
  chart.overlay.querySelector('button').onclick = function() {
    chart.forced = true;
    rebuildDag(chart);
  };
  chart.panel = document.createElement('div');
  chart.panel.style.cssText = 'display: none; position: absolute; top: 10px; right: 10px; z-index: 5; width: 300px; max-height: calc(100% - 20px); overflow: auto; padding: 10px; background: #fff; border: 1px solid #ddd; border-radius: 4px; box-shadow: 0 2px 8px rgba(0,0,0,.15); font-size: 0.85rem;';
  dom.appendChild(chart.overlay);
  dom.appendChild(chart.panel);
  chart.setOption({
    backgroundColor: '#fbfcfe',
    tooltip: {
      formatter: function(params) {
        return params.dataType === 'node' ? params.data.tip : '';
      },
    }
  });
  chart.on('click', function(params) {
    if (params.dataType === 'node') { selectDagNode(domId, params.data.name); }
  });
  chart.getZr().on('click', function(event) {
    if (!event.target && chart.selected) { chart.selected = null; drawDag(chart, false); }
  });
  rebuildDag(chart);
  window.addEventListener('resize', chart.resize);
  return chart;
}


function fillDagLegend(chart) {
  var labels = new Set();
  var ecosystems = new Set();
  chart.fullData.nodes.forEach(function(node) {
    (node.members || [node]).forEach(function(member) { labels.add(member.label); ecosystems.add(member.eco); });
  });
  document.getElementById('dag-filter-options').innerHTML = Array.from(labels).sort().map(function(label) {
    return '<option value="' + label.replace(/"/g, '&quot;') + '">';
  }).join('');
  document.getElementById('dag-legend').innerHTML = 'Colour = package ecosystem: ' + Array.from(ecosystems).sort().map(function(eco) {
    return '<span class="me-3"><span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:' + (ECO_COLORS[eco] || ECO_OTHER_COLOR) + '"></span> ' + eco + '</span>';
  }).join('') + '<br>Vulnerable components use the severity colours listed above instead. Squares are groups of identical components: click one to expand it.';
}

function toggleDagGrouping() {
  myChart.expanded.clear();
  myChartVuln.expanded.clear();
  applyDagFilter();
}
function applyDagFilter() {
  rebuildDag(myChart);
  rebuildDag(myChartVuln);
}

function initDagCharts(allData, vulnerableData) {
  myChart = createDagChart('chart-container-inner', allData);
  myChartVuln = createDagChart('chart-container-only-vulnerable-inner', vulnerableData);
  fillDagLegend(myChart);
}
