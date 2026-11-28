require([
    'splunkjs/mvc',
    'splunkjs/mvc/searchmanager',
    'splunkjs/mvc/simplexml/ready!'
], function (mvc, SearchManager) {

    var DEMO_SEARCH =
        '| makeresults' +
        ' | eval data="WmiPrvSE.exe (2240)|powershell.exe (4976);powershell.exe (4976)|eventvwr.exe (3800);eventvwr.exe (3800)|powershell.exe (4468);powershell.exe (4468)|powershell.exe (3712);powershell.exe (3712)|ftp.exe (4540);powershell.exe (3712)|schtasks.exe (3360);powershell.exe (3712)|netsh.exe (4456);powershell.exe (3712)|csc.exe (4360);csc.exe (4360)|cvtres.exe (4808);powershell.exe (3712)|net.exe (2128);net.exe (2128)|net1.exe (4696);powershell.exe (3712)|whoami.exe (4668);WmiPrvSE.exe (2240)|whoami.exe (4396);WmiPrvSE.exe (2240)|eventvwr.exe (3816);WmiPrvSE.exe (2240)|whoami.exe (1512)"' +
        ' | eval row=split(data,";")' +
        ' | mvexpand row' +
        ' | eval ParentImage=mvindex(split(row,"|"),0), Image=mvindex(split(row,"|"),1)' +
        ' | fields *' +
        ' | pstreenode child=Image parent=ParentImage' +
        ' | table root parent child depth lineage_path';

    function loadD3(callback) {
        if (window.d3) { callback(window.d3); return; }
        var savedDefine = window.define;
        window.define = undefined; // dodge the AMD/UMD branch so d3 attaches to window
        var script = document.createElement('script');
        script.src = '/static/app/splunk_pstree_nodaliser_app/d3.v7.min.js';
        script.onload = function () {
            window.define = savedDefine;
            callback(window.d3);
        };
        script.onerror = function () {
            window.define = savedDefine;
            console.error('pstreenode examples: failed to load bundled d3.v7.min.js');
        };
        document.head.appendChild(script);
    }

    function clearAndSize(container) {
        container.empty();
        var width = container.width() || 700;
        var height = 420;
        return { width: width, height: height };
    }

    function renderForceGraph(d3, container, rows) {
        var dims = clearAndSize(container);
        var edges = rows
            .filter(function (r) { return r.parent; })
            .map(function (r) { return { source: r.parent, target: r.child }; });

        var nodeIds = {};
        edges.forEach(function (e) { nodeIds[e.source] = true; nodeIds[e.target] = true; });
        rows.forEach(function (r) { nodeIds[r.child] = true; });
        var nodes = Object.keys(nodeIds).map(function (id) { return { id: id }; });

        var svg = d3.select(container[0]).append('svg')
            .attr('width', dims.width).attr('height', dims.height)
            .style('background', '#111').style('display', 'block');

        var sim = d3.forceSimulation(nodes)
            .force('link', d3.forceLink(edges).id(function (d) { return d.id; }).distance(70))
            .force('charge', d3.forceManyBody().strength(-220))
            .force('center', d3.forceCenter(dims.width / 2, dims.height / 2))
            .force('collide', d3.forceCollide(26));

        var link = svg.append('g').selectAll('line')
            .data(edges).join('line')
            .attr('stroke', '#8fd3ff').attr('stroke-opacity', 0.6).attr('stroke-width', 1.5);

        var node = svg.append('g').selectAll('circle')
            .data(nodes).join('circle')
            .attr('r', 8)
            .attr('fill', function (d) { return d.id.indexOf('WmiPrvSE') !== -1 ? '#ff8d4a' : '#6ee7ff'; })
            .attr('stroke', '#111').attr('stroke-width', 1.5);

        var label = svg.append('g').selectAll('text')
            .data(nodes).join('text')
            .text(function (d) { return d.id; })
            .attr('fill', '#eee').attr('font-size', 10).attr('font-family', 'sans-serif')
            .attr('pointer-events', 'none');

        node.append('title').text(function (d) { return d.id; });

        sim.on('tick', function () {
            link.attr('x1', function (d) { return d.source.x; }).attr('y1', function (d) { return d.source.y; })
                .attr('x2', function (d) { return d.target.x; }).attr('y2', function (d) { return d.target.y; });
            node.attr('cx', function (d) { return d.x; }).attr('cy', function (d) { return d.y; });
            label.attr('x', function (d) { return d.x + 10; }).attr('y', function (d) { return d.y + 4; });
        });
    }

    function renderDendrogram(d3, container, rows) {
        var dims = clearAndSize(container);
        var stratify = d3.stratify()
            .id(function (d) { return d.child; })
            .parentId(function (d) { return d.parent || null; });

        var root;
        try {
            root = stratify(rows);
        } catch (e) {
            container.append('<p style="color:#c00">Could not build hierarchy: ' + e.message + '</p>');
            return;
        }

        var svg = d3.select(container[0]).append('svg')
            .attr('width', dims.width).attr('height', dims.height)
            .style('background', '#111').style('display', 'block');
        var g = svg.append('g').attr('transform', 'translate(40,30)');

        var treeLayout = d3.tree().size([dims.width - 80, dims.height - 60]);
        treeLayout(root);

        g.selectAll('path.link')
            .data(root.links()).join('path')
            .attr('class', 'link')
            .attr('fill', 'none')
            .attr('stroke', '#8fd3ff').attr('stroke-opacity', 0.6).attr('stroke-width', 1.5)
            .attr('d', d3.linkVertical().x(function (d) { return d.x; }).y(function (d) { return d.y; }));

        var node = g.selectAll('g.node')
            .data(root.descendants()).join('g')
            .attr('transform', function (d) { return 'translate(' + d.x + ',' + d.y + ')'; });

        node.append('circle')
            .attr('r', 6)
            .attr('fill', function (d) { return d.depth === 0 ? '#ff8d4a' : '#6ee7ff'; })
            .attr('stroke', '#111').attr('stroke-width', 1.5);

        node.append('text')
            .text(function (d) { return d.id; })
            .attr('fill', '#eee').attr('font-size', 10).attr('font-family', 'sans-serif')
            .attr('text-anchor', 'middle').attr('dy', -10);
    }

    function wireUp(containerSelector, renderFn) {
        var container = $(containerSelector);
        if (container.length === 0) { return; }
        var search = new SearchManager({
            id: containerSelector.replace('#', '') + '_search',
            search: DEMO_SEARCH,
            earliest_time: '-1h',
            latest_time: 'now',
            preview: false
        });
        search.on('search:done', function () {
            var resultsModel = search.data('results', { count: 0 });
            resultsModel.on('data', function () {
                if (!resultsModel.hasData()) { return; }
                var raw = resultsModel.data();
                var fieldNames = raw.fields.map(function (f) { return typeof f === 'string' ? f : f.name; });
                var rows = raw.rows.map(function (rowArr) {
                    var obj = {};
                    fieldNames.forEach(function (name, i) { obj[name] = rowArr[i]; });
                    return obj;
                });
                loadD3(function (d3) { renderFn(d3, container, rows); });
            });
        });
    }

    loadD3(function () {
        wireUp('#force-graph-viz', renderForceGraph);
        wireUp('#dendrogram-viz', renderDendrogram);
    });
});
