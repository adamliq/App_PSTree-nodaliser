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

    var SYSMON_SEARCH =
        'index=sysmon EventCode=1' +
        ' | fields *' +
        ' | pstreenode child=Image parent=ParentImage' +
        ' | table root parent child depth lineage_path';

    // Process ancestry (pstreenode, EventCode=1) is a strict one-parent tree. Network
    // connections (EventCode=3) are not: one process can reach many destinations, and one
    // destination can be reached by many processes. Rather than force network edges into
    // pstreenode's tree, union the two as a plain edge list - tree edges plus process->endpoint
    // edges, tagged with edge_type - which the force-directed graph (not the dendrogram, which
    // needs a single parent per node) renders as one combined graph.
    var COMBINED_DEMO_SEARCH =
        '| makeresults' +
        ' | eval data="WmiPrvSE.exe (2240)|powershell.exe (4976);powershell.exe (4976)|eventvwr.exe (3800);eventvwr.exe (3800)|powershell.exe (4468);powershell.exe (4468)|powershell.exe (3712);powershell.exe (3712)|ftp.exe (4540);powershell.exe (3712)|schtasks.exe (3360);powershell.exe (3712)|netsh.exe (4456);powershell.exe (3712)|csc.exe (4360);csc.exe (4360)|cvtres.exe (4808);powershell.exe (3712)|net.exe (2128);net.exe (2128)|net1.exe (4696);powershell.exe (3712)|whoami.exe (4668);WmiPrvSE.exe (2240)|whoami.exe (4396);WmiPrvSE.exe (2240)|eventvwr.exe (3816);WmiPrvSE.exe (2240)|whoami.exe (1512)"' +
        ' | eval row=split(data,";")' +
        ' | mvexpand row' +
        ' | eval ParentImage=mvindex(split(row,"|"),0), Image=mvindex(split(row,"|"),1)' +
        ' | fields *' +
        ' | pstreenode child=Image parent=ParentImage' +
        ' | eval edge_type="process_tree"' +
        ' | table root parent child depth edge_type' +
        ' | append' +
        '     [ | makeresults' +
        '       | eval net="powershell.exe (3712)|203.0.113.10:443;powershell.exe (3712)|203.0.113.11:8080;ftp.exe (4540)|198.51.100.5:21"' +
        '       | eval row=split(net,";")' +
        '       | mvexpand row' +
        '       | eval parent=mvindex(split(row,"|"),0), child="endpoint:".mvindex(split(row,"|"),1)' +
        '       | eval edge_type="network", depth=0, root=""' +
        '       | table root parent child depth edge_type ]';

    var COMBINED_SYSMON_SEARCH =
        'index=sysmon EventCode=1' +
        ' | fields *' +
        ' | pstreenode child=Image parent=ParentImage' +
        ' | eval edge_type="process_tree"' +
        ' | table root parent child depth edge_type' +
        ' | append' +
        '     [ search index=sysmon EventCode=3' +
        '       | stats count as event_count by Image DestinationIp DestinationPort Protocol' +
        '       | eval parent=Image, child="endpoint:".DestinationIp.":".DestinationPort' +
        '       | eval edge_type="network", depth=0, root=""' +
        '       | table root parent child depth edge_type event_count ]';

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

    var NETWORK_PREFIX = 'endpoint:';

    function displayLabel(id) {
        return id.indexOf(NETWORK_PREFIX) === 0 ? id.slice(NETWORK_PREFIX.length) : id;
    }

    function renderForceGraph(d3, container, rows) {
        var dims = clearAndSize(container);

        // A root is any node pstreenode itself never saw as a child (empty parent) - this
        // generalises what used to be a hardcoded "does the id contain WmiPrvSE" check, so a
        // real root process (whatever it's actually called) gets highlighted the same way the
        // synthetic demo's root does.
        var rootIds = {};
        rows.forEach(function (r) { if (!r.parent) { rootIds[r.child] = true; } });

        var edges = rows
            .filter(function (r) { return r.parent; })
            .map(function (r) { return { source: r.parent, target: r.child, edgeType: r.edge_type || 'process_tree' }; });

        var nodeIds = {};
        edges.forEach(function (e) { nodeIds[e.source] = true; nodeIds[e.target] = true; });
        rows.forEach(function (r) { nodeIds[r.child] = true; });
        var nodes = Object.keys(nodeIds).map(function (id) {
            return { id: id, isNetwork: id.indexOf(NETWORK_PREFIX) === 0, isRoot: !!rootIds[id] };
        });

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
            .attr('stroke', function (d) { return d.edgeType === 'network' ? '#f4b740' : '#8fd3ff'; })
            .attr('stroke-dasharray', function (d) { return d.edgeType === 'network' ? '4,3' : null; })
            .attr('stroke-opacity', 0.6).attr('stroke-width', 1.5);

        var node = svg.append('g').selectAll('circle')
            .data(nodes).join('circle')
            .attr('r', function (d) { return d.isNetwork ? 7 : 8; })
            .attr('fill', function (d) {
                if (d.isNetwork) { return '#f4b740'; }
                return d.isRoot ? '#ff8d4a' : '#6ee7ff';
            })
            .attr('stroke', '#111').attr('stroke-width', 1.5);

        var label = svg.append('g').selectAll('text')
            .data(nodes).join('text')
            .text(function (d) { return displayLabel(d.id); })
            .attr('fill', '#eee').attr('font-size', 10).attr('font-family', 'sans-serif')
            .attr('pointer-events', 'none');

        node.append('title').text(function (d) { return displayLabel(d.id); });

        var pad = 16;
        var labelRoom = 90; // leave room for the right-flowing label text
        sim.on('tick', function () {
            // Isolated nodes (no edges) only feel weak group-centering, not a link pulling them
            // in, and can otherwise drift outside the canvas under mutual repulsion. Clamp them
            // to stay visible rather than silently disappearing off-screen.
            nodes.forEach(function (d) {
                d.x = Math.max(pad, Math.min(dims.width - pad - labelRoom, d.x));
                d.y = Math.max(pad, Math.min(dims.height - pad, d.y));
            });
            link.attr('x1', function (d) { return d.source.x; }).attr('y1', function (d) { return d.source.y; })
                .attr('x2', function (d) { return d.target.x; }).attr('y2', function (d) { return d.target.y; });
            node.attr('cx', function (d) { return d.x; }).attr('cy', function (d) { return d.y; });
            label.attr('x', function (d) { return d.x + 10; }).attr('y', function (d) { return d.y + 4; });
        });
    }

    function renderDendrogram(d3, container, rows) {
        var dims = clearAndSize(container);

        // d3.stratify() only builds a single tree, but real data (many Sysmon hosts/sessions)
        // usually has several independent root processes. Detect that and hang every root
        // off one hidden synthetic super-root so a forest still renders as one dendrogram.
        var FOREST_ROOT = '__pstreenode_forest_root__';
        var roots = rows.filter(function (r) { return !r.parent; });
        var treeRows = rows;
        if (roots.length > 1) {
            treeRows = rows
                .filter(function (r) { return r.parent; })
                .concat(roots.map(function (r) { return { parent: FOREST_ROOT, child: r.child }; }))
                .concat([{ parent: null, child: FOREST_ROOT }]);
        }

        var stratify = d3.stratify()
            .id(function (d) { return d.child; })
            .parentId(function (d) { return d.parent || null; });

        var root;
        try {
            root = stratify(treeRows);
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
            .data(root.links().filter(function (d) { return d.source.id !== FOREST_ROOT; }))
            .join('path')
            .attr('class', 'link')
            .attr('fill', 'none')
            .attr('stroke', '#8fd3ff').attr('stroke-opacity', 0.6).attr('stroke-width', 1.5)
            .attr('d', d3.linkVertical().x(function (d) { return d.x; }).y(function (d) { return d.y; }));

        var node = g.selectAll('g.node')
            .data(root.descendants().filter(function (d) { return d.id !== FOREST_ROOT; }))
            .join('g')
            .attr('transform', function (d) { return 'translate(' + d.x + ',' + d.y + ')'; });

        node.append('circle')
            .attr('r', 6)
            .attr('fill', function (d) {
                var isRealRoot = d.depth === 0 || (d.parent && d.parent.id === FOREST_ROOT);
                return isRealRoot ? '#ff8d4a' : '#6ee7ff';
            })
            .attr('stroke', '#111').attr('stroke-width', 1.5);

        node.append('text')
            .text(function (d) { return d.id; })
            .attr('fill', '#eee').attr('font-size', 10).attr('font-family', 'sans-serif')
            .attr('text-anchor', 'middle').attr('dy', -10);
    }

    function renderEmptyState(container, message) {
        clearAndSize(container);
        container.append(
            '<p style="color:#999;padding:16px;font-family:sans-serif;">' + message + '</p>'
        );
    }

    // SearchManager option strings are NOT auto-templated against dashboard tokens the way a
    // declarative XML <search> block's children are; a literal "$time_range.earliest$" gets
    // sent straight to the dispatch endpoint and fails. Resolve "$token$" placeholders against
    // the live token model ourselves, and re-run the search when the underlying token changes.
    function resolveToken(tokenModel, val) {
        if (typeof val !== 'string') { return val; }
        var m = val.match(/^\$([^$]+)\$$/);
        if (m && tokenModel) {
            var resolved = tokenModel.get(m[1]);
            return resolved !== undefined ? resolved : val;
        }
        return val;
    }

    function wireUp(containerSelector, renderFn, searchStr, earliestTime, latestTime) {
        var container = $(containerSelector);
        if (container.length === 0) { return; }
        var tokenModel = mvc.Components.get('default');
        var search = new SearchManager({
            id: containerSelector.replace('#', '') + '_search',
            search: searchStr,
            earliest_time: resolveToken(tokenModel, earliestTime),
            latest_time: resolveToken(tokenModel, latestTime),
            preview: false
        });

        var watchedKeys = [earliestTime, latestTime]
            .filter(function (v) { return typeof v === 'string' && /^\$[^$]+\$$/.test(v); })
            .map(function (v) { return v.slice(1, -1); });
        if (tokenModel && watchedKeys.length > 0) {
            tokenModel.on(watchedKeys.map(function (k) { return 'change:' + k; }).join(' '), function () {
                search.set({
                    earliest_time: resolveToken(tokenModel, earliestTime),
                    latest_time: resolveToken(tokenModel, latestTime)
                });
                search.startSearch();
            });
        }

        var resultsModel = search.data('results', { count: 0 });

        function handleResults() {
            var raw = resultsModel.data();
            if (!raw || !raw.rows || raw.rows.length === 0) {
                renderEmptyState(container, 'No results — adjust the index/time range above.');
                return;
            }
            var fieldNames = raw.fields.map(function (f) { return typeof f === 'string' ? f : f.name; });
            var rows = raw.rows.map(function (rowArr) {
                var obj = {};
                // Splunk's results model serialises an empty-string field value as JSON null;
                // normalise back to "" so it never shows up as the literal word "null" on a node.
                fieldNames.forEach(function (name, i) { obj[name] = rowArr[i] === null ? '' : rowArr[i]; });
                return obj;
            });
            // pstreenode's own root-announcement row has child === root; when several processes
            // share an identical blank parent (e.g. an unresolved ParentImage), that root is
            // itself "", making this row a self-loop (child === parent === ""). It adds nothing
            // beyond what its children already carry, so drop it before building a graph.
            rows = rows.filter(function (r) { return !(r.child === '' && r.parent === ''); });
            if (rows.length === 0) {
                renderEmptyState(container, 'No results — adjust the index/time range above.');
                return;
            }
            loadD3(function (d3) { renderFn(d3, container, rows); });
        }

        // The results model's 'data' event covers the common case (new non-empty results
        // arriving), but it does not reliably fire when a search legitimately returns zero
        // rows (no attribute change for it to detect). Force a fetch once the job is done so
        // the empty-results case is handled too.
        resultsModel.on('data', handleResults);
        search.on('search:done', function () {
            resultsModel.fetch({ success: handleResults, error: handleResults });
        });
        search.on('search:failed search:error', function () {
            renderEmptyState(container, 'Search failed — check the SPL matches your environment.');
        });
    }

    loadD3(function () {
        wireUp('#force-graph-viz', renderForceGraph, DEMO_SEARCH, '-1h', 'now');
        wireUp('#dendrogram-viz', renderDendrogram, DEMO_SEARCH, '-1h', 'now');
        wireUp('#force-graph-viz-sysmon', renderForceGraph, SYSMON_SEARCH, '$time_range.earliest$', '$time_range.latest$');
        wireUp('#dendrogram-viz-sysmon', renderDendrogram, SYSMON_SEARCH, '$time_range.earliest$', '$time_range.latest$');
        wireUp('#force-graph-viz-combined', renderForceGraph, COMBINED_DEMO_SEARCH, '-1h', 'now');
        wireUp('#force-graph-viz-combined-sysmon', renderForceGraph, COMBINED_SYSMON_SEARCH, '$time_range.earliest$', '$time_range.latest$');
    });
});
