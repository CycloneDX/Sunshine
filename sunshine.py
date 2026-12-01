# This file is part of CycloneDX Sunshine
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.


__all__ = [
  # This module does not export any symbols; all sumbols are private/internal.
]

import json
import argparse
import os
import html
import copy
import math
import re
if __name__ != "__web__":
    import requests
import csv
from decimal import Decimal
if __name__ == "__web__":
    from js import writeToLog, fetchDataSync


NAME = "Sunshine"

PREFERRED_VULNERABILITY_RATING_METHODS_ORDER = ["CVSSv4",
                                                "CVSSv31",
                                                "CVSSv3",
                                                "CVSSv2",
                                                "OWASP",
                                                "SSVC",
                                                "other"]

VALID_SEVERITIES = {"critical": 4,
                    "high": 3,
                    "medium": 2,
                    "low": 1,
                    "info": 0,
                    "information": 0,
                    "unknown": -1,
                    "clean": -2}


GREY = '#bcbcbc'
GREEN = '#7dd491'
YELLOW = '#fccd58'
ORANGE = '#ff9335'
RED = '#ff4633'
DARK_RED = '#a10a0a'
LIGHT_BLUE = '#9fc5e8'

BASIC_STYLE = { "color": GREY, "borderWidth": 2 }
INFORMATION_STYLE = { "color": GREEN, "borderWidth": 2 }
LOW_STYLE = { "color": YELLOW, "borderWidth": 2 }
MEDIUM_STYLE = { "color": ORANGE, "borderWidth": 2 }
HIGH_STYLE = { "color": RED, "borderWidth": 2 }
CRITICAL_STYLE = { "color": DARK_RED, "borderWidth": 2 }
TRANSITIVE_VULN_STYLE = { "color": LIGHT_BLUE, "borderWidth": 2 }


STYLES = {"critical": CRITICAL_STYLE,
          "high": HIGH_STYLE,
          "medium": MEDIUM_STYLE,
          "low": LOW_STYLE,
          "information": INFORMATION_STYLE,
          "clean": BASIC_STYLE,
          "unknown": INFORMATION_STYLE}


REMAINING_WEB_LOGS = 200


# Above this many nodes plus arrows the chart asks for confirmation before drawing
DAG_ELEMENTS_LIMIT = 1000


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sunshine - SBOM visualization tool</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">
    <link rel="stylesheet" href="https://cdn.datatables.net/1.13.7/css/dataTables.bootstrap5.min.css">
    <script src="https://code.jquery.com/jquery-3.7.1.js"></script>
    <script src="https://cdn.datatables.net/1.13.7/js/jquery.dataTables.min.js"></script>
    <script src="https://cdn.datatables.net/1.13.7/js/dataTables.bootstrap5.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/dataTables.buttons.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.2.8/pdfmake.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.2.8/vfs_fonts.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/buttons.html5.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/buttons.print.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>

    <script src="https://fastly.jsdelivr.net/npm/echarts@5.5.1/dist/echarts.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/@dagrejs/dagre@1.1.4/dist/dagre.min.js"></script>
    <style>
        body {
            margin: 20px;
            height: 100vh;
            background: linear-gradient(to right, #032c57, #1C538E);
        }
        #output {
            white-space: pre-line;
            background-color: #ffffff;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            margin-top: 10px;
            font-family: "Courier New", "Lucida Console", monospace;
        }

        #chart-container {
            background-color: #ffffff;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            position: relative;
        }

        #chart-container-inner, #chart-container-only-vulnerable-inner {
            background-color: #ffffff;
            padding: 10px;
            position: relative;
            height: 90vh;
            overflow: hidden;
        }
        #chart-container-placeholder {
            background-color: #fffffF;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
        }

        #table-container, #info-table-container, #vulnerabilities-table-container {
            background-color: #fffffF;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            overflow-x:auto;
            max-width:100%;
        }
        #table-container-placeholder, #info-table-container-placeholder, #vulnerabilities-table-container-placeholder {
            background-color: #fffffF;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
        }

        #upload-file-container {
            background-color: #fffffF;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
        }

        #file-input {
            margin: 20px;
        }

        .dataTables_filter {
            display: none;
        }
        th input {
            width: 100%;
            box-sizing: border-box;
        }

        .dataTables_length {
            padding-bottom: 10px !important;
        }
        .light-text {
            color: #baccde;
        }

        .dt-buttons {
            float: right;
        }
        .active>.page-link, .page-link.active {
            background-color: #1C538E !important;
            color: white !important;
        }

        .page-link {
            color: #1C538E;
        }

        #components-table_paginate, #vulnerabilities-table_paginate {
            float: right;
            margin-top: -33px;
        }

        .bg-dark-red {
            background-color: #a10a0a;
            color: white;
        }

        .bg-orange {
            background-color: #ff9335;
            color: white;
        }

        .bg-yellow {
            background-color: #fccd58;
            color: white;
        }

        .bg-light-blue {
            background-color: #9fc5e8;
            color: black;
        }

        #footer {
            position: fixed;
            bottom: 0;
            left: 0;
            width: 100%;
            background-color: #032c57;
            color: #baccde;
            text-align: center;
            z-index: 100000;
        }

        #footer a {
            color: #baccde;
        }

        #info-table_paginate, #info-table_length, #info-table_info {
            display: none;
        }

        .opaque {
            opacity: 0.5;
        }

        @media print {
            body {
                background-color: transparent !important;
                background-image: none !important;
            }
        }

        .loading-overlay {
          position: fixed;
          width: 100%;
          height: 100vh;
          background: #032c57;
          top: 0;
          left: 0;
          z-index: 1000;
          display: flex;
          flex-direction: column;
          justify-content: center;
          align-items: center;
          color: #baccde;
          text-transform: uppercase;
          letter-spacing: 0.3rem;
          font-weight: bold;
        }

        .spinner {
          border: 4px solid #baccde;
          border-top: 4px solid #3498db;
          border-radius: 50%;
          width: 40px;
          height: 40px;
          animation: spin 2s linear infinite;
          margin-bottom: 10px;
        }

        @keyframes spin {
          0% { transform: rotate(0deg); }
          100% { transform: rotate(360deg); }
        }
    
    </style>
</head>


<body>
    <div id="loadingOverlay" class="loading-overlay">
      <div class="spinner"></div>
      <div class="loading-text">Loading Sunshine SBOM...</div>
    </div>

    <h1 class="light-text">Sunshine - SBOM visualization tool</h1>
    <br>
    <div id="upload-file-container">
        <span>Analyzed CycloneDX JSON file: <i><FILE_NAME_HERE></i></span>
    </div>

    <br>
    <h3 class="light-text">Summary</h3>
    <div id="info-table-container">
        <table id="info-table" class="table table-striped table-bordered" style="width:100%"><METADATA_TABLE_HERE></table>
    </div>

    <br><br>
    <h3  class="light-text">Components chart</h3>
    <div id="chart-container">
    This chart is a directed acyclic graph (DAG) of components and their dependencies: each node is a component and each arrow points from a component to one of its dependencies. Every component appears exactly once, even if many others depend on it. Redundant arrows are hidden: if A depends on B and B depends on C, the direct arrow A to C is not drawn (the components table still lists it).<br>
    <ul>
        <li><b>Left to right:</b> components on the left are not dependencies of any other component; the farther right a node is, the deeper it is in the dependency chain.</li>
        <li><b>Circular dependencies:</b> if the input has any, their arrows are still drawn, but they point backwards.</li>
    </ul>
    <br>
    The colors of the nodes indicate the vulnerability status of the components:
    <ul>
        <li><b>Dark red:</b> affected by at least one critical severity vulnerability.</li>
        <li><b>Red:</b> affected by at least one high severity vulnerability.</li>
        <li><b>Orange:</b> affected by at least one medium severity vulnerability.</li>  
        <li><b>Yellow:</b> affected by at least one low severity vulnerability.</li>  
        <li><b>Green:</b> affected by at least one informational severity vulnerability.</li>  
        <li><b>Light blue:</b> not directly affected by vulnerabilities but has at least one vulnerable dependency.</li>  
        <li><b>Grey:</b> neither the component nor its dependencies are affected by any vulnerabilities.</li>
    </ul>
    The chart is interactive:  
    <ul>
        <li><b>Hovering:</b> displays details about a component, including its name, version, and list of vulnerabilities, and highlights its direct neighbors.</li>
        <li><b>Filter box:</b> type part of a component name to show only the matching components, everything they depend on and everything that depends on them.</li>
        <li><b>Clicking a component:</b> keeps it selected, fades everything unrelated and opens a panel with its details and links to its dependencies and dependents. Clicking an empty area unselects it.</li>
        <li><b>Scrolling and dragging:</b> zoom and pan the chart.</li>
    </ul>
    <hr>
    <div class="form-check">
      <input class="form-check-input" type="radio" name="showComponentsSwitch" id="allComponents" value="allComponents" checked onchange="handleShowComponentsSwitchChange(this)">
      <label class="form-check-label" for="allComponents">
        Show all components
      </label>
    </div>
    <div class="form-check">
      <input class="form-check-input" type="radio" name="showComponentsSwitch" id="vulnerableComponents" value="vulnerableComponents" onchange="handleShowComponentsSwitchChange(this)">
      <label class="form-check-label" for="vulnerableComponents">
        Show only components with direct or transitive vulnerabilities
      </label>
    </div>
    <hr>
    <div id="dag-legend" class="small mb-2"></div>
    <div class="mb-2">
      <input type="search" id="dag-filter" class="form-control" list="dag-filter-options" placeholder="Filter by component name: shows only it, its dependencies and what depends on it" oninput="applyDagFilter()">
      <datalist id="dag-filter-options"></datalist>
      <select id="dag-filter-scope" class="form-select mt-1" onchange="applyDagFilter()">
        <option value="both">Show dependencies and dependents</option>
        <option value="dependencies">Show only what it depends on (dependencies)</option>
        <option value="dependents">Show only what depends on it (dependents)</option>
      </select>
      <div class="form-check mt-1">
        <input class="form-check-input" type="checkbox" id="dag-group" checked onchange="toggleDagGrouping()">
        <label class="form-check-label" for="dag-group">Group components that have exactly the same dependencies and dependents</label>
      </div>
    </div>
    <div id="chart-container-inner" style="display: block"></div>
    <div id="chart-container-only-vulnerable-inner" style="display: none"></div>
    </div>
    <br>
    <h3  class="light-text">Components table</h3>
    <div id="table-container">
        This table visualizes components, their dependencies, vulnerabilities and licenses.<br>
        The colors of the elements in columns "Component", "Depends on" and "Dependency of" indicate the vulnerability status of the components:
        <ul>
            <li><b>Dark red:</b> affected by at least one critical severity vulnerability.</li>
            <li><b>Red:</b> affected by at least one high severity vulnerability.</li>
            <li><b>Orange:</b> affected by at least one medium severity vulnerability.</li>  
            <li><b>Yellow:</b> affected by at least one low severity vulnerability.</li>  
            <li><b>Green:</b> affected by at least one informational severity vulnerability.</li>  
            <li><b>Light blue:</b> not directly affected by vulnerabilities but has at least one vulnerable dependency.</li>  
            <li><b>Grey:</b> neither the component nor its dependencies are affected by any vulnerabilities.</li>
        </ul>
        <br>
        The colors of the elements in columns "Direct vulnerabilities" and "Transitive vulnerabilities" indicate the severity of the vulnerabilities:
        <ul>
            <li><b>Dark red:</b> critical.</li>
            <li><b>Red:</b> high.</li>
            <li><b>Orange:</b> medium.</li>  
            <li><b>Yellow:</b>low.</li>  
            <li><b>Green:</b>informational.</li> 
        </ul>
        <br>
        <hr><br>
            <div id="table-container-inner">
                <table id="components-table" class="table table-striped table-bordered" style="width:100%"><COMPONENTS_TABLE_HERE></table>
            </div>
    </div>
    <br>
    <h3 class="light-text">Vulnerabilities table</h3>
    <div id="vulnerabilities-table-container">
        This table focuses on vulnerabilities and shows the components that are affected either directly or transitively.<br>
        The colors of the elements in column "Vulnerability" indicate the severity of the vulnerabilities:
        <ul>
            <li><b>Dark red:</b> critical.</li>
            <li><b>Red:</b> high.</li>
            <li><b>Orange:</b> medium.</li>  
            <li><b>Yellow:</b>low.</li>  
            <li><b>Green:</b>informational.</li> 
        </ul>
        <br>
        The colors of the elements in columns "Directly vulnerable components" and "Transitively vulnerable components" indicate the vulnerability status of the components:
        <ul>
            <li><b>Dark red:</b> affected by at least one critical severity vulnerability.</li>
            <li><b>Red:</b> affected by at least one high severity vulnerability.</li>
            <li><b>Orange:</b> affected by at least one medium severity vulnerability.</li>  
            <li><b>Yellow:</b> affected by at least one low severity vulnerability.</li>  
            <li><b>Green:</b> affected by at least one informational severity vulnerability.</li>  
            <li><b>Light blue:</b> not directly affected by vulnerabilities but has at least one vulnerable dependency.</li> 
        </ul>
        <hr><br>
                <table id="vulnerabilities-table" class="table table-striped table-bordered" style="width:100%"><VULNERABILITIES_TABLE_HERE></table>
    </div>
    <script type="text/javascript">
        window.addEventListener('load', function() {
          const loadingOverlay = document.getElementById('loadingOverlay');
          loadingOverlay.style.opacity = '0';
          loadingOverlay.style.transition = 'opacity 0.5s ease';
          setTimeout(() => {
            loadingOverlay.style.display = 'none';
          }, 500);
        });

        function showDiv(divId) {
            var div = document.getElementById(divId);
            if (div.style.display === "none") {
                div.style.display = "block";
            }
        }

        function hideDiv(divId) {
            var div = document.getElementById(divId);
            if (div.style.display === "block") {
                div.style.display = "none";
            }
        }

        function handleShowComponentsSwitchChange(radio) {
            if (radio.value == "allComponents") {
                hideDiv("chart-container-only-vulnerable-inner");
                showDiv("chart-container-inner");
                var shownChart = echarts.getInstanceByDom(document.getElementById("chart-container-inner"));
                shownChart.resize();
            }
            else if (radio.value == "vulnerableComponents") {
                hideDiv("chart-container-inner");
                showDiv("chart-container-only-vulnerable-inner");
                var shownChart = echarts.getInstanceByDom(document.getElementById("chart-container-only-vulnerable-inner"));
                shownChart.resize();
            }
        }

        const DAG_ELEMENTS_LIMIT = <DAG_ELEMENTS_LIMIT_HERE>;
        <DAG_CHART_JS_HERE>
        initDagCharts(<CHART_DATA_HERE>, <CHART_DATA_VULN_HERE>);

        let table = $('#components-table').DataTable({
            "order": [[ 0, "asc" ]],
            pageLength: 10,
            dom: 'Blfrtip',
            lengthMenu: [
                [10, 25, 50, -1],
                [10, 25, 50, 'All']
            ],
            buttons: [
              { extend: 'copy', className: 'btn btn-dark mb-3 btn-sm' },
              { extend: 'csv', className: 'btn btn-secondary mb-3 btn-sm' },
              { extend: 'excel', className: 'btn btn-success mb-3 btn-sm' },
              { extend: 'print', className: 'btn btn-danger mb-3 btn-sm', 
                customize: function (win) {
                    $(win.document.body).css('font-size', '10pt');
                    $(win.document.body).find('table').addClass('compact').css('font-size', 'inherit');

                    // Add landscape mode
                    var css = '@page { size: landscape; }',
                        head = win.document.head || win.document.getElementsByTagName('head')[0],
                        style = win.document.createElement('style');

                    style.type = 'text/css';
                    style.media = 'print';

                    if (style.styleSheet) {
                        style.styleSheet.cssText = css;
                    } else {
                        style.appendChild(win.document.createTextNode(css));
                    }
                    head.appendChild(style);
                }
              }
            ],
            orderCellsTop: true,
            "autoWidth": true
          });

        $('#components-table thead input').on('keyup change', function () {
            let columnIndex = $(this).parent().index();
            table.column(columnIndex).search(this.value).draw();
        });

        let summaryTable = $('#info-table').DataTable({
            "order": [[ 1, "asc" ]],
            pageLength: 10,
            dom: 'Blfrtip',
            lengthMenu: [
                [10, 25, 50, -1],
                [10, 25, 50, 'All']
            ],
            buttons: [
              { extend: 'copy', className: 'btn btn-dark mb-3 btn-sm' },
              { extend: 'csv', className: 'btn btn-secondary mb-3 btn-sm' },
              { extend: 'excel', className: 'btn btn-success mb-3 btn-sm' },
              { extend: 'print', className: 'btn btn-danger mb-3 btn-sm', 
                customize: function (win) {
                    $(win.document.body).css('font-size', '10pt');
                    $(win.document.body).find('table').addClass('compact').css('font-size', 'inherit');

                    // Add landscape mode
                    var css = '@page { size: landscape; }',
                        head = win.document.head || win.document.getElementsByTagName('head')[0],
                        style = win.document.createElement('style');

                    style.type = 'text/css';
                    style.media = 'print';

                    if (style.styleSheet) {
                        style.styleSheet.cssText = css;
                    } else {
                        style.appendChild(win.document.createTextNode(css));
                    }
                    head.appendChild(style);
                }
              }
            ],
            orderCellsTop: true,
            "autoWidth": true
          });

          let vulnerabilitiesTable = $('#vulnerabilities-table').DataTable({
            "order": [[ 1, "asc" ]],
            pageLength: 10,
            dom: 'Blfrtip',
            lengthMenu: [
                [10, 25, 50, -1],
                [10, 25, 50, 'All']
            ],
            buttons: [
              { extend: 'copy', className: 'btn btn-dark mb-3 btn-sm' },
              { extend: 'csv', className: 'btn btn-secondary mb-3 btn-sm' },
              { extend: 'excel', className: 'btn btn-success mb-3 btn-sm' },
              { extend: 'print', className: 'btn btn-danger mb-3 btn-sm', 
                customize: function (win) {
                    $(win.document.body).css('font-size', '10pt');
                    $(win.document.body).find('table').addClass('compact').css('font-size', 'inherit');

                    // Add landscape mode
                    var css = '@page { size: landscape; }',
                        head = win.document.head || win.document.getElementsByTagName('head')[0],
                        style = win.document.createElement('style');

                    style.type = 'text/css';
                    style.media = 'print';

                    if (style.styleSheet) {
                        style.styleSheet.cssText = css;
                    } else {
                        style.appendChild(win.document.createTextNode(css));
                    }
                    head.appendChild(style);
                }
              }
            ],
            orderCellsTop: true,
            "autoWidth": true
          });

        $('#vulnerabilities-table thead input').on('keyup change', function () {
            let columnIndex = $(this).parent().index();
            vulnerabilitiesTable.column(columnIndex).search(this.value).draw();
        });


      </script>
      <br><br>
      <div id="footer">Sunshine - SBOM visualization tool | Made by <a href="https://www.linkedin.com/in/lucacapacci/">Luca Capacci</a> | Contributor <a href="https://www.linkedin.com/in/mattiafierro/">Mattia Fierro</a> | <a href="https://github.com/CycloneDX/Sunshine/">GitHub repository</a> | <a href="https://github.com/CycloneDX/Sunshine/blob/main/LICENSE">License</a></div>
    </body>
</html>
"""


def custom_print(text):
    if __name__ == "__web__":
        global REMAINING_WEB_LOGS
        if REMAINING_WEB_LOGS > 0:
            REMAINING_WEB_LOGS -= 1
            writeToLog(text)
            if REMAINING_WEB_LOGS == 0:
                writeToLog("WARNING: Messages were truncated because there are too many to be displayed here, use the CLI version to view all the messages")
    else:
        print(text)


class SetEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, set):
            return list(obj)
        return super().default(obj)


def create_fake_component(bom_ref):
    return {"name": bom_ref,
            "version": "-",
            "type": "-",
            "license": set(),
            "depends_on": set(),
            "dependency_of": set(),
            "vulnerabilities": [],
            "transitive_vulnerabilities": [],
            "max_vulnerability_severity": "clean",
            "has_transitive_vulnerabilities": False,
            "visited": False}


def create_base_component(component):
    new_component = {"name": component["name"].strip(),
                     "purl": component.get("purl", ""),
                     "version": component["version"].strip() if "version" in component else "-",
                     "type": component["type"].strip() if "type" in component else "-",
                     "license": parse_licenses(component),
                     "depends_on": set(),
                     "dependency_of": set(),
                     "vulnerabilities": [],
                     "transitive_vulnerabilities": [],
                     "max_vulnerability_severity": "clean",
                     "has_transitive_vulnerabilities": False,
                     "visited": False}

    return new_component

def get_severity_by_score(score):
    score = float(score)
    if score >= 9:
        return "critical"
    elif score >= 7:
        return "high"
    elif score >= 4:
        return "medium"
    elif score > 0:
        return "low"
    else:
        return "information"


def get_preferred_vuln_source(source_1, source_2):
    source_1 = source_1.upper()
    source_2 = source_2.upper()

    if source_1 == "NVD":
        source_1_order = 0
    elif source_1 in ["-", "EPSS"]:
        source_1_order = 2
    else:
        source_1_order = 1

    if source_2 == "NVD":
        source_2_order = 0
    elif source_2 in ["-", "EPSS"]:
        source_2_order = 2
    else:
        source_2_order = 1

    if source_1_order < source_2_order:
        return source_1
    else:
        return source_2


def parse_vulnerability_data(vulnerability):
    vuln_id = vulnerability["id"]

    vuln_severity = None
    vuln_score = 0.0
    vuln_vector = "-"
    vuln_source = "-"
    found_at_least_one = False
    if "ratings" in vulnerability:
        for preferred_rating_method in PREFERRED_VULNERABILITY_RATING_METHODS_ORDER:
            if found_at_least_one is True:
                break
            for rating in vulnerability["ratings"]:
                if "method" not in rating:
                    continue
                if rating["method"] == preferred_rating_method:
                    found_at_least_one = True
                    current_vuln_score = 0.0
                    current_vuln_vector = "-"
                    current_vuln_source = "-"
                    current_vuln_severity = "unknown"
                    if "severity" in rating and rating["severity"].lower() in VALID_SEVERITIES:
                        current_vuln_severity = rating["severity"]
                        if current_vuln_severity.lower() == "info":
                            current_vuln_severity = "information"
                        current_vuln_severity = current_vuln_severity.lower()
                        if "score" in rating:
                            current_vuln_score = float(rating["score"])
                        if "vector" in rating:
                            current_vuln_vector = rating["vector"]
                        if "source" in rating:
                            if "name" in rating["source"]:
                                current_vuln_source =  rating["source"]["name"]
                    elif "score" in rating:
                        current_vuln_severity = get_severity_by_score(rating["score"])
                        current_vuln_score = float(rating["score"])
                        if "vector" in rating:
                            current_vuln_vector = rating["vector"]
                        if "source" in rating:
                            if "name" in rating["source"]:
                                current_vuln_source =  rating["source"]["name"]

                    if get_preferred_vuln_source(vuln_source, current_vuln_source) == current_vuln_source.upper():
                        vuln_severity = current_vuln_severity
                        vuln_score = current_vuln_score
                        vuln_vector = current_vuln_vector
                        vuln_source = current_vuln_source

    if vuln_severity is None:
        if "ratings" not in vulnerability:
            custom_print(f"WARNING: vulnerability with id '{vulnerability['id']}' does not have a 'ratings' field. I'll set a default 'INFORMATION' severity...")
            vuln_severity = get_severity_by_score(0)
        elif len(vulnerability["ratings"]) == 0:
            custom_print(f"WARNING: vulnerability with id '{vulnerability['id']}' does have an empty 'ratings' field. I'll set a default 'INFORMATION' severity...")
            vuln_severity = get_severity_by_score(0)
        else:
            for rating in vulnerability["ratings"]:
                if "severity" in rating:
                    rating_vuln_severity = rating["severity"]
                    if rating_vuln_severity.lower() in VALID_SEVERITIES:
                        vuln_severity = rating_vuln_severity.lower()
                        if "score" in rating:
                            vuln_score = float(rating["score"])
                        if "vector" in rating:
                            vuln_vector = rating["vector"]
                        break
                if "score" in rating:
                    vuln_severity = get_severity_by_score(rating["score"])
                    vuln_score = float(rating["score"])
                    if "vector" in rating:
                        vuln_vector = rating["vector"]
                    break

    if vuln_severity is None:
        custom_print(f"WARNING: could not detect severity of vulnerability with id '{vulnerability['id']}'. I'll set a default 'INFORMATION' severity...")
        vuln_severity = get_severity_by_score(0)

    return vuln_id, vuln_severity, vuln_score, vuln_vector


bom_ref_cache = {}
def get_bom_ref(component_json, all_bom_refs):
    global bom_ref_cache
    if "bom-ref" in component_json:
        bom_ref = component_json["bom-ref"]
        return bom_ref
    else:
        if 'version' not in component_json:
            component_json['version'] = ""
        bom_ref_cache_key = f"{component_json['name']} - {component_json['version']}"
        if bom_ref_cache_key in bom_ref_cache:
            return bom_ref_cache[f"{component_json['name']} - {component_json['version']}"]

        custom_print(f"WARNING: component with name '{component_json['name']}' and version '{component_json['version']}' does not have a 'bom-ref'. I'll search for a match...")
        for potential_bom_ref in all_bom_refs:
            guessed_name_01 = f'{component_json["name"]}@{component_json["version"]}'
            guessed_name_02 = f'{component_json["name"]}::{component_json["version"]}'
            guessed_name_03 = f'{component_json["name"]}:{component_json["version"]}'

            for test in [guessed_name_01, guessed_name_02, guessed_name_03]:
                if potential_bom_ref.endswith(f"/{test}"):
                    custom_print(f"Match found: {potential_bom_ref}")
                    bom_ref_cache[bom_ref_cache_key] = potential_bom_ref
                    return potential_bom_ref
                if potential_bom_ref.endswith(f"/{test}:"):
                    custom_print(f"Match found: {potential_bom_ref}")
                    bom_ref_cache[bom_ref_cache_key] = potential_bom_ref
                    return potential_bom_ref
                if potential_bom_ref.endswith(f":{test}"):
                    bom_ref_cache[bom_ref_cache_key] = potential_bom_ref
                    custom_print(f"Match found: {potential_bom_ref}")
                    return potential_bom_ref
                if potential_bom_ref.endswith(f":{test}:"):
                    bom_ref_cache[bom_ref_cache_key] = potential_bom_ref
                    custom_print(f"Match found: {potential_bom_ref}")
                    return potential_bom_ref

        # another try with version not in the end of the string
        number_of_results = 0
        result = None
        for potential_bom_ref in all_bom_refs:
            guessed_name_01 = f'{component_json["name"]}@{component_json["version"]}'
            guessed_name_02 = f'{component_json["name"]}::{component_json["version"]}'
            guessed_name_03 = f'{component_json["name"]}:{component_json["version"]}'

            for test in [guessed_name_01, guessed_name_02, guessed_name_03]:
                if f"/{test}:" in potential_bom_ref:
                    number_of_results += 1
                    result = potential_bom_ref
                elif f":{test}:" in potential_bom_ref:
                    number_of_results += 1
                    result = potential_bom_ref
        if number_of_results == 1:  # I want just one result, otherwise it means the sbom is ambiguous and I can't make any educated guess
            bom_ref_cache[bom_ref_cache_key] = result
            return result

        custom_print(f"Match not found. I'll create a fake one.")
        bom_ref = f"{hash(json.dumps(component_json, sort_keys=True, cls=SetEncoder))}"
        bom_ref_cache[bom_ref_cache_key] = bom_ref
        return bom_ref


def create_or_update_bom_ref_entry(bom_refs, component):
    if component["bom-ref"] not in bom_refs:
        bom_refs[component["bom-ref"]] = {"name": component["name"] if "name" in component else "-", 
                                          "version": component["version"] if "version" in component else "-",
                                          "purl": component["purl"] if "purl" in component else "-"}
    else:
        if bom_refs[component["bom-ref"]]["name"] == "-" and "name" in component:
            bom_refs[component["bom-ref"]]["name"] = component["name"]
        if bom_refs[component["bom-ref"]]["version"] == "-" and "version" in component:
            bom_refs[component["bom-ref"]]["version"] = component["version"]
        if bom_refs[component["bom-ref"]]["purl"] == "-" and "purl" in component:
            bom_refs[component["bom-ref"]]["purl"] = component["purl"]


def normalize_bom_ref(bom_refs, bom_ref, only_valid_components=True):
    for component_bom_ref, component_data in bom_refs.items():
        if only_valid_components is False:
            if bom_ref == component_bom_ref:
                return bom_ref
        else:
            if bom_ref == component_bom_ref and component_data["name"] != "-" and component_data["version"] != "-":
                return bom_ref

    purls_without_version = {}
    for component_bom_ref, component_data in bom_refs.items():
        # look in purl
        if "purl" in component_data and component_data["purl"] is not None and component_data["purl"] != "-":
            if bom_ref == component_data["purl"]:
                return component_bom_ref
            if "@" in component_data["purl"]:
                current_purl_without_version = component_data["purl"].split("@", 1)[0].strip() 
                if component_bom_ref not in purls_without_version:
                    purls_without_version[component_bom_ref] = set()
                purls_without_version[component_bom_ref].add(current_purl_without_version)

        # look with version
        guessed_name_01 = f'{component_data["name"]}@{component_data["version"]}'
        guessed_name_02 = f'{component_data["name"]}::{component_data["version"]}'
        guessed_name_03 = f'{component_data["name"]}:{component_data["version"]}'

        for test in [guessed_name_01, guessed_name_02, guessed_name_03]:
            if bom_ref.endswith(f"/{test}"):
                return bom_ref
            if bom_ref.endswith(f"/{test}:"):
               return bom_ref
            if bom_ref.endswith(f":{test}"):
                return bom_ref
            if bom_ref.endswith(f":{test}:"):
                return bom_ref

    # look in purls without version, considering only unique matches
    for component_bom_ref, current_purls_without_version in purls_without_version.items():
        if len(current_purls_without_version) == 1:
            if bom_ref == list(current_purls_without_version)[0]:
                return component_bom_ref 

    # another try with version not in the end of the string
    number_of_results = 0
    result = None
    for component_bom_ref, component_data in bom_refs.items():
        guessed_name_01 = f'{component_data["name"]}@{component_data["version"]}'
        guessed_name_02 = f'{component_data["name"]}::{component_data["version"]}'
        guessed_name_03 = f'{component_data["name"]}:{component_data["version"]}'

        for test in [guessed_name_01, guessed_name_02, guessed_name_03]:
            if f"/{test}:" in bom_ref:
                number_of_results += 1
                result = component_bom_ref
            elif f":{test}:" in bom_ref:
                number_of_results += 1
                result = component_bom_ref
    if number_of_results == 1:  # I want just one result, otherwise it means the sbom is ambiguous and I can't make any educated guess
        return result

    # final try: without version
    number_of_results = 0
    result = None
    for component_bom_ref, component_data in bom_refs.items():
        # look without version        
        if f'/{component_data["name"]}@' in bom_ref:
            number_of_results += 1
            result = component_bom_ref
        elif f'/{component_data["name"]}:' in bom_ref:
            number_of_results += 1
            result = component_bom_ref
        elif f':{component_data["name"]}:' in bom_ref:
            number_of_results += 1
            result = component_bom_ref
        elif f':{component_data["name"]}@' in bom_ref:
            number_of_results += 1
            result = component_bom_ref
    if number_of_results == 1:  # I want just one result, otherwise it means the sbom is ambiguous and I can't make any educated guess
        return result

    return None


def has_bom_ref_components(bom_refs, bom_ref):
    return normalize_bom_ref(bom_refs, bom_ref, only_valid_components=False) is not None


def add_nested_components(component, components, all_bom_refs):
    for child_key in ["services", "components"]:
        if child_key in component:
            for sub_component in component[child_key]:
                new_component = create_base_component(sub_component)
                bom_ref = get_bom_ref(sub_component, all_bom_refs)
                components[bom_ref] = new_component
                add_nested_components(sub_component, components, all_bom_refs)


def detect_nested_bom_refs(component, bom_refs):
    for child_key in ["services", "components"]:
        if child_key in component:
            for sub_component in component[child_key]:
                if "bom-ref" in sub_component:
                    create_or_update_bom_ref_entry(bom_refs, sub_component)


def get_all_bom_refs(data):
    bom_refs = {}
    meta_bom_ref_is_used = False

    root_keywords = []
    if "components" in data:
        root_keywords.append("components")
    if "services" in data:
        root_keywords.append("services")

    for root_keyword in root_keywords:
        for component in data[root_keyword]:
            if "bom-ref" in component:
                create_or_update_bom_ref_entry(bom_refs, component)

            detect_nested_bom_refs(component, bom_refs)

    for root_keyword in root_keywords:
        for component in data[root_keyword]:
            if "dependencies" in component:
                for dependency in component["dependencies"]:
                    if "ref" in dependency:
                        create_or_update_bom_ref_entry(bom_refs, {"bom-ref":  dependency["ref"]})

    if "dependencies" in data:
        for dependency in data["dependencies"]:
            if "ref" in dependency:
                create_or_update_bom_ref_entry(bom_refs, {"bom-ref":  dependency["ref"]})

            if "dependsOn" in dependency:
                for depends_on in dependency["dependsOn"]:
                    create_or_update_bom_ref_entry(bom_refs, {"bom-ref":  depends_on})

    if "metadata" in data:
        if "component" in data["metadata"]:
            if "bom-ref" in data["metadata"]["component"]:
                if has_bom_ref_components(bom_refs, data["metadata"]["component"]["bom-ref"]):
                    meta_bom_ref_is_used = True
                    create_or_update_bom_ref_entry(bom_refs, data["metadata"]["component"])

    return bom_refs, meta_bom_ref_is_used


def parse_licenses(component):
    licenses = set()
    if "licenses" in component:
        for license in component["licenses"]:
            if "license" in license:
                if "id" in license["license"]:
                    licenses.add(license["license"]["id"])
                elif "name" in license["license"]:
                    licenses.add(license["license"]["name"])
            if "expression" in license:
                licenses.add(license["expression"])
    return sorted(list(licenses))


def parse_metadata(data):
    metadata_info = {}

    metadata_field = None

    if "metadata" in data:
        metadata_field = data["metadata"]

    if metadata_field is not None:
        if "component" in metadata_field:
            metadata_info["Main Component"] = {}
            if "type" in metadata_field["component"]:
                metadata_info["Main Component"]["Type"] = metadata_field["component"]["type"]
            if "group" in metadata_field["component"]:
                metadata_info["Main Component"]["Group"] = metadata_field["component"]["group"]
            if "name" in metadata_field["component"]:
                metadata_info["Main Component"]["Name"] = metadata_field["component"]["name"]
            if "version" in metadata_field["component"]:
                metadata_info["Main Component"]["Version"] = metadata_field["component"]["version"]
            if "description" in metadata_field["component"]:
                metadata_info["Main Component"]["Description"] = metadata_field["component"]["description"]
            if "purl" in metadata_field["component"]:
                metadata_info["Main Component"]["PURL"] = metadata_field["component"]["purl"]

            if "properties" in metadata_field["component"]:
                for property_element in metadata_field["component"]["properties"]:
                    metadata_info["Main Component"][f'{property_element["name"][0].capitalize()}{property_element["name"][1:]}'] = property_element["value"]

    if "specVersion" in data:
        metadata_info["Spec Version"] = data["specVersion"]

    if "serialNumber" in data:
        metadata_info["Serial Number"] = data["serialNumber"]

    if "version" in data:
        metadata_info["Version"] = str(data["version"])

    if metadata_field is not None:
        if "tools" in metadata_field:
            counter = 0
            for tool in metadata_field["tools"]:
                counter += 1
                info_id = "Tool"
                if len(metadata_field["tools"]) > 1:
                    info_id = f"{info_id} #{counter}"

                metadata_info[info_id] = {}
                if "vendor" in tool:
                    metadata_info[info_id]["Vendor"] = tool["vendor"]
                if "name" in tool:
                    metadata_info[info_id]["Name"] = tool["name"]
                if "version" in tool:
                    metadata_info[info_id]["Version"] = tool["version"]

            if "services" in metadata_field["tools"]:
                counter_services = 0
                services = metadata_field["tools"]["services"]
                
                for service in services:
                    counter_services += 1
                    field_id = "Service"
                    if len(services) > 1:
                        field_id = f"Service #{counter_services}"

                    if "type" in service:
                        metadata_info[info_id][f"{field_id} Type"] = service["type"]
                    if "group" in service:
                        metadata_info[info_id][f"{field_id} Group"] = service["group"]
                    if "vendor" in service:
                        metadata_info[info_id][f"{field_id} Vendor"] = service["vendor"]
                    if "name" in service:
                        metadata_info[info_id][f"{field_id} Name"] = service["name"]
                    if "version" in service:
                        metadata_info[info_id][f"{field_id} Version"] = service["version"]

            if "components" in metadata_field["tools"]:
                counter_tool_components = 0
                tool_components = metadata_field["tools"]["components"]
                
                for tool_component in tool_components:
                    counter_tool_components += 1
                    field_id = "Component"
                    if len(tool_components) > 1:
                        field_id = f"Component #{counter_tool_components}"

                    if "type" in tool_component:
                        metadata_info[info_id][f"{field_id} Type"] = tool_component["type"]
                    if "group" in tool_component:
                        metadata_info[info_id][f"{field_id} Group"] = tool_component["group"]
                    if "vendor" in tool_component:
                        metadata_info[info_id][f"{field_id} Vendor"] = tool_component["vendor"]
                    if "name" in tool_component:
                        metadata_info[info_id][f"{field_id} Name"] = tool_component["name"]
                    if "version" in tool_component:
                        metadata_info[info_id][f"{field_id} Version"] = tool_component["version"]

    return metadata_info


def should_add_vulnerability(vulnerability_data, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss, enrich_cves):
    if only_in_cisa_kev is False and only_critical_severity is False and only_high_severity_or_above is False and only_medium_severity_or_above is False and only_low_severity_or_above is False and min_cvss == 0.0 and min_epss == 0.00:
        return True

    if enrich_cves is True:
        if only_in_cisa_kev is True and vulnerability_data["cisa_kev"] == "-":
            return False
        if vulnerability_data["epss"] == "-":
            if min_epss > 0.00:
                return False
        else:
            if float(vulnerability_data["epss"]) < min_epss:
                return False

    if only_critical_severity is True and vulnerability_data["severity"] != "critical":
        return False

    if only_high_severity_or_above is True and vulnerability_data["severity"] not in ["critical", "high"]:
        return False

    if only_medium_severity_or_above is True and vulnerability_data["severity"] not in ["critical", "high", "medium"]:
        return False

    if only_low_severity_or_above is True and vulnerability_data["severity"] not in ["critical", "high", "medium", "low"]:
        return False

    if vulnerability_data["score"] == "-":
        if min_cvss > 0.0:
            return False
    else:
        if float(vulnerability_data["score"]) < min_cvss:
            return False

    return True


def extract_from_intoto_statement(data):
    is_in_toto = False
    if "_type" in data and "predicateType" in data and "predicate" in data and "subject" in data:
        try:
            if data["_type"].startswith("https://in-toto.io/Statement/") and data["predicateType"].startswith("https://cyclonedx.org/"):
                is_in_toto = True            
        except Exception as e:
            custom_print(f"Error parsing input file: {e}")
            exit()
    
    if is_in_toto is False:
        return data

    custom_print(f"Input file is an in-toto Statement, I'll extract CycloneDX SBOM")
    return data["predicate"]


def parse_json_data(data, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss):
    data = extract_from_intoto_statement(data)
    all_bom_refs, meta_bom_ref_is_used = get_all_bom_refs(data)

    guessed_bom_refs_cache = {}

    components = {}

    if enrich_cves is True:
        epss_cache = {}
        cisa_kev_cache = {}

    root_keywords = []
    if "components" in data:
        root_keywords.append("components")
    if "services" in data:
        root_keywords.append("services")

    if "metadata" in data:
        if "component" in data["metadata"]:
            component = data["metadata"]["component"]
            if meta_bom_ref_is_used is True:
                new_component = create_base_component(component)
                bom_ref = get_bom_ref(component, all_bom_refs)
                components[bom_ref] = new_component
                add_nested_components(component, components, all_bom_refs)

    metadata_info = parse_metadata(data)

    for root_keyword in root_keywords:
        for component in data[root_keyword]:
            new_component = create_base_component(component)
            bom_ref = get_bom_ref(component, all_bom_refs)
            components[bom_ref] = new_component
            add_nested_components(component, components, all_bom_refs)

        # sometimes dependencies are declared inside a component, I'll check that now
        for component in data[root_keyword]:
            bom_ref = get_bom_ref(component, all_bom_refs)

            if "dependencies" in component:
                for dependency in component["dependencies"]:
                    depends_on = dependency["ref"]
                    if depends_on not in components:
                        if depends_on in guessed_bom_refs_cache:
                            depends_on = guessed_bom_refs_cache[depends_on]
                        else:
                            custom_print(f"WARNING: 'ref' '{depends_on}' is used in 'dependencies' inside a component but it's not declared in 'components'. I'll search for a match...")
                            guessed_bom_ref = normalize_bom_ref(all_bom_refs, depends_on)
                            guessed_bom_refs_cache[depends_on] = guessed_bom_ref

                            if guessed_bom_ref is None or guessed_bom_ref not in components:
                                custom_print(f"Match not found. I'll create a fake one.")
                                components[depends_on] = create_fake_component(depends_on)
                            else:
                                custom_print(f"Match found: {guessed_bom_ref}")
                                depends_on = guessed_bom_ref

                    components[bom_ref]["depends_on"].add(depends_on)
                    components[depends_on]["dependency_of"].add(bom_ref)

        # sometimes vulnerabilities are declared inside a component, I'll check that now
        for component in data[root_keyword]:
            bom_ref = get_bom_ref(component, all_bom_refs)

            if "vulnerabilities" in component:
                for vulnerability in component["vulnerabilities"]:
                    vuln_id, vuln_severity, vuln_score, vuln_vector = parse_vulnerability_data(vulnerability)

                    vulnerability_data = {"id": vuln_id, "severity": vuln_severity, "score": vuln_score, "vector": vuln_vector}

                    if enrich_cves is True:
                        current_epss = get_epss(vuln_id, epss_cache)
                        current_cisa_kev = get_cisa_kev(vuln_id, cisa_kev_cache)
                        vulnerability_data["epss"] = current_epss
                        vulnerability_data["cisa_kev"] = cisa_kev

                    if should_add_vulnerability(vulnerability_data, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss, enrich_cves):
                        if vulnerability_data not in components[bom_ref]["vulnerabilities"]:
                            components[bom_ref]["vulnerabilities"].append(vulnerability_data)
                        if VALID_SEVERITIES[vuln_severity] > VALID_SEVERITIES[components[bom_ref]["max_vulnerability_severity"]]:
                            components[bom_ref]["max_vulnerability_severity"] = vuln_severity

    if "dependencies" in data:
        for dependency in data["dependencies"]:
            bom_ref = dependency["ref"]
            if bom_ref not in components:
                if bom_ref in guessed_bom_refs_cache:
                    bom_ref = guessed_bom_refs_cache[bom_ref]
                else:
                    custom_print(f"WARNING: 'ref' '{bom_ref}' is used in 'dependencies' in a 'ref' field but it's not declared in 'components'. I'll search for a match...")
                    guessed_bom_ref = normalize_bom_ref(all_bom_refs, bom_ref)
                    guessed_bom_refs_cache[bom_ref] = guessed_bom_ref
                    if guessed_bom_ref is None or guessed_bom_ref not in components:
                        custom_print(f"Match not found. I'll create a fake one.")
                        components[bom_ref] = create_fake_component(bom_ref)
                    else:
                        custom_print(f"Match found: {guessed_bom_ref}")
                        bom_ref = guessed_bom_ref

            if "dependsOn" in dependency:
                for depends_on in dependency["dependsOn"]:
                    if depends_on not in components:
                        if depends_on in guessed_bom_refs_cache:
                            depends_on = guessed_bom_refs_cache[depends_on]
                        else:
                            custom_print(f"WARNING: 'dependsOn' '{depends_on}' is used in 'dependencies' in a 'dependsOn' field but it's not declared in 'components'. I'll search for a match...")
                            guessed_bom_ref = normalize_bom_ref(all_bom_refs, depends_on)
                            guessed_bom_refs_cache[depends_on] = guessed_bom_ref
                            if guessed_bom_ref is None or guessed_bom_ref not in components:
                                custom_print(f"Match not found. I'll create a fake one.")
                                components[depends_on] = create_fake_component(depends_on)
                            else:
                                custom_print(f"Match found: {guessed_bom_ref}")
                                depends_on = guessed_bom_ref

                    components[bom_ref]["depends_on"].add(depends_on)
                    components[depends_on]["dependency_of"].add(bom_ref)

    if "vulnerabilities" in data:
        for vulnerability in data["vulnerabilities"]:
            vuln_id, vuln_severity, vuln_score, vuln_vector = parse_vulnerability_data(vulnerability)

            if "affects" not in vulnerability:
                continue

            for affects in vulnerability["affects"]:
                bom_ref = affects["ref"]
                if bom_ref not in components:
                    if bom_ref in guessed_bom_refs_cache:
                        bom_ref = guessed_bom_refs_cache[bom_ref]
                    else:
                        custom_print(f"WARNING: 'ref' '{bom_ref}' is used in 'vulnerabilities' in a 'ref' field but it's not declared in 'components'. I'll search for a match...")
                        guessed_bom_ref = normalize_bom_ref(all_bom_refs, bom_ref)
                        guessed_bom_refs_cache[bom_ref] = guessed_bom_ref
                        if guessed_bom_ref is None or guessed_bom_ref not in components:
                            custom_print(f"Match not found. I'll create a fake one.")
                            components[bom_ref] = create_fake_component(bom_ref)
                        else:
                            custom_print(f"Match found: {guessed_bom_ref}")
                            bom_ref = guessed_bom_ref

                vulnerability_data = {"id": vuln_id, "severity": vuln_severity, "score": vuln_score, "vector": vuln_vector}

                if enrich_cves is True:
                        current_epss = get_epss(vuln_id, epss_cache)
                        current_cisa_kev = get_cisa_kev(vuln_id, cisa_kev_cache)
                        vulnerability_data["epss"] = current_epss
                        vulnerability_data["cisa_kev"] = current_cisa_kev

                if should_add_vulnerability(vulnerability_data, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss, enrich_cves):

                    if vulnerability_data not in components[bom_ref]["vulnerabilities"]:
                        components[bom_ref]["vulnerabilities"].append(vulnerability_data)
                    if VALID_SEVERITIES[vuln_severity] > VALID_SEVERITIES[components[bom_ref]["max_vulnerability_severity"]]:
                        components[bom_ref]["max_vulnerability_severity"] = vuln_severity

    return components, metadata_info


def parse_string(input_string, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss):
    custom_print("Parsing input string...")
    data = json.loads(input_string)
    return parse_json_data(data, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)


def parse_file(input_file_path, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss):
    custom_print("Parsing input file...")
    try:
        with open(input_file_path, 'r') as file:
            data = json.load(file)
    except Exception as e:
        with open(input_file_path, 'r', encoding='utf-8',  errors='replace') as file:
            data = json.load(file)
    return parse_json_data(data, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)


def prepare_chart_element_name(component):
    if component["version"] != "-":
        name = f'{html.escape(component["name"])} <b>{html.escape(component["version"])}</b>'
    else:
        name = f'{html.escape(component["name"])}'

    if len(component["vulnerabilities"]) > 0:
        name += "<br><br>Vulnerabilities:<br>"

        name += "<ul style='margin-bottom: 0'>"

        vulns = {}
        for vulnerability in component["vulnerabilities"]:
            vulns[f'<li>{html.escape(vulnerability["id"])} ({html.escape(vulnerability["severity"].title())})</li>'] = VALID_SEVERITIES[vulnerability["severity"]]

        vulns = dict(sorted(vulns.items(), key=lambda item: (-item[1], item[0])))

        vulns_to_be_shown = list(vulns.keys())
        if len(vulns_to_be_shown) > 10:
            vulns_to_be_shown = vulns_to_be_shown[:10]
            vulns_to_be_shown.append("<li>...</li>")

        name += "".join(vulns_to_be_shown)
        name += "</ul>"

    if len(component["license"]) > 0:
        if len(component["vulnerabilities"]) == 0:
            name += "<br>"
        name += "<br>License:<br>"

        name += "<ul style='margin-bottom: 0'>"

        licenses = []
        for license in component["license"]:
            licenses.append(f'<li>{html.escape(license)}</li>')

        if len(licenses) > 10:
            licenses = licenses[:10]
            licenses.append("<li>...</li>")

        name += "".join(licenses)
        name += "</ul>"

    return name


def determine_style(component):
    if component["max_vulnerability_severity"] != "clean":
        return STYLES[component["max_vulnerability_severity"]]
    if component["has_transitive_vulnerabilities"] is True:
        return TRANSITIVE_VULN_STYLE
    else:
        return STYLES[component["max_vulnerability_severity"]]


def add_transitive_vulnerabilities_to_component(component, vulnerabilities):
    for vulnerability in vulnerabilities:
        if vulnerability not in component["transitive_vulnerabilities"]:
            component["transitive_vulnerabilities"].append(vulnerability)


DAG_GROUP_MIN_SIZE = 5


def build_dag_data(components):
    refs = list(components)
    index = {ref: i for i, ref in enumerate(refs)}
    full_edges = {(index[ref], index[child]) for ref, component in components.items() for child in component["depends_on"] if child in index}

    # components with exactly the same parents and children are collapsed into one expandable group node
    parents = [set() for _ in refs]
    children = [set() for _ in refs]
    for source, target in full_edges:
        children[source].add(target)
        parents[target].add(source)
    twins = {}
    for i in range(len(refs)):
        twins.setdefault((frozenset(parents[i]), frozenset(children[i])), []).append(i)
    items = []
    item_of = {}
    for members in twins.values():
        groups = [members] if len(members) >= DAG_GROUP_MIN_SIZE else [[m] for m in members]
        for group in groups:
            for member in group:
                item_of[member] = len(items)
            items.append(group)

    edges = {(item_of[source], item_of[target]) for source, target in full_edges if item_of[source] != item_of[target]}
    adjacency = [[] for _ in items]
    for source, target in sorted(edges):
        adjacency[source].append(target)

    # find back edges (circular dependencies) so they are ignored by the transitive reduction
    back_edges = set()
    color = [0] * len(items)
    for start in range(len(items)):
        if color[start]:
            continue
        color[start] = 1
        stack = [(start, iter(adjacency[start]))]
        while stack:
            node, node_children = stack[-1]
            for child in node_children:
                if color[child] == 1:
                    back_edges.add((node, child))
                elif color[child] == 0:
                    color[child] = 1
                    stack.append((child, iter(adjacency[child])))
                    break
            else:
                color[node] = 2
                stack.pop()

    children_of = [[] for _ in items]
    pending = [0] * len(items)
    for source, target in sorted(edges):
        if (source, target) not in back_edges:
            children_of[source].append(target)
            pending[target] += 1
    queue = [i for i, count in enumerate(pending) if count == 0]
    topological_order = []
    while queue:
        node = queue.pop()
        topological_order.append(node)
        for child in children_of[node]:
            pending[child] -= 1
            if pending[child] == 0:
                queue.append(child)

    # transitive reduction: drop A -> C when A reaches C through another dependency, it does not change reachability
    reachable = [0] * len(items)
    redundant = set()
    for node in reversed(topological_order):
        via_children = 0
        for child in children_of[node]:
            via_children |= reachable[child]
        for child in children_of[node]:
            if via_children >> child & 1:
                redundant.add((node, child))
            reachable[node] |= 1 << child
        reachable[node] |= via_children
    edges = sorted(edge for edge in edges if edge not in redundant)

    dependents = [0] * len(items)
    for _, target in edges:
        dependents[target] += 1

    def describe(component):
        match = re.match(r"pkg:([^/]+)/", component.get("purl") or "")
        return {"label": component["name"] if component["version"] == "-" else f'{component["name"]} {component["version"]}',
                "tip": prepare_chart_element_name(component),
                "eco": match.group(1) if match else "other",
                "itemStyle": determine_style(component),
                "clean": component["max_vulnerability_severity"] == "clean" and component["has_transitive_vulnerabilities"] is not True}

    nodes_data = []
    for i, members in enumerate(items):
        node = {"name": str(i), "dependents": dependents[i]}
        if len(members) == 1:
            node.update(describe(components[refs[members[0]]]))
            node["size"] = 6 + 3 * math.log2(1 + dependents[i])
        else:
            described = sorted((describe(components[refs[m]]) for m in members), key=lambda d: d["label"])
            names = [components[refs[m]]["name"] for m in members]
            prefix = os.path.commonprefix(names).rstrip("-_./@ ")
            eco = max((d["eco"] for d in described), key=[d["eco"] for d in described].count)
            label = f"{prefix}* ({len(members)})" if len(prefix) >= 3 else f"{len(members)} {eco} components"
            worst = max(members, key=lambda m: (VALID_SEVERITIES.get(components[refs[m]]["max_vulnerability_severity"], -1), components[refs[m]]["has_transitive_vulnerabilities"]))
            worst = describe(components[refs[worst]])
            node.update({"label": label,
                         "tip": f"<b>{html.escape(label)}</b><br>Click to expand",
                         "eco": eco,
                         "itemStyle": worst["itemStyle"],
                         "clean": all(d["clean"] for d in described),
                         "size": 10 + 3 * math.log2(1 + dependents[i] + len(members)),
                         "members": described})
        nodes_data.append(node)
    links_data = [{"source": str(source), "target": str(target)} for source, target in edges]
    return {"nodes": nodes_data, "links": links_data}


def component_badge_for_table(component):
    component_on_display = ""

    if component["max_vulnerability_severity"] == "critical":
        badge_class = 'bg-dark-red'
    elif component["max_vulnerability_severity"] == "high":
        badge_class = 'bg-danger'
    elif component["max_vulnerability_severity"] == "medium":
        badge_class = 'bg-orange'
    elif component["max_vulnerability_severity"] == "low":
        badge_class = 'bg-yellow'
    elif component["max_vulnerability_severity"] in ["information", "info", "unknown"]:
        badge_class = 'bg-success'
    elif component["max_vulnerability_severity"] == "clean":
        if component["has_transitive_vulnerabilities"]:
            badge_class = 'bg-light-blue'
        else:
            badge_class = 'bg-secondary'

    component_on_display += f'<span class="badge {badge_class}">' + html.escape(component["name"])
    if component["version"] != "-":
        component_on_display += " " + html.escape(component["version"])
    return component_on_display + "</span>"


def get_vulnerability_badge_by_severity(severity):
    if severity == "critical":
        return 'bg-dark-red'
    elif severity == "high":
        return 'bg-danger'
    elif severity == "medium":
        return 'bg-orange'
    elif severity == "low":
        return 'bg-yellow'
    elif severity in ["information", "info", "unknown"]:
        return 'bg-success'
    return ''

def vulnerability_badge_for_table(component, key="vulnerabilities"):
    vulns = {}
    for vulnerability in component[key]:
        badge_class = get_vulnerability_badge_by_severity(vulnerability["severity"])

        vulns[f'<span class="badge {badge_class}">{html.escape(vulnerability["severity"].title())} &#x2192; {html.escape(vulnerability["id"])}</span>'] = VALID_SEVERITIES[vulnerability["severity"]]
    vulns = vulns = dict(sorted(vulns.items(), key=lambda item: (-item[1], item[0])))
    vulns_to_be_shown = list(vulns.keys())
    return vulns_to_be_shown


def license_badge_for_table(component):
    licenses = []
    for license in component["license"]:
        licenses.append(f'<span class="badge border border-dark text-dark">{html.escape(license)}</span>')
    return licenses


def build_components_table_content(components):
    rows = ["""<thead>
        <tr>
            <th>Component</th>
            <th>Depends on</th>
            <th>Dependency of</th>
            <th>Direct <br>vulnerabilities</th>
            <th>Transitive <br>vulnerabilities</th>
            <th>License</th>
        </tr>
        <tr>
            <th><input type="text" placeholder="Search Component" class="form-control search-in-table-comp"></th>
            <th><input type="text" placeholder="Search Depends on" class="form-control search-in-table-comp"></th>
            <th><input type="text" placeholder="Search Dependency of" class="form-control search-in-table-comp"></th>
            <th><input type="text" placeholder="Search Direct vulnerabilities" class="form-control search-in-table-comp"></th>
            <th><input type="text" placeholder="Search Transitive vulnerabilities" class="form-control search-in-table-comp"></th>
            <th><input type="text" placeholder="Search License" class="form-control search-in-table-comp"></th>
        </tr>
    </thead>"""]
    rows.append("<tbody>")
    for bom_ref, component in components.items():
        new_row = "<tr>"

        new_row += "<td>" + component_badge_for_table(component) + "</td>"

        if len(component["depends_on"]) == 0:
            new_row += "<td>-</td>"
        else:
            new_row += "<td>"
            depends_on_components_list = []
            for depends_on in component["depends_on"]:
                component_depends_on = components[depends_on]
                component_depends_on_display = component_badge_for_table(component_depends_on)
                depends_on_components_list.append(component_depends_on_display)

            new_row += '<span style="display: none;">, </span><br>'.join(depends_on_components_list)
            new_row += "</td>"

        if len(component["dependency_of"]) == 0:
            new_row += "<td>-</td>"
        else:
            new_row += "<td>"
            dependency_of_components_list = []
            for dependency_of in component["dependency_of"]:
                component_dependency_of = components[dependency_of]
                component_dependency_of_display = component_badge_for_table(component_dependency_of)
                dependency_of_components_list.append(component_dependency_of_display)
            new_row += '<span style="display: none;">, </span><br>'.join(dependency_of_components_list)
            new_row += "</td>"

        if len(component["vulnerabilities"]) == 0:
            new_row += "<td>-</td>"
        else:
            vulns_to_be_shown = vulnerability_badge_for_table(component)
            new_row += "<td>" + '<span style="display: none;">, </span><br>'.join(vulns_to_be_shown) + "</td>"

        if len(component["transitive_vulnerabilities"]) == 0:
            new_row += "<td>-</td>"
        else:
            vulns_to_be_shown = vulnerability_badge_for_table(component, key="transitive_vulnerabilities")
            new_row += "<td>" + '<span style="display: none;">, </span><br>'.join(vulns_to_be_shown) + "</td>"

        if len(component["license"]) == 0:
            new_row += "<td>-</td>"
        else:
            licenses_to_be_shown = license_badge_for_table(component)
            new_row += "<td>" + '<span style="display: none;">, </span><br>'.join(licenses_to_be_shown) + "</td>"

        new_row += "</tr>\n"

        rows.append(new_row)

    rows.append("</tbody>")

    return "".join(rows)


def is_cve(string):
    pattern = r'^CVE-\d{4}-\d{4,}$'
    return bool(re.match(pattern, string))


def extract_year_and_first_digit(cve_string):
    pattern = r'^CVE-(\d{4})-(\d)(\d*)$'
    match = re.match(pattern, cve_string)
    if match:
        year = match.group(1)
        first_digit = match.group(2)
        return year, first_digit
    else:
        return None, None


def get_epss(cve, epss_cache):
    cve = cve.upper().strip()

    if not is_cve(cve):
        return "-"

    year, first_digit = extract_year_and_first_digit(cve)

    cache_key = f"{year}-{first_digit}"

    chunk_url = f"https://lucacapacci.github.io/epss/data_groups/epss_scores_{year}_{first_digit}.csv"

    if cache_key in epss_cache:
        epss_data = epss_cache[cache_key]
    else:
        custom_print(f"Getting EPSS data from {chunk_url}")

        if __name__ == "__web__":
            resp = fetchDataSync(chunk_url)
            resp_status_code = resp.status
            resp_text = resp.responseText
        else:
            resp = requests.get(chunk_url)
            resp_status_code = resp.status_code
            resp_text = resp.text

        if resp_status_code == 404:
            epss_cache[cache_key] = None
            return "-"

        if resp_status_code != 200:
            epss_cache[cache_key] = None
            custom_print(f"Unexpected status code ({resp_status_code}) for URL {chunk_url}")
            return "-"

        epss_data = resp_text
        epss_cache[cache_key] = epss_data

    if epss_data is None:
        return "-"

    lines = epss_data.splitlines()

    headers = []
    for row in csv.reader(lines[1:]):
        headers = row
        break

    for row in csv.reader(lines[2:]):
        if row[headers.index('cve')].upper().strip() == cve:
            decimal_number = Decimal(row[headers.index('epss')]).normalize()
            return f"{decimal_number}"

    return "-"


def get_cisa_kev(cve, cisa_kev_cache):
    cve = cve.upper().strip()

    if not is_cve(cve):
        return "-"

    year, first_digit = extract_year_and_first_digit(cve)

    cache_key = f"{year}-{first_digit}"

    chunk_url = f"https://lucacapacci.github.io/cisa_kev/data_groups/cisa_kev_{year}_{first_digit}.csv"

    if cache_key in cisa_kev_cache:
        cisa_kev_data = cisa_kev_cache[cache_key]
    else:
        custom_print(f"Getting CISA KEV data from {chunk_url}")
        if __name__ == "__web__":
            resp = fetchDataSync(chunk_url)
            resp_status_code = resp.status
            resp_text = resp.responseText
        else:
            resp = requests.get(chunk_url)
            resp_status_code = resp.status_code
            resp_text = resp.text

        if resp_status_code == 404:
            cisa_kev_cache[cache_key] = None
            return "-"

        if resp_status_code != 200:
            cisa_kev_cache[cache_key] = None
            custom_print(f"Unexpected status code ({resp_status_code}) for URL {chunk_url}")
            return "-"

        cisa_kev_data = resp_text
        cisa_kev_cache[cache_key] = cisa_kev_data

    if cisa_kev_data is None:
        return "-"

    lines = cisa_kev_data.splitlines()

    headers = []
    for row in csv.reader(lines):
        headers = row
        break

    for row in csv.reader(lines[1:]):
        if row[headers.index('cveID')].upper().strip() == cve:
            return row[headers.index('dateAdded')]

    return "-"


def build_vulnerabilities_table_content(vulnerabilities, components, enrich_cves=False):
    max_epss = "0.0"
    kev_counter = 0

    first_row = """<thead>
        <tr>
            <th>Vulnerability</th>
            <th>Severity</th>
            <th>Score</th>
            <th>Vector</th>
            """

    if enrich_cves is True:
        first_row += """<th>EPSS</th>
            <th>CISA KEV Date</th>
            """

    first_row += """<th>Directly vulnerable <br>components</th>
            <th>Transitively vulnerable <br>components</th>
        </tr>
        <tr>
            <th><input type="text" placeholder="Search Vulnerability" class="form-control search-in-table-vuln"></th>
            <th><input type="text" placeholder="Search Severity" class="form-control search-in-table-vuln"></th>
            <th><input type="text" placeholder="Search Score" class="form-control search-in-table-vuln"></th>
            <th><input type="text" placeholder="Search Vector" class="form-control search-in-table-vuln"></th>
            """

    if enrich_cves is True:
        first_row += """<th><input type="text" placeholder="Search EPSS" class="form-control search-in-table-vuln"></th>
            <th><input type="text" placeholder="Search CISA KEV Date" class="form-control search-in-table-vuln"></th>
            """

    first_row += """<th><input type="text" placeholder="Search Directly vulnerable components" class="form-control search-in-table-vuln"></th>
            <th><input type="text" placeholder="Search Transitively vulnerable components" class="form-control search-in-table-vuln"></th>
        </tr>
    </thead>"""

    rows = [first_row]
    rows.append("<tbody>")

    for _, vulnerability in vulnerabilities.items():
        rows.append("<tr>")
        badge_class = get_vulnerability_badge_by_severity(vulnerability["severity"])
        rows.append("<td>" + f'<span class="badge {badge_class}">{html.escape(vulnerability["id"])}</span>' + "</td>")
        
        rows.append("<td>" + f'{html.escape(vulnerability["severity"].title())}' + "</td>")
        rows.append("<td>" + f'{vulnerability["score"]}' + "</td>")
        rows.append("<td>" + f'{html.escape(vulnerability["vector"])}' + "</td>")

        if enrich_cves is True:
            current_epss = vulnerability["epss"]
            rows.append("<td>" + f'{html.escape(current_epss)}' + "</td>")
            current_cisa_kev = vulnerability["cisa_kev"]
            rows.append("<td>" + f'{html.escape(current_cisa_kev)}' + "</td>")
            if current_epss > max_epss:
                max_epss = current_epss
            if current_cisa_kev != "-":
                kev_counter += 1

        if len(vulnerability["directly_vulnerable_components"]) == 0:
            rows.append("<td>-</td>")
        else:
            vulnerable_components_td = "<td>"
            content_values = []
            for component in vulnerability["directly_vulnerable_components"]:
                content_values.append(component_badge_for_table(components[component]))
            vulnerable_components_td += '<span style="display: none;">, </span><br>'.join(content_values) + "</td>"
            rows.append(vulnerable_components_td)

        if len(vulnerability["transitively_vulnerable_components"]) == 0:
            rows.append("<td>-</td>")
        else:
            vulnerable_components_td = "<td>"
            content_values = []
            for component in vulnerability["transitively_vulnerable_components"]:
                content_values.append(component_badge_for_table(components[component]))
            vulnerable_components_td += '<span style="display: none;">, </span><br>'.join(content_values) + "</td>"
            rows.append(vulnerable_components_td)

        rows.append("</tr>")

    rows.append("</tbody>")

    return "".join(rows), max_epss, kev_counter


def build_metadata_table_content(metadata_info, counter_critical, counter_high, counter_medium, counter_low, counter_info, components, enrich_cves, max_epss, kev_counter):
    rows = []

    # headers
    rows.append("<thead>")
    rows.append("<tr>")
    rows.append(f"<th>No. of Components</th>")
    rows.append(f"<th>Vulnerabilities</th>")
    for header, _ in metadata_info.items():
        rows.append(f"<th>{html.escape(header)}</th>")
    rows.append("</tr>")
    rows.append("</thead>")

    # body
    rows.append("<tbody>")
    rows.append("<tr>")

    rows.append(f"<td>{len(components)}</td>")

    vulnerabilities_td = ""
    if counter_critical > 0:
        vulnerabilities_td += f'<span style="display: none;">Critical: </span><span class="badge bg-dark-red">{counter_critical}</span><span style="display: none;">, </span>&nbsp;'
    else:
        vulnerabilities_td += f'<span style="display: none;">Critical: </span><span class="badge bg-dark-red opaque">{counter_critical}</span><span style="display: none;">, </span>&nbsp;'
    if counter_high > 0:
        vulnerabilities_td += f'<span style="display: none;">High: </span><span class="badge bg-danger">{counter_high}</span><span style="display: none;">, </span>&nbsp;'
    else:
        vulnerabilities_td += f'<span style="display: none;">High: </span><span class="badge bg-danger opaque">{counter_high}</span><span style="display: none;">, </span>&nbsp;'
    if counter_medium > 0:
        vulnerabilities_td += f'<span style="display: none;">Medium: </span><span class="badge bg-orange">{counter_medium}</span><span style="display: none;">, </span>&nbsp;'
    else:
        vulnerabilities_td += f'<span style="display: none;">Medium: </span><span class="badge bg-orange opaque">{counter_medium}</span><span style="display: none;">, </span>&nbsp;'
    if counter_low > 0:
        vulnerabilities_td += f'<span style="display: none;">Low: </span><span class="badge bg-yellow">{counter_low}</span><span style="display: none;">, </span>&nbsp;'
    else:
        vulnerabilities_td += f'<span style="display: none;">Low: </span><span class="badge bg-yellow opaque">{counter_low}</span><span style="display: none;">, </span>&nbsp;'
    if counter_info > 0:
        vulnerabilities_td += f'<span style="display: none;">Information: </span><span class="badge bg-success">{counter_info}</span>'
    else:
        vulnerabilities_td += f'<span style="display: none;">Information: </span><span class="badge bg-success opaque">{counter_info}</span>'

    if enrich_cves is True:
        vulnerabilities_td += f'<span style="display: none;">, </span><hr><i>Max EPSS</i>&nbsp;&#x2192;&nbsp;{html.escape(max_epss)}<span style="display: none;">, </span><br>'
        vulnerabilities_td += f'<i>Vulnerabilities in CISA KEV</i>&nbsp;&#x2192;&nbsp;{kev_counter}'

    rows.append(f"<td>{vulnerabilities_td}</td>")

    for _, metadata_content in metadata_info.items():
        if isinstance(metadata_content, dict):
            rows.append("<td>")
            content_values = []
            for content_key, content_value in metadata_content.items():
                content_values.append(f'<i>{html.escape(content_key)}</i>&nbsp;&#x2192;&nbsp;{html.escape(content_value)}')
            rows.append('<span style="display: none;">, </span><br>'.join(content_values) + "</td>"
                    )
            rows.append("</td>")
        else:
            rows.append("<td>" + html.escape(f"{metadata_content}") + "</td>")

    rows.append("</tr>")
    rows.append("</tbody>")

    return "".join(rows)


def write_output_file(html_content, output_file_path):
    with open(output_file_path, "w") as text_file:
        text_file.write(html_content)


def get_only_vulnerable_components(components):
    vulnerable_components = {}

    # populate vulnerable components
    for component_bom_ref, component in components.items():
        if len(component["vulnerabilities"]) == 0 and len(component["transitive_vulnerabilities"]) == 0:
            continue  # component is not vulnerable in any way
        
        vulnerable_component = {"name": component["name"],
                                "purl": component.get("purl", ""),
                                "version": component["version"],
                                "type": component["type"],
                                "license": copy.deepcopy(component["license"]),
                                "depends_on": copy.deepcopy(component["depends_on"]),
                                "dependency_of": copy.deepcopy(component["dependency_of"]),
                                "vulnerabilities": copy.deepcopy(component["vulnerabilities"]),
                                "transitive_vulnerabilities": copy.deepcopy(component["transitive_vulnerabilities"]),
                                "max_vulnerability_severity": component["max_vulnerability_severity"],
                                "has_transitive_vulnerabilities": component["has_transitive_vulnerabilities"],
                                "visited": False}
        vulnerable_components[component_bom_ref] = vulnerable_component

    # clean not vulnerable dependency relationships
    vulnerable_components_bom_refs = set(vulnerable_components.keys())
    for component_bom_ref, component in vulnerable_components.items():
        vulnerable_depends_on = set(component["depends_on"]) & vulnerable_components_bom_refs
        component["depends_on"] = vulnerable_depends_on
        vulnerable_dependency_of = set(component["dependency_of"]) & vulnerable_components_bom_refs
        component["dependency_of"] = vulnerable_dependency_of

    return vulnerable_components


def parse_vulnerabilities(components, enrich_cves):
    vulnerabilities = {}

    counter_critical = 0
    counter_high = 0
    counter_medium = 0
    counter_low = 0
    counter_info = 0

    # populate vulnerable components
    for component_bom_ref, component in components.items():
        if len(component["vulnerabilities"]) == 0 and len(component["transitive_vulnerabilities"]) == 0:
            continue  # component is not vulnerable in any way

        for vulnerability in component["vulnerabilities"]:
            vuln_key = f"{vulnerability['id']}-{vulnerability['severity']}-{vulnerability['score']}"

            if vuln_key not in vulnerabilities:
                vulnerabilities[vuln_key] = {"id": vulnerability['id'],
                                             "severity": vulnerability['severity'],
                                             "score": vulnerability['score'],
                                             "vector": vulnerability['vector'],
                                             "directly_vulnerable_components": set(),
                                             "transitively_vulnerable_components": set()}
                if enrich_cves is True:
                    vulnerabilities[vuln_key]["epss"] = vulnerability['epss']
                    vulnerabilities[vuln_key]["cisa_kev"] = vulnerability['cisa_kev']

                if vulnerability['severity'] == "critical":
                    counter_critical += 1
                elif vulnerability['severity'] == "high":
                    counter_high += 1
                elif vulnerability['severity'] == "medium":
                    counter_medium += 1
                elif vulnerability['severity'] == "low":
                    counter_low += 1
                else:
                    counter_info += 1

            vulnerabilities[vuln_key]["directly_vulnerable_components"].add(component_bom_ref)

        for vulnerability in component["transitive_vulnerabilities"]:
            vuln_key = f"{vulnerability['id']}-{vulnerability['severity']}-{vulnerability['score']}"

            if vuln_key not in vulnerabilities:
                vulnerabilities[vuln_key] = {"id": vulnerability['id'],
                                             "severity": vulnerability['severity'],
                                             "score": vulnerability['score'],
                                             "vector": vulnerability['vector'],
                                             "directly_vulnerable_components": set(),
                                             "transitively_vulnerable_components": set()}

                if enrich_cves is True:
                    vulnerabilities[vuln_key]["epss"] = vulnerability['epss']
                    vulnerabilities[vuln_key]["cisa_kev"] = vulnerability['cisa_kev']

                if vulnerability['severity'] == "critical":
                    counter_critical += 1
                elif vulnerability['severity'] == "high":
                    counter_high += 1
                elif vulnerability['severity'] == "medium":
                    counter_medium += 1
                elif vulnerability['severity'] == "low":
                    counter_low += 1
                else:
                    counter_info += 1

            vulnerabilities[vuln_key]["transitively_vulnerable_components"].add(component_bom_ref)


    return vulnerabilities, counter_critical, counter_high, counter_medium, counter_low, counter_info


def de_duplicate_labels(components):
    # 1) check them all and keeps track of bom-refs with respect to the name-version pair
    
    already_seen = {}  # key: name+version, value: set of bom-refs with specified name-version

    for bom_ref, component in components.items():
        current_id = component["name"] if "name" in component and component["name"] != "" else "-"
        current_id += "--"
        current_id += component["version"] if "version" in component and component["version"] != "" else "-"
        if current_id not in already_seen:
            already_seen[current_id] = set()
        already_seen[current_id].add(bom_ref)

    # 2) fix duplicates

    for current_id, bom_refs in already_seen.items():
        if len(bom_refs) == 1:  # not a duplicate
            continue

        for bom_ref in bom_refs:
            if components[bom_ref]["version"] not in ["-", ""]:
                components[bom_ref]["version"] = f'{components[bom_ref]["version"]} ({bom_ref})'
            else:
                components[bom_ref]["version"] = f"({bom_ref})"


def augment_components_data(components):
    previous_total_transitive_vulnerabilities = -1

    while True:
        total_transitive_vulnerabilities = 0

        for bom_ref, component in components.items():
            if component["visited"] is True:
                continue

            if len(component["vulnerabilities"]) > 0:
                component["visited"] = True

            for depends_on in component["depends_on"]:
                child = components[depends_on]
                add_transitive_vulnerabilities_to_component(component, child["vulnerabilities"])
                add_transitive_vulnerabilities_to_component(component, child["transitive_vulnerabilities"])

            if len(component["transitive_vulnerabilities"]) > 0:
                component["has_transitive_vulnerabilities"] = True
            total_transitive_vulnerabilities += len(component["transitive_vulnerabilities"])

        if total_transitive_vulnerabilities == previous_total_transitive_vulnerabilities:
            break

        previous_total_transitive_vulnerabilities = total_transitive_vulnerabilities


def read_dag_chart_js():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dag-chart.js"), encoding="utf-8") as js_file:
        return js_file.read()


def main_cli(input_file_path, output_file_path, enrich_cves, draw_limit, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss):
    if not os.path.exists(input_file_path):
        custom_print(f"File does not exist: '{input_file_path}'")
        exit()

    try:
        components, metadata_info = parse_file(input_file_path, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)
    except Exception as e:
        custom_print(f"Error parsing input file: {e}")
        exit()

    de_duplicate_labels(components)

    augment_components_data(components)

    vulnerabilities, counter_critical, counter_high, counter_medium, counter_low, counter_info = parse_vulnerabilities(components, enrich_cves)

    chart_data_all_components = build_dag_data(components)
    chart_data_vulnerable_components = build_dag_data(get_only_vulnerable_components(components))

    components_table_content = build_components_table_content(components)
    vulnerabilities_table_content, max_epss, kev_counter = build_vulnerabilities_table_content(vulnerabilities, components, enrich_cves)
    metadata_table_content = build_metadata_table_content(metadata_info, counter_critical, counter_high, counter_medium, counter_low, counter_info, components, enrich_cves, max_epss, kev_counter)

    html_content = HTML_TEMPLATE

    html_content = html_content.replace("<DAG_CHART_JS_HERE>", read_dag_chart_js())
    html_content = html_content.replace("<DAG_ELEMENTS_LIMIT_HERE>", str(DAG_ELEMENTS_LIMIT if draw_limit else "Infinity"))
    html_content = html_content.replace("<CHART_DATA_HERE>", json.dumps(chart_data_all_components))
    html_content = html_content.replace("<CHART_DATA_VULN_HERE>", json.dumps(chart_data_vulnerable_components))

    html_content = html_content.replace("<FILE_NAME_HERE>", html.escape(os.path.basename(input_file_path)))
    html_content = html_content.replace("<COMPONENTS_TABLE_HERE>", components_table_content)
    html_content = html_content.replace("<VULNERABILITIES_TABLE_HERE>", vulnerabilities_table_content)
    html_content = html_content.replace("<METADATA_TABLE_HERE>", metadata_table_content)
    
    write_output_file(html_content, output_file_path)
    custom_print("Done.")


def main_web(input_string, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss):
    try:
        components, metadata_info = parse_string(input_string, enrich_cves, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)
    except Exception as e:
        custom_print(f"Error parsing input string: {e}")
        exit()

    de_duplicate_labels(components)

    augment_components_data(components)

    vulnerabilities, counter_critical, counter_high, counter_medium, counter_low, counter_info = parse_vulnerabilities(components, enrich_cves)

    echart_data_all_components = json.dumps(build_dag_data(components))
    echart_data_vulnerable_components = json.dumps(build_dag_data(get_only_vulnerable_components(components)))

    components_table_content = build_components_table_content(components)
    vulnerabilities_table_content, max_epss, kev_counter = build_vulnerabilities_table_content(vulnerabilities, components, enrich_cves)
    metadata_table_content = build_metadata_table_content(metadata_info, counter_critical, counter_high, counter_medium, counter_low, counter_info, components, enrich_cves, max_epss, kev_counter)
    
    return echart_data_all_components, echart_data_vulnerable_components, components_table_content, metadata_table_content, vulnerabilities_table_content


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=f"{NAME}: actionable CycloneDX visualization")
    parser.add_argument("-i", "--input", help="path of input CycloneDX file")
    parser.add_argument("-o", "--output", help="path of output HTML file")

    parser.add_argument("-e", "--enrich", help="enrich CVEs with EPSS and CISA KEV", action="store_true")
    parser.add_argument("-n", "--no-limit", help="always draw the chart, even when it is very big (otherwise a button asks for confirmation first)", action="store_true")
    parser.add_argument("-k", "--only-in-cisa-kev", help="show only vulnerabilities in CISA KEV", action="store_true")

    parser.add_argument("-cs", "--only-critical-severity", help="show only vulnerabilities with critical severity", action="store_true")
    parser.add_argument("-hs", "--only-high-severity-or-above", help="show only vulnerabilities with high severity or above", action="store_true")
    parser.add_argument("-ms", "--only-medium-severity-or-above", help="show only vulnerabilities with medium severity or above", action="store_true")
    parser.add_argument("-ls", "--only-low-severity-or-above", help="show only vulnerabilities with low severity or above", action="store_true")

    parser.add_argument("-c", "--min-cvss", help="show only vulnerabilities with score equal to or greater than the selected value, which can be in rage 0.0-10.0")

    parser.add_argument("-p", "--min-epss", help="show only vulnerabilities with EPSS equal to or greater than the selected value, which can be in rage 0.00-1.00")


    parser.add_argument("-nl", "--no-logo", help="prevent the display of the banner logo on startup", action="store_true")

    args = parser.parse_args()
    
    if not args.no_logo:
        custom_print(f'''
 ▗▄▄▖▗▖ ▗▖▗▖  ▗▖ ▗▄▄▖▗▖ ▗▖▗▄▄▄▖▗▖  ▗▖▗▄▄▄▖
▐▌   ▐▌ ▐▌▐▛▚▖▐▌▐▌   ▐▌ ▐▌  █  ▐▛▚▖▐▌▐▌   
 ▝▀▚▖▐▌ ▐▌▐▌ ▝▜▌ ▝▀▚▖▐▛▀▜▌  █  ▐▌ ▝▜▌▐▛▀▀▘
▗▄▄▞▘▝▚▄▞▘▐▌  ▐▌▗▄▄▞▘▐▌ ▐▌▗▄█▄▖▐▌  ▐▌▐▙▄▄▖
        ''')

    if not args.input or not args.output:
        parser.print_help()
        exit()

    input_file_path = args.input
    output_file_path = args.output

    enrich_cves = False
    draw_limit = not args.no_limit

    if args.enrich:
        enrich_cves = True


    only_in_cisa_kev = False
    if args.only_in_cisa_kev:
        only_in_cisa_kev = True

    if enrich_cves is False and only_in_cisa_kev is True:
        custom_print("Argument '--only-in-cisa-kev' can be used only in conjunction with '--enrich' argument")

    only_critical_severity = False
    if args.only_critical_severity:
        only_critical_severity = True

    only_high_severity_or_above = False
    if args.only_high_severity_or_above:
        only_high_severity_or_above = True

    only_medium_severity_or_above = False
    if args.only_medium_severity_or_above:
        only_medium_severity_or_above = True

    only_low_severity_or_above = False
    if args.only_low_severity_or_above:
        only_low_severity_or_above = True

    min_cvss = args.min_cvss
    if min_cvss is None:
        min_cvss = 0.0
    else:
        try:
            min_cvss = float(min_cvss)
        except Exception as e:
            custom_print(f"Error with '--min-cvss' argument. Provided value is not a float: {min_cvss}")
            exit()
        if min_cvss < 0.0 or min_cvss > 10.0:
            custom_print(f"Error with '--min-cvss' argument. Provided value is not in range 0.0-10.0: {min_cvss}")
            exit()

    min_epss = args.min_epss
    if min_epss is None:
        min_epss = 0.00
    else:
        try:
            min_epss = float(min_epss)
        except Exception as e:
            custom_print(f"Error with '--min-epss' argument. Provided value is not a float: {min_epss}")
            exit()
        if min_epss < 0.00 or min_epss > 1.00:
            custom_print(f"Error with '--min-epss' argument. Provided value is not in range 0.00-1.00: {min_epss}")
            exit()
    if enrich_cves is False and min_epss > 0.00:
        custom_print("Argument '--min-epss' can be used only in conjunction with '--enrich' argument")

    main_cli(input_file_path, output_file_path, enrich_cves, draw_limit, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)



if __name__ == "__web__":
    input_data = INPUT_DATA
    do_enrichment = DO_ENRICHMENT
    only_in_cisa_kev = ONLY_IN_CISA_KEV
    only_critical_severity = ONLY_CRITICAL_SEVERITY
    only_high_severity_or_above = ONLY_HIGH_SEVERITY_OR_ABOVE
    only_medium_severity_or_above = ONLY_MEDIUM_SEVERITY_OR_ABOVE
    only_low_severity_or_above = ONLY_LOW_SEVERITY_OR_ABOVE
    min_cvss = MIN_CVSS
    min_epss = MIN_EPSS


    echart_data_all_components, echart_data_vulnerable_components, components_table_content, metadata_table_content, vulnerabilities_table_content = main_web(input_data, do_enrichment, only_in_cisa_kev, only_critical_severity, only_high_severity_or_above, only_medium_severity_or_above, only_low_severity_or_above, min_cvss, min_epss)
    OUTPUT_CHART_DATA = echart_data_all_components
    OUTPUT_CHART_DATA_VULNERABLE_COMPONENTS = echart_data_vulnerable_components
    OUTPUT_COMPONENTS_TABLE_DATA = components_table_content
    OUTPUT_METADATA_TABLE_DATA = metadata_table_content
    OUTPUT_VULNERABILITIES_TABLE_DATA = vulnerabilities_table_content

