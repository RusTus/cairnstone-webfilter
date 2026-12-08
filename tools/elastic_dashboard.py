#!/usr/bin/env python3
"""Writes webui/elastic/kibana-dashboard.ndjson: a Kibana data view and dashboard for the filter's events (sent as
ECS through webui/elastic/logstash.conf). Import it in Kibana 8.15 or newer: Stack Management, Saved objects, Import.

The dashboard answers the questions an administrator asks: what was blocked, for whom, on which devices, what
attacked us, and who changed the filter. Usage: python3 tools/elastic_dashboard.py (from the repository root)."""
import json
import os

DV = "cynthology-webfilter"            # data view id
DASH = "cynthology-webfilter-overview"  # dashboard id
VER = {"coreMigrationVersion": "8.8.0"}

DNS = 'event.dataset : "cynthology_webfilter.dns"'
FLOWS = 'event.dataset : "cynthology_webfilter.flows"'
IDS = 'event.dataset : "cynthology_webfilter.ids"'
ADMIN = 'event.dataset : "cynthology_webfilter.admin"'
DENIED = 'event.type : "denied"'


def count(label="Events"):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "count", "isBucketed": False,
            "scale": "ratio", "sourceField": "___records___", "params": {"emptyAsNull": True}}


def total(field, label, fmt="bytes"):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "sum", "isBucketed": False,
            "scale": "ratio", "sourceField": field,
            "params": {"emptyAsNull": True, "format": {"id": fmt, "params": {"decimals": 1}}}}


def terms(field, label, by, size=10):
    return {"label": label, "customLabel": True, "dataType": "string", "operationType": "terms", "scale": "ordinal",
            "sourceField": field, "isBucketed": True,
            "params": {"size": size, "orderBy": {"type": "column", "columnId": by}, "orderDirection": "desc",
                       "otherBucket": False, "missingBucket": False, "parentFormat": {"id": "terms"}}}


def when():
    return {"label": "@timestamp", "dataType": "date", "operationType": "date_histogram", "sourceField": "@timestamp",
            "isBucketed": True, "scale": "interval", "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False}}


def lens(oid, title, vis_type, columns, order, visualization, query):
    layer = "layer1"
    return {
        "id": oid, "type": "lens", **VER, "typeMigrationVersion": "8.9.0",
        "attributes": {
            "title": title, "description": "", "visualizationType": vis_type,
            "state": {
                "datasourceStates": {"formBased": {"layers": {layer: {"columns": columns, "columnOrder": order,
                                                                      "incompleteColumns": {}, "sampling": 1}}}},
                "visualization": visualization,
                "query": {"language": "kuery", "query": query},
                "filters": [], "internalReferences": [], "adHocDataViews": {},
            },
        },
        "references": [{"type": "index-pattern", "id": DV, "name": "indexpattern-datasource-layer-" + layer}],
    }


def metric(oid, title, query):
    return lens(oid, title, "lnsMetric", {"c1": count(title)}, ["c1"],
                {"layerId": "layer1", "layerType": "data", "metricAccessor": "c1"}, query)


def table(oid, title, field, label, query, value=None):
    v = value or count()
    return lens(oid, title, "lnsDatatable", {"c0": terms(field, label, "c1"), "c1": v}, ["c0", "c1"],
                {"layerId": "layer1", "layerType": "data", "columns": [{"columnId": "c0"}, {"columnId": "c1"}]}, query)


def bars(oid, title, field, label, query):
    return lens(oid, title, "lnsXY", {"c0": terms(field, label, "c1"), "c1": count()}, ["c0", "c1"],
                {"legend": {"isVisible": False, "position": "right"}, "valueLabels": "show",
                 "preferredSeriesType": "bar_horizontal", "fittingFunction": "None",
                 "layers": [{"layerId": "layer1", "layerType": "data", "seriesType": "bar_horizontal",
                             "xAccessor": "c0", "accessors": ["c1"], "position": "top", "showGridlines": False}]}, query)


def over_time(oid, title, field, label, query):
    return lens(oid, title, "lnsXY", {"c0": when(), "c2": terms(field, label, "c1", 8), "c1": count()},
                ["c2", "c0", "c1"],
                {"legend": {"isVisible": True, "position": "right"}, "valueLabels": "hide",
                 "preferredSeriesType": "bar_stacked", "fittingFunction": "None",
                 "layers": [{"layerId": "layer1", "layerType": "data", "seriesType": "bar_stacked", "xAccessor": "c0",
                             "splitAccessor": "c2", "accessors": ["c1"], "position": "top", "showGridlines": False}]},
                query)


def search(oid, title, query, columns):
    ss = {"query": {"query": query, "language": "kuery"}, "filter": [],
          "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {"id": oid, "type": "search", **VER, "typeMigrationVersion": "8.0.0",
            "attributes": {"title": title, "description": "", "columns": columns, "sort": [["@timestamp", "desc"]],
                           "grid": {}, "hideChart": True,
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(ss)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV}]}


def objects():
    data_view = {"id": DV, "type": "index-pattern", **VER, "typeMigrationVersion": "8.0.0",
                 "attributes": {"title": "logs-cynthology_webfilter-*", "name": "Cairnstone Web Filter",
                                "timeFieldName": "@timestamp"}, "references": []}
    p = "cwf-"
    vis = [
        # (object, x, y, w, h)
        (metric(p + "blocked-lookups", "Blocked lookups", f"{DNS} and {DENIED}"), 0, 0, 12, 7),
        (metric(p + "blocked-connections", "Blocked connections", f"{FLOWS} and {DENIED}"), 12, 0, 12, 7),
        (metric(p + "intrusion-alerts", "Intrusion alerts", IDS), 24, 0, 12, 7),
        (metric(p + "failed-signins", "Failed admin sign-ins",
                f'{ADMIN} and event.category : "authentication" and event.outcome : "failure"'), 36, 0, 12, 7),
        (over_time(p + "blocked-over-time", "Blocked over time, by category", "rule.category", "Category",
                   f"({DNS} or {FLOWS}) and {DENIED}"), 0, 7, 32, 14),
        (bars(p + "blocked-categories", "Blocked categories", "rule.category", "Category",
              f"({DNS} or {FLOWS}) and {DENIED}"), 32, 7, 16, 14),
        (table(p + "blocked-sites", "Most blocked sites", "dns.question.name", "Site", f"{DNS} and {DENIED}"), 0, 21, 16, 14),
        (table(p + "blocked-people", "People blocked most", "user.name", "Person", f"({DNS} or {FLOWS}) and {DENIED}"),
         16, 21, 16, 14),
        (table(p + "blocked-devices", "Devices blocked most", "source.ip", "Device address",
               f"({DNS} or {FLOWS}) and {DENIED}"), 32, 21, 16, 14),
        (table(p + "data-by-site", "Most data by site", "destination.domain", "Site", FLOWS,
               total("network.bytes", "Data")), 0, 35, 16, 14),
        (table(p + "data-by-person", "Most data by person", "user.name", "Person", FLOWS,
               total("network.bytes", "Data")), 16, 35, 16, 14),
        (table(p + "apps", "Apps seen", "network.application", "App", FLOWS), 32, 35, 16, 14),
        (table(p + "intrusion-rules", "Intrusion alerts by rule", "rule.name", "Rule", IDS), 0, 49, 24, 14),
        (table(p + "intrusion-sources", "Where intrusion alerts came from", "source.ip", "From", IDS), 24, 49, 24, 14),
    ]
    admin = search(p + "admin-log", "Admin log: who changed what", ADMIN,
                   ["user.name", "event.action", "source.ip", "event.outcome", "message"])
    panels, refs = [], []
    for i, (o, x, y, w, h) in enumerate(vis + [(admin, 0, 63, 48, 15)], 1):
        pid = f"p{i}"
        panels.append({"type": o["type"], "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                       "embeddableConfig": {"enhancements": {}, **({"hidePanelTitles": True} if o["attributes"].get(
                           "visualizationType") == "lnsMetric" else {})}, "panelRefName": "panel_" + pid})
        refs.append({"name": f"{pid}:panel_{pid}", "type": o["type"], "id": o["id"]})
    dash = {"id": DASH, "type": "dashboard", **VER, "typeMigrationVersion": "8.9.0",
            "attributes": {"title": "Cairnstone Web Filter", "description":
                           "What the web filter blocked, for whom and on which devices; intrusion alerts; admin changes.",
                           "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
                           "refreshInterval": {"pause": True, "value": 60000},
                           "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "syncCursor": True,
                                                      "syncTooltips": False, "hidePanelTitles": False}),
                           "panelsJSON": json.dumps(panels), "version": 1,
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                               {"query": {"query": "", "language": "kuery"}, "filter": []})}},
            "references": refs}
    return [data_view] + [v[0] for v in vis] + [admin, dash]


if __name__ == "__main__":
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    out = os.path.join(root, "webui", "elastic", "kibana-dashboard.ndjson")
    with open(out, "w") as f:
        for o in objects():
            f.write(json.dumps(o, separators=(",", ":")) + "\n")
    print(out.replace(root + os.sep, ""), "written")
