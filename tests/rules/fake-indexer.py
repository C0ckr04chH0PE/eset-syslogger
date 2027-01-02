#!/usr/bin/env python3
"""fake-indexer.py - a stand-in for the Wazuh indexer's REST API, for the checks of wazuh/eset-syslogger-check.sh in
tests/rules/run.sh: the alerts of the seals (rule 100628), the sample events among the alerts, the index template of
the state report and the mapping of its fields. Answers only what the script asks. Its root (/) answers as an
indexer's does; the field of its one daily alerts index is mapped as the stored template maps it when a pattern of
that template matches the index, as text (keyword) otherwise.
   fake-indexer.py <port> <data file>   (data: {"seals": [<data of a seal alert>...], "present": [<collector_id>...]})
The data file is read again for every request, so a test can change it between runs of the script."""
import fnmatch
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, DATA = int(sys.argv[1]), sys.argv[2]
INDEX = "wazuh-alerts-4.x-2026.12.19"
template = {}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_POST(self):
        data = json.load(open(DATA))
        q = self.body()
        if not self.path.endswith("/_search"):
            return self.answer(404, {})
        terms = q.get("query", {}).get("terms", {}).get("data.collector_id")
        if terms is not None:
            have = [i for i in terms if i in data["present"]]
            return self.answer(200, {"hits": {"hits": []}, "aggregations": {"ids": {"buckets": [{"key": i, "doc_count": 1} for i in have]}}})
        hits = [{"_source": {"agent": {"name": "eset-syslogger"}, "data": s, "timestamp": "2026-12-19T00:00:00Z"}} for s in data["seals"]]
        return self.answer(200, {"hits": {"hits": hits}})

    def do_PUT(self):
        if self.path == "/_template/eset-syslogger-state":
            template["state"] = self.body()
            return self.answer(200, {"acknowledged": True})
        return self.answer(404, {})

    def do_GET(self):
        if self.path == "/":
            return self.answer(200, {"version": {"number": "fake"}})
        if self.path == "/_template/eset-syslogger-state":
            return self.answer(200, {"eset-syslogger-state": template["state"]}) if "state" in template else self.answer(404, {})
        if "/_mapping/field/data.collector_state.unfed_bytes" in self.path:
            st = template.get("state", {})
            t = "keyword"
            if any(fnmatch.fnmatchcase(INDEX, p) for p in st.get("index_patterns", [])):
                props = st.get("mappings", {}).get("properties", {}).get("data", {}).get("properties", {})
                t = props.get("collector_state", {}).get("properties", {}).get("unfed_bytes", {}).get("type", "keyword")
            return self.answer(200, {INDEX: {"mappings": {"data.collector_state.unfed_bytes": {
                "full_name": "data.collector_state.unfed_bytes", "mapping": {"unfed_bytes": {"type": t}}}}}})
        return self.answer(404, {})


HTTPServer(("127.0.0.1", PORT), H).serve_forever()
