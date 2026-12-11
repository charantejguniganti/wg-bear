# SPDX-License-Identifier: Apache-2.0
"""Offline regression tests for per-query OSV /v1/querybatch pagination."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import guac
import pilot


def _ev(url="https://api.osv.dev/v1/querybatch", *, http_status=200, error=None, sha256="abc"):
    return {
        "url": url,
        "http_status": http_status,
        "error": error,
        "collected_at": "2026-12-12T00:00:00Z",
        "sha256": sha256,
    }


class PayloadAwareMockHTTP:
    """Mock HTTP client recording URLs/payloads and dispatching deterministically."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def json(self, url, payload=None):
        self.calls.append((url, payload))
        return self.handler(url, payload)


class OsvBatchPagination(unittest.TestCase):
    def test_one_paginated_query_among_100_preserves_mapping_and_skips_completed(self):
        identifiers = [f"pkg:npm/dep-{i:03d}@1.0.0" for i in range(100)]
        calls = []

        def handler(url, payload):
            calls.append(payload)
            if len(calls) == 1:
                self.assertEqual([q["package"]["purl"] for q in payload["queries"]], identifiers)
                results = [{} for _ in range(100)]
                results[0] = {"vulns": [{"id": "GHSA-000"}]}
                results[42] = {"vulns": [{"id": "GHSA-042-a"}], "next_page_token": "tok-42"}
                results[99] = {"vulns": [{"id": "GHSA-099"}]}
                return {"status": "ok", "evidence": _ev(sha256="p1"), "data": {"results": results}}
            self.assertEqual(payload, {"queries": [{"package": {"purl": identifiers[42]}, "page_token": "tok-42"}]})
            return {"status": "ok", "evidence": _ev(sha256="p2"), "data": {"results": [{"vulns": [{"id": "GHSA-042-b"}]}]}}

        res = pilot.fetch_osv_batches(PayloadAwareMockHTTP(handler), identifiers)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res[identifiers[0]]["status"], "ok")
        self.assertEqual(res[identifiers[0]]["ids"], ["GHSA-000"])
        self.assertEqual(res[identifiers[42]]["status"], "ok")
        self.assertEqual(res[identifiers[42]]["ids"], ["GHSA-042-a", "GHSA-042-b"])
        self.assertEqual(res[identifiers[99]]["status"], "ok")
        self.assertEqual(res[identifiers[99]]["ids"], ["GHSA-099"])
        for idx in range(1, 99):
            if idx == 42:
                continue
            self.assertEqual(res[identifiers[idx]]["status"], "ok")
            self.assertEqual(res[identifiers[idx]]["ids"], [])

    def test_multiple_paginated_queries_pass_distinct_tokens_and_drop_finished_queries(self):
        identifiers = [
            "pkg:npm/alpha@1.0.0",
            "pkg:npm/beta@1.0.0",
            "pkg:npm/gamma@1.0.0",
            "pkg:npm/delta@1.0.0",
        ]
        sent = []

        def handler(url, payload):
            queries = payload["queries"]
            sent.append(queries)
            if len(sent) == 1:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="r1"),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-a1"}, {"id": "GHSA-a3"}], "next_page_token": "tok-a2"},
                            {},
                            {"vulns": [{"id": "GHSA-g1"}], "next_page_token": "tok-g2"},
                            {"vulns": [{"id": "GHSA-d1"}], "next_page_token": "tok-d2"},
                        ]
                    },
                }
            if len(sent) == 2:
                self.assertEqual(
                    queries,
                    [
                        {"package": {"purl": "pkg:npm/alpha@1.0.0"}, "page_token": "tok-a2"},
                        {"package": {"purl": "pkg:npm/gamma@1.0.0"}, "page_token": "tok-g2"},
                        {"package": {"purl": "pkg:npm/delta@1.0.0"}, "page_token": "tok-d2"},
                    ],
                )
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="r2"),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-a2"}, {"id": "GHSA-a1"}]},
                            {"vulns": [{"id": "GHSA-g2"}], "next_page_token": "tok-g3"},
                            {"vulns": [{"id": "GHSA-d1"}, {"id": "GHSA-d2"}]},
                        ]
                    },
                }
            self.assertEqual(queries, [{"package": {"purl": "pkg:npm/gamma@1.0.0"}, "page_token": "tok-g3"}])
            return {
                "status": "ok",
                "evidence": _ev(sha256="r3"),
                "data": {"results": [{"vulns": [{"id": "GHSA-g3"}, {"id": "GHSA-g2"}]}]},
            }

        res = pilot.fetch_osv_batches(PayloadAwareMockHTTP(handler), identifiers)
        self.assertEqual(len(sent), 3)
        self.assertEqual(res["pkg:npm/alpha@1.0.0"]["ids"], ["GHSA-a1", "GHSA-a2", "GHSA-a3"])
        self.assertEqual(res["pkg:npm/beta@1.0.0"]["ids"], [])
        self.assertEqual(res["pkg:npm/gamma@1.0.0"]["ids"], ["GHSA-g1", "GHSA-g2", "GHSA-g3"])
        self.assertEqual(len(res["pkg:npm/gamma@1.0.0"]["page_evidence"]), 3)
        self.assertEqual(res["pkg:npm/delta@1.0.0"]["ids"], ["GHSA-d1", "GHSA-d2"])
        self.assertTrue(all(res[i]["status"] == "ok" for i in identifiers))

    def test_empty_pages_with_continuation_tokens_across_completion_and_failure(self):
        identifiers = [
            "pkg:npm/empty-then-hit@1.0.0",
            "pkg:npm/empty-all-pages@1.0.0",
            "pkg:npm/hit-then-empty-page@1.0.0",
            "pkg:npm/empty-then-fail@1.0.0",
        ]
        rounds = [0]

        def handler(url, payload):
            rounds[0] += 1
            if rounds[0] == 1:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="e1"),
                    "data": {
                        "results": [
                            {"next_page_token": "t-hit"},
                            {"vulns": [], "next_page_token": "t-clean"},
                            {"vulns": [{"id": "GHSA-keep"}], "next_page_token": "t-mid"},
                            {"next_page_token": "t-fail"},
                        ]
                    },
                }
            if rounds[0] == 2:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="e2"),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-found-later"}]},
                            {},
                            {"vulns": [], "next_page_token": "t-end"},
                            {"error": "page 2 failed"},
                        ]
                    },
                }
            self.assertEqual(payload["queries"], [{"package": {"purl": "pkg:npm/hit-then-empty-page@1.0.0"}, "page_token": "t-end"}])
            return {"status": "ok", "evidence": _ev(sha256="e3"), "data": {"results": [{}]}}

        res = pilot.fetch_osv_batches(PayloadAwareMockHTTP(handler), identifiers)
        self.assertEqual(res["pkg:npm/empty-then-hit@1.0.0"]["status"], "ok")
        self.assertEqual(res["pkg:npm/empty-then-hit@1.0.0"]["ids"], ["GHSA-found-later"])
        self.assertEqual(res["pkg:npm/empty-all-pages@1.0.0"]["status"], "ok")
        self.assertEqual(res["pkg:npm/empty-all-pages@1.0.0"]["ids"], [])
        self.assertEqual(res["pkg:npm/hit-then-empty-page@1.0.0"]["status"], "ok")
        self.assertEqual(res["pkg:npm/hit-then-empty-page@1.0.0"]["ids"], ["GHSA-keep"])
        # Empty page 1 + failed continuation -> no partial IDs established -> unknown (never clean)
        self.assertEqual(res["pkg:npm/empty-then-fail@1.0.0"]["status"], "unknown")
        self.assertIsNone(res["pkg:npm/empty-then-fail@1.0.0"]["ids"])

    def test_continuation_error_isolates_siblings_and_retains_known_ids(self):
        identifiers = ["pkg:npm/errored@1.0.0", "pkg:npm/healthy@1.0.0", "pkg:npm/malformed-entry@1.0.0"]
        step = [0]

        def handler(url, payload):
            step[0] += 1
            if step[0] == 1:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="c1"),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-err-p1"}], "next_page_token": "te"},
                            {"vulns": [{"id": "GHSA-ok-p1"}], "next_page_token": "th1"},
                            {"vulns": [{"id": "GHSA-mal-p1"}], "next_page_token": "tm"},
                        ]
                    },
                }
            if step[0] == 2:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="c2"),
                    "data": {
                        "results": [
                            {"error": "item lookup timed out"},
                            {"vulns": [{"id": "GHSA-ok-p2"}], "next_page_token": "th2"},
                            {"vulns": [{"id": ""}]},
                        ]
                    },
                }
            self.assertEqual(payload["queries"], [{"package": {"purl": "pkg:npm/healthy@1.0.0"}, "page_token": "th2"}])
            return {"status": "ok", "evidence": _ev(sha256="c3"), "data": {"results": [{"vulns": [{"id": "GHSA-ok-p3"}]}]}}

        res = pilot.fetch_osv_batches(PayloadAwareMockHTTP(handler), identifiers)
        self.assertEqual(res["pkg:npm/errored@1.0.0"]["status"], "incomplete")
        self.assertEqual(res["pkg:npm/errored@1.0.0"]["ids"], ["GHSA-err-p1"])
        self.assertEqual(res["pkg:npm/malformed-entry@1.0.0"]["status"], "incomplete")
        self.assertEqual(res["pkg:npm/malformed-entry@1.0.0"]["ids"], ["GHSA-mal-p1"])
        self.assertEqual(res["pkg:npm/healthy@1.0.0"]["status"], "ok")
        self.assertEqual(res["pkg:npm/healthy@1.0.0"]["ids"], ["GHSA-ok-p1", "GHSA-ok-p2", "GHSA-ok-p3"])

    def test_transport_and_malformed_continuation_batches_preserve_partial_ids(self):
        identifiers = ["pkg:npm/with-hit@1.0.0", "pkg:npm/no-hit@1.0.0"]
        initial_ok = {
            "status": "ok",
            "evidence": _ev(sha256="i1"),
            "data": {
                "results": [
                    {"vulns": [{"id": "GHSA-partial"}], "next_page_token": "t1"},
                    {"next_page_token": "t2"},
                ]
            },
        }
        bad_continuations = [
            {"status": "error", "evidence": _ev(http_status=503, error="HTTP 503", sha256="err"), "data": None},
            {"status": "invalid", "evidence": _ev(http_status=200, error="Invalid JSON", sha256="inv"), "data": None},
            {"status": "ok", "evidence": _ev(sha256="short"), "data": {"results": [{}]}},
            {"status": "ok", "evidence": _ev(sha256="notlist"), "data": {"results": "bad"}},
        ]
        for bad in bad_continuations:
            step = [0]

            def handler(url, payload, bad_resp=bad):
                step[0] += 1
                return initial_ok if step[0] == 1 else bad_resp

            res = pilot.fetch_osv_batches(PayloadAwareMockHTTP(handler), identifiers)
            self.assertEqual(res["pkg:npm/with-hit@1.0.0"]["status"], "incomplete")
            self.assertEqual(res["pkg:npm/with-hit@1.0.0"]["ids"], ["GHSA-partial"])
            self.assertEqual(res["pkg:npm/no-hit@1.0.0"]["status"], "unknown")
            self.assertIsNone(res["pkg:npm/no-hit@1.0.0"]["ids"])

    def test_repeated_token_and_max_page_limit_prevent_infinite_loops(self):
        cycle_calls = [0]

        def cycle_handler(url, payload):
            cycle_calls[0] += 1
            if cycle_calls[0] == 1:
                return {
                    "status": "ok",
                    "evidence": _ev(sha256="cy1"),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-cy1"}], "next_page_token": "tok-loop"},
                            {"next_page_token": "tok-empty-loop"},
                        ]
                    },
                }
            return {
                "status": "ok",
                "evidence": _ev(sha256="cy2"),
                "data": {
                    "results": [
                        {"vulns": [{"id": "GHSA-cy2"}], "next_page_token": "tok-loop"},
                        {"next_page_token": "tok-empty-loop"},
                    ]
                },
            }

        res_cycle = pilot.fetch_osv_batches(
            PayloadAwareMockHTTP(cycle_handler),
            ["pkg:npm/cycle-hit@1.0.0", "pkg:npm/cycle-empty@1.0.0"],
            max_pages=10,
        )
        self.assertEqual(cycle_calls[0], 2)
        self.assertEqual(res_cycle["pkg:npm/cycle-hit@1.0.0"]["status"], "incomplete")
        self.assertEqual(res_cycle["pkg:npm/cycle-hit@1.0.0"]["ids"], ["GHSA-cy1", "GHSA-cy2"])
        self.assertEqual(res_cycle["pkg:npm/cycle-empty@1.0.0"]["status"], "unknown")
        self.assertIsNone(res_cycle["pkg:npm/cycle-empty@1.0.0"]["ids"])

        cap_calls = [0]

        def cap_handler(url, payload):
            cap_calls[0] += 1
            return {
                "status": "ok",
                "evidence": _ev(sha256=f"cap{cap_calls[0]}"),
                "data": {
                    "results": [
                        {"vulns": [{"id": f"GHSA-p{cap_calls[0]}"}], "next_page_token": f"tok-{cap_calls[0]}"},
                    ]
                },
            }

        res_cap = pilot.fetch_osv_batches(
            PayloadAwareMockHTTP(cap_handler),
            ["pkg:npm/capped@1.0.0"],
            max_pages=3,
        )
        self.assertEqual(cap_calls[0], 3)
        self.assertEqual(res_cap["pkg:npm/capped@1.0.0"]["status"], "incomplete")
        self.assertEqual(res_cap["pkg:npm/capped@1.0.0"]["ids"], ["GHSA-p1", "GHSA-p2", "GHSA-p3"])

    def test_analyze_export_and_guac_handle_incomplete_matches_consistently(self):
        self.assertFalse(pilot.has_osv_matches({"status": "ok", "ids": []}))
        self.assertTrue(pilot.has_osv_matches({"status": "ok", "ids": ["GHSA-full"]}))
        self.assertTrue(pilot.has_osv_matches({"status": "incomplete", "ids": ["GHSA-part"]}))
        self.assertFalse(pilot.has_osv_matches({"status": "incomplete", "ids": []}))
        self.assertFalse(pilot.has_osv_matches({"status": "unknown", "ids": None}))
        self.assertIs(guac.has_osv_matches, pilot.has_osv_matches)

        graph_a = {
            "root": "pkg:npm/root-a@1.0.0",
            "status": "ok",
            "errors": [],
            "nodes": [
                {"purl": "pkg:npm/root-a@1.0.0", "key": {"system": "NPM", "name": "root-a", "version": "1.0.0"}, "depth": 0},
                {"purl": "pkg:npm/clean@1.0.0", "key": {"system": "NPM", "name": "clean", "version": "1.0.0"}, "depth": 1},
                {"purl": "pkg:npm/full@1.0.0", "key": {"system": "NPM", "name": "full", "version": "1.0.0"}, "depth": 1},
                {"purl": "pkg:npm/part-hit@1.0.0", "key": {"system": "NPM", "name": "part-hit", "version": "1.0.0"}, "depth": 1},
                {"purl": "pkg:npm/part-empty@1.0.0", "key": {"system": "NPM", "name": "part-empty", "version": "1.0.0"}, "depth": 1},
            ],
            "edges": [
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/clean@1.0.0"},
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/full@1.0.0"},
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/part-hit@1.0.0"},
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/part-empty@1.0.0"},
            ],
        }
        graph_b = {
            "root": "pkg:npm/root-b@1.0.0",
            "status": "ok",
            "errors": [],
            "nodes": [
                {"purl": "pkg:npm/root-b@1.0.0", "key": {"system": "NPM", "name": "root-b", "version": "1.0.0"}, "depth": 0},
                {"purl": "pkg:npm/part-hit@1.0.0", "key": {"system": "NPM", "name": "part-hit", "version": "1.0.0"}, "depth": 1},
            ],
            "edges": [{"from": "pkg:npm/root-b@1.0.0", "to": "pkg:npm/part-hit@1.0.0"}],
        }
        graph_c = {
            "root": "pkg:npm/root-c@1.0.0",
            "status": "ok",
            "errors": [],
            "nodes": [
                {"purl": "pkg:npm/root-c@1.0.0", "key": {"system": "NPM", "name": "root-c", "version": "1.0.0"}, "depth": 0},
                {"purl": "pkg:npm/part-empty@1.0.0", "key": {"system": "NPM", "name": "part-empty", "version": "1.0.0"}, "depth": 1},
            ],
            "edges": [{"from": "pkg:npm/root-c@1.0.0", "to": "pkg:npm/part-empty@1.0.0"}],
        }
        ev = {**_ev(), "request": {"queries": []}}
        dataset = {
            "schema_version": 1,
            "collector_version": pilot.VERSION,
            "collected_at": "2026-12-12T00:00:00Z",
            "projects": [graph_a, graph_b, graph_c],
            "packages": {
                "pkg:npm/root-a@1.0.0": {"key": {"system": "NPM", "name": "root-a", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "ok", "ids": [], "evidence": dict(ev)}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/root-a@1.0.0"}, "syft_observed": True},
                "pkg:npm/root-b@1.0.0": {"key": {"system": "NPM", "name": "root-b", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "ok", "ids": [], "evidence": dict(ev)}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/root-b@1.0.0"}, "syft_observed": True},
                "pkg:npm/root-c@1.0.0": {"key": {"system": "NPM", "name": "root-c", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "ok", "ids": [], "evidence": dict(ev)}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/root-c@1.0.0"}, "syft_observed": True},
                "pkg:npm/clean@1.0.0": {"key": {"system": "NPM", "name": "clean", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "ok", "ids": [], "evidence": dict(ev)}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/clean@1.0.0"}, "syft_observed": True},
                "pkg:npm/full@1.0.0": {"key": {"system": "NPM", "name": "full", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "ok", "ids": ["GHSA-full"], "evidence": dict(ev)}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/full@1.0.0"}, "syft_observed": True},
                "pkg:npm/part-hit@1.0.0": {"key": {"system": "NPM", "name": "part-hit", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "incomplete", "ids": ["GHSA-partial"], "evidence": dict(ev), "page_evidence": [dict(ev)]}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/part-hit@1.0.0"}, "syft_observed": True},
                "pkg:npm/part-empty@1.0.0": {"key": {"system": "NPM", "name": "part-empty", "version": "1.0.0"}, "mapping": {"repository": "github.com/org/high", "status": "mapped", "candidates": []}, "metadata": {"evidence": ev}, "osv": {"status": "incomplete", "ids": [], "evidence": dict(ev), "page_evidence": [dict(ev)]}, "artifact": {"status": "ok", "registry_purl": "pkg:npm/part-empty@1.0.0"}, "syft_observed": True},
            },
            "scorecards": {
                "github.com/org/high": {"status": "ok", "data": {"score": 8.0, "date": "2026-12-01", "checks": []}, "evidence": {"url": "https://sc", "sha256": "s", "collected_at": "2026-12-12T00:00:00Z"}},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            exp_dir = Path(tmp) / "export"
            pilot.write_json(run_dir / "dataset.json", dataset)
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")

            analysis = pilot.analyze_dataset(dataset, run_dir, 7, 5)
            by_root = {p["root"]: p for p in analysis["projects"]}
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["osv_matched_dependencies"], 2)
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["unknown_osv"], 2)
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["by_depth"]["1"]["osv_matched_dependencies"], 2)
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["by_depth"]["1"]["unknown_osv"], 2)
            self.assertEqual(by_root["pkg:npm/root-b@1.0.0"]["osv_matched_dependencies"], 1)
            self.assertEqual(by_root["pkg:npm/root-b@1.0.0"]["unknown_osv"], 1)
            self.assertEqual(by_root["pkg:npm/root-c@1.0.0"]["osv_matched_dependencies"], 0)
            self.assertEqual(by_root["pkg:npm/root-c@1.0.0"]["unknown_osv"], 1)

            shared = {item["purl"]: item for item in analysis["shared_observed_signals"]}
            self.assertIn("pkg:npm/part-hit@1.0.0", shared)
            self.assertEqual(shared["pkg:npm/part-hit@1.0.0"]["osv_ids"], ["GHSA-partial"])
            self.assertNotIn("pkg:npm/part-empty@1.0.0", shared)

            row = next(r for r in analysis["threshold_sensitivity"] if r["good_at_least"] == 7 and r["low_below"] == 5)
            self.assertEqual(row["eligible_roots"], 3)
            self.assertEqual(row["roots_with_observed_signal"], 2)
            self.assertEqual(row["eligible_roots_with_unknown_osv_results"], 3)

            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(run_dir), "--output", str(exp_dir)]):
                pilot.main()
            exported = pilot.read_json(exp_dir / "dataset.json")
            self.assertNotIn("request", exported["packages"]["pkg:npm/part-hit@1.0.0"]["osv"]["evidence"])
            self.assertNotIn("request", exported["packages"]["pkg:npm/part-hit@1.0.0"]["osv"]["page_evidence"][0])

            calls = []
            all_purls = sorted(dataset["packages"])

            class FakeGQL:
                def __init__(self, endpoint, output):
                    pass

                def call(self, query, variables=None):
                    calls.append((query, variables))
                    if "ingestPackages" in query:
                        return {"ingestPackages": []}
                    if "ingestSources" in query:
                        return {"ingestSources": []}
                    if "ingestHasSourceAts" in query:
                        return {"ingestHasSourceAts": []}
                    if "ingestScorecards" in query:
                        return {"ingestScorecards": []}
                    if "ingestVulnerabilities" in query:
                        return {"ingestVulnerabilities": []}
                    if "ingestCertifyVulns" in query:
                        return {"ingestCertifyVulns": []}
                    return {
                        "packages": [{"namespaces": [{"names": [{"versions": [{"purl": p} for p in all_purls]}]}]}],
                        "IsDependency": [
                            {
                                "id": f"e{i}",
                                "package": {"namespaces": [{"names": [{"versions": [{"purl": edge["from"]}]}]}]},
                                "dependencyPackage": {"namespaces": [{"names": [{"versions": [{"purl": edge["to"]}]}]}]},
                            }
                            for i, edge in enumerate(graph_a["edges"] + graph_b["edges"] + graph_c["edges"])
                        ],
                        "HasSourceAt": [{"id": f"h{i}"} for i in range(len(all_purls))],
                        "scorecards": [{"id": "s1"}],
                        "CertifyVuln": [
                            {"id": "v1", "package": {"namespaces": [{"names": [{"versions": [{"purl": "pkg:npm/full@1.0.0"}]}]}]}, "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-full"}]}},
                            {"id": "v2", "package": {"namespaces": [{"names": [{"versions": [{"purl": "pkg:npm/part-hit@1.0.0"}]}]}]}, "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-partial"}]}},
                        ],
                    }

            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", FakeGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            vuln_call = next(v for q, v in calls if "ingestVulnerabilities" in q)
            self.assertEqual([item["vulnerabilityInput"]["vulnerabilityID"] for item in vuln_call["v"]], ["GHSA-full", "GHSA-partial"])

    def test_collect_and_analyze_end_to_end_pagination_and_incomplete_results(self):
        root_key = {"system": "NPM", "name": "root", "version": "1.0.0"}
        clean_key = {"system": "NPM", "name": "clean", "version": "1.0.0"}
        paged_ok_key = {"system": "NPM", "name": "paged-ok", "version": "1.0.0"}
        inc_hit_key = {"system": "NPM", "name": "inc-hit", "version": "1.0.0"}
        inc_empty_key = {"system": "NPM", "name": "inc-empty", "version": "1.0.0"}
        graph_payload = {
            "nodes": [
                {"versionKey": root_key, "relation": "SELF"},
                {"versionKey": clean_key, "relation": "DIRECT"},
                {"versionKey": paged_ok_key, "relation": "DIRECT"},
                {"versionKey": inc_hit_key, "relation": "DIRECT"},
                {"versionKey": inc_empty_key, "relation": "DIRECT"},
            ],
            "edges": [{"fromNode": 0, "toNode": i} for i in range(1, 5)],
        }
        osv_url = "https://api.osv.dev/v1/querybatch"
        sc_url = pilot.scorecard_url("github.com/org/pkg")
        gp_url = pilot.project_url("github.com/org/pkg")
        osv_round = [0]

        def handler(url, payload=None):
            if url.endswith(":dependencies"):
                return {"status": "ok", "evidence": _ev(url), "data": graph_payload}
            if url.startswith("https://api.deps.dev/v3/systems/"):
                return {
                    "status": "ok",
                    "evidence": _ev(url),
                    "data": {"relatedProjects": [{"projectKey": {"id": "github.com/org/pkg"}, "relationType": "SOURCE_REPO"}]},
                }
            if url == sc_url:
                return {"status": "ok", "evidence": _ev(url), "data": {"score": 8.0, "checks": []}}
            if url == gp_url:
                return {"status": "ok", "evidence": _ev(url), "data": {"scorecard": {"repository": {"name": "github.com/org/pkg"}}}}
            if url == osv_url:
                osv_round[0] += 1
                if osv_round[0] == 1:
                    # Sorted order: clean, inc-empty, inc-hit, paged-ok, root
                    self.assertEqual(
                        [q["package"]["purl"] for q in payload["queries"]],
                        [
                            "pkg:npm/clean@1.0.0",
                            "pkg:npm/inc-empty@1.0.0",
                            "pkg:npm/inc-hit@1.0.0",
                            "pkg:npm/paged-ok@1.0.0",
                            "pkg:npm/root@1.0.0",
                        ],
                    )
                    return {
                        "status": "ok",
                        "evidence": _ev(url, sha256="b1"),
                        "data": {
                            "results": [
                                {},
                                {"next_page_token": "tok-empty"},
                                {"vulns": [{"id": "GHSA-part1"}], "next_page_token": "tok-hit"},
                                {"vulns": [{"id": "GHSA-p1"}], "next_page_token": "tok-ok"},
                                {},
                            ]
                        },
                    }
                self.assertEqual(
                    payload["queries"],
                    [
                        {"package": {"purl": "pkg:npm/inc-empty@1.0.0"}, "page_token": "tok-empty"},
                        {"package": {"purl": "pkg:npm/inc-hit@1.0.0"}, "page_token": "tok-hit"},
                        {"package": {"purl": "pkg:npm/paged-ok@1.0.0"}, "page_token": "tok-ok"},
                    ],
                )
                return {
                    "status": "ok",
                    "evidence": _ev(url, sha256="b2"),
                    "data": {
                        "results": [
                            {"error": "continuation failed"},
                            {"error": "continuation failed"},
                            {"vulns": [{"id": "GHSA-p2"}, {"id": "GHSA-p1"}]},
                        ]
                    },
                }
            raise AssertionError(f"Unexpected URL {url}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [root_key]}), encoding="utf-8")
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}), encoding="utf-8")
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=PayloadAwareMockHTTP(handler)), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "skip"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)

            dataset = pilot.read_json(out_dir / "dataset.json")
            analysis = pilot.read_json(out_dir / "analysis.json")
            pkgs = dataset["packages"]
            self.assertEqual(pkgs["pkg:npm/clean@1.0.0"]["osv"]["status"], "ok")
            self.assertEqual(pkgs["pkg:npm/clean@1.0.0"]["osv"]["ids"], [])
            self.assertEqual(pkgs["pkg:npm/paged-ok@1.0.0"]["osv"]["status"], "ok")
            self.assertEqual(pkgs["pkg:npm/paged-ok@1.0.0"]["osv"]["ids"], ["GHSA-p1", "GHSA-p2"])
            self.assertEqual(pkgs["pkg:npm/inc-hit@1.0.0"]["osv"]["status"], "incomplete")
            self.assertEqual(pkgs["pkg:npm/inc-hit@1.0.0"]["osv"]["ids"], ["GHSA-part1"])
            self.assertEqual(pkgs["pkg:npm/inc-empty@1.0.0"]["osv"]["status"], "unknown")
            self.assertIsNone(pkgs["pkg:npm/inc-empty@1.0.0"]["osv"]["ids"])

            proj = analysis["projects"][0]
            self.assertEqual(proj["osv_matched_dependencies"], 2)
            self.assertEqual(proj["unknown_osv"], 2)
            self.assertEqual(proj["by_depth"]["1"]["osv_matched_dependencies"], 2)
            self.assertEqual(proj["by_depth"]["1"]["unknown_osv"], 2)
            row = next(r for r in analysis["threshold_sensitivity"] if r["good_at_least"] == 7 and r["low_below"] == 5)
            self.assertEqual(row["roots_with_observed_signal"], 1)
            self.assertEqual(row["eligible_roots_with_unknown_osv_results"], 1)


if __name__ == "__main__":
    unittest.main()
