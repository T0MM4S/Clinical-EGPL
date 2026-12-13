import test from "node:test";
import assert from "node:assert/strict";
import Alerts from "../../web/alerts.js";
import { loadEmbeddedScenario, loadRuleCatalog } from "./helpers.mjs";

const { formatIncidentPanel } = Alerts;
const catalog = loadRuleCatalog();
const load = (n) => { const s = loadEmbeddedScenario(n); return [s["05_detect"], s["06_report"]]; };
const clone = (x) => JSON.parse(JSON.stringify(x));
const matchedTitles = (p) => p.ruleRows.filter((r) => r.matched).map((r) => r.title).sort();
function deepFreeze(o) { if (o && typeof o === "object" && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); } return o; }

for (const name of ["clean_catch", "adl_near_miss"]) {
  test(`${name}: no incident, nothing matched`, () => {
    const [d, r] = load(name);
    const p = formatIncidentPanel(d, r, catalog);
    assert.deepEqual(Object.keys(p).sort(), ["incident", "ruleRows"]);
    assert.equal(p.incident, null);
    assert.equal(p.ruleRows.length, 6);
    assert.ok(p.ruleRows.every((x) => x.matched === false && x.matchCount === 0));
    assert.deepEqual(p.ruleRows.map((x) => x.title), d.rules.map((x) => x.title));
  });
}

test("insider_breach: high incident, two rules matched", () => {
  const [d, r] = load("insider_breach");
  const p = formatIncidentPanel(d, r, catalog);
  assert.equal(p.incident.severity, "high");
  assert.equal(p.incident.id, d.incident.incident_id);
  assert.deepEqual(matchedTitles(p), ["Bulk Telemetry Exfiltration By One Account", "Off-Ward Access To Patient Monitoring Data"]);
  const off = p.ruleRows.find((x) => x.title === "Off-Ward Access To Patient Monitoring Data");
  assert.equal(off.mitreTechnique, "T1078 Valid Accounts");
  assert.equal(off.mitreId, "T1078");
  assert.equal(off.matchCount, 35);
  assert.equal(p.incident.recommendedActions.length, 2);
  assert.equal(p.incident.recommendedAction, d.incident.recommended_actions.join(" "));
  assert.deepEqual(p.incident.affectedActors, ["u-nurse-01"]);
  assert.deepEqual(p.incident.chainStatus, d.incident.chain_status);
});

test("audit_tamper: critical, chain rule matched, synthetic timeline entry", () => {
  const [d, r] = load("audit_tamper");
  const p = formatIncidentPanel(d, r, catalog);
  assert.equal(p.incident.severity, "critical");
  assert.deepEqual(matchedTitles(p), ["Audit Log Chain Integrity Failure"]);
  assert.ok(p.incident.timeline.some((e) => e.event_id === "meta-tamper" && e.synthetic === true));
});

test("pure: frozen inputs, outputs are copies", () => {
  const [d, r] = load("insider_breach");
  const fd = deepFreeze(clone(d)), fr = deepFreeze(clone(r)), fc = deepFreeze(clone(catalog));
  const p = formatIncidentPanel(fd, fr, fc);
  assert.deepEqual(fd, d);
  assert.notEqual(p.incident.timeline, fd.incident.timeline);
  assert.notEqual(p.incident.rules, fd.incident.rules);
  assert.notEqual(p.incident.chainStatus, fd.incident.chain_status);
  assert.deepEqual(formatIncidentPanel(fd, fr, fc), p);
});

test("consistency checks throw", () => {
  const [d, r] = load("insider_breach");
  const r1 = clone(r); r1.summary.incident_severity = "critical";
  assert.throws(() => formatIncidentPanel(d, r1, catalog), /severity/);
  const r2 = clone(r); r2.summary.security_matches = 1;
  assert.throws(() => formatIncidentPanel(d, r2, catalog), /security_matches/);
  const r3 = clone(r); r3.scenario = "other";
  assert.throws(() => formatIncidentPanel(d, r3, catalog), /scenario/);
  const [cd, cr] = load("clean_catch");
  const cr2 = clone(cr); cr2.summary.incident_severity = "high";
  assert.throws(() => formatIncidentPanel(cd, cr2, catalog), /severity/);
});

test("bad inputs throw TypeError", () => {
  const [d, r] = load("insider_breach");
  assert.throws(() => formatIncidentPanel(null, r, catalog), TypeError);
  assert.throws(() => formatIncidentPanel(d, null, catalog), TypeError);
  assert.throws(() => formatIncidentPanel(d, r, null), TypeError);
  assert.throws(() => formatIncidentPanel(d, r, {}), TypeError);
  const d1 = clone(d); delete d1.rules;
  assert.throws(() => formatIncidentPanel(d1, r, catalog), TypeError);
  const d2 = clone(d); delete d2.matches_by_rule;
  assert.throws(() => formatIncidentPanel(d2, r, catalog), TypeError);
  const r1 = clone(r); delete r1.summary;
  assert.throws(() => formatIncidentPanel(d, r1, catalog), TypeError);
  const d3 = clone(d); delete d3.incident.timeline;
  assert.throws(() => formatIncidentPanel(d3, r, catalog), TypeError);
});

test("rule title missing from catalog throws naming it", () => {
  const [d, r] = load("insider_breach");
  const c = catalog.filter((x) => x.title !== "Repeated Break-Glass Access By One Account");
  assert.throws(() => formatIncidentPanel(d, r, c), /Repeated Break-Glass Access By One Account/);
});

test("kill_chain: a correlated critical incident lists its stages in time order across three planes", () => {
  const [d, r] = load("kill_chain");
  const p = formatIncidentPanel(d, r, catalog);
  assert.equal(p.incident.correlated.length, 1);
  const c = p.incident.correlated[0];
  assert.equal(c.severity, "critical");
  assert.deepEqual(c.stages.map((s) => s.plane), ["access", "sensor", "integrity"]);
  assert.deepEqual(c.stages.map((s) => s.timestamp), [...c.stages.map((s) => s.timestamp)].sort());
  assert.equal(c.id, d.correlated_incidents[0].incident_id);
});

test("scenarios without a cross-plane chain carry no correlated key at all", () => {
  for (const name of ["insider_breach", "audit_tamper", "camera_freeze"]) {
    const [d, r] = load(name);
    assert.equal("correlated" in formatIncidentPanel(d, r, catalog).incident, false, name);
  }
});

test("a malformed correlated_incidents value is refused", () => {
  const [d, r] = load("kill_chain");
  assert.throws(() => formatIncidentPanel({ ...d, correlated_incidents: "nope" }, r, catalog), /correlated_incidents/);
  assert.throws(() => formatIncidentPanel({ ...d, correlated_incidents: [{}] }, r, catalog), /chain_stages/);
});
