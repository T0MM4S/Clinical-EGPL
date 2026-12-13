(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Alerts = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function need(cond, msg) { if (!cond) throw new TypeError("formatIncidentPanel: " + msg); }
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const copy = (x) => JSON.parse(JSON.stringify(x));

  function formatIncidentPanel(detectDoc, reportDoc, ruleCatalog) {
    need(isObj(detectDoc), "detectDoc must be an object");
    need(isObj(reportDoc), "reportDoc must be an object");
    need(Array.isArray(ruleCatalog), "ruleCatalog must be an array");
    need(Array.isArray(detectDoc.rules), "detectDoc.rules must be an array");
    need(isObj(detectDoc.matches_by_rule), "detectDoc.matches_by_rule must be an object");
    need(isObj(reportDoc.summary), "reportDoc.summary must be an object");
    const inc = detectDoc.incident === undefined ? null : detectDoc.incident;
    need(inc === null || isObj(inc), "detectDoc.incident must be an object or null");
    if (inc !== null) {
      for (const k of ["timeline", "recommended_actions", "affected_actor_ids", "rules"])
        need(Array.isArray(inc[k]), "detectDoc.incident." + k + " must be an array");
    }

    const sevReport = reportDoc.summary.incident_severity === undefined ? null : reportDoc.summary.incident_severity;
    const sevDetect = inc === null ? null : inc.severity;
    if (sevReport !== sevDetect)
      throw new Error("incident severity mismatch: report " + sevReport + " vs detect " + sevDetect);
    if (reportDoc.summary.security_matches !== detectDoc.n_matches)
      throw new Error("security_matches mismatch: report " + reportDoc.summary.security_matches +
        " vs detect n_matches " + detectDoc.n_matches);
    if (reportDoc.scenario !== detectDoc.scenario)
      throw new Error("scenario mismatch: report " + reportDoc.scenario + " vs detect " + detectDoc.scenario);

    const ruleRows = detectDoc.rules.map(function (r) {
      const entry = ruleCatalog.find(function (c) { return c && c.title === r.title; });
      if (!entry) throw new Error("rule not in catalog: " + r.title);
      const n = detectDoc.matches_by_rule[r.title] ?? 0;
      return {
        title: r.title,
        mitreTechnique: entry.mitre_id + " " + entry.mitre_name,
        mitreId: entry.mitre_id,
        level: r.level,
        matched: n > 0,
        matchCount: n,
        id: r.id,
        description: r.description,
      };
    });

    let incident = null;
    if (inc !== null) {
      incident = {
        id: inc.incident_id,
        severity: inc.severity,
        timeline: copy(inc.timeline),
        recommendedActions: copy(inc.recommended_actions),
        recommendedAction: inc.recommended_actions.join(" "),
        affectedActors: copy(inc.affected_actor_ids),
        chainStatus: inc.chain_status == null ? null : copy(inc.chain_status),
        rules: copy(inc.rules),
      };
      // Phase 5: chains that span more than one plane. Present only in scenarios that have one.
      if (detectDoc.correlated_incidents !== undefined) {
        need(Array.isArray(detectDoc.correlated_incidents), "detectDoc.correlated_incidents must be an array");
        incident.correlated = detectDoc.correlated_incidents.map(function (c) {
          need(isObj(c) && Array.isArray(c.chain_stages), "each correlated incident needs a chain_stages array");
          return { id: c.incident_id, severity: c.severity, stages: copy(c.chain_stages) };
        });
      }
    }
    return { ruleRows: ruleRows, incident: incident };
  }

  return { formatIncidentPanel: formatIncidentPanel };
});
