# Dashboards

Optional exports from the Wazuh dashboard — not required to complete any incident, but useful
portfolio evidence that you configured the SIEM's investigation surface yourself rather than only
reading raw alerts.

**Nothing is here yet — REQUIRES LOCAL VERIFICATION.**

## What's worth exporting once the lab is running

- A saved search or dashboard view filtered to BlueWatch's custom rule range (`100010`–`100019`).
- A screenshot of the *Security Events* view during one incident's alert (referenced from that
  incident's entry in `evidence/`).
- If you build one: a custom visualization (e.g., alerts-over-time, or a breakdown by rule ID) —
  Wazuh's dashboard is OpenSearch Dashboards underneath, so anything you can build there exports
  the same way.

## How to export

Wazuh's dashboard (OpenSearch Dashboards) supports exporting a saved object (dashboard, search, or
visualization) as NDJSON from **Stack Management → Saved Objects → Export**. Save that file here
alongside a screenshot — the NDJSON is what would let someone rebuild the exact view; the
screenshot is what a reader actually looks at.
