# Amendments to plan v3

Every change to plan v3 after it was written is recorded here, with its reason, before the notebook that depends on it
is run. Plan v3 itself (`docs/plan_v3.md`) is not edited.

## Amendment 0 (notebook 00, 24 December 2026): decisions made while building the deterministic core

1. **Realism route R2 and notebook 13 dropped.** The paper is built from public data only (route R1). No exported
   testbed streams are requested from anyone; the NIST TN 2311 blueprint deployment is one sentence of future work.
   The paid transfer check of Section 5.2 moves from notebook 13 to notebook 11, as an extra arm on 300 test
   entities, with `config.API_TRANSFER_MODEL` left unset (the paid cells are skipped) until the model and the spend
   cap are chosen; the default cap is 5 USD.
2. **Section 8 defaults adopted.** Names ScoreBound, scorebound-research, SCOREBOUND_Research, opsdesk; alpha 0.05
   primary and 0.01 exploratory, beta 0.05, delta 0.10; the primary panel is Qwen2.5-7B-Instruct with the plain
   prompt, Qwen2.5-7B-Instruct with the checklist prompt and Llama-3.1-8B-Instruct with the plain prompt, fixed here
   before any recording.
3. **Notebook 00 scope.** The deterministic core (record schema, checker, engine, calibration, metrics) with its
   tests and a 20-entity fixture; the suite builders from the datasets and the attack transforms arrive with
   notebook 01, with their own tests.
4. **Claim schema made concrete.** Predicates are `eq`, `ne`, `ge`, `le` and `in` over the typed fields listed per
   record kind in `config.TYPED_FIELDS`; a claim on any other field, on free text, or on a record outside the
   receiving view is unknown. Anomaly evidence is a supported claim on an operator record that meets one of the
   predicates in `config.ANOMALY_CLAIMS`; on an alert summary it is an anomalous category, not an alert count, so
   informational alerts on a healthy entity are never anomaly evidence.
5. **Floor rules made concrete.** Seven rules with fixed levels (`config.FLOOR_RULES`): high-confidence anomalous
   alert 0.90, sensitive host rule 0.80, lifecycle violation 0.70, scan pattern 0.60, suspicious port with volume
   0.60, medium-confidence anomalous alert 0.50, burst of anomalous alerts 0.40. The levels are design constants
   and are not tuned on data; the same rules are the rules-only baseline B0.
6. **Domain views made concrete** (`config.VIEW_KINDS`). Every view holds the flow summary, alert summary and
   lifecycle record, so an allow can be supported in any domain; the detail records differ (host events only in
   core, CTI only in security), which is what relay re-verification tests.
7. **Quorum.** An allow needs at least two known votes (`N_MIN = 2`); an isolate needs none, because the floor's own
   fired rule is anomaly evidence and must be able to isolate on its own.
8. **Replica details.** Zone thresholds follow the published examples, 0.70 for the low-sensitivity zone (RAN) and
   0.85 for the high-sensitivity zones (core, security); the comparator isolates when no core assessor answers
   (the published fail-safe default) and allows when the confidence-weighted risk is at most 1 minus tau, ties
   included. A trusting relay engine takes the peer's score as a known vote and the peer's evidence as sufficient;
   a re-verifying engine runs the checker on the forwarded claims against its own view.
