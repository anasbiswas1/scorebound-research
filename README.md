# scorebound-research

ScoreBound (working name): certified risk attestation for agent-assessed zero-trust access in 6G. In the published
agentic zero-trust designs, language-model agents read logs, tickets, telemetry notes and threat intelligence about
an entity (an xApp, a user device, a network function, a slice tenant) and return a risk score; the policy engine
fuses the scores and decides allow, step-up or isolate. Text planted where those agents read it can make the engine
itself grant access to a malicious entity, or isolate a healthy one. ScoreBound makes every attestation cite the
records it rests on; a deterministic checker verifies each claim against the integrity-protected typed fields of the
operator's own records, enforces a risk floor from fixed rules, refuses to let an unknown vote move a decision away
from step-up, and checks that the action about to execute has the evidence it needs. The allow and isolate cutoffs
are calibrated by Learn-then-Test over one declared sequence of cutoff pairs, so the laundered-allow rate and the
collateral isolation rate stay below stated limits with stated probability.

## Layout
- `notebooks/` numbered, independently runnable; each ends with the standard commit cell
- `src/` shared modules; `config.py` holds every path, constant and seed namespace
- `records/` recorded assessor attestations keyed by content hash (record once, replay many)
- `reports/` result files written by the notebook that produced them
- `figures/` paper figures
- `docs/` the research plan (`plan_v3.md`), its amendments (`amendments.md`) and the design log
- `tests/` CPU tests (`python -m pytest -q tests`); `independent_checks.ipynb` holds the exact-arithmetic checks
  of the calibration and decision rules that the plan's review produced

The opsdesk suite is built from public data (5G-NIDD, CSE-CIC-IDS2018, LID-DS, the MITRE ATT&CK STIX bundle)
inside a simulated multi-domain operations desk with ground truth. Raw datasets stay outside the repository; only
the built records, recorded attestations and results are stored.

## License
MIT
