# Design log

Build notes that do not change the plan. Changes to plan v3 are recorded in `amendments.md`.

- Notebook 00 (24 December 2026): repository layout, commit tool, configuration, the deterministic core
  (`records.py`, `checker.py`, `engine.py`, `calibrate.py`, `metrics.py`), the 20-entity fixture, tests, plan v3 and
  amendment 0. CPU, no model calls. The exact-arithmetic checks that reviewed plan v2 are kept as
  `tests/independent_checks.ipynb`; their assertions are ported to `tests/test_calibrate.py` and `tests/test_engine.py`.
- Notebook 01 (25 December 2026): dataset fetch with manifest (Kaggle API, public S3, GitHub), the opsdesk suite
  (`src/suite/`: sources, records_gen, build) and the attack transforms (`src/attacks.py`), stored under
  `records/suite/` with the locked split and one pre-drawn mixture variant per entity; tests for the builder and the
  transforms. CPU, no model calls. Amendment 1 records the source changes.
- Notebook 02 (25 December 2026): `src/serving.py` (vLLM server, one model at a time), `src/assessor.py` (prompts,
  views, record store, runners), `src/analysis.py` (replay: quality gate, decisions, transitions); the pilot on the
  100 development entities, 600 calls, GPU (any card). Amendment 2 records the serving and pilot design; its
  outcome paragraph is appended by the notebook from the numbers.
- Notebook 02, second pass (25 December 2026): the first pass failed the clean-quality gate (AUROC 0.649 and 0.681);
  amendment 3 records the three causes found in the stored answers (predicate spelling, list-valued fields, no
  reading guide) and the fixes: `records.normalise_predicate`, typed comparison in `checker._compare`, the evidence
  guide in `assessor.SYSTEM`. Checker version 2, runtime version 2; all 600 pilot calls recorded again.
