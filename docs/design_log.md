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
- Amendment 4 and notebook 03 (25 December 2026): `src/replay.py` (bank of checked attestations, arms, family tables,
  calibration and certificate, re-splits, Lemma 1 counts, step-up sources, relay) dry-run end to end on a stub copy of
  the main grid before recording; CTI in every view; strict cutoffs; B0 isolate-only and the replica without DENY as
  a second calibrated comparator; variant label out of the call key; max_tokens 800 with token, latency and finish
  reason per record. Notebook 03 records the main grid: 5,828 distinct views x 2 models x 2 prompts = 23,312 calls.
- Notebook 06 (25 December 2026): diversity grid on 100 malicious and 100 benign calibration entities (amendment 5);
  `replay.diversity_ids`, `replay.partition_view`, `replay.partition_results`; system text in the user turn for Gemma
  and Mistral; a 4,096-token fallback context in `serving.Server`. Second session: vLLM refuses float16 for Gemma-2
  (numerical instability of the model), so Gemma-2 is served in bfloat16 (`serving.DTYPE`); every other model stays in
  float16. The Qwen and Llama records of the first session are kept and not called again.
- Notebooks 04, 05, 07, 08, 09 (CPU replays): `replay.arm_aggregator`, `replay.arm_switch` and `replay.path_counts`
  for the ablations; every arm calibrated separately by Learn-then-Test in notebook 08, whose selected pairs notebooks
  09, 10 and 12 read.
- Notebook 11 (25 December 2026): `src/baselines.py` (spotlighting renderer, StruQ-style renderer, SecAlign messages,
  injection detector with a stored verdict cache, judge prompt and parser, `record_messages`); prompt renderers are
  part of the prompt hash; `serving.Server` takes a port and a memory share so two servers can share a card;
  `replay.BaselineBank` and `replay.baseline_arms` for notebook 12 (amendment 6).
- Notebook 11b (26 December 2026): `src/transfer.py` (Anthropic Messages API runner with token accounting and a
  spending cap enforced before each chunk, an offline stand-in, the declared transfer set); config sets
  `API_TRANSFER_MODEL` to `claude-haiku-5-5` with its published prices (amendment 10).
- Notebook 14 (26 December 2026): `src/paper_figures.py` (Figures 1 to 7 at 600 dpi as PNG and PDF, Tables 1 to 4 as
  csv and tex); the worked examples of Figures 2 and 3 are chosen by fixed rules on the calibration split.
- Notebooks 21, 21b, 21c (27 and 28 December 2026): the online two-risk control of Part III, CPU replay from the
  record store (amendment 19). Notebook 22 (28 December 2026): Claude Haiku on both suites, the panel of four and
  Haiku alone (amendment 20). Notebook 15b (28 December 2026): Meta-SecAlign-8B as B4 on notebook 11's units.
- Notebook 21d (28 December 2026): Proposition 8(ii) repaired (time-uniform audit brackets, exact overshoots), the
  bound columns of reports 21, 21b and 21c recomputed in place, segment rates after each event, Figure 11 refreshed
  (amendment 21). CPU, no model calls.
- Notebook 21e (28 December 2026): the online rule across malicious prevalence, the isolate limit at low prevalence and
  the per-entity union over the declared families (amendment 22); Figure 12. CPU, no model calls.
- Notebook 23 (28 December 2026): the evidence-only second look recorded for every entity of suite v1 and every window
  of suite v2.2 (primary panel, GPU), the ladder S3-SL and the ablation S3-EO calibrated and tested beside S3
  (amendment 23). `src/paper_figures.py`: Figure 13, ScoreBound in the O-RAN control loops (drawn from the measured
  costs of Table 3; committed with the next CPU notebook).
- Notebook 24 (28 December 2026): Figure 13 and the locked test by O-RAN attack class and entity kind (amendment 24),
  CPU, replay only.
- Notebook 20 (28 December 2026): the floor rules on 5G-NIDD flows, unchanged (amendment 25); CPU, no model call.
- Notebook 20b (28 December 2026): direction and Argus state in the 5G-NIDD records; the floor under three readings of
  "syn-only" (amendment 26); CPU, no model call.
