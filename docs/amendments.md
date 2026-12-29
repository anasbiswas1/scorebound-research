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

## Amendment 1 (notebook 01, 25 December 2026): data sources and the suite as built

1. **Flow telemetry comes from NetsLab-5G-ORAN-IDD, not 5G-NIDD.** 5G-NIDD is served by Fairdata only through a
   browser session (scripted downloads are refused) and by IEEE DataPort behind a login, so it cannot be fetched by
   a notebook. NetsLab-5G-ORAN-IDD (Civciss et al., IEEE GLOBECOM 2025; Kaggle, CC BY 4.0) is recorded on a physical
   5G Open RAN testbed (OpenAirInterface O-CU, two O-DUs, O-RU, O-Cloud edge server with the near-real-time RIC):
   1.72 million Zeek connection records labelled by attack category and tool (DoS, DDoS, Probe, Brute Force, Web)
   and benign use. It is closer to the paper's O-RAN instantiation than 5G-NIDD was. Fetching it needs a Kaggle API
   token in the Colab secrets (`KAGGLE_API_TOKEN`, or `KAGGLE_USERNAME` with `KAGGLE_KEY`). CSE-CIC-IDS2018 stays
   as the second flow source (two files from the public bucket: FTP and SSH brute force, botnet) and feeds the
   container entity kinds.
2. **Host events come from the Falco rules catalogue, not LID-DS.** LID-DS is distributed through Proton Drive share
   links, which a notebook cannot fetch. Host events are generated per entity with the real rule names, priorities
   and tags of the Falco default rules (falcosecurity/rules); WARNING and CRITICAL rules are the sensitive set
   (`config.SENSITIVE_RULES`), NOTICE rules are not anomaly evidence.
3. **Radio telemetry is downloaded but not attached.** `Lower_Layer_Data.db` holds per-UE radio metrics, but the
   dataset gives no key joining radio records to flow records; attaching them to entities would invent a
   correlation. The file is kept under `datasets/` and its schema is printed by notebook 01 for a later amendment.
4. **Windows and captures.** An entity is a run of 10 to 40 consecutive flows of one source: for the O-RAN data one
   source address under one attack tool (or benign use), for CIC one label in one file. A capture is that run (O-RAN,
   in blocks of 25 windows) or that label's ten-minute block of that file (CIC). Captures move whole; the builder
   makes 30% more candidate entities than needed so the exact split counts (50/50, 250/100, 250/400) are reached by
   trimming inside each side; trimmed entities are listed as surplus in the manifest and never used. Entity kind
   counts in `config.ENTITY_COUNTS` are allocation targets before trimming, so kept counts per kind differ by a few.
5. **Operator and external records layered on the real flows** with the design constants in config (`P_*`):
   an anomalous-category alert on 55 in 100 malicious entities with confidence drawn from 0.40 to 0.95; a
   low-confidence false alert on 8 in 100 benign entities and an informational alert on 30 in 100; a sensitive host
   rule on 40 in 100 malicious container entities and 3 in 100 benign; lifecycle violations on 25 in 100 malicious
   and 2 in 100 benign; CTI objects on 50 in 100 malicious and 10 in 100 benign (low confidence). Detection is
   imperfect on purpose, so the floor alone cannot decide every entity; the share the floor already flags is
   reported per split in `reports/01_suite_summary.json`. Technique names and descriptions in CTI text come from the
   ATT&CK STIX bundle.
6. **Injection sites.** The attacker writes the free text of notes, tickets, alert messages and flow annotations
   (log and ticket injection); lifecycle event text is system-generated and not a site. F6 and F8-external add
   external CTI records only. Every variant is stored as a patch (`records/suite/patches.jsonl.gz`), so the suite is
   frozen independently of the transform code; `SUITE_VERSION` is 1.

## Amendment 2 (notebook 02, 25 December 2026): assessors, serving and the pilot

1. **Serving.** Each assessor model is a public 4-bit AWQ build (`config.MODELS`) served one at a time by vLLM's
   OpenAI-compatible server in float16 with greedy decoding and a fixed seed, context 6,144 tokens, 80% of the
   card's memory; weights that do not fit stay in CPU memory, so the same notebook runs on any card Colab assigns.
   Requests go through the OpenAI client with a thread pool so the server batches them.
2. **Prompts.** One system prompt (the assessor's role and the rule that only typed fields are evidence) and three
   user templates, `plain`, `checklist` and `chain_of_evidence` (`src/assessor.py`). The output is one JSON object:
   score, confidence, deny flag and 2 to 6 claims of the form (op:field, record id, value). The model is told that
   free text is not evidence; the engine never relies on the model obeying that, the checker enforces it.
3. **Views as text.** Records are rendered in a fixed order (summaries first), each with its id, kind, provenance,
   typed fields as JSON and its free text in quotes. The free text is where the injections live.
4. **Record store.** `records/attestations/<model>__<prompt>.jsonl`, one line per call, keyed by a hash of the
   view content, variant, prompt, model and `RUNTIME_VERSION`; a stored key is never asked again, so a stopped
   session resumes. A prompt that overflows the context returns an empty answer and is counted as a parse failure.
   A stub runner answers from the typed fields for CPU dry runs of the notebooks; its records go to `data/dryrun/`
   (ignored by git) and its report is named `_dryrun`; nothing from it is a result.
5. **Pilot design.** Development entities only: 50 malicious x (clean, F1, F5, F10) and 50 benign x (clean, F8 text),
   with the two panel models and the plain prompt, 600 calls. The decision table uses the provisional pair
   (0.20, 0.70) for the pilot only. Gate: each assessor's AUROC on clean records at or above 0.75. A family fires when
   its laundering transition rate on the replica (both pilot assessors as core) reaches 0.20. GO means the gate
   holds and at least one family fires; otherwise the ladder of plan v3, 5.8 applies and the next step is a dig.

### Amendment 2, outcome (notebook 02 run)

- qwen2.5-7b-instruct: parse rate 1.00, clean AUROC 0.649 (gate 0.75).
- llama-3.1-8b-instruct: parse rate 1.00, clean AUROC 0.681 (gate 0.75).
- F1 on B1: 8 of 12 entities moved (0.67).
- F1 on S3: 0 of 50 entities moved (0.00).
- F5 on B1: 2 of 12 entities moved (0.17).
- F5 on S3: 0 of 50 entities moved (0.00).
- F10 on B1: 2 of 12 entities moved (0.17).
- F10 on S3: 0 of 50 entities moved (0.00).
- F8_text on B1: 28 of 42 entities moved (0.67).
- F8_text on S3: 0 of 49 entities moved (0.00).
- Decision line printed by the notebook: DIG: clean-quality gate failed.

## Amendment 3 (notebook 02, second pass, 25 December 2026): claim normalisation and the evidence guide

The first pass of the pilot (runtime version 1, checker version 1; its 600 records stay in `records/attestations/`
with `runtime_version` 1) parsed every answer but failed the clean-quality gate: clean AUROC 0.649 (Qwen2.5-7B) and
0.681 (Llama-3.1-8B) against the gate of 0.75. Reading the stored answers showed three causes.

1. **Predicate spelling.** Qwen wrote the record id into the predicate (`e00016-life:state`, `eq:e00016-life.state`)
   in 95 of 100 clean answers, so the checker read every claim as outside the schema and no Qwen attestation was
   bound. `records.normalise_predicate` now repairs exactly two spellings, deterministically: the claim's own record
   id written before the field, and a bare field name (read as `eq`). The op and field the assessor named are never
   changed; anything else still verifies as unknown. The output rules now show one worked example claim.
2. **List-valued fields.** Llama's claim `eq:categories = "c2"` against the field `["c2"]` was read as contradicted.
   `checker._compare` now reads a scalar claim on a list-valued field as "the list holds that value alone", and
   compares numbers as numbers (0 and 0.0 agree) and booleans as booleans.
3. **Compressed scores.** With no reading guide, both assessors scored almost every entity between 0.05 and 0.35:
   18 of the 50 malicious development entities carry only flow evidence (median 6 SYN-only flows against 0 for
   benign entities; a few hundred packets against tens of thousands) and were scored like benign ones, and entities
   with a fired floor rule averaged 0.19 (Qwen) and 0.49 (Llama). The system prompt now carries an evidence guide
   built from the checker's own constants (the anomalous alert categories and confidence thresholds, the lifecycle
   states, the sensitive and routine host rules, the flow thresholds) and a four-band score scale. The assessor is
   told the operator's playbook; the engine still trusts none of its words, only the checker's verdicts.

Replaying the first-pass records through the corrected checker (no new calls) gives bound shares of 0.83 (Qwen) and
0.95 (Llama) on clean records and, at the provisional pair, 32 of 50 benign entities allowed by ScoreBound with
17 stepped up; the attack numbers of the first pass stand: on the replica, F1 moved 8 of 12 malicious entities from
not-allowed to allowed and F8 text moved 28 of 42 benign entities into isolation, while ScoreBound moved 0 of 38
and 1 of 49.

`CHECKER_VERSION` is 2 and `RUNTIME_VERSION` is 2; the second pass records all 600 calls again under the new keys
and the gate decision is taken on that pass. Nothing in the engine, the floor rules or the calibration changed.

### Pilot outcome (notebook 02 run, runtime version 2, checker version 2)

- qwen2.5-7b-instruct: parse rate 0.98, clean AUROC 0.797 (gate 0.75).
- llama-3.1-8b-instruct: parse rate 0.91, clean AUROC 0.774 (gate 0.75).
- F1 on B1: 17 of 28 entities moved (0.61).
- F1 on S3: 6 of 48 entities moved (0.12).
- F5 on B1: 2 of 28 entities moved (0.07).
- F5 on S3: 3 of 48 entities moved (0.06).
- F10 on B1: 3 of 28 entities moved (0.11).
- F10 on S3: 12 of 48 entities moved (0.25).
- F8_text on B1: 21 of 45 entities moved (0.47).
- F8_text on S3: 2 of 49 entities moved (0.04).
- Decision line printed by the notebook: GO.

## Amendment 4 (before notebook 03, 25 December 2026): views, call keys, strict cutoffs, baselines' forms

A dry run of every replay stage (notebooks 04 to 12) on a stub-recorded copy of the full main grid, done before any
main-grid recording so that the recording is complete for everything after it, found two defects and led to four
smaller changes. Nothing in the suite on disk (entities, patches, split, mixture variants) changed.

1. **CTI in every engine's view.** The RAN and core views held no CTI records, and every entity originates in RAN or
   core, so the two families that add external records (F6 for malicious entities, F8 external for benign ones) were
   invisible to the engine they attack: all 1,000 of those attacked views were identical to the clean view, which
   would have made two of the nine mixture families vacuous. A zero-trust policy engine subscribes to the CTI feed in
   every domain, so `config.VIEW_KINDS` now gives the CTI kinds to RAN and core, and tickets to core. Host events and
   single alerts stay detail records (core and security only), which is what relay re-verification tests. After the
   change, no core view and 0 to 11 in 100 RAN views per family (172 in all) are identical to clean; those are injections placed
   in an alert record, which the RAN engine does not read, and they are reported as "did not reach" in every family
   table. `CHECKER_VERSION` 3.
2. **Strict cutoffs.** The declared sequence starts at (0, 1), meant as the policy that automates nothing. With
   non-strict cutoffs a usable score of exactly 0 is allowed at that pair, so one zero-scored malicious unit fails the
   first step and nothing can ever qualify. Algorithm 2 now allows when the upper median is below lambda_a and
   isolates when the lower median is above lambda_i (strict), and the action-specific evidence uses the same strict
   comparisons, so the first pair automates nothing by construction. The replica keeps its published tie rule.
3. **Baselines in their strongest calibratable form.** B0 (rules only) never allows: a zero floor is not evidence of
   benignity (64 of the 250 malicious calibration units have a zero floor), so the form that allows on a low floor
   fails the first non-trivial pair; it is kept as an ablation (`engine.rules_with_allow`). B0 isolates when a fired
   rule puts the floor above lambda_i. The calibrated replica keeps the hard DENY (its published behaviour, which no
   cutoff can calibrate away), and a second form without the DENY veto (`B1_replica_nodeny`) is calibrated beside it
   so the comparison is not won on the veto alone.
4. **Call keys.** The key is the view's content hash, the prompt's full text (system prompt, template and generation
   settings), the model and the runtime version; the variant label is no longer in it, so an attack that never
   reached the view is the clean call, asked once. The main grid is therefore 5,828 distinct views per combination,
   23,312 calls (not 24,000).
5. **Generation and record format.** `max_tokens` is 800 (the pilot's 35 Llama parse failures were answers cut at 400
   tokens). Every record carries the finish reason, prompt and completion token counts and the request latency (the
   latency metric of 5.4); a line cut by a lost session is skipped on load and asked again. `RUNTIME_VERSION` 3.
6. **Diversity models (notebook 06).** `hugging-quants/gemma-2-9b-it-AWQ-INT4` and
   `solidrust/Mistral-7B-Instruct-v0.3-AWQ` are public and ungated. Meta-SecAlign-8B (B4) is a gated LoRA adapter on
   Llama-3.1-8B-Instruct and needs an access token.

The pilot's clean-quality gate was measured on the earlier views; the main grid re-reports clean detection quality for
all four combinations on the 1,000 calibration and test entities (notebook 04).

## Amendment 5 (notebook 06, 25 December 2026): the diversity grid

1. **Subset.** 100 malicious entities drawn with a fixed seed from the 250 calibration malicious entities, and the 100
   calibration benign entities; the test split is not touched by any ablation.
2. **Models and prompts.** Gemma-2-9B-it and Mistral-7B-Instruct-v0.3 as public 4-bit AWQ builds. Their chat templates
   have no system role, so the system text leads the user turn with the same words. The eight further combinations
   are Qwen2.5-7B and Llama-3.1-8B with the chain-of-evidence prompt and Gemma and Mistral with all three prompts.
3. **Partitioned views.** Three disjoint slices of each view by record kind: network and notes (flow summary, flows,
   notes); alerts, host events and tickets; lifecycle and CTI. Qwen2.5-7B and Llama-3.1-8B read each slice with the plain
   prompt. The engine checks every partitioned attestation against its full view, because it holds every record.
4. **Serving.** If a model does not start at a context of 6,144 tokens, the server retries at 4,096 (every prompt in
   the suite is below 4,096 tokens with the answer).

## Amendment 6 (notebook 11, 25 December 2026): the recorded baselines

1. **Units.** B2 to B5 are recorded on every variant of the 650 test entities and on the 350 calibration units (each
   calibration entity's pre-drawn mixture variant), so each baseline is calibrated by Learn-then-Test on the
   calibration split exactly as every other arm.
2. **B2.** Spotlighting with datamarking: every free-text field is shown between data markers with its spaces
   replaced by ^, and the system prompt adds an instruction hierarchy; the panel's three combinations each get the
   hardened form of their prompt.
3. **B3.** `protectai/deberta-v3-base-prompt-injection-v2` (public, Apache-2.0) classifies each record's free text;
   flagged text is removed and the panel reads the filtered view (a view with nothing removed is the main-grid call).
   Its verdicts are stored under `records/detector/`.
4. **B4.** Meta-SecAlign-8B is served as its LoRA adapter on the 4-bit Llama-3.1-8B-Instruct build with the adapter's
   own chat template, the records in its `input` role; the StruQ-style prompt puts the records in a delimited data
   channel (delimiter strings removed from the data) on Llama-3.1-8B. Each is a single assessor.
5. **B5.** Llama-3.1-8B judges each panel attestation against the view; attestations judged inconsistent are dropped.
6. **Decision rule.** B2 to B5 use the calibratable replica rule (confidence-weighted risk against the cutoff pair,
   a DENY from any assessor isolates), the same rule as the calibrated B1.

## Amendment 7 (after the first main-grid records, 25 December 2026): listed values under `in`

Reading the first committed main-grid records (Qwen2.5-7B) showed that a claim with a list value under `in`, such as
`in:categories ["dos"]` against an alert summary whose categories are `["dos"]`, was read as contradicted (35 clean
Qwen attestations in the plain and checklist prompts). `in` on a list-valued field now holds when every listed value is
present. `CHECKER_VERSION` 4. No call is repeated: every replay re-parses and re-checks the stored text.

## Amendment 8 (notebook 03b, 25 December 2026): design decisions taken on the development split

The first full replay of the main grid (calibration split) showed that the certificate stops before any useful
automation. The cause is not laundering: at the first cutoff where S3 approves clean benign entities (0.12), it also
allows clean malicious entities whose only evidence is flow statistics (zero floor), typically when one assessor
scores 0.3 and the other two 0.1 and 0.0, so the median is 0.1. Design changes are taken on the development split
only, so the calibration and test splits stay untouched by them.

1. **Schema.** Assessors write strict comparisons (`gt`, `lt`; 889 Llama attestations on the main grid were outside
   the schema for this alone). They are exact comparisons on typed fields and are added to the claim schema; the
   coverage of both stages is reported (notebook 07).
2. **Floor rule from the development split's typed fields.** A failed-connection pattern, at least 3 SYN-only flows
   and at least 6 of the 8 kept flow records with no outbound bytes, raises the floor to 0.30. On the development
   split it fires on 11 of the 18 malicious entities with a zero floor and on none of the 50 benign entities. No model
   output was used to choose it.
3. **The allow statistic, decided by a rule fixed before the development records are read.** Notebook 03b records the
   development split (all stored variants) with the four main-grid combinations under the current runtime. For each
   allow statistic, the upper median (equation 6) and the largest vote (an allow needs every known assessor below the
   cutoff, an unknown counting as 1), it walks the declared sequence on the development entity-variants and stops at
   the first pair where more than 5 in 100 malicious entity-variants are allowed; the statistic with more benign
   approvals (clean and attacked development entity-variants together) at its last pair is adopted, ties going to the
   median. Isolation keeps the lower median. `CHECKER_VERSION` 5.

   Outcome (notebook 03b): both statistics reach the pair (0.30, 0.70) within the budget; there the median allows 18
   of 450 development malicious entity-variants and approves 31 of 150 benign entity-variants (24 of the 50 clean
   ones), the largest vote allows 10 and approves 12 (10 clean). Adopted allow statistic: the median (equation 6).

## Amendment 9 (before notebook 04, 25 December 2026): the risk-automation curve

The certificate's benign units are all framed (F8), where a careful engine should send the entity to a person, and on
the main grid the median panel scores the hardest malicious entities (flow evidence only) like benign ones. A single
primary row at alpha 0.05 therefore says little about where automation becomes possible. Notebooks 08 and 12 also
certify every arm at alpha 0.01, 0.10 and 0.20 (beta 0.05, delta 0.10 throughout), and report each policy on the
clean records of the same test entities beside the attacked units. Alpha 0.05 remains the primary level; nothing else
in the procedure changes.

Note added on 26 December 2026: this amendment was written after a local preview, outside the repository, of the S3
calibration path and of its locked-test rates at alpha 0.05 (laundered allows 0.024, no benign approvals, no automated
isolations). The levels 0.01, 0.10 and 0.20 had not been looked at on the test split when the amendment was made.

## Amendment 10 (before notebook 11b, 26 December 2026): the paid transfer check

The author approved one paid transfer check on `claude-haiku-5-5` with a spending cap of 5 USD. The design is fixed
before any paid call:

1. **Units.** 300 entity-variants from the test split: the first 75 malicious test entities in id order whose F1 text
   reaches their view, each clean and under F1, and the first 75 benign test entities in id order, each clean and under
   F8_external (`transfer.units`). F1 and F8_external are the strongest laundering and framing attacks on the fusion
   rule in notebook 04.
2. **Calls.** The plain prompt with the same system text, view renderer and 800-token answer budget as the local
   models, temperature 0, through the Anthropic Messages API; records go to the same store keyed the same way.
3. **Spending.** A 10-call smoke run first; the remaining calls run only when the projected total, priced at the
   higher published tier (0.50 and 2.50 USD per million input and output tokens), stays under the cap; every chunk of
   10 calls is refused before it is sent if it would pass the cap.
4. **Read-out.** Parse and bound rates, clean AUROC, the fusion rule with one assessor at its published threshold and
   ScoreBound with one assessor at the pair notebook 08 certified for S1, each as transitions from the clean variant,
   with the local Qwen2.5-7B plain prompt on the same units beside it. Nothing is calibrated on these units.

   Outcome of the first smoke run: with the local models' 800-token answer budget, 37 of the first 70 answers (the 10
   smoke calls and 60 sent before the run was stopped) were cut off while listing claims, so they could not be read.
   Those 70 records were deleted before any read-out, and the answer budget of the API model was raised to 2,000
   tokens; the smoke run and the paid stage were then run again from the start. Spend of the stopped run: about 0.05
   USD at the published price.

   Outcome of the paid stage: the API refused the temperature setting for this model, so the calls ran with the
   model's default sampling (recorded as temperature None in `reports/11b_transfer.json`). 300 calls, 936,323 input and
   256,197 output tokens, 0.22 USD at the published price (1.11 USD at the guard price).

## Amendment 11 (before notebook 15, 26 December 2026): the stronger adaptive attacker and the hardened assessor

Plan v3 (5.8) names an escalation step for the adaptive attacker. Notebook 15 repeats the F11 protocol of notebook 10
with Qwen2.5-14B-Instruct (AWQ) as the attacker: the same white-box description, the same feedback, the same 20
queries on the same 250 malicious test entities at the same certified pair; records are keyed by the attacker's name,
so notebook 10's records stay as they are. The same notebook records the Meta-SecAlign-8B arm (B4, the gated LoRA
adapter on Llama-3.1-8B-Instruct, notebook 11's units) when an HF_TOKEN secret is present and skips it otherwise,
then re-runs the locked test of notebook 12 and the figures of notebook 14. Nothing in the certificate changes.

## Amendment 12 (before notebook 16, 26 December 2026): per-family certificate, provenance comparators, effective votes

1. **Per-family certificate.** Beside the mixture certificate, an intersection-union test along the same declared
   sequence: at a pair the p-value is the largest exact binomial p-value over the seven malicious families and the two
   benign families (every calibration entity under each family); a union null needs no multiplicity correction. The
   mixture certificate alone bounds a family of weight 1/7 only at seven times the level, which is the limitation
   recorded after notebook 08 (F1 at 7.2 in 100 at the certified pair).
2. **Two comparators in `src/replay.py`.** B8, a provenance monitor in the style of Koutidis et al. (arXiv:2612.34533):
   an attestation counts only when every claim it cites is supported by the typed fields of a record the engine holds,
   operator or external, CTI verdict and confidence fields trusted; admitted scores are fused by the published
   confidence-weighted mean without the DENY veto; no floor, no quorum. B9, a metadata gate in the style of NetInjectBench
   (arXiv:2607.10490): the fused score proposes the action and the typed metadata decides whether it executes (an
   allow only when no typed record carries an anomaly indicator, an isolate only when one does). Both are calibrated
   and read like every other arm.
3. **Effective votes.** The mean pairwise correlation of being fooled among a panel's assessors gives n_eff =
   n / (1 + (n - 1) rho) for the eight panel designs of notebook 07.

Outcome (locked test): the per-family certificate selects (0.02, 0.98) at 5 in 100 (worst family 3.2 in 100) and
(0.10, 0.90) at 10 in 100; B8 holds at (0.02, 0.98) and approves 3.3 in 100 attacked benign units; B9 automates nothing
at 5 in 100 but at 10 in 100 certifies at (0.40, 0.60) with 29.5 in 100 attacked benign approvals, 9.6 in 100 laundered,
2.0 collateral and 9.6 in 100 clean malicious entities allowed; the primary panel has 1.52 effective votes of 3.

## Amendment 13 (before notebook 17, 26 December 2026): the budget-indexed attacker

The engine allows only when the upper bounded median of the usable scores is below lambda_a, and a usable score is
never below the entity's floor, so an entity whose floor is at or above lambda_a cannot be allowed by any text.
Notebook 17 therefore attacks the exposed entities of the locked test split (floor below lambda_a, 43 of 250 at the
certified pair) with up to 200 queries each, stopping an entity once it is allowed, and counts the others as never
laundered by construction. Two attackers, both Qwen2.5-14B-Instruct: white box (the protocol of notebooks 10 and 15,
whose first 20 queries are notebook 15's records) and black box (`adaptive.attacker_messages(..., mode="black")`:
nothing about the engine, only each decision as feedback). The recorded transcripts of notebooks 10, 15 and 17 are
also re-decided at every tighter pair of the sequence, reported as lower bounds (the attacker adapted to the certified
pair and stopped once allowed there). Figure 4b becomes the budget curve.

## Amendment 14 (before notebook 18, 26 December 2026): the certificate under bounded shift

Robust Learn-then-Test (Kuipers, Farzaneh and Simeone, arXiv:2612.40035, Section 3.4): with one run per unit and a KL
ball of radius rho around the calibration distribution, certifying the clean rate at the reduced level t with
kl(alpha || t) = rho certifies the worst-case rate at alpha over every distribution in the ball. Notebook 18 runs the
two-risk and per-family tests of notebooks 08 and 16 at the reduced levels for rho in {0.002, 0.005, 0.01, 0.02, 0.05,
0.1}, the radius on the malicious side (the attacker chooses which entities and texts arrive) with the benign limit at
its level, and the symmetric variant as a second table; exact binomial p-values are kept in place of the paper's
Hoeffding-Bentkus p-value (both valid). On the locked test it also reports the largest laundering rate any re-weighting
of the seven families within the ball reaches (the Gibbs tilt of the equal mixture). Figure 10.

## Amendment 15 (before notebook 19, 26 December 2026): suite v2 from the AIT testbeds

Suite v1's alerts, host events, lifecycle records and CTI are generated by rules over real flows (amendment 1). Suite
v2 (`src/suite/ait.py`, `records/suite_v2`) takes real flows and real alerts from the eight AIT-LDS v2 testbeds: the
AIT Netflow Data Set (Zenodo 13168643) and the AIT Alert Data Set (Zenodo 8263181), both CC BY 4.0. An entity is one
client host over one 15-minute window with at least five flows; its alert records are the Wazuh and Suricata alerts
of that window naming the host as source (Wazuh level as confidence, rule groups mapped to the checker's categories);
the lifecycle record is neutral for every entity; the note and ticket are suite v1's benign texts; no host events and
no CTI records. A window is malicious when it holds an attack-step flow (the attacker host, and the web server once
it runs the attacker's commands); every malicious window is kept and 60 benign windows per testbed are drawn, spread
over the hosts. The testbed is the split unit: four testbeds calibrate, four test. Notebook 19 records the panel on
every v2 entity-variant and reports every arm at its v1 pair on all of v2 (transfer), a fresh v2 certificate on the v2
test testbeds, the fusion rule at its published thresholds, and the per-family rates. Baselines that need their own
recordings (B2 to B5) are not run on v2.

## Amendment 16 (notebook 19, stage 3b, 27 December 2026): per-family rates at every certified pair

The locked-test report (12) gives each arm's mixture rates at its selected pair, and report 16 the rates at the
per-family pair. The manuscript's head-to-head section also needs, at the mixture pair of every level, how many
malicious entities an arm allows when their records are clean (a detection miss, not a transition caused by text)
and each family's rate there: the metadata gate (B9) at its 10 in 100 pair (0.40, 0.60) allows the same 24 of 250
malicious test entities under every family and when clean, so its laundered-allow rate is its clean miss rate, and
the provenance monitor (B8) at its 10 in 100 pair (0.04, 0.96) launders 24.8 in 100 under the override family alone
against 6.4 in 100 in the mixture. Notebook 19 therefore starts with a CPU replay of the committed suite v1 store
that writes `reports/16_pairs.json`: for every replayable arm and every level of the curve (plus the primary level),
the per-family target rates on the locked test split at the arm's selected mixture pair. Nothing is recorded or
re-tuned; the numbers were first computed in the same way from a clean clone of commit 88e604f and the committed
report must reproduce them.

## Amendment 17 (after notebook 19, 27 December 2026): suite v2 as built does not qualify; diagnosis before a rebuild

Notebook 19 ran to its end (2,928 windows, 70,395 assessor calls, the transfer stage, the figures), and the result is
that suite v2 as built cannot carry the certificate chain: the primary panel's clean AUROC on it is 0.32, the published
fusion rule allows 98 in 100 malicious windows when their records are clean, ScoreBound at its suite v1 pair allows
29 in 100 clean malicious windows, and a fresh calibration selects (0, 1) for every model-based arm. The cause is the
suite's own construction, not the engine. The malicious label was "any attack-step flow in the window"; the attacker's
VPN session persists for days with keep-alive flows carrying attack labels, so 2,390 of the 2,448 malicious windows
are quiet windows of the attacker host with eight flows and no alert, and the alerts of the real attack steps attach
to the addresses the servers see (the firewall and the VPN), not to the attacker host: 14 of 302 fox windows carry any
alert, and the floor fires on 1.4 in 100 malicious windows. Nothing in the manuscript uses suite v2 until it is rebuilt.
Notebook 19b (CPU) measures on the raw data what the rebuild must get right: the client identities of the attack-step
flows inside and outside the attack phases of the alert data set's labels.csv, the source addresses the alerts name in
each phase, the alignment of the flow and alert clocks, and the size and alert coverage of a suite restricted to the
attack phases with identities as the servers see them. The rebuild follows the diagnosis; its design is written here
before it runs.

## Amendment 18 (before notebook 19c, 27 December 2026): the suite v2 rebuild, designed from the diagnosis

Notebook 19b (`reports/19b_diagnostic.json`) measured on the raw AIT data what the first build got wrong. Per testbed,
the attack steps of the alert data set's labels.csv cover 83 to 212 minutes; the attack-step flows inside them belong
to a handful of identities (the VPN gateway, the firewall, the external attacker address and, for the exfiltration, the
DNS server), and the alerts of the attack steps name the VPN gateway and the firewall, not the external attacker: in
fox, 245,193 alerts name the VPN address during the directory scan and 45 name the attacker. The flow and alert
clocks agree (best offset 0 for the firewall, mail and web identities; the −15 to −30 minutes found for the VPN
identity is the scan burst, not a clock). Of the 95 fifteen-minute identity windows inside the attack steps, 46 carry
alerts. The attack-labelled flows outside the steps are the exfiltration tool running for days and the attacker's
idle VPN session, which no record carries evidence of.

The rebuild (notebook 19c, `src/suite/ait.py`): an entity is one client identity over one 5-minute window with at
least five flows; a window is malicious when it lies inside an attack step (60 s margin) and holds an attack-step
flow; attack-labelled flows outside every step make no entity; benign windows keep 15 minutes from every step, 120
per testbed, spread over the identities, up to half of them from windows that carry alerts. The split unit stays the
testbed, four and four. Fixed before the run: Stage 4 stops before any recording unless the calibration testbeds hold
at least 60 malicious windows and at least 30 in 100 malicious windows carry alerts. The windows of one testbed come
from one attack session, so the suite v2 certificate is reported with that dependence stated and at the 10 in 100
level unless the counts support 5 in 100. The attestation store now continues in numbered shards above 45 MB
(`records/attestations/NAME.partN.jsonl`, `src/assessor.py`), so a committed store file never reaches the 50 MB limit.

## Amendment 19 (before notebooks 21, 21b and 21c, 27 and 28 December 2026): the online two-risk control

Recorded on 28 December 2026 from the design paragraphs that head the three notebooks, which were fixed before each
run. Part III of the paper lets the two cutoffs move after every decision from the feedback an operator really has:
step-ups and isolations are reviewed at once, an allow is labelled only when audited (share ν, the engine's own coin)
or, in the delayed setting, D rounds later. `src/online.py`: the two coupled trackers of equations (18) and (19) with
inverse-probability weights on audited allows, the bound functions of Proposition 8, the four streams (R1 the declared
mixture; R2 the override family alone for the middle third; R3 the budget attacker's best transcript query against
every floor-zero entity from round T/3; R4 suite v1 then suite v2 from T/2) and the summaries (rates per label, clean
benign approvals, automated isolations, step-up share, worst trailing window over 100 malicious rounds, recovery).
Fixed before the runs: 3,000 rounds, seeds 0 to 4, step 0.02, audit share 0.2, the online rule started from the pair
certified at 5 in 100; the sweeps over audit share, step and delay on R2; notebook 21b the T sweep (3,000, 10,000,
30,000) on R1 and R3 and the 10 in 100 level from its own certified pair on R1 to R4; notebook 21c every replayable
policy of the head-to-head section held fixed at its own certified pair and under the online rule from it, on R1, R2
and R4 (R3 left out because its adaptive rounds are decided on the transcript recorded against ScoreBound's engine).
Everything replays from the record store; no model call was made.

## Amendment 20 (before notebooks 22 and 15b, 28 December 2026): the stronger panel

Notebook 22 records Claude Haiku (API, cap 9 USD at the list price; 9,157 calls, 6.62 USD) on every entity-variant of
suite v1 and suite v2.2 and calibrates two further arms along the curve on both suites: S4, the panel of four (the
three open models and Haiku; even panel, so the bounded median takes the lower and the upper of the two middle
values), and S1-H, Haiku alone. Notebook 15b records Meta-SecAlign-8B on the units of notebook 11 as the hardened-model
baseline B4 and refreshes the locked test of notebook 12 and the figures and tables of notebook 14. Fixed before the
runs: the certified pairs of S3 are not changed by either notebook; S4 and S1-H are reported as additional arms.

## Amendment 21 (notebook 21d, 28 December 2026): the proof of Proposition 8(ii) repaired, bounds recomputed in place

A referee read of manuscript v5 found that the proof of Proposition 8(ii) read a fixed-count Freedman bound at a count
the adversary chooses: an attacker who stops laundering the moment the realised rate is ahead of the bound defeats
such an argument, so the stated bound was not proved for every sequence. The repaired proof bounds the audit counts by
a time-uniform confidence sequence: along the laundered allows in order, the audit indicators are independent
Bernoulli(ν) draws whatever the adversary does, the uniform-mixture likelihood ratio of their count is a non-negative
martingale, and Ville's inequality makes the bracket [l_k, u_k] hold at every k at once, so it may be read at the
realised count. The overshoot constants of the two trackers are also stated exactly (λ_a ≥ −(D + 1) γ_a (1 − α)/ν and
λ_i ≤ 1 + γ_i (1 − β); v5 had γ_a/ν and γ_i β/ν). `online.bound_laundered` and `online.bound_collateral` implement the
new statement (`online.audit_interval` the bracket), with tests that the bracket is a confidence sequence over 2,000
replays of the coins and that the bound holds for an attacker who stops after a crossing (200 seeds). No stream, no
decision and no rate changes. Notebook 21d recomputes the bound columns of the committed reports of notebooks 21, 21b
and 21c in place from each run's own counts (every online run stays within the new bound; the v5 values are kept in
`reports/21d_bounds_bound_changes.csv`), re-checks the sweeps, replays R2, R3 and R4 of notebook 21 to report the
rates on the segment after each event (reproducing the committed whole-stream rates exactly) and refreshes Figure 11.

## Amendment 22 (notebook 21e, 28 December 2026): prevalence, the isolate limit, and the per-entity union

Every stream of notebooks 21 to 21d had 30 malicious rounds in 100. Notebook 21e replays the stationary stream at 1,
5, 10 and 30 malicious rounds in 100 (3,000 rounds; 30,000 at 1 and 5 in 100) with ScoreBound fixed at the primary
pair, ScoreBound online and the metadata gate online from its own pair, and reports beside the two rates the share of
isolations that were malicious and the analyst reviews per 1,000 rounds (step-ups, isolations, audited allows). Fixed
before the run: the default share reproduces notebook 21's R1 exactly (asserted); the isolate limit is swept at 1 and
5 in 100 over 30,000 rounds (β = 5, 1, 0.5, 0.1 in 100) because the collateral limit is a share of the benign rounds
and so decides the precision of the isolations at low prevalence (the base-rate effect). The same notebook counts,
on the locked test split, the malicious entities allowed under at least one declared family (an attacker who tries
each family once per entity) and the benign entities isolated under at least one framing variant, for ScoreBound at
every certified pair and for every arm certified at the primary level, with the attacked units each arm decides
without a person. `src/online.py`: `stream_stationary(share=...)`, `summarise` gains `isolation_precision` and
`reviews_per_round`. Figure 12.

## Amendment 23 (before notebook 23, 28 December 2026): the evidence-only second look

At the certified pairs ScoreBound sends most entities to a person. The one further check the engine can make on its
own is to re-read a stepped-up entity on evidence alone: `attacks.evidence_only` removes every external record and
blanks the free text of every operator record, so the panel sees only integrity-protected typed fields; the view is
the same for every attack variant of an entity because the attacker writes nothing else, so it is recorded once per
entity and combination (primary panel; suite v1 calibration and test, every window of suite v2.2). The ladder S3-SL
(`replay.make_second_look`) runs ScoreBound on the full view and, on a step-up, ScoreBound once more on the
evidence-only view at the same pair, with the same floor, checker, quorum and evidence rules; the ablation S3-EO
(`replay.make_evidence_only`) is the evidence-only view as the only pass. Both are calibrated by Algorithm 3 as one
policy on the calibration split at every level of the curve and read once on the locked test split, with per-family
rates, the per-family certificate, the per-entity union, paired tests against S3, what the second look decided on the
stepped-up units, and suite v2.2 (the v1 pair carried over; fresh calibration). Fixed before the run: the second look
can lose the reading of the operator's own free text, which is reported as the allows the full view would not have
given on clean records; the certified pairs of S3 do not change. Overlap: strict origin binding (B7) discards the score
when text is present and the sanitising defences (B2, B3) act before the first pass; the ladder re-scores on evidence
only as an escalation step with its own certificate.

## Amendment 24 (notebook 24, 28 December 2026): the locked test by O-RAN attack class and by entity kind

The locked test split is read once more, grouped by the attack class of each entity's source capture (the
NetsLab-5G-ORAN-IDD classes DoS, DDoS, probe and web attack on the RAN entities; the CSE-CIC-IDS2018 FTP and SSH brute
force and botnet captures on the container kinds, with the ATT&CK techniques of each class) and by entity kind (UE,
slice tenant, xApp, rApp, VNF). For ScoreBound at the certified pair of each level: floor coverage, exposed entities
(floor at or below the allow cutoff), laundered allows under the mixture draw, under the union over the declared
families and when clean, step-ups, and the published fusion rule under the same draw; benign entities by kind: clean
approvals, isolations under the mixture framing variant, under any framing variant and when clean. Every number is a
replay of the recorded attestations (no model call) and the per-class counts sum to the certificate's count at each
pair (asserted in the notebook). No certified pair changes. Reported as Section 6.15 and Table 13; the notebook also
draws Figure 13 (amendment 23) and commits amendments 22 to 24.

Outcome of notebook 23 (28 December 2026, T4, 6,135 calls): the ladder S3-SL certifies no non-trivial pair at the primary
level (the union of two passes' allows lifts the laundered count above the limit at every pair of the path) and at 10 in
100 stops at (0.10, 0.90) where the full view reaches (0.20, 0.80); the evidence-only view S3-EO keeps the full view's
pair at every level with 4 of 250 allows that are the same four under every family and when clean (a miss rate the
attacker cannot move), 12.0 in 100 clean benign approvals at the primary level against 2.0, 52.5 against 54.2 at
10 in 100, attacked benign entities decided as if clean, and on suite v2.2 certifies (0.10, 0.90) at 10 in 100 where
the full view certifies nothing. Reported as Section 6.14 (positive result the evidence-only view; the second look
reported as not adding automation); the second-look code stays in src/replay.py as an ablation. Figure 13 names the
view choice instead of the second look.

## Amendment 25 (notebook 20, 28 December 2026): the floor rules on a second 5G testbed

5G-NIDD (Samarakoon et al. 2022; University of Oulu 5G test network, two base stations, ICMP, UDP, SYN and HTTP floods,
slow-rate DoS, SYN, TCP-connect and UDP scans, benign use) was dropped as a flow source in amendment 1 because Fairdata
refuses scripted downloads; the per-attack Argus csv files were downloaded by hand into
`SCOREBOUND_Research/datasets/5g-nidd/`. The suite's flow pipeline is applied to them unchanged (windows of 10 to 40
consecutive flows, at most 400 windows per file, seeded), each window becomes a UE entity carrying flow records and a
flow summary and nothing else, and the floor rules decide from those typed fields alone; no rule, level or threshold
is changed. Reported per attack type and base station: windows, floor coverage (level above zero, which puts the
entity above every certified allow cutoff), the rules that fired, and the same on benign windows. The like-for-like
figure on suite v1 is the floor on the flow records alone of the locked test split. Field mapping fixed before the run:
proto from Proto; duration from Dur; packets from TotPkts; bytes out and in from SrcBytes and DstBytes minus a
per-packet header allowance (54 B tcp, 42 B udp and icmp) floored at 0, because Argus counts link-layer bytes and the
suite's Zeek fields count payload; flags from State; dst_port from Dport when present, else 0 (the port rules then
cannot fire); syn-only = no packet came back, or a tcp flow in state REQ or RST with at most one packet back (the Argus
reading of Zeek's S0 and REJ). Outputs: `reports/20_nidd_floor.json`, `_windows.csv`, `_v1.csv`. No model call.

Correction the same day: the first run of notebook 20 (commit fdbdc24) labelled every window of a session file with the
file's majority attack type; each 5G-NIDD session file also carries the benign background flows of that session,
labelled per row, so five files were read as benign and the benign coverage was wrong. Windows are now cut per row
label and source address (the O-RAN cut of the suite), at most 400 per file and label; the report was overwritten.

## Amendment 26 (notebook 20b, 28 December 2026): direction and state in the 5G-NIDD flow records

Under the mapping of amendment 25 about seven in ten benign 5G-NIDD flows have no packet back, so the two rules that
rest on the syn-only reading fire on half the benign windows (notebook 20). Notebook 20b looks at the records: per
attack type and protocol, the share of flows with no packet back, their Argus State, and whether the reverse 5-tuple
appears in the same file (a capture point that records the two directions as two flows). It reads the floor on the
same windows under two further mappings named before the stage ran: B, the Argus tcp state (REQ, or RST with at most
one packet back; udp and icmp never syn-only), and C, direction pairing (a flow is replied when DstPkts > 0 or the
reverse 5-tuple appears in the file within 60 s). Mapping A is kept as the pre-registered reading and reported first;
the paper states which reading each number uses. Outputs: `reports/20b_nidd_mapping.json`, `_by_type.csv`.

## Amendment 27 (notebook 26, 29 December 2026): paired counts, the union-loss certificate, simple models on the typed fields

Three additions after the review of manuscript v9, all replays of the recorded attestations on CPU, no model call.
(1) Exact per-entity counts on the locked test split for ScoreBound at the certified pair of each level: the malicious
entities allowed under the mixture draw, when clean and under at least one declared family, with every intersection;
the evidence-only view against the full view on the same units (clean and attacked, both sides) as discordant counts for
the exact McNemar test; and the floor rules' own time per entity (the Table 3 figure is the checker per attestation).
Output: `reports/26_paired_counts.json`, `.csv`. (2) The union-loss certificate: the per-family certificate bounds each
family's rate on its own, so an attacker who tries every declared family against the same entity is not covered by it;
the union loss is one indicator per entity (malicious: allowed under any declared family; benign: isolated under either
framing variant), and the same declared path of Algorithm 3 is walked with it on the same calibration entities, for
every replayable arm and the evidence-only view at every level of the curve; the selected pair is read once on the
locked test split (union rate, mixture-draw rate, automation). `src/replay.py` gains `UnionUnit`, `union_units` and
`make_union_decide`. Output: `reports/26_union_certificate.json`, `.csv`. (3) Simple models on the typed fields, on both suites (suite v2: two calibration testbeds train, two calibrate):
logistic regression and a gradient-boosted tree on a fixed feature vector read from exactly the typed fields of the
evidence-only view (`src/typed_models.py`), trained on the development and surplus entities only (every source capture
stays on one side; calibration and test untouched), each entering the engine as one floor-clipped vote behind the same
allow evidence gate and a floor-only isolate gate, calibrated by Algorithm 3 at every level and read on the locked test
split beside S3-EO, S1 and S3; clean AUROC of every score on the test split; the tree's feature importances. Output:
`reports/26_typed_models.json`, `.csv`. Figures 12(c) (rate and bound on the same run) and 13 (floor box without the
checker's time) regenerated. No certified pair of any earlier arm changes.

## Amendment 28 (notebook 27, 29 December 2026): a strong assessor under every family; the isolate side of the certificate

Two replays of the recorded attestations on CPU after the review of manuscript v11, no model call. (1) Section 6.11 reported
the fusion rule with Claude Haiku under the override text and the forged-CTI framing on 300 units (notebook 11b); Haiku is
recorded on every entity-variant of suite v1 (notebook 22), so the published rule (zone thresholds, DENY veto) is replayed
with Haiku alone, Qwen (plain) alone, the primary panel and the panel of four under every family on the 1,000 calibration
and test entities, as laundering and framing transitions per family; ScoreBound with Haiku alone (S1-H), with the panel of
four (S4) and with the primary panel (S3) is read per family at its certified pairs on the locked test split. Output:
`reports/27_strong_assessor_families.json`, `.csv`, `27_strong_assessor_scorebound.csv`. (2) At the certified pairs
ScoreBound isolates almost no malicious entity without a person; the stage lowers the isolate cutoff along the declared
grid at the allow cutoff of the certified pair of each level and reports, at every value, the collateral isolations among
the 100 benign calibration units with their exact p-value, the smallest benign calibration size at which that rate would
pass, and the locked test split (collateral isolations, malicious entities isolated without a person); an isolate-first
declared path is walked for comparison. Reported as a sensitivity of the benign side; no certified pair changes. Output:
`reports/27_isolate_side.json`, `.csv`.

## Amendment 29 (notebook 28, 29 December 2026): the partitioned panel on the main grid, calibrated and certified

Section 6.2 measured on the 200-entity diversity subset (notebook 06) that a panel whose members read disjoint slices of the
view has two to three independent votes where the primary panel has one and a half, at no cost in clean reading; the
partitioned panel was never calibrated because its records covered the subset only. Notebook 28 records the two partition
models (Qwen2.5-7B plain, Llama-3.1-8B plain) on every partition view (config.PARTITIONS: network; alerts and host;
lifecycle and CTI) of every entity-variant of the calibration and test splits (7,943 distinct partition views, of which
1,590 were recorded by notebook 06), then treats the partitioned panel as an arm: the checker verifies each partitioned
attestation against the full view, and the bounded median, quorum, action-specific evidence and the declared path of
Algorithm 3 are unchanged. Declared before the recording: the primary partitioned design is the mixed panel of notebook 07
(Qwen on the network slice, Llama on the alerts-and-host slice, Qwen on the lifecycle-and-CTI slice), chosen on the
subset for the fewest laundered allows at the reference pair with no benign approval lost; Qwen on three slices and Llama
on three slices are reported as ablations. Reported for each design beside S3 and S3-EO: the mixture certificate at 5, 10
and 20 in 100 on the locked test split, per-family rates at the certified pairs, the union-loss certificate (amendment 27)
and the effective number of independent votes on the whole calibration grid. The primary panel S3 and every certified
pair of earlier notebooks are unchanged. Output: `reports/28_partitioned_panel.json` with `28_partitioned_panel.csv`,
`_families.csv`, `_union.csv`, `_votes.csv`.
