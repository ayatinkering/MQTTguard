# MQTTGuard

## Lightweight Persistence-Aware Detection of Slow MQTT Attacks in IoT Networks

An Embedded Systems and AIoT research project investigating how a compact MQTT intrusion classifier should turn suspicious predictions into operational alarms. The implementation combines a Random Forest, consecutive-window confirmation and actual C++ inference on a Wokwi-simulated ESP32.

**[Run the Wokwi simulation](https://wokwi.com/projects/478737844363875329)** · **[Detailed results](docs/research/RESULTS.md)** · **[Report and figures](deliverables/report/README.md)** · **[Reproduce the experiments](docs/METHODOLOGY.md)**

## Introduction and research problem

MQTT enables IoT devices to communicate through a publish-subscribe broker. SlowITe is a low-rate denial-of-service attack that exploits slow MQTT communication to occupy connections and consume broker resources. Detecting suspicious traffic is only part of the problem: immediately confirming every positive classifier prediction can also produce unnecessary alarms on legitimate traffic.

The research question is:

> **Can requiring consecutive suspicious predictions reduce false alarms in SlowITe MQTT detection while retaining attack-run coverage at a measured delay cost?**

An isolated suspicious prediction may be an error. Requiring repeated evidence can suppress isolated activations, but it can also delay confirmation or miss short and interrupted suspicious sequences. We evaluate these outcomes together.

## Existing approaches and the research focus

MQTT intrusion-detection research includes conventional classifiers, deep learning, feature engineering, resource-aware inference and latency-aware evaluation. The [report package](deliverables/report/README.md) contains the literature survey and references.

This study focuses on the decision layer **after classification**:

| Alarm approach | Decision | Tradeoff examined here |
| --- | --- | --- |
| Immediate confirmation | Alarm on each suspicious window | Fast response, but isolated positive errors can activate alarms |
| Higher score threshold | Alarm only above a stricter classifier score | May suppress errors while losing weaker attack predictions |
| Consecutive confirmation | Require repeated positive predictions | Can suppress isolated activations while adding delay and misses |
| Other temporal filters | Use majority votes, moving means, EWMA or bounded evidence | Different balances of alarm starts, duration, coverage and delay |

Consecutive confirmation is an established filtering idea. Our contribution is its implemented, reproducible evaluation in this MQTT pipeline, with explicit gap handling and jointly reported operational metrics. We do not claim a new general detection principle or universal superiority over other policies.

## Proposed solution

The host computer audits traffic, extracts features, trains the classifier and evaluates complete captures. The ESP32 executes the exported classifier and updates alarm states using recorded, label-free feature inputs.

```text
Recorded MQTT traffic
        |
        v
Timestamp and label audit
        |
        v
Complete two-second windows -> Four traffic features
        |
        v
Random Forest classification
        |
        v
Consecutive confirmation: k = 1, 2 or 3
        |
        v
ESP32 LEDs and buzzer + MQTT status reporting
```

The same frozen predictions feed all three confirmation settings within an evaluation. This isolates the effect of the alarm rule from changes to the learned classifier. Bounded confidence accumulation is included as a supporting extension.

## Methodology

1. **Audit the data.** Inspect four original MQTTEEB-D captures containing **222,813 observations**. Check timestamps, labels and duplicate-file relationships. The combined cleaned file is not counted as additional data.
2. **Preserve chronology.** Construct complete, non-overlapping **two-second windows** separately for each capture. Retain empty intervals and boundaries; discard the incomplete trailing interval. Pure legitimate and pure SlowITe windows enter binary fitting and classification scoring. Other, mixed and unknown traffic remains in the operational audit.
3. **Extract four features.** Use observation count, mean TCP payload length, mean within-window interarrival time and mean recorded MQTT keepalive metadata. Missing feature values are imputed using training-data medians.
4. **Train and validate.** Fit compact Random Forest candidates using capture-separated training, validation and testing. Validation F1 selects the model; test captures do not select parameters. Export the fitted model to C++ and check Python/C++ numerical consistency.
5. **Compare confirmation policies.** Evaluate `k=1` (immediate), `k=2` (two consecutive positives) and `k=3` (three consecutive positives). Negative or unavailable inputs clear confirmation, and discontinuities prevent evidence from joining across gaps. Window duration and `k` are separate parameters.
6. **Audit alarm behaviour.** Report benign alarm starts, benign duration, excluded starts, observed-run coverage, misses and delay together. Compare stronger simple alternatives, four capture partitions, independent MQTTset compatibility/transfer, legitimate workloads and exploratory feature/window sensitivity.
7. **Verify embedded execution.** Run the exported RF and confirmation rules on a Wokwi-simulated ESP32. Check serial output and independently received MQTT status against expected predictions and states.

**Metric definitions:** a benign alarm start is an inactive-to-active transition in a pure legitimate window. Benign duration is the number of confirmed legitimate windows multiplied by two seconds. Observed runs are label-derived SlowITe intervals; coverage requires a qualifying confirmed pure-SlowITe window ending within the interval. Delay is measured to that first qualifying window end **only among covered runs**. Starts on mixed, unknown or other-class traffic are reported separately rather than counted as benign or correct detections.

## Results

### Main experiment: identical predictions, different alarm rules

The main comparison tests **capture 1**, with training on captures **3+4** and validation on capture **2**.

| Capture-1 metric | Immediate, k=1 | Two-window, k=2 | Three-window, k=3 |
| --- | ---: | ---: | ---: |
| Benign alarm starts | 66 | **3** | 4 |
| Benign confirmed windows | 82 | **16** | 13 |
| Benign alarm duration | 164 s | **32 s** | 26 s |
| Observed runs covered | 84/84 | **83/84** | 81/84 |
| Missed observed runs | 0 | **1** | 3 |
| Mean delay among covered runs | 1.068 s | **3.172 s** | 5.091 s |
| Starts on mixed/unknown/other traffic | 484 | 327 | 274 |

**Two-window confirmation reduced benign alarm starts by 95.45% and benign alarm duration by 80.49%, retaining 98.81% observed-run coverage.** The cost was one additional missed run and approximately **2.10 seconds** more conditional mean delay.

Compared with `k=2`, `k=3` saved six additional benign alarm seconds, but missed two more runs and increased conditional mean delay by approximately 1.92 seconds. Confirmation can shift across label boundaries, so the benign-start count need not decrease monotonically with `k`.

Evidence: [complete alarm audit](docs/research/alarm_audit.csv), [per-policy metrics and individual delays](docs/research/comparisons.json), and [report brief](deliverables/report/FINAL_REPORT_BRIEF.md).

### Classifier performance

| Metric | Capture-1 RF | Reference / exported RF |
| --- | ---: | ---: |
| Accuracy | 90.72% | 90.35% |
| SlowITe precision | 91.91% | 100.00% |
| SlowITe recall | 83.44% | 72.22% |
| SlowITe F1 | 87.47% | 83.87% |
| Scored pure-class windows | 2,876 | 570 |

These are **separate fitted evaluations**. The reference model trains on captures **1+2**, validates on **3**, tests on **4**, and supplies the Wokwi export. Its 90.35% accuracy is not the classifier score for the capture-1 alarm experiment. Confirmation changes alarm behaviour, not the underlying classifier predictions.

### Supporting experiments

- **Four-capture evaluation:** `k=2` reduced benign starts from **66 to 3**, **16 to 1** and **10 to 3** on test captures 1, 2 and 3. Capture 4 had zero benign starts under all three settings. Coverage and delay costs remain in the [full results](docs/research/RESULTS.md).
- **Alternative policies:** at the same capture-1 coverage of 83/84 runs, `k=2` produced fewer benign starts than the selected higher threshold and bounded-evidence alternatives, while those alternatives had lower benign duration and delay. No policy dominated every endpoint.
- **Legitimate workload:** 24 software clients generated 2,335 publishes over 120 seconds with bursts, reconnects, interval changes and idle periods. The frozen reference model produced zero alarms over 60 aggregate windows. Per-client diagnostics exposed limitations of the separately adapted model.
- **Independent data:** the frozen model produced zero alarms across 302,551 complete MQTTset benign windows. The external SlowITe file was too short for temporal scoring. On a supplementary external DoS scenario, frozen `k=1` covered the scenario after 28 seconds, while `k=2/3` missed it. This does not establish independent SlowITe generalization.
- **Sensitivity:** 18 exploratory feature/window configurations showed that feature selection and aggregation duration interact. They do not establish four features or two seconds as a universally optimal configuration.

## Wokwi implementation

**[Open the ESP32 simulation](https://wokwi.com/projects/478737844363875329)**

[![Wokwi ESP32 implementation with confirmation LEDs, buzzer and serial output](docs/evidence/research_wokwi.png)](https://wokwi.com/projects/478737844363875329)

*Retained implementation screenshot. The simulation executes the exported classifier on recorded features; full-capture experiments establish detection performance.*

| Component | Behaviour |
| --- | --- |
| ESP32 | Executes actual exported Random Forest inference and confirmation logic |
| Orange LED | Immediate confirmation, `k=1` |
| Red LED | Two consecutive suspicious predictions, `k=2` |
| Purple LED | Three consecutive suspicious predictions, `k=3` |
| Green LED | Supporting bounded-evidence alarm; green does not mean safe traffic |
| Buzzer | Brief indication of a new `k=2` alarm |
| Network task | Publishes latest-state MQTT status separately from inference |

Press **Start** and keep **ACTUAL_MODEL** mode for the classifier demonstration. The default SlowITe clip shows immediate, two-window and three-window confirmation activating in sequence. `pred` gives the classifier output; `confirmed` lists the three active states; `events` counts new activations. `pred=-1` indicates unavailable input and clears confirmation.

**NEXT TRACE** changes clips; **PAUSE / PLAY** controls replay; **AI / TEST** switches to scripted state tests. TEST mode bypasses the classifier. Serial command `verify` runs the three recorded clips with accelerated playback. See the [demo guide](docs/DEMO.md) for controls, subscriber commands and verification.

### Retained implementation verification

| Check | Saved result |
| --- | --- |
| Python/C++ RF parity | 11,210 tested inputs; zero label disagreements |
| Wokwi observations | 62 paired model/evidence rows, including 34 actual classifier calls |
| Independent MQTT reception | 53 checked status messages; zero prediction/state discrepancies |
| Automated verification suite | 20 passing tests |

Evidence: [target verification JSON](docs/evidence/research_target_verification.json), [serial log](docs/evidence/research_wokwi_serial.txt), [received MQTT messages](docs/evidence/research_mqtt.jsonl), and [evidence guide](docs/evidence/README.md). These describe retained verification, not guaranteed counts from every new run. Public-gateway or broker connection failures can affect MQTT delivery while local inference continues. Simulator timing is not physical end-to-end detection latency.

## Main files

| File or directory | Purpose |
| --- | --- |
| [`notebooks/MQTTGuard_ML_Colab.ipynb`](notebooks/MQTTGuard_ML_Colab.ipynb) | Colab ML notebook; see [version notes](docs/COLAB.md) before mixing generated artifacts |
| [`scripts/train_pipeline.py`](scripts/train_pipeline.py) | Original capture windowing, model selection, reference training and C++ export |
| [`scripts/research_core.py`](scripts/research_core.py) | Causal alarm policies and operational metric audit |
| [`scripts/run_extended_study.py`](scripts/run_extended_study.py) | Capture comparisons, alternatives, external data, workload and sensitivity studies |
| [`firmware/mqttguard/`](firmware/mqttguard/) | Shared classifier/replay headers, consecutive state logic and base application |
| [`firmware/research/evidence_policy.h`](firmware/research/evidence_policy.h) | Supporting bounded-evidence policy |
| [`firmware/wokwi_research/`](firmware/wokwi_research/) | Current Wokwi sketch, circuit, library list and build metadata |
| [`scripts/verify_research_target.py`](scripts/verify_research_target.py) | Checks observed serial and independently received MQTT evidence |
| [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) | Detailed experimental protocol and reproduction commands |
| [`docs/research/`](docs/research/) | Alarm audit, comparison results, transfer and sensitivity evidence |
| [`docs/evidence/`](docs/evidence/) | Retained simulation screenshot, serial logs, MQTT records and verification |
| [`deliverables/report/`](deliverables/report/) | Report source, figures, reusable table code, view-only plot notebook and numerical brief |

Raw datasets, fitted Python models and intermediate predictions are regenerated locally under ignored `data/` and `reports/`. ML source and the exported C++ classifier remain tracked. Keep a model export and its matching replay inputs together.

## Reproduce the project

For the browser demonstration, open Wokwi directly. To recreate it, use `sketch.ino`, `diagram.json` and `libraries.txt` from `firmware/wokwi_research/` together.

For local training and checks, install Python 3.12, `uv`, `git`, `curl` and `g++`, then run from the repository root:

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.lock
.venv/bin/python scripts/download_dataset.py
.venv/bin/python scripts/train_pipeline.py
.venv/bin/python scripts/publish_results.py
.venv/bin/python scripts/bundle_research_firmware.py
.venv/bin/python -m pytest scripts -q
```

These commands regenerate the reference training outputs and simulation bundle. They do not upload firmware to the online Wokwi project or create new target evidence. The [methodology guide](docs/METHODOLOGY.md) contains the additional commands for the extended research experiments and ML-output packaging.

## Conclusion and limitations

Two-window confirmation substantially reduced benign alarm burden while retaining high observed-run coverage in the main experiment. Increasing confirmation further introduced additional misses and delay. The supported result is a measured false-alarm–coverage–delay tradeoff, with `k=2` a useful operating point in these conditions.

The four original captures share one testbed/day. Observed attack runs are label-derived proxies, delay statistics are conditional on coverage, and no application-approved acceptable-delay budget or independent-session significance result was established. Independent SlowITe validation remains incomplete. Wokwi demonstrates simulated inference and communication, not live packet acquisition, automatic attack mitigation, physical energy consumption or broker protection.

## Future work

- Collect independently timed SlowITe sessions across networks, days and devices.
- Integrate live traffic observation and feature extraction at a consistent monitoring scope.
- Measure memory, energy and end-to-end latency on physical hardware.
- Evaluate longer legitimate workloads and choose policies against explicit coverage and delay requirements.

---

**Project team:** Ayati Rauthan · Ireshi Rawat · Pranav Tawakley.
