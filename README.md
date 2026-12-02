# MQTTGuard
![ESP32](https://img.shields.io/badge/ESP32-C%2B%2B%20Inference-E7352C?logo=espressif&logoColor=white)
![Wokwi](https://img.shields.io/badge/Wokwi-Simulation-7B61FF)
![MQTT](https://img.shields.io/badge/MQTT-Status%20Reporting-660066?logo=mqtt&logoColor=white)
![Python](https://img.shields.io/badge/Python-ML%20Pipeline-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Random%20Forest-F7931E?logo=scikitlearn&logoColor=white)

**Lightweight detection of slow MQTT attacks, with consecutive alarm confirmation to reduce false alarms.**

**[Try the simulation on Wokwi →](https://wokwi.com/projects/478737844363875329)** · [Final report](deliverables/report/MQTTGuard_Final_Report.pdf) · [Results and findings](#results-and-experimental-findings)
<img width="1440" height="691" alt="image" src="https://github.com/user-attachments/assets/e20ef4fb-e527-48a4-9fc6-3469e8ea2679" />

## The Problem

SlowITe is a low-rate denial-of-service attack that keeps MQTT connections occupied and consumes broker resources. A classifier can identify suspicious traffic, but treating every positive prediction as an alarm can interrupt normal operation with false alerts.

Can waiting for **consecutive suspicious predictions reduce false alarms** without missing too many attacks or delaying detection too much?

## The Solution

MQTTGuard combines a compact **Random Forest** with a configurable confirmation rule. Traffic is grouped into two-second windows, classified, and passed through three alarm policies:

- **k=1:** alert on the first suspicious window.
- **k=2:** require two consecutive suspicious windows.
- **k=3:** require three consecutive suspicious windows.

The same predictions feed each policy, isolating the effect of confirmation. The exported C++ model runs on a Wokwi-simulated ESP32, driving LEDs, a buzzer, and MQTT status messages.

## System Architecture

```mermaid
flowchart TD
    subgraph Host[Python: data preparation and training]
        A[Recorded MQTT traffic] --> B[Complete two-second windows]
        B --> C[Extract four traffic features]
        C --> D[Train and validate Random Forest]
        D --> E[Export C++ classifier]
        C --> F[Prerecorded feature clips]
    end
    subgraph ESP[ESP32: inference and alerting]
        E --> G[Random Forest inference]
        F --> G
        G --> H[Consecutive confirmation: k=1, 2, 3]
        G --> I[Confidence accumulation]
        H --> J[LEDs, buzzer, and Serial Monitor]
        I --> J
        H --> K[Latest status queue]
        I --> K
        K --> L[Independent FreeRTOS MQTT task]
    end
    L --> M[MQTT broker and status subscriber]
```

Feature extraction happens on the host. The ESP32 performs actual inference on prerecorded features; live packet capture and automatic attack mitigation are outside the current prototype.

## Experimental Setup

| Component | Approach |
| --- | --- |
| Dataset | Four MQTTEEB-D v2 captures; **222,813 observations** |
| Input | Complete **two-second windows**, preserving gaps and capture boundaries |
| Features | Observation count, mean TCP payload length, mean interarrival, mean recorded MQTT keepalive |
| Reference model | **16-tree Random Forest**, maximum depth **3** |
| Primary split | Train on captures 1+2, validate on 3, test on 4 |
| Robustness evaluation | Rotate held-out capture, with separate training and validation captures |
| Alarm evaluation | Benign alarm starts, time in alarm, observed-run coverage, and detection delay |

The original dataset is MQTTEEB-D v2 by Aqachtoul et al. ([dataset](https://data.mendeley.com/datasets/jfttfjn6tr/2), CC BY 4.0).

Only pure legitimate and pure SlowITe windows enter binary training and classification scoring. Mixed, unknown, and other-class windows are audited separately. Observed attack runs are derived from dataset labels; they are not independently timed physical attack sessions.

## Results and Experimental Findings

### 1. Two-window confirmation sharply reduced false alarms
<img width="2024" height="990" alt="image" src="https://github.com/user-attachments/assets/dabfebc7-fa64-4e59-a0a6-eb0823dcc00a" />

On **held-out capture 1**, the same classifier predictions produced:

| Metric | Immediate: k=1 | Two windows: k=2 | Three windows: k=3 |
| --- | ---: | ---: | ---: |
| Benign alarm starts | 66 | **3** | 4 |
| Time in alarm on benign windows | 164 s | **32 s** | 26 s |
| Observed attack runs covered | 84/84 | **83/84** | 81/84 |
| Mean delay among covered runs | 1.068 s | **3.172 s** | 5.091 s |

**k=2 reduced benign alarm starts by 95.45% and benign alarm duration by 80.49%, retaining 98.81% observed-run coverage.** The cost was one additional missed run and about **2.10 seconds** more mean delay among covered runs.

Requiring three windows reduced alarm duration further, but missed more runs and increased delay. Fewer confirmed windows also need not mean fewer alarm starts: separated periods of confirmation can produce more individual starts.


### 2. The benefit depends on the traffic capture
<img width="1820" height="1210" alt="image" src="https://github.com/user-attachments/assets/2c773941-e6fd-4022-9171-c35b65355e88" />

The capture-1 classifier achieved **90.72% accuracy** and **87.47% SlowITe F1**. The separately trained reference model exported to Wokwi achieved **90.35% accuracy**, **100% precision**, **72.22% recall**, and **83.87% F1** on capture 4.

On capture 4, immediate alerting already had zero benign starts. k=2 retained **12/12** observed runs but increased mean delay from **1.055 s to 3.555 s**; k=3 covered **10/12**. That capture has no adjacent pure-benign windows, so it cannot establish the general false-alarm benefit of consecutive confirmation.

### 3. Alternative policies offer different tradeoffs
<img width="2404" height="982" alt="image" src="https://github.com/user-attachments/assets/b2cd168c-4b42-4bcf-9f2b-c125ed7dc5b8" />

At the same **83/84 observed-run coverage** on capture 1:

| Policy | Benign alarm starts | Benign windows in alarm | Mean delay |
| --- | ---: | ---: | ---: |
| Two-window confirmation | **3** | 16 | 3.172 s |
| Higher score threshold | 5 | **5** | 3.001 s |
| Bounded confidence accumulation | 5 | 9 | **2.690 s** |

Confidence accumulation reduced delay and benign time in alarm relative to k=2, but produced more alarm starts. **No policy was best on every measure.**

### 4. External testing exposed a generalization limit
<img width="1337" height="1022" alt="image" src="https://github.com/user-attachments/assets/d0bf1fe7-dd4b-4181-bffb-d4d3b1e586f3" />

The frozen reference model produced **zero benign alarms across 302,551 two-second windows** from an independent, approximately week-long MQTTset benign capture. It also produced no aggregate alarms in a controlled **120-second workload with 24 concurrent benign clients**.

However, on a supplementary external MQTT DoS recording, immediate alerting covered the scenario while k=2 and k=3 missed it. The external SlowITe recording spans less than one second and could not support the two-second temporal evaluation. Independent SlowITe validation therefore remains incomplete.

The experiment code is in [`scripts/run_extended_study.py`](scripts/run_extended_study.py).

## Wokwi Demo

1. Open the [Wokwi project](https://wokwi.com/projects/478737844363875329) and press **Start**.
2. Keep **ACTUAL_MODEL** mode to run the classifier.
3. Use **NEXT TRACE** to switch between BENIGN, SLOWITE, and GAP clips; use **PAUSE / PLAY** to control replay.
4. Watch the LEDs and Serial Monitor, or enter `verify` to run all clips automatically.

| Output | Meaning |
| --- | --- |
| Orange / red / purple LEDs | k=1 / k=2 / k=3 alarm states |
| Green LED | Bounded confidence-accumulation alarm |
| Buzzer | New k=2 alarm |
| Serial Monitor | Predictions, confirmation states, and event counts |
| MQTT status | Latest model and alarm state |

**AI / TEST** switches to scripted state tests; use actual-model mode to demonstrate inference. MQTT reporting runs independently of inference and sends the latest status on a best-effort basis.

### Embedded Verification

| Check | Recorded result |
| --- | --- |
| C++ classifier vs. Python | **11,210 inputs**, including 321 boundary cases; zero label disagreements |
| C++ confidence policy vs. Python | **2,721,252 transitions**; zero state/event disagreements |
| Current Wokwi run | **34 inference calls**, 62 paired model/evidence rows; zero checked prediction/state discrepancies |
| Independently received MQTT status | **53 messages**, with zero checked discrepancies |
| Simulated model-call time | Median **140 µs**, p95 **147 µs** |

The timing measures simulated model execution, excluding preprocessing and network delivery. It is not a physical ESP32 benchmark.

## Repository Guide

| Path | Purpose |
| --- | --- |
| [`notebooks/MQTTGuard_ML_Colab.ipynb`](notebooks/MQTTGuard_ML_Colab.ipynb) | Download, train, and evaluate the model |
| [`scripts/train_pipeline.py`](scripts/train_pipeline.py) | Feature extraction, training, and C++ export |
| [`scripts/research_core.py`](scripts/research_core.py) | Alarm policies and evaluation metrics |
| [`scripts/run_extended_study.py`](scripts/run_extended_study.py) | Policy comparisons and supporting experiments |
| [`firmware/wokwi_research/`](firmware/wokwi_research/) | Wokwi sketch, circuit, and dependencies |
| [`deliverables/report/`](deliverables/report/) | Final report PDF and numerical alarm audit |

To make your own simulation, copy `sketch.ino`, `diagram.json`, and `libraries.txt` from `firmware/wokwi_research/` into a Wokwi ESP32 project.

## Limitations and Future Work

**k=2 offered a useful balance in the main experiment, not a universal optimum.** The original captures share one testbed/day, and the extended original-data analyses are exploratory. Independent attack sessions, live traffic integration, and physical ESP32 measurements are the next steps.

The project's contribution is the implemented MQTT detection pipeline and its measured alarm tradeoffs, building on established Random Forest and sequential confirmation techniques.

## Reproduce the Experiments

Requires Python, `g++`, and internet access for the datasets.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock
python scripts/download_dataset.py
python scripts/inspect_dataset.py
python scripts/train_pipeline.py
python -m pytest scripts -q
```

Training saves model artifacts to `reports/experiment/` and numerical results to `reports/results/`. Raw downloads and generated results are ignored by Git.

For the extended policy comparisons, independent dataset evaluation, and C++ policy checks:

```bash
python scripts/mqttset_data.py
python scripts/run_extended_study.py
python scripts/verify_evidence_policy.py
python scripts/bundle_research_firmware.py
```

Extended outputs are saved to `reports/research/`. The recorded benign fixture in `scripts/fixtures/` allows replay without capturing new traffic. The bundled Wokwi project can be run directly without retraining.
