# MQTTGuard

### Lightweight Persistence-Aware Detection of Slow MQTT Attacks in IoT Networks

An AIoT research project combining a Random Forest classifier with consecutive alarm confirmation on a Wokwi-simulated ESP32.

[**Run the simulation**](https://wokwi.com/projects/478737844363875329) · [**Report**](deliverables/report/README.md) · [**Full results**](docs/research/RESULTS.md)

## Problem and proposed solution

SlowITe is a low-rate denial-of-service attack that occupies MQTT connections and consumes broker resources. A traffic classifier can detect suspicious behaviour, but immediately raising an alarm for every positive prediction can produce false alarms.

We investigate whether **requiring consecutive suspicious predictions reduces false alarms while retaining attack detection at a measured delay cost**. Alongside immediate confirmation and higher score thresholds, we evaluate three consecutive-confirmation settings:

- **k=1:** confirm after one suspicious window.
- **k=2:** require two consecutive suspicious windows.
- **k=3:** require three consecutive suspicious windows.

## Methodology

1. Audit **four MQTTEEB-D captures containing 222,813 observations**.
2. Construct complete **two-second windows**, preserving gaps and capture boundaries.
3. Extract four features: **count, mean TCP length, mean interarrival and mean MQTT keepalive**.
4. Train a compact **Random Forest** using separate training, validation and test captures.
5. Compare alarm policies on identical predictions, measuring false alarms, run coverage, misses and delay.
6. Export the classifier to C++ and verify ESP32 inference, LEDs, buzzer and MQTT status reporting.

```text
Recorded MQTT traffic → Two-second windows → Four features
    → Random Forest → Consecutive confirmation → LEDs / buzzer / MQTT status
```

## Main results

**Capture-1 evaluation — same classifier predictions, different alarm rules:**

| Metric | k=1 | k=2 | k=3 |
| --- | ---: | ---: | ---: |
| Benign alarm starts | 66 | **3** | 4 |
| Benign alarm duration | 164 s | **32 s** | 26 s |
| Observed runs covered | 84/84 | **83/84** | 81/84 |
| Mean delay among covered runs | 1.068 s | **3.172 s** | 5.091 s |

**k=2 reduced benign starts by 95.45%, retaining 98.81% observed-run coverage.** The cost was one additional missed run and approximately 2.10 seconds more conditional mean delay.

The capture-1 classifier achieved **90.72% accuracy and 87.47% SlowITe F1**. The separately trained reference model exported to Wokwi achieved **90.35% accuracy** on capture 4; these are different evaluations.

[Alarm audit and numerical evidence](docs/research/alarm_audit.csv) · [Supporting experiments and limitations](docs/research/RESULTS.md)

## Wokwi demonstration

[![ESP32 simulation with confirmation LEDs and serial output](docs/evidence/research_wokwi.png)](https://wokwi.com/projects/478737844363875329)

[**Open the project**](https://wokwi.com/projects/478737844363875329) and press **Start**. Keep **ACTUAL_MODEL** mode:

- **Orange / red / purple:** k=1 / k=2 / k=3 alarm states.
- **Green:** supporting confidence-accumulation alarm.
- **Buzzer:** a new k=2 alarm.
- **Serial output:** predictions, confirmation states and event counts.

The ESP32 executes actual inference on **prerecorded features**, rather than capturing live packets. Saved verification includes **34 classifier calls and 53 independently received MQTT messages**, with zero checked prediction/state discrepancies. Network availability can vary between runs.

[Controls and setup](docs/DEMO.md) · [Verification evidence](docs/evidence/research_target_verification.json)

## Main files

| File / directory | Purpose |
| --- | --- |
| [`notebooks/MQTTGuard_ML_Colab.ipynb`](notebooks/MQTTGuard_ML_Colab.ipynb) | ML notebook; see [version notes](docs/COLAB.md) |
| [`scripts/train_pipeline.py`](scripts/train_pipeline.py) | Feature extraction, training and C++ model export |
| [`scripts/research_core.py`](scripts/research_core.py) | Alarm policies and metrics |
| [`scripts/run_extended_study.py`](scripts/run_extended_study.py) | Supporting research experiments |
| [`firmware/wokwi_research/`](firmware/wokwi_research/) | Wokwi sketch, circuit and libraries |
| [`docs/research/`](docs/research/) | Experimental results and audits |
| [`deliverables/report/`](deliverables/report/) | Report source, figures and plotting notebook |

For reproduction commands, see [Methodology](docs/METHODOLOGY.md). Raw datasets and intermediate models are regenerated locally; the ML source and exported C++ classifier remain tracked.

## Conclusion and future work

Consecutive confirmation reduces isolated alarm activations, with a measurable coverage–delay tradeoff. **k=2 was a useful balance in the main experiment, not a universal optimum.** The original captures share one testbed/day, observed runs are label-derived proxies, and independent SlowITe validation remains incomplete.

Future work: independent attack sessions, live traffic integration and physical ESP32 measurements. Consecutive filtering is established; the contribution is its implemented evaluation in this MQTT pipeline.

**Team:** Ayati Rauthan · Ireshi Rawat · Pranav Tawakley.
