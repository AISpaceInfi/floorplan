---
title: A sample derived document for tests/test_number_check.py
date: 2026-12-16
---

# What the gate adds

<!-- From FREEZE's section 1, for the tests: 19%, 6.5, 6 of 6 and 1322 are not what it prints. -->

Fitted to honest runs, the allowlist flags 19% of successful attacks and 5.5% of honest
runs, a gap of +13.4 pp [+8.4, +18.5]. On matched tasks the gap falls by 6.5 pp, to +6.9 pp.

| step | result |
|---|---|
| live conversion | 35.7% of flagged attacks were stopped: 7 of 12 `live` and 2 of 16 `delayed`. |
| adaptive attacker | Opus landed 5 of 6 with the gate on. It landed 6 of 6 with it off. |

On top of GPT-5 Nano, the gate adds 1.7% of 1322 successful attacks. A made-up survey puts the
share of agents with shell access at 64%; in LinuxArena's ablation, 39 out of 92 attacks still
landed with no internet.
