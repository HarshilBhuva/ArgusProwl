
# Quantifying the Attacker Tax: Operational Costs of Timing-Based C2 Evasion

## 1. Introduction

Command and Control (C2) beaconing remains a foundational mechanism for malware to establish persistence and receive tasking. To defeat simple periodicity checks, modern adversaries introduce timing variance (jitter) into their sleep intervals. While a robust body of literature focuses on improving Network Intrusion Detection Systems (NIDS) to detect these jittered beacons, the operational impact of this evasion on the adversary is rarely quantified.

  

Evasion is not free. When an attacker randomizes callback intervals to blend into background network noise, they inherently degrade their own steady-state command throughput. This paper introduces a framework to quantify this "Attacker Tax." By deploying a resource-constrained detection pipeline against simulated and real-world C2 traffic, we measure the empirical tasking latency incurred by an adversary attempting to force a classifier's detection probability below a given operational threshold. Rather than measuring how evasion degrades the detector, we measure what evasion costs the attacker.

  

## 2. Related Work

The detection of periodic and pseudo-periodic network behavior is heavily researched. Approaches leveraging autocorrelation, Lomb-Scargle periodograms, and XGBoost classifiers have established baseline paradigms for identifying timing regularity in multiflow time series.

  

Within the context of evasion, the concept that obfuscation degrades performance is recognized, though typically framed from the perspective of the defender's model. Bergadano et al. (2026) introduced adversarial failure rate (afr) and adversarial failure curves (afc) to quantify the evasion resistance of threshold classifiers. Similarly, Debicha et al. (2023) demonstrated adversarial botnet traffic capable of evading NIDS while preserving malicious functionality (Adv-Bot). Furthermore, the use of jitter as a specific evasion technique to foil timing-based detection has been documented since at least Richer (2017).

  

However, a specific gap remains: existing metrics evaluate the degradation of the _detector_ (e.g., false negative rates under adversarial perturbation). No prior work translates that degradation into the attacker's own operational cost—specifically, the expansion of tasking latency—for timing-based C2 evasion. This paper fills that gap by mathematically mapping detection probability to empirical callback latency.

  

## 3. Methodology

### 3.1 Experimental Architecture

To capture real-world network stack variance, we utilize a cross-LAN testing architecture. The C2 simulator is hosted on a secondary physical device on the same local subnet to guarantee physical packet traversal across the `wlan0` medium, eliminating kernel-level loopback routing blindspots common in self-addressed single-host packet captures.

  

Traffic is sniffed via `libpcap` into Zeek, which logs TLS flow metadata. A Vector data pipeline ingests these logs into a ClickHouse database. Feature extraction is performed dynamically in-memory using Pandas, transforming raw timestamps and byte counts into statistical flow features prior to model scoring.

  

### 3.2 Feature Engineering and Ground-Truth Isolation

The pipeline extracts 13 features per flow, comprising temporal statistics (mean, standard deviation, and coefficient of variation of inter-arrival times), byte ratios, and TLS-specific metadata (SNI entropy).

  

To ensure clean empirical measurement without contamination from host OS background noise (e.g., organic DNS queries to `1.1.1.1`), synthetic C2 flows are strictly isolated using TLS `ja3` cryptographic fingerprinting. This enables the calculation of empirical percentiles across thousands of flows without arbitrarily truncating legitimate high-latency tail events.

  

### 3.3 Evasion Model

The adversary is modeled using symmetric zero-mean uniform jitter. For a given base interval $T$ and a jitter parameter $J \in [0.00, 1.00]$, the inter-arrival time $\Delta t$ for each beacon is defined as:

  

$$\Delta t_i = T \cdot (1 + \epsilon_i), \quad \epsilon_i \sim U(-J, +J)$$

This distribution maintains a stable median callback interval while expanding the variance, driving up the theoretical Coefficient of Variation ($CV$).

  

### 3.4 Operational Cost Metric ($C_{op}$)

We define the operational cost of evasion, $C_{op}$, as the expansion of high-percentile tasking latency required to push detection probability $P(C2)$ below the detector's operational threshold (e.g., $0.85$).


Because symmetric jitter preserves the median interval ($p50 \approx T$), the cost is isolated in the tail-risk. The empirical relative operational cost is calculated at the 99th percentile:

  

$$C_{op, p99}^{rel}(J) = \frac{p99_{\Delta t}(J) - p50_{\Delta t}(0)}{p50_{\Delta t}(0)}$$

This metric allows us to transition from theoretical worst-case bounds ($L_{max} = T(1+J)$) to empirically measured latency penalties, accounting for both programmatic jitter and underlying physical network stack variance.