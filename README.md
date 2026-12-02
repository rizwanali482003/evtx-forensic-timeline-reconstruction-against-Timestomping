# evtx-forensic-timeline-reconstruction-against-Timestomping
Stateful forensic verification and insertion-order reconstruction for Windows EVTX timelines under timestamp tampering, with IEEE figures and Excel exports.


# Windows EVTX Forensic Timeline Verification & Reconstruction

This repository provides a complete, reproducible forensic pipeline to detect timestamp tampering (clock rollbacks, abnormal forward jumps, event log clearing, and timestomping) in Windows Event Log (`.evtx`) files and reconstruct the true chronological execution sequence using monotonic `EventRecordID` insertion order.

---

## 1. Prerequisites & Required Tools

Before running the pipeline, make sure you have:
1. **Windows 10 or Windows 11:** Needed if you want to export live baseline `.evtx` logs from your own Windows computer.
2. **Python 3.11 or newer:** Installed on your PC.
3. **Command Prompt (`cmd`):**
   - **Normal `cmd`** for installing Python packages and running `.py` scripts.
   - **Administrator `cmd`** for exporting `Security.evtx`.

### Install Required Python Packages
Open **Command Prompt (`cmd`)** and run:

```cmd
pip install python-evtx pandas numpy openpyxl matplotlib
```

If Windows Device Guard / Application Control blocks `pip`, run Python using its full executable path instead:

```cmd
C:\Users\rajpo\AppData\Local\Programs\Python\Python313\python.exe -m pip install python-evtx pandas numpy openpyxl matplotlib
```

---

## 2. Step-by-Step Dataset Acquisition (0 to 100)

### Step A: Create Project Folders in CMD
Open **Command Prompt (`cmd`)** and create the required folders:

```cmd
mkdir C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRdata
mkdir C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRoutputs\figures
cd C:\Users\rajpo\Desktop\Forensic_Timeline_SLR
```

### Step B: Export Clean Baseline Logs From Your Local PC (`System.evtx` & `Security.evtx`)
1. Press the **Windows Key**, type `cmd`, right-click **Command Prompt**, and choose **Run as administrator**.
2. Export clean `System` and `Security` event logs from your local Windows machine into `Forensic_Timeline_SLRdata`:

```cmd
wevtutil epl System C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRdata\System.evtx
wevtutil epl Security C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRdata\Security.evtx
```

### Step C: Download Curated Attack / Anti-Forensic `.evtx` Files From GitHub
1. Open the public DFIR sample repository in your browser:
   `https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES`
2. Open the **Defense Evasion** folder.
3. Download 5 `.evtx` files covering **Event Log Clearing** (such as Event ID `1102` and Event ID `104`) and **Timestomping / Timestamp Manipulation**.
4. Optional secondary source for extra DFIR `.evtx` captures:
   `https://github.com/OTRF/Security-Datasets` (Windows Defense Evasion `.evtx` datasets).
5. Move or copy all 5 downloaded attack `.evtx` files into:
   `C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRdata\`

At the end of Step 2, `Forensic_Timeline_SLRdata` contains **7 `.evtx` files**:
- `System.evtx` (clean baseline log from local PC)
- `Security.evtx` (clean baseline log from local PC)
- 5 curated attack / anti-forensic `.evtx` files (from GitHub)

---

## 3. Complete Methodology (How the Pipeline Works)

1. **SHA-256 Integrity Verification:**
   Every `.evtx` file is hashed with SHA-256 before parsing so forensic integrity is preserved and recorded in the audit tables.
2. **EVTX Record Parsing (`python-evtx`):**
   Each event record is parsed to extract `EventRecordID`, `TimeCreated` (`@SystemTime` in nanoseconds), `EventID`, `Provider`, and `Channel`, while tracking raw records examined, parsed records, skipped records, and duplicate record IDs.
3. **Naive Baseline vs. Proposed Stateful Verifier:**
   - **Naive Baseline:** Only flags a record when the time difference between consecutive events is less than `-2.0` seconds ($\Delta t < -2.0\text{ s}$). It misses forward clock jumps, event log clearing, and multi-event clock drift.
   - **Proposed Stateful Method:** Tracks the running maximum timestamp (`HighWaterMark`), checks session boundaries (system boot/shutdown events), flags rollbacks (`SUSPICIOUS`) and large intra-session forward jumps (`REVIEW_REQUIRED`), and reconstructs true execution order using monotonic `EventRecordID` values.
4. **Evaluation Metrics:**
   - **Classification Metrics:** `TP`, `TN`, `FP`, `FN`, `Accuracy`, `Precision`, `Recall`, `Specificity`, `F1`, `Balanced Accuracy`, and `MCC`.
   - **Ordering Fidelity (Kendall's Tau-b, $\tau_b$):** Compares raw timestamp sorting order ($\tau_{\text{raw}}$) against reconstructed `EventRecordID` order ($\tau_{\text{recon}} = 1.0000$, where `1.0000` represents exact order).

---

## 4. Run the Full Pipeline in CMD (Copy & Paste)

Open **Command Prompt (`cmd`)** in `C:\Users\rajpo\Desktop\Forensic_Timeline_SLR` and run these commands one by one:

```cmd
cd C:\Users\rajpo\Desktop\Forensic_Timeline_SLR
python check_files.py
python run_experiments.py
python make_figures.py
```

### What Each Script Does
- `check_files.py`: Checks that all 7 `.evtx` input files exist and are non-empty in `Forensic_Timeline_SLRdata`.
- `run_experiments.py`: Computes SHA-256 hashes, parses `.evtx` records, runs Experiments 1, 2, and 3 (Naive Baseline vs. Proposed Stateful Method), calculates metrics and Kendall's $\tau_b$, and exports Excel workbooks, `Exp3_Boundary_Audit.csv`, and `run_manifest.json`.
- `make_figures.py`: Generates 9 zero-overlap `300 DPI` IEEE PNG figures/tables in `Forensic_Timeline_SLRoutputs\figures\` and adds formatted IEEE table sheets (`IEEE_Table1_Metrics` through `IEEE_Table5_SHA256_Audit`) to the Excel workbooks.

---

## 5. Summary of the Three Experiments

- **Experiment 1 (Clean-Host Baseline, $n = 8,000$):** Evaluates baseline alert behavior on clean `System.evtx` ($4,000$) and `Security.evtx` ($4,000$), achieving $\tau_{\text{recon}} = 1.0000$ compared to $\tau_{\text{raw}} = 0.9996$.
- **Experiment 2 (Curated Attack Samples, $n = 138$):** Evaluates detection across 5 curated DFIR `.evtx` attack/anti-forensic files (including log clearing such as Event ID `1102` / `104` and timestomp samples).
- **Experiment 3 (Controlled Timestamp-Tampering Simulation, $n = 1,000$):** Injects 7 clock-rollback and forward-gap boundaries into a `System.evtx` slice, detecting **7 / 7 boundaries** (`100%` Recall, `100%` Precision, `MCC = 1.0000`) and restoring sequence order from $\tau_{\text{raw}} = 0.9650$ to $\tau_{\text{recon}} = 1.0000$.

---

## 6. Inspect Generated Output Files

Run these commands in **Command Prompt (`cmd`)** to verify your generated files:

```cmd
dir C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRoutputs
dir C:\Users\rajpo\Desktop\Forensic_Timeline_SLR\Forensic_Timeline_SLRoutputs\figures
```

- **Excel Workbooks:** `Complete_3Dataset_Research_Results.xlsx`, `Final_Validated_Results.xlsx`
- **Audit & Manifest Files:** `Exp3_Boundary_Audit.csv`, `run_manifest.json`
- **IEEE Figures & Tables (`figures/`):**
  - `Fig1_TP_TN_FP_FN_Comparison.png`
  - `Fig2_Performance_Metrics_Comparison.png`
  - `Fig3_Timeline_Before_vs_After_Reconstruction.png`
  - `Fig4_Kendalls_Tau_Order_Comparison.png`
  - `Table1_Complete_3Dataset_Metrics_Table.png`
  - `Table2_Exp2_Curated_Attack_Breakdown.png`
  - `Table3_Exp1_Per_File_Forensic_Breakdown.png`
  - `Table4_Exp3_Detected_Tampered_Events.png`
  - `Table5_Dataset_SHA256_Parser_Audit.png`

---

## 7. Upload to GitHub via Web Browser

1. Open your repository on GitHub in your web browser.
2. Click **Add file** -> **Upload files**.
3. Upload your Python scripts (`check_files.py`, `run_experiments.py`, `make_figures.py`), `README.md`, `Exp3_Boundary_Audit.csv`, `run_manifest.json`, and all PNG files from `Forensic_Timeline_SLRoutputs\figures\`.
4. Skip raw `.evtx` files if they exceed GitHub's `25 MB` browser upload limit (all SHA-256 hashes and record counts are already captured in `Table5_Dataset_SHA256_Parser_Audit.png`).
5. Click **Commit changes**.
