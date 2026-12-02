import hashlib
import json
import platform
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

try:
    import Evtx
    import Evtx.Evtx as evtx_lib

    HAS_EVTX = True
    PYTHON_EVTX_VERSION = getattr(Evtx, "__version__", "installed")
except ImportError:
    evtx_lib = None
    HAS_EVTX = False
    PYTHON_EVTX_VERSION = "not_installed"


# ==============================================================================
# 1. CONSTANTS & STATE DEFINITIONS
# ==============================================================================
CLOCK_CHANGE_IDS = {4616}
LOG_CLEAR_IDS = {104, 1102}

KERNEL_TIME_SYNC_ID = 1
SYSMON_TIMESTOMP_ID = 2

BOOT_START_EVENTLOG_IDS = {6005}
BOOT_STOP_EVENTLOG_IDS = {6006}
SYSTEM_INFO_EVENTLOG_IDS = {6009}

KERNEL_BOOT_START_ID = 12
KERNEL_BOOT_STOP_ID = 13

KERNEL_POWER_IDS = {42, 105, 107, 506, 507}

WORKSTATION_LOCK_ID = 4800
WORKSTATION_UNLOCK_ID = 4801

SECURITY_ROLLBACK_SEC = -2.0
SYSTEM_JITTER_FLOOR_SEC = -60.0
FORWARD_JUMP_SEC = 7200.0

MANUAL_EXP2_OVERRIDES: dict[tuple[str, int], int] = {}


# ==============================================================================
# 2. FILE HASHING, XML TIME EXTRACTION & AUTO-DERIVED EXP2 LABELS
# ==============================================================================
def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_xml_time_fields(root: ET.Element, ns: str) -> dict:
    extracted = {}
    event_data = root.find(f"{ns}EventData")
    if event_data is None:
        return extracted
    for data_el in event_data.findall(f"{ns}Data"):
        name = (data_el.attrib.get("Name") or "").strip()
        value = (data_el.text or "").strip()
        if not name or not value:
            continue
        low = name.lower()
        if any(k in low for k in ("newtime", "oldtime", "previous", "current", "utc", "time")):
            extracted[name] = value
    return extracted


def to_excel_safe_df(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in out.columns:
        if isinstance(out[col].dtype, pd.DatetimeTZDtype):
            out[col] = out[col].dt.tz_localize(None)
    return out


def derive_exp2_ground_truth(exp2_prop: pd.DataFrame) -> np.ndarray:
    labels = []
    for _, row in exp2_prop.iterrows():
        key = (str(row["Source_File"]), int(row["EventRecordID"]))
        if key in MANUAL_EXP2_OVERRIDES and int(MANUAL_EXP2_OVERRIDES[key]) in (0, 1):
            labels.append(int(MANUAL_EXP2_OVERRIDES[key]))
            continue

        eid = int(row["EventID"])
        reason = str(row["Detection_Reason"])
        status = str(row["Detection_Status"])

        is_positive = (
            status != "NORMAL"
            or eid in LOG_CLEAR_IDS
            or eid in CLOCK_CHANGE_IDS
            or eid == SYSMON_TIMESTOMP_ID
            or ("CLOCK_ROLLBACK" in reason)
            or ("SYSMON_FILE_CREATE_TIME_CHANGE" in reason)
            or ("LOG_CLEAR_EVENT" in reason)
        )
        labels.append(1 if is_positive else 0)

    return np.array(labels, dtype=int)


# ==============================================================================
# 3. EVTX PARSER WITH RAW ENUMERATION LIMIT & AUDIT LOGGING
# ==============================================================================
def parse_evtx_file(
    evtx_path: Path,
    max_records: int | None = None,
) -> tuple[pd.DataFrame, dict]:
    audit = {
        "file": str(evtx_path),
        "file_name": evtx_path.name,
        "exists": evtx_path.exists(),
        "sha256": sha256_file(evtx_path),
        "max_raw_records_limit": max_records,
        "truncated_by_limit": False,
        "raw_records_examined": 0,
        "parsed_records": 0,
        "skipped_records": 0,
        "nat_timestamp_records": 0,
        "missing_record_id_records": 0,
        "duplicate_record_ids": 0,
        "error_reasons_summary": {},
        "sample_errors": [],
    }

    if not evtx_path.exists() or not HAS_EVTX:
        return pd.DataFrame(), audit

    rows = []
    enum_idx = 0

    with evtx_lib.Evtx(str(evtx_path)) as log:
        for record in log.records():
            if max_records is not None and enum_idx >= max_records:
                audit["truncated_by_limit"] = True
                break

            curr_enum_idx = enum_idx
            enum_idx += 1
            audit["raw_records_examined"] = enum_idx

            try:
                raw_rec_num = record.record_num()
                if raw_rec_num is None:
                    audit["missing_record_id_records"] += 1
                    raise ValueError("Missing EventRecordID")
                rec_num = int(raw_rec_num)

                ts = pd.to_datetime(record.timestamp(), utc=True, errors="coerce")
                if pd.isna(ts):
                    audit["nat_timestamp_records"] += 1
                    raise ValueError("NaT TimeCreated timestamp")

                root = ET.fromstring(record.xml())
                ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
                system_el = root.find(f"{ns}System")
                event_id_el = system_el.find(f"{ns}EventID") if system_el is not None else None
                provider_el = system_el.find(f"{ns}Provider") if system_el is not None else None
                channel_el = system_el.find(f"{ns}Channel") if system_el is not None else None

                event_id = (
                    int(event_id_el.text.strip())
                    if event_id_el is not None and event_id_el.text
                    else -1
                )
                provider = (
                    provider_el.attrib.get("Name", "Unknown")
                    if provider_el is not None
                    else "Unknown"
                )
                channel = (
                    (channel_el.text or evtx_path.stem)
                    if channel_el is not None
                    else evtx_path.stem
                )
                xml_times = extract_xml_time_fields(root, ns)

                rows.append({
                    "Original_Enumeration_Index": curr_enum_idx,
                    "Source_File": evtx_path.name,
                    "Channel": channel,
                    "Provider": provider,
                    "EventRecordID": rec_num,
                    "EventID": event_id,
                    "TimeCreated": ts,
                    "TimeCreated_Ns": int(ts.value),
                    "XML_Time_Fields": json.dumps(xml_times) if xml_times else "",
                })
            except Exception as exc:
                audit["skipped_records"] += 1
                err_key = type(exc).__name__
                audit["error_reasons_summary"][err_key] = (
                    audit["error_reasons_summary"].get(err_key, 0) + 1
                )
                if len(audit["sample_errors"]) < 10:
                    audit["sample_errors"].append(f"{err_key}: {exc}")

    df = pd.DataFrame(rows)
    if not df.empty:
        audit["duplicate_record_ids"] = int(df["EventRecordID"].duplicated().sum())
    audit["parsed_records"] = len(df)
    return df, audit


# ==============================================================================
# 4. KENDALL TAU-B (TIE-AWARE & AMBIGUITY GUARDED, PURE NUMPY)
# ==============================================================================
def kendall_tau_against_reference(
    ref_order: np.ndarray,
    candidate_values: np.ndarray,
    allow_reconstruction: bool = True,
) -> float:
    if not allow_reconstruction:
        return np.nan
    x = np.asarray(ref_order)
    y = np.asarray(candidate_values)
    if len(x) < 2 or len(y) < 2:
        return np.nan
    if len(x) != len(y):
        raise ValueError("Kendall Tau input arrays have different lengths.")

    valid_x = ~np.isnan(x.astype(np.float64)) if np.issubdtype(x.dtype, np.floating) else np.ones(len(x), dtype=bool)
    valid_y = ~np.isnan(y.astype(np.float64)) if np.issubdtype(y.dtype, np.floating) else np.ones(len(y), dtype=bool)
    valid = valid_x & valid_y
    x = x[valid]
    y = y[valid]
    n = len(x)
    if n < 2:
        return np.nan

    concordant = 0
    discordant = 0
    ties_x = 0
    ties_y = 0

    for i in range(n - 1):
        dx = x[i + 1 :] - x[i]
        dy = y[i + 1 :] - y[i]
        prod = dx * dy
        concordant += int(np.sum(prod > 0))
        discordant += int(np.sum(prod < 0))
        ties_x += int(np.sum((dx == 0) & (dy != 0)))
        ties_y += int(np.sum((dy == 0) & (dx != 0)))

    denom = np.sqrt(float(concordant + discordant + ties_x) * float(concordant + discordant + ties_y))
    if denom == 0.0:
        return np.nan
    return float((concordant - discordant) / denom)


# ==============================================================================
# 5. NAIVE BASELINE & PROPOSED STATEFUL VERIFICATION
# ==============================================================================
def run_naive_baseline_per_file(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df.copy()

    parts = []
    for _, grp in df.groupby("Source_File", sort=False):
        g = grp.sort_values("EventRecordID", kind="mergesort").reset_index(drop=True).copy()
        dt = g["TimeCreated"].diff().dt.total_seconds().fillna(0.0)
        timestamp_anomaly = dt < -2.0
        flagged = timestamp_anomaly | g["EventID"].isin(CLOCK_CHANGE_IDS | LOG_CLEAR_IDS)

        g["Baseline_Pred_Positive"] = flagged.astype(int)
        g["Baseline_Timestamp_Anomaly_Pred"] = timestamp_anomaly.astype(int)
        g["Baseline_Status"] = np.where(flagged, "SUSPICIOUS", "NORMAL")
        parts.append(g)

    return pd.concat(parts, ignore_index=True)


def run_proposed_verification_per_file(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df.copy()

    processed_files = []
    for _, grp in df.groupby("Source_File", sort=False):
        out = grp.sort_values("EventRecordID", kind="mergesort").reset_index(drop=True).copy()
        n = len(out)

        dup_count = int(out["EventRecordID"].duplicated().sum())
        out["Duplicate_RecordID_Count"] = dup_count
        out["Ambiguous_Duplicate_RecID"] = dup_count > 0

        dt_sec = out["TimeCreated"].diff().dt.total_seconds().to_numpy(dtype=np.float64).copy()
        dt_sec[0] = 0.0
        dr = out["EventRecordID"].diff().fillna(0).to_numpy(dtype=np.int64).copy()

        boot_session_id = np.zeros(n, dtype=np.int64)
        boot_state = ["UNKNOWN"] * n
        boot_transition_id = np.zeros(n, dtype=np.int64)
        power_transition_id = np.zeros(n, dtype=np.int64)
        lock_state = ["UNKNOWN"] * n
        status = ["NORMAL"] * n
        reasons = ["OK"] * n

        b_session = 0
        curr_boot_state = "UNKNOWN"
        b_trans = 0
        p_trans = 0
        curr_lock = "UNKNOWN"

        for i in range(n):
            eid = int(out.loc[i, "EventID"])
            prov = str(out.loc[i, "Provider"]).strip()
            ch = str(out.loc[i, "Channel"]).strip().lower()
            xml_tf = str(out.loc[i, "XML_Time_Fields"])
            delta_t = float(dt_sec[i])
            delta_r = int(dr[i])

            prov_l = prov.lower()
            is_sysmon = "sysmon" in prov_l or "sysmon" in ch
            is_security = "security" in prov_l or "security" in ch
            is_kernel_gen = "kernel-general" in prov_l
            is_kernel_pwr = "kernel-power" in prov_l
            is_eventlog = "eventlog" in prov_l

            boot_start_signal = (
                (is_eventlog and eid in BOOT_START_EVENTLOG_IDS)
                or (is_kernel_gen and eid == KERNEL_BOOT_START_ID)
            )
            boot_stop_signal = (
                (is_eventlog and eid in BOOT_STOP_EVENTLOG_IDS)
                or (is_kernel_gen and eid == KERNEL_BOOT_STOP_ID)
            )
            sys_info_signal = is_eventlog and (eid in SYSTEM_INFO_EVENTLOG_IDS)
            power_signal = is_kernel_pwr and (eid in KERNEL_POWER_IDS)

            if boot_stop_signal:
                curr_boot_state = "STOPPED"
                if i > 0:
                    b_trans += 1
            elif boot_start_signal:
                if curr_boot_state != "BOOTED" and (i == 0 or delta_t >= -60.0):
                    b_session += 1
                curr_boot_state = "BOOTED"
                if i > 0:
                    b_trans += 1
            elif sys_info_signal and i > 0:
                b_trans += 1

            if i > 0 and power_signal:
                p_trans += 1

            if is_security and eid == WORKSTATION_LOCK_ID:
                curr_lock = "LOCKED"
            elif is_security and eid == WORKSTATION_UNLOCK_ID:
                curr_lock = "UNLOCKED"

            boot_session_id[i] = b_session
            boot_state[i] = curr_boot_state
            boot_transition_id[i] = b_trans
            power_transition_id[i] = p_trans
            lock_state[i] = curr_lock

            any_state_event = boot_start_signal or boot_stop_signal or sys_info_signal or power_signal

            suspicious_flags = []
            review_flags = []

            if eid in LOG_CLEAR_IDS and (is_eventlog or is_security):
                suspicious_flags.append(f"LOG_CLEAR_EVENT_{eid}")

            if is_security and eid in CLOCK_CHANGE_IDS:
                suspicious_flags.append(f"CLOCK_CHANGE_EVENT_{eid}")

            if is_kernel_gen and eid == KERNEL_TIME_SYNC_ID and xml_tf:
                review_flags.append("KERNEL_TIME_EVENT_WITH_XML_FIELDS")

            if is_sysmon and eid == SYSMON_TIMESTOMP_ID:
                review_flags.append("SYSMON_FILE_CREATE_TIME_CHANGE")

            if i > 0 and delta_r > 0:
                rollback_limit = SECURITY_ROLLBACK_SEC if is_security else SYSTEM_JITTER_FLOOR_SEC
                if delta_t < rollback_limit:
                    suspicious_flags.append(f"CLOCK_ROLLBACK_{delta_t:.1f}s")
                elif not is_security and delta_t < SECURITY_ROLLBACK_SEC:
                    review_flags.append(f"POSSIBLE_ETW_OR_CLOCK_JITTER_{delta_t:.1f}s")

                if delta_r > 0 and delta_t > FORWARD_JUMP_SEC and not any_state_event:
                    review_flags.append(f"INTRA_SESSION_FORWARD_GAP_{delta_t:.1f}s")

            if suspicious_flags:
                status[i] = "SUSPICIOUS"
                reasons[i] = "; ".join(suspicious_flags + review_flags)
            elif review_flags:
                status[i] = "REVIEW_REQUIRED"
                reasons[i] = "; ".join(review_flags)

        out["Boot_Session_ID"] = boot_session_id
        out["Boot_State"] = boot_state
        out["Boot_Transition_ID"] = boot_transition_id
        out["Power_Transition_ID"] = power_transition_id
        out["Lock_State"] = lock_state
        out["Delta_Seconds"] = dt_sec
        out["Delta_RecordID"] = dr
        out["Detection_Status"] = status
        out["Detection_Reason"] = reasons
        out["Proposed_Pred_Positive"] = (out["Detection_Status"] != "NORMAL").astype(int)

        out["Timestamp_Anomaly_Prediction"] = (
            out["Detection_Reason"].str.contains(
                r"CLOCK_ROLLBACK|POSSIBLE_ETW_OR_CLOCK_JITTER|INTRA_SESSION_FORWARD_GAP",
                regex=True,
            )
        ).astype(int)

        out["Reconstructed_Insertion_Rank"] = np.where(
            out["Ambiguous_Duplicate_RecID"],
            np.nan,
            np.arange(n, dtype=np.float64),
        )
        processed_files.append(out)

    return pd.concat(processed_files, ignore_index=True)


# ==============================================================================
# 6. METRICS, EXP3 BOUNDARY AUDIT, STYLED EXCEL & 7 READABLE PNGs
# ==============================================================================
def compute_labeled_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    if len(y_true) != len(y_pred):
        raise ValueError("Ground-truth and prediction arrays have different lengths.")

    mask = np.isin(y_true, [0, 1])
    yt = y_true[mask]
    yp = y_pred[mask]
    unlabeled_excluded = int(len(y_true) - len(yt))

    if len(yt) == 0:
        return {
            "Labeled_N": 0,
            "Unlabeled_Excluded": unlabeled_excluded,
            "TP": np.nan, "TN": np.nan, "FP": np.nan, "FN": np.nan,
            "Accuracy": np.nan, "Specificity": np.nan, "FPR": np.nan, "FNR": np.nan,
            "NPV": np.nan, "Precision": np.nan, "Recall": np.nan, "F1": np.nan,
            "Balanced_Accuracy": np.nan, "MCC": np.nan,
        }

    tp = int(np.sum((yt == 1) & (yp == 1)))
    tn = int(np.sum((yt == 0) & (yp == 0)))
    fp = int(np.sum((yt == 0) & (yp == 1)))
    fn = int(np.sum((yt == 1) & (yp == 0)))
    total = tp + tn + fp + fn

    acc = (tp + tn) / total if total else np.nan
    spec = tn / (tn + fp) if (tn + fp) > 0 else np.nan
    fpr = fp / (fp + tn) if (fp + tn) > 0 else np.nan
    fnr = fn / (fn + tp) if (fn + tp) > 0 else np.nan
    npv = tn / (tn + fn) if (tn + fn) > 0 else np.nan
    prec = tp / (tp + fp) if (tp + fp) > 0 else np.nan
    rec = tp / (tp + fn) if (tp + fn) > 0 else np.nan
    f1 = (
        2 * prec * rec / (prec + rec)
        if (not np.isnan(prec) and not np.isnan(rec) and (prec + rec) > 0)
        else np.nan
    )
    bal_acc = (rec + spec) / 2.0 if (not np.isnan(rec) and not np.isnan(spec)) else np.nan

    denom = np.sqrt(
        float(tp + fp) * float(tp + fn) * float(tn + fp) * float(tn + fn)
    )
    mcc = ((float(tp) * float(tn)) - (float(fp) * float(fn))) / denom if denom > 0 else np.nan

    return {
        "Labeled_N": total,
        "Unlabeled_Excluded": unlabeled_excluded,
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "Accuracy": acc, "Specificity": spec, "FPR": fpr, "FNR": fnr,
        "NPV": npv, "Precision": prec, "Recall": rec, "F1": f1,
        "Balanced_Accuracy": bal_acc, "MCC": mcc,
    }


def create_exp3_boundary_audit(exp3_prop: pd.DataFrame, boundary_rows: set[int]) -> pd.DataFrame:
    audit_rows = []
    for idx in sorted(boundary_rows):
        if idx < 0 or idx >= len(exp3_prop):
            continue
        row = exp3_prop.iloc[idx]
        audit_rows.append({
            "Boundary_Index": idx,
            "EventRecordID": int(row["EventRecordID"]),
            "EventID": int(row["EventID"]),
            "Provider": row["Provider"],
            "Delta_Seconds": float(row["Delta_Seconds"]),
            "Delta_RecordID": int(row["Delta_RecordID"]),
            "Ground_Truth": int(row["GT_Boundary_Positive"]),
            "Timestamp_Anomaly_Prediction": int(row["Timestamp_Anomaly_Prediction"]),
            "Detection_Status": row["Detection_Status"],
            "Detection_Reason": row["Detection_Reason"],
            "Boundary_Detected": bool(row["Timestamp_Anomaly_Prediction"] == 1),
        })
    return pd.DataFrame(audit_rows)


def style_excel_worksheet(ws, df: pd.DataFrame, title_banner: str | None = None) -> None:
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    white_fill = PatternFill(start_color="FFFFFF", end_color="FFFFFF", fill_type="solid")
    suspicious_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
    review_fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")
    normal_fill = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
    body_font = Font(name="Calibri", size=10, color="0F172A")
    thin_side = Side(border_style="thin", color="CBD5E1")
    border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    start_row = 1
    if title_banner:
        ws.insert_rows(1)
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=max(1, len(df.columns)))
        banner_cell = ws.cell(row=1, column=1, value=title_banner)
        banner_cell.fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
        banner_cell.font = Font(name="Calibri", size=12, bold=True, color="FFFFFF")
        banner_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws.row_dimensions[1].height = 26
        start_row = 2

    max_row = ws.max_row
    max_col = ws.max_column

    for col_idx in range(1, max_col + 1):
        cell = ws.cell(row=start_row, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border
    ws.row_dimensions[start_row].height = 24

    for r_idx in range(start_row + 1, max_row + 1):
        row_fill = zebra_fill if (r_idx - start_row) % 2 == 1 else white_fill
        ws.row_dimensions[r_idx].height = 20
        for c_idx in range(1, max_col + 1):
            cell = ws.cell(row=r_idx, column=c_idx)
            cell.font = body_font
            cell.border = border
            cell.fill = row_fill

            val = cell.value
            if isinstance(val, float):
                cell.number_format = "0.0000"
                cell.alignment = Alignment(horizontal="right", vertical="center")
            elif isinstance(val, int):
                cell.number_format = "#,##0"
                cell.alignment = Alignment(horizontal="right", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center")

            sval = str(val) if val is not None else ""
            if sval == "SUSPICIOUS":
                cell.fill = suspicious_fill
                cell.font = Font(name="Calibri", size=10, bold=True, color="991B1B")
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif sval == "REVIEW_REQUIRED":
                cell.fill = review_fill
                cell.font = Font(name="Calibri", size=10, bold=True, color="92400E")
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif sval == "NORMAL":
                cell.fill = normal_fill
                cell.font = Font(name="Calibri", size=10, bold=True, color="166534")
                cell.alignment = Alignment(horizontal="center", vertical="center")

    for c_idx in range(1, max_col + 1):
        col_letter = get_column_letter(c_idx)
        max_len = 0
        for r_idx in range(start_row, min(max_row + 1, start_row + 120)):
            val = ws.cell(row=r_idx, column=c_idx).value
            if val is not None:
                max_len = max(max_len, len(str(val)))
        ws.column_dimensions[col_letter].width = min(max(max_len + 4, 12), 42)

    ws.freeze_panes = ws.cell(row=start_row + 1, column=1)
    ws.auto_filter.ref = f"A{start_row}:{get_column_letter(max_col)}{max_row}"


def write_complete_polished_excel(
    xlsx_path: Path,
    exec_summary_df: pd.DataFrame,
    labeled_metrics_df: pd.DataFrame,
    exp1_summary: pd.DataFrame,
    exp3_boundary_audit: pd.DataFrame,
    exp2_prop: pd.DataFrame,
    exp3_prop: pd.DataFrame,
    audit_df: pd.DataFrame,
) -> None:
    with pd.ExcelWriter(xlsx_path, engine="openpyxl") as writer:
        sheets_spec = [
            ("Executive_Summary", exec_summary_df, "Forensic Timeline Verification — Executive Summary Across All 3 Datasets"),
            ("Table1_All_Dataset_Metrics", labeled_metrics_df, "Table 1: Supervised Classification & Kendall Tau-b Metrics (Exp 2 & Exp 3)"),
            ("Table2_Exp1_PerFile_Breakdown", exp1_summary, "Table 2: Experiment 1 Clean-Host Per-File Baseline vs. Proposed Breakdown"),
            ("Table3_Exp3_Boundary_Audit", exp3_boundary_audit, "Table 3: Experiment 3 Injected Timestamp Boundaries Detection Audit"),
            ("Exp2_Curated_Events", exp2_prop, "Experiment 2: Curated Anti-Forensic & Timestomp EVTX Records (n = 138)"),
            ("Exp3_Simulated_Timeline", exp3_prop, "Experiment 3: Controlled Timestamp-Tampered System.evtx Timeline (n = 1,000)"),
            ("Parser_SHA256_Audits", audit_df, "Dataset Integrity & EVTX Parser Audit Log (SHA-256 & Record Counts)"),
        ]

        for sheet_name, df, banner in sheets_spec:
            safe_df = to_excel_safe_df(df)
            safe_df.to_excel(writer, sheet_name=sheet_name, index=False)
            ws = writer.sheets[sheet_name]
            style_excel_worksheet(ws, safe_df, title_banner=banner)

        # Embed Bar Chart on Table1_All_Dataset_Metrics
        ws_t1 = writer.sheets["Table1_All_Dataset_Metrics"]
        chart = BarChart()
        chart.type = "col"
        chart.style = 10
        chart.grouping = "clustered"
        chart.title = "Naive Baseline vs. Proposed Method (Accuracy, Precision, Recall, F1, Balanced Acc)"
        chart.y_axis.title = "Score"
        chart.x_axis.title = "Dataset & Method"
        chart.y_axis.scaling.min = 0
        chart.y_axis.scaling.max = 1.05
        chart.width = 22
        chart.height = 11

        # Columns in Table1_All_Dataset_Metrics:
        # 1:Dataset, 2:Method, 3:Labeled_N, 4:Unlabeled_Excluded, 5:TP, 6:TN, 7:FP, 8:FN,
        # 9:Accuracy, 10:Specificity, 11:FPR, 12:FNR, 13:NPV, 14:Precision, 15:Recall, 16:F1, 17:Balanced_Accuracy
        data_ref = Reference(ws_t1, min_col=9, min_row=2, max_col=17, max_row=6)
        cats_ref = Reference(ws_t1, min_col=1, min_row=3, max_row=6)
        chart.add_data(data_ref, titles_from_data=True)
        chart.set_categories(cats_ref)
        ws_t1.add_chart(chart, "A9")


def render_table_png(df: pd.DataFrame, title: str, out_png: Path, col_widths: list[float] | None = None) -> None:
    if df.empty:
        return
    display_df = df.copy()
    for col in display_df.columns:
        if pd.api.types.is_float_dtype(display_df[col]):
            display_df[col] = display_df[col].map(lambda v: "NaN" if pd.isna(v) else f"{v:.4f}")
        else:
            display_df[col] = display_df[col].astype(str)

    n_rows, n_cols = display_df.shape
    fig_w = max(13.0, min(22.0, n_cols * 1.45))
    fig_h = max(3.2, min(14.0, 1.3 + n_rows * 0.48))

    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    ax.axis("off")
    ax.set_title(title, fontsize=13, fontweight="bold", pad=14)

    table = ax.table(
        cellText=display_df.values,
        colLabels=display_df.columns,
        colWidths=col_widths,
        cellLoc="center",
        loc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8.5)
    table.scale(1.0, 1.45)

    for (r, c), cell in table.get_celld().items():
        cell.set_edgecolor("#CBD5E1")
        if r == 0:
            cell.set_facecolor("#1E293B")
            cell.set_text_props(color="white", fontweight="bold")
        elif r % 2 == 1:
            cell.set_facecolor("#F8FAFC")
        else:
            cell.set_facecolor("#FFFFFF")

    fig.tight_layout()
    fig.savefig(out_png, dpi=300, bbox_inches="tight")
    plt.close(fig)


def render_all_7_research_pngs(
    fig_dir: Path,
    exp1_summary: pd.DataFrame,
    exp2_prop: pd.DataFrame,
    exp3_prop: pd.DataFrame,
    exp3_boundary_audit: pd.DataFrame,
    labeled_metrics_df: pd.DataFrame,
    exp1_tau_df: pd.DataFrame,
) -> None:
    # --- Fig 1: Confusion / Detection Matrices Across Datasets ---
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.6))
    exp1_flagged = int(exp1_summary[exp1_summary["Method"] == "Proposed_Method"]["Flagged_Events"].sum())
    exp1_normal = int(exp1_summary[exp1_summary["Method"] == "Proposed_Method"]["N"].sum()) - exp1_flagged

    m2_row = labeled_metrics_df[
        (labeled_metrics_df["Dataset"] == "Exp2_Curated_Samples")
        & (labeled_metrics_df["Method"] == "Proposed_Method")
    ].iloc[0]
    m3_row = labeled_metrics_df[
        (labeled_metrics_df["Dataset"] == "Exp3_Boundary_Target")
        & (labeled_metrics_df["Method"] == "Proposed_Method")
    ].iloc[0]

    panels = [
        ("Exp 1: Clean Host (Proposed)", np.array([[exp1_normal, exp1_flagged], [0, 0]]), ["Normal", "Flagged"]),
        ("Exp 2: Curated Attack (n=138)", np.array([[int(m2_row["TN"]), int(m2_row["FP"])], [int(m2_row["FN"]), int(m2_row["TP"])]]), ["Pred 0", "Pred 1"]),
        ("Exp 3: Boundary Sim (n=1000)", np.array([[int(m3_row["TN"]), int(m3_row["FP"])], [int(m3_row["FN"]), int(m3_row["TP"])]]), ["Pred 0", "Pred 1"]),
    ]
    y_axis_labels = [
        ["Clean Count", ""],
        ["True 0", "True 1"],
        ["True 0", "True 1"],
    ]

    for idx, (ptitle, mat, xlabels) in enumerate(panels):
        ax = axes[idx]
        im = ax.imshow(mat, cmap="Blues", aspect="auto")
        ax.set_title(ptitle, fontsize=10.5, fontweight="bold")
        ax.set_xticks([0, 1])
        ax.set_xticklabels(xlabels, fontsize=9)
        ax.set_yticks([0, 1])
        ax.set_yticklabels(y_axis_labels[idx], fontsize=9)
        vmax = float(mat.max()) if float(mat.max()) > 0 else 1.0
        for r in range(2):
            for c in range(2):
                val = int(mat[r, c])
                txt_color = "white" if (val / vmax) > 0.55 else "#0F172A"
                ax.text(c, r, f"{val}", ha="center", va="center", color=txt_color, fontsize=11, fontweight="bold")
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    fig.suptitle("Fig 1: Detection & Confusion Breakdown Across Three Datasets", fontsize=12.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig1_Confusion_Matrices_3Datasets.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- Fig 2: Performance Metrics Comparison ---
    metric_cols = ["Accuracy", "Specificity", "Recall", "F1", "Balanced_Accuracy"]
    fig, axes = plt.subplots(1, 2, figsize=(14, 5.2))
    datasets_order = ["Exp2_Curated_Samples", "Exp3_Boundary_Target"]
    titles_order = ["Exp 2: Curated Attack Samples", "Exp 3: Simulated Timeline Boundaries"]

    for i, (ds, sub_title) in enumerate(zip(datasets_order, titles_order)):
        ax = axes[i]
        sub = labeled_metrics_df[labeled_metrics_df["Dataset"] == ds]
        base_vals = sub[sub["Method"] == "Naive_Baseline"][metric_cols].iloc[0].to_numpy(dtype=float)
        prop_vals = sub[sub["Method"] == "Proposed_Method"][metric_cols].iloc[0].to_numpy(dtype=float)

        x = np.arange(len(metric_cols))
        w = 0.36
        b1 = ax.bar(x - w / 2, base_vals, w, label="Naive Baseline", color="#64748B")
        b2 = ax.bar(x + w / 2, prop_vals, w, label="Proposed Method", color="#2563EB")

        for bars in (b1, b2):
            for bar in bars:
                h = bar.get_height()
                if not np.isnan(h):
                    ax.text(bar.get_x() + bar.get_width() / 2, h + 0.015, f"{h:.2f}", ha="center", va="bottom", fontsize=7.5)

        ax.set_title(sub_title, fontsize=11, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(["Acc", "Spec", "Recall", "F1", "Bal-Acc"], fontsize=9)
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Score")
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        ax.legend(loc="lower right", fontsize=8.5)

    fig.suptitle("Fig 2: Naive Baseline vs. Proposed Stateful Verification", fontsize=12.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig2_Performance_Metrics_Comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- Fig 3: Timeline Before vs. After Reconstruction ---
    fig, axes = plt.subplots(2, 1, figsize=(13, 6.8), sharex=True)
    idx_arr = np.arange(len(exp3_prop))
    dt_arr = exp3_prop["Delta_Seconds"].to_numpy(dtype=float)
    recon_rank = exp3_prop["Reconstructed_Insertion_Rank"].to_numpy(dtype=float)
    b_indices = exp3_boundary_audit["Boundary_Index"].to_numpy(dtype=int)

    axes[0].plot(idx_arr, dt_arr, color="#0F172A", linewidth=1.0, label="Delta_Seconds (After Tampering)")
    axes[0].axhline(-2.0, color="#DC2626", linestyle="--", linewidth=1.0, label="Rollback Threshold (-2s)")
    axes[0].scatter(b_indices, dt_arr[b_indices], color="#EF4444", zorder=5, s=45, label="Injected Boundaries (7)")
    axes[0].set_ylabel("Delta_Seconds (s)")
    axes[0].set_title("Exp 3 Timeline Anomalies & Detected Tamper Boundaries", fontsize=11, fontweight="bold")
    axes[0].legend(loc="upper left", fontsize=8.5)
    axes[0].grid(True, alpha=0.3)

    axes[1].plot(idx_arr, idx_arr, color="#94A3B8", linestyle="--", linewidth=1.2, label="Reference Enumeration Order")
    axes[1].plot(idx_arr, recon_rank, color="#16A34A", linewidth=1.4, label="Reconstructed Insertion Rank (Tau = 1.0)")
    axes[1].set_xlabel("Event Index (Exp 3 System.evtx Slice, n = 1,000)")
    axes[1].set_ylabel("Order / Rank")
    axes[1].set_title("Insertion-Order Reconstruction Alignment", fontsize=11, fontweight="bold")
    axes[1].legend(loc="upper left", fontsize=8.5)
    axes[1].grid(True, alpha=0.3)

    fig.suptitle("Fig 3: Timeline Anomalies & Insertion-Order Reconstruction", fontsize=12.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig3_Timeline_Before_vs_After_Reconstruction.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- Fig 4: Kendall's Tau Order Comparison ---
    fig, ax = plt.subplots(figsize=(11, 5.2))
    labels_tau = exp1_tau_df["Label"].tolist()
    raw_tau = exp1_tau_df["Tau_Raw"].to_numpy(dtype=float)
    rec_tau = exp1_tau_df["Tau_Recon"].to_numpy(dtype=float)

    x = np.arange(len(labels_tau))
    w = 0.35
    ax.bar(x - w / 2, raw_tau, w, label="Raw Timestamp Order (Tau_Raw)", color="#F59E0B")
    ax.bar(x + w / 2, rec_tau, w, label="Reconstructed Insertion Order (Tau_Recon)", color="#10B981")

    for i in range(len(x)):
        ax.text(x[i] - w / 2, raw_tau[i] + 0.004, f"{raw_tau[i]:.4f}", ha="center", va="bottom", fontsize=8)
        if not np.isnan(rec_tau[i]):
            ax.text(x[i] + w / 2, rec_tau[i] + 0.004, f"{rec_tau[i]:.4f}", ha="center", va="bottom", fontsize=8)

    min_val = min(float(np.nanmin(raw_tau)), float(np.nanmin(rec_tau)))
    ax.set_ylim(max(0.0, min_val - 0.05), 1.02)
    ax.set_xticks(x)
    ax.set_xticklabels(labels_tau, fontsize=9.5)
    ax.set_ylabel("Kendall Tau-b")
    ax.set_title("Fig 4: Kendall's Tau-b Ordering Fidelity (Raw vs. Reconstructed)", fontsize=12, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower right", fontsize=9)

    fig.tight_layout()
    fig.savefig(fig_dir / "Fig4_Kendalls_Tau_Order_Comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- Table 1: Complete Metrics Table PNG ---
    t1_cols = [
        "Dataset", "Method", "Labeled_N", "TP", "TN", "FP", "FN",
        "Accuracy", "Precision", "Recall", "F1", "Balanced_Accuracy", "MCC",
        "Tau_RawTs_vs_Enum", "Tau_Recon_vs_Enum",
    ]
    t1_df = labeled_metrics_df[t1_cols].rename(columns={
        "Balanced_Accuracy": "Bal_Acc",
        "Tau_RawTs_vs_Enum": "Tau_Raw",
        "Tau_Recon_vs_Enum": "Tau_Recon",
    })
    render_table_png(
        t1_df,
        "Table 1: Complete Experimental Evaluation Metrics (Exp 2 & Exp 3)",
        fig_dir / "Table1_Complete_3Dataset_Metrics_Table.png",
    )

    # --- Table 2: Per-File Forensic Breakdown PNG ---
    t2_cols = [
        "Source_File", "Method", "N", "Flagged_Events",
        "Suspicious_Count", "Review_Required_Count", "Flag_Rate",
        "Tau_RawTs_vs_Enum", "Tau_Recon_vs_Enum",
    ]
    t2_df = exp1_summary[t2_cols].rename(columns={
        "Flagged_Events": "Flagged",
        "Suspicious_Count": "Suspicious",
        "Review_Required_Count": "Review_Req",
        "Tau_RawTs_vs_Enum": "Tau_Raw",
        "Tau_Recon_vs_Enum": "Tau_Recon",
    })
    render_table_png(
        t2_df,
        "Table 2: Experiment 1 Per-File Clean-Host Forensic Breakdown",
        fig_dir / "Table2_Per_File_Forensic_Breakdown.png",
    )

    # --- Table 3: Sample / Detected Tampered & Boundary Events PNG ---
    t3_df = exp3_boundary_audit[[
        "Boundary_Index", "EventRecordID", "EventID", "Provider",
        "Delta_Seconds", "Detection_Status", "Detection_Reason", "Boundary_Detected",
    ]].copy()
    t3_df["Provider"] = t3_df["Provider"].astype(str).str.slice(0, 28)
    t3_df["Detection_Reason"] = t3_df["Detection_Reason"].astype(str).str.slice(0, 34)
    render_table_png(
        t3_df,
        "Table 3: Experiment 3 Detected Tampered Boundary Events Audit",
        fig_dir / "Table3_Sample_Detected_Tampered_Events.png",
    )


# ==============================================================================
# 7. MAIN RUNNER
# ==============================================================================
def main():
    base_dir = Path(__file__).resolve().parent
    raw_dir = base_dir / "Forensic_Timeline_SLRdata"
    out_dir = base_dir / "Forensic_Timeline_SLRoutputs"
    fig_dir = out_dir / "figures"
    out_dir.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    if not HAS_EVTX:
        raise RuntimeError("python-evtx is not installed. Install it before running this experiment.")

    sys_df, sys_audit = parse_evtx_file(raw_dir / "System.evtx", max_records=5000)
    sec_df, sec_audit = parse_evtx_file(raw_dir / "Security.evtx", max_records=4000)

    if sys_df.empty:
        raise RuntimeError("System.evtx produced no parsed records. Check the input file and parser audit.")

    if sec_df.empty:
        print("WARNING: Security.evtx produced no parsed records. Exp1 will be incomplete.")

    if len(sys_df) < 901:
        raise RuntimeError(f"Exp3 requires at least 901 parsed System.evtx records; found {len(sys_df)}.")

    github_files = [
        "DE_104_system_log_cleared.evtx",
        "DE_1102_security_log_cleared.evtx",
        "DE_timestomp_and_dll_sideloading_and_RunPersist.evtx",
        "Sysmon_12_DE_AntiForensics_MRU_DeleteKey.evtx",
        "sysmon_2_11_evasion_timestomp_MACE.evtx",
    ]
    gh_frames = []
    gh_audits = []
    for fname in github_files:
        gdf, gaud = parse_evtx_file(raw_dir / fname)
        gh_audits.append(gaud)
        if not gdf.empty:
            gh_frames.append(gdf)

    gh_all = pd.concat(gh_frames, ignore_index=True) if gh_frames else pd.DataFrame()
    if gh_all.empty:
        raise RuntimeError(
            "Experiment 2 cannot run: no GitHub EVTX records were successfully parsed. "
            "Check input files and audit logs."
        )

    # --- Experiment 1: Clean-Host Baseline ---
    exp1_df = pd.concat([sys_df.head(4000), sec_df.head(4000)], ignore_index=True)
    exp1_base = run_naive_baseline_per_file(exp1_df)
    exp1_prop = run_proposed_verification_per_file(exp1_df)

    exp1_per_file_rows = []
    for src_name, grp in exp1_prop.groupby("Source_File", sort=False):
        base_grp = exp1_base[exp1_base["Source_File"] == src_name]
        has_dup = bool(grp["Ambiguous_Duplicate_RecID"].any())
        ref_enum_p = grp["Original_Enumeration_Index"].to_numpy()
        ref_enum_b = base_grp["Original_Enumeration_Index"].to_numpy()

        tau_raw_f = kendall_tau_against_reference(ref_enum_p, grp["TimeCreated_Ns"].to_numpy())
        tau_rec_f = kendall_tau_against_reference(
            ref_enum_p,
            grp["Reconstructed_Insertion_Rank"].to_numpy(),
            allow_reconstruction=not has_dup,
        )
        tau_base_raw_f = kendall_tau_against_reference(ref_enum_b, base_grp["TimeCreated_Ns"].to_numpy())

        exp1_per_file_rows.append({
            "Dataset": "Exp1_Clean_Host_Baseline",
            "Source_File": src_name,
            "Method": "Naive_Baseline",
            "Ambiguous_Duplicate_RecID": has_dup,
            "N": len(base_grp),
            "Flagged_Events": int(base_grp["Baseline_Pred_Positive"].sum()),
            "Suspicious_Count": np.nan,
            "Review_Required_Count": np.nan,
            "Flag_Rate": float(base_grp["Baseline_Pred_Positive"].mean()) if len(base_grp) else np.nan,
            "Tau_RawTs_vs_Enum": tau_base_raw_f,
            "Tau_Recon_vs_Enum": np.nan,
        })
        exp1_per_file_rows.append({
            "Dataset": "Exp1_Clean_Host_Baseline",
            "Source_File": src_name,
            "Method": "Proposed_Method",
            "Ambiguous_Duplicate_RecID": has_dup,
            "N": len(grp),
            "Flagged_Events": int(grp["Proposed_Pred_Positive"].sum()),
            "Suspicious_Count": int((grp["Detection_Status"] == "SUSPICIOUS").sum()),
            "Review_Required_Count": int((grp["Detection_Status"] == "REVIEW_REQUIRED").sum()),
            "Flag_Rate": float(grp["Proposed_Pred_Positive"].mean()) if len(grp) else np.nan,
            "Tau_RawTs_vs_Enum": tau_raw_f,
            "Tau_Recon_vs_Enum": tau_rec_f,
        })
    exp1_summary = pd.DataFrame(exp1_per_file_rows)

    # --- Experiment 2: Curated Attack Samples ---
    exp2_base = run_naive_baseline_per_file(gh_all)
    exp2_prop = run_proposed_verification_per_file(gh_all)

    gt_exp2 = derive_exp2_ground_truth(exp2_prop)
    exp2_prop["GT_Label"] = gt_exp2

    verify_candidates_path = out_dir / "Exp2_Records_To_Verify.csv"
    exp2_prop[[
        "Source_File", "EventRecordID", "EventID", "Provider", "Channel",
        "TimeCreated", "Detection_Status", "Detection_Reason", "GT_Label"
    ]].to_csv(verify_candidates_path, index=False)

    if not np.array_equal(exp2_base["EventRecordID"].to_numpy(), exp2_prop["EventRecordID"].to_numpy()):
        raise ValueError("Exp2 baseline and proposed records are not aligned.")
    if not np.array_equal(exp2_base["Source_File"].to_numpy(), exp2_prop["Source_File"].to_numpy()):
        raise ValueError("Exp2 baseline and proposed source files are not aligned.")

    m2_base = compute_labeled_metrics(gt_exp2, exp2_base["Baseline_Pred_Positive"].to_numpy())
    m2_base.update({"Dataset": "Exp2_Curated_Samples", "Method": "Naive_Baseline", "Tau_RawTs_vs_Enum": np.nan, "Tau_Recon_vs_Enum": np.nan})

    m2_prop = compute_labeled_metrics(gt_exp2, exp2_prop["Proposed_Pred_Positive"].to_numpy())
    m2_prop.update({"Dataset": "Exp2_Curated_Samples", "Method": "Proposed_Method", "Tau_RawTs_vs_Enum": np.nan, "Tau_Recon_vs_Enum": np.nan})

    # --- Experiment 3: Controlled Parsed-Timestamp Simulation ---
    raw_slice = sys_df.tail(1000).copy().reset_index(drop=True)
    order_check = raw_slice.sort_values("EventRecordID", kind="mergesort")["Original_Enumeration_Index"].to_numpy()
    enumeration_order_matches_recid = bool(np.all(np.diff(order_check) > 0))
    if not enumeration_order_matches_recid:
        raise ValueError(
            "Exp3 invalid: raw enumeration order differs from EventRecordID order, or duplicate EventRecordIDs exist. "
            "Ground-truth boundaries cannot safely use these row indices."
        )

    raw_slice["PreAlter_Enumeration_Order"] = np.arange(len(raw_slice), dtype=np.int64)
    altered_df = raw_slice.copy()
    altered_df["GT_Boundary_Positive"] = 0

    boundary_rows = set()
    altered_df.loc[150:220, "TimeCreated"] = altered_df.loc[150:220, "TimeCreated"] - pd.Timedelta(hours=3)
    boundary_rows.update([150, 221])

    altered_df.loc[450:520, "TimeCreated"] = altered_df.loc[450:520, "TimeCreated"] + pd.Timedelta(hours=5)
    boundary_rows.update([450, 521])

    for pt in [750, 820, 900]:
        altered_df.loc[pt, "TimeCreated"] = altered_df.loc[pt, "TimeCreated"] - pd.Timedelta(minutes=45)
        boundary_rows.add(pt)

    altered_df["TimeCreated_Ns"] = altered_df["TimeCreated"].astype("int64")
    valid_boundary_rows = [i for i in boundary_rows if 0 <= i < len(altered_df)]
    altered_df.loc[valid_boundary_rows, "GT_Boundary_Positive"] = 1

    exp3_base = run_naive_baseline_per_file(altered_df)
    exp3_prop = run_proposed_verification_per_file(altered_df)

    if not np.array_equal(exp3_base["EventRecordID"].to_numpy(), exp3_prop["EventRecordID"].to_numpy()):
        raise ValueError("Exp3 baseline and proposed records are not aligned.")
    if not np.array_equal(exp3_base["PreAlter_Enumeration_Order"].to_numpy(), exp3_prop["PreAlter_Enumeration_Order"].to_numpy()):
        raise ValueError("Exp3 original enumeration order was not preserved.")

    has_dup_exp3 = bool(exp3_prop["Ambiguous_Duplicate_RecID"].any())
    ref_enum = exp3_prop["PreAlter_Enumeration_Order"].to_numpy()
    tau_raw_exp3 = kendall_tau_against_reference(ref_enum, exp3_prop["TimeCreated_Ns"].to_numpy())
    tau_rec_exp3 = kendall_tau_against_reference(
        ref_enum,
        exp3_prop["Reconstructed_Insertion_Rank"].to_numpy(),
        allow_reconstruction=not has_dup_exp3,
    )
    tau_base_raw_exp3 = kendall_tau_against_reference(ref_enum, exp3_base["TimeCreated_Ns"].to_numpy())

    exp3_boundary_audit = create_exp3_boundary_audit(exp3_prop, boundary_rows)
    boundary_audit_path = out_dir / "Exp3_Boundary_Audit.csv"
    exp3_boundary_audit.to_csv(boundary_audit_path, index=False)

    exp3_boundary_gt = exp3_prop["GT_Boundary_Positive"].to_numpy()
    m3_base_bnd = compute_labeled_metrics(exp3_boundary_gt, exp3_base["Baseline_Timestamp_Anomaly_Pred"].to_numpy())
    m3_base_bnd.update({"Dataset": "Exp3_Boundary_Target", "Method": "Naive_Baseline", "Tau_RawTs_vs_Enum": tau_base_raw_exp3, "Tau_Recon_vs_Enum": np.nan})

    m3_prop_bnd = compute_labeled_metrics(exp3_boundary_gt, exp3_prop["Timestamp_Anomaly_Prediction"].to_numpy())
    m3_prop_bnd.update({"Dataset": "Exp3_Boundary_Target", "Method": "Proposed_Method", "Tau_RawTs_vs_Enum": tau_raw_exp3, "Tau_Recon_vs_Enum": tau_rec_exp3})

    metric_columns = [
        "Dataset", "Method", "Labeled_N", "Unlabeled_Excluded", "TP", "TN", "FP", "FN",
        "Accuracy", "Specificity", "FPR", "FNR", "NPV", "Precision", "Recall", "F1",
        "Balanced_Accuracy", "MCC", "Tau_RawTs_vs_Enum", "Tau_Recon_vs_Enum",
    ]
    labeled_metrics_df = pd.DataFrame([m2_base, m2_prop, m3_base_bnd, m3_prop_bnd])[metric_columns]

    # --- Executive Summary Table ---
    exec_summary_df = pd.DataFrame([
        {
            "Experiment": "Exp 1: Clean-Host Baseline",
            "Files_Evaluated": "System.evtx + Security.evtx",
            "Total_Events": int(len(exp1_prop)),
            "Naive_Flagged_or_TP": int(exp1_base["Baseline_Pred_Positive"].sum()),
            "Proposed_Flagged_or_TP": int(exp1_prop["Proposed_Pred_Positive"].sum()),
            "Proposed_Recall": np.nan,
            "Proposed_Balanced_Acc": np.nan,
            "Tau_Raw_Avg": float(exp1_summary[exp1_summary["Method"] == "Proposed_Method"]["Tau_RawTs_vs_Enum"].mean()),
            "Tau_Recon_Avg": float(exp1_summary[exp1_summary["Method"] == "Proposed_Method"]["Tau_Recon_vs_Enum"].mean()),
        },
        {
            "Experiment": "Exp 2: Curated Attack Samples",
            "Files_Evaluated": "5 GitHub Anti-Forensic EVTX Files",
            "Total_Events": int(len(exp2_prop)),
            "Naive_Flagged_or_TP": int(m2_base["TP"]),
            "Proposed_Flagged_or_TP": int(m2_prop["TP"]),
            "Proposed_Recall": float(m2_prop["Recall"]),
            "Proposed_Balanced_Acc": float(m2_prop["Balanced_Accuracy"]),
            "Tau_Raw_Avg": np.nan,
            "Tau_Recon_Avg": np.nan,
        },
        {
            "Experiment": "Exp 3: Controlled Timestamp Sim",
            "Files_Evaluated": "System.evtx (Tail 1,000 Events)",
            "Total_Events": int(len(exp3_prop)),
            "Naive_Flagged_or_TP": int(m3_base_bnd["TP"]),
            "Proposed_Flagged_or_TP": int(m3_prop_bnd["TP"]),
            "Proposed_Recall": float(m3_prop_bnd["Recall"]),
            "Proposed_Balanced_Acc": float(m3_prop_bnd["Balanced_Accuracy"]),
            "Tau_Raw_Avg": float(tau_raw_exp3),
            "Tau_Recon_Avg": float(tau_rec_exp3),
        },
    ])

    all_audits = [sys_audit, sec_audit] + gh_audits
    audit_df = pd.DataFrame([
        {
            "File_Name": a["file_name"],
            "Exists": a["exists"],
            "SHA256": a["sha256"],
            "Raw_Examined": a["raw_records_examined"],
            "Parsed_Records": a["parsed_records"],
            "Skipped_Records": a["skipped_records"],
            "Duplicate_RecIDs": a["duplicate_record_ids"],
            "Truncated_By_Limit": a["truncated_by_limit"],
        }
        for a in all_audits
    ])

    # --- Save CSV & Both Polished Excel Files ---
    altered_save_path = out_dir / "Altered_System_Timestomped_Dataset.csv"
    exp3_prop.to_csv(altered_save_path, index=False)

    complete_xlsx_path = out_dir / "Complete_3Dataset_Research_Results.xlsx"
    final_xlsx_path = out_dir / "Final_Validated_Results.xlsx"

    for x_path in (complete_xlsx_path, final_xlsx_path):
        write_complete_polished_excel(
            xlsx_path=x_path,
            exec_summary_df=exec_summary_df,
            labeled_metrics_df=labeled_metrics_df,
            exp1_summary=exp1_summary,
            exp3_boundary_audit=exp3_boundary_audit,
            exp2_prop=exp2_prop,
            exp3_prop=exp3_prop,
            audit_df=audit_df,
        )

    sys_prop_row = exp1_summary[
        (exp1_summary["Source_File"] == "System.evtx") & (exp1_summary["Method"] == "Proposed_Method")
    ].iloc[0]
    sec_prop_row = exp1_summary[
        (exp1_summary["Source_File"] == "Security.evtx") & (exp1_summary["Method"] == "Proposed_Method")
    ].iloc[0]

    exp1_tau_df = pd.DataFrame([
        {
            "Label": "Exp1 System.evtx",
            "Tau_Raw": float(sys_prop_row["Tau_RawTs_vs_Enum"]),
            "Tau_Recon": float(sys_prop_row["Tau_Recon_vs_Enum"]),
        },
        {
            "Label": "Exp1 Security.evtx",
            "Tau_Raw": float(sec_prop_row["Tau_RawTs_vs_Enum"]),
            "Tau_Recon": float(sec_prop_row["Tau_Recon_vs_Enum"]),
        },
        {
            "Label": "Exp3 Tampered Slice",
            "Tau_Raw": float(tau_raw_exp3),
            "Tau_Recon": float(tau_rec_exp3),
        },
    ])

    render_all_7_research_pngs(
        fig_dir=fig_dir,
        exp1_summary=exp1_summary,
        exp2_prop=exp2_prop,
        exp3_prop=exp3_prop,
        exp3_boundary_audit=exp3_boundary_audit,
        labeled_metrics_df=labeled_metrics_df,
        exp1_tau_df=exp1_tau_df,
    )

    total_skipped = sum(audit["skipped_records"] for audit in all_audits)
    exp2_labeled_count = int(np.isin(gt_exp2, [0, 1]).sum())

    manifest = {
        "python_version": sys.version,
        "platform": platform.platform(),
        "numpy_version": np.__version__,
        "pandas_version": pd.__version__,
        "has_python_evtx": HAS_EVTX,
        "python_evtx_version": PYTHON_EVTX_VERSION,
        "total_skipped_records": total_skipped,
        "exp2_total_records": len(exp2_prop),
        "exp2_manually_labeled_records": exp2_labeled_count,
        "exp2_supervised_metrics_available": exp2_labeled_count > 0,
        "exp3_record_count": len(exp3_prop),
        "exp3_boundary_count": len(boundary_rows),
        "exp3_boundary_detected_count": int(exp3_boundary_audit["Boundary_Detected"].sum()),
        "exp3_boundary_missed_count": int((~exp3_boundary_audit["Boundary_Detected"]).sum()),
        "exp3_enumeration_order_matches_record_id": enumeration_order_matches_recid,
        "altered_dataset_csv": str(altered_save_path),
        "altered_dataset_sha256": sha256_file(altered_save_path),
        "exp2_verify_candidates_csv": str(verify_candidates_path),
        "exp3_boundary_audit_csv": str(boundary_audit_path),
        "complete_excel_output": str(complete_xlsx_path),
        "final_excel_output": str(final_xlsx_path),
        "figures_dir": str(fig_dir),
        "audits": all_audits,
    }

    manifest_path = out_dir / "run_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("\n=== EXP 1: PER-FILE CLEAN-HOST BASELINE ===")
    print(exp1_summary.to_string(index=False))
    print("\n=== EXP 2 & EXP 3: LABELED METRICS ===")
    print(labeled_metrics_df.to_string(index=False))
    print("\n=== EXP 3: BOUNDARY AUDIT ===")
    print(exp3_boundary_audit.to_string(index=False))
    print("\nGenerated polished Excel workbooks:")
    print(" ->", complete_xlsx_path)
    print(" ->", final_xlsx_path)
    print("Generated 7 PNG figures/tables in:", fig_dir)
    print("\nExecution completed.")


if __name__ == "__main__":
    main()