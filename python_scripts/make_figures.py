from pathlib import Path
import re
import textwrap

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter


# ==============================================================================
# 1. IEEE STYLING & SMART TEXT WRAPPING
# ==============================================================================
def apply_ieee_style() -> None:
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
        "axes.edgecolor": "#1E293B",
        "axes.linewidth": 0.9,
        "axes.grid": True,
        "grid.color": "#CBD5E1",
        "grid.linestyle": "--",
        "grid.linewidth": 0.6,
        "grid.alpha": 0.65,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
    })


def wrap_cell_text(text: str, max_chars: int) -> str:
    s = str(text).strip()
    if not s or s == "--":
        return s
    # Insert break hints after semicolons, underscores, or hyphens for clean wrapping
    s_spaced = re.sub(r";\s*", "; ", s)
    s_spaced = re.sub(r"_(?=[A-Za-z0-9])", "_ ", s_spaced)
    s_spaced = re.sub(r"-(?=[A-Za-z0-9])", "- ", s_spaced)
    wrapped = textwrap.fill(s_spaced, width=max_chars, break_long_words=True, break_on_hyphens=False)
    wrapped = re.sub(r"_\s+", "_", wrapped)
    wrapped = re.sub(r"-\s+", "-", wrapped)
    return wrapped


# ==============================================================================
# 2. 100% ZERO-OVERLAP CUSTOM GRID TABLE RENDERER (NO ax.table BUGS)
# ==============================================================================
def render_ieee_grid_table(
    df: pd.DataFrame,
    caption: str,
    note: str,
    out_png: Path,
    col_char_limits: dict[str, int] | None = None,
) -> None:
    if df.empty:
        return

    disp = df.copy()
    for col in disp.columns:
        if pd.api.types.is_float_dtype(disp[col]):
            disp[col] = disp[col].map(lambda v: "--" if pd.isna(v) else f"{v:.4f}")
        elif pd.api.types.is_integer_dtype(disp[col]):
            disp[col] = disp[col].map(lambda v: "--" if pd.isna(v) else f"{int(v):,}")
        else:
            disp[col] = disp[col].fillna("--").astype(str)

    if col_char_limits:
        for col, limit in col_char_limits.items():
            if col in disp.columns:
                disp[col] = disp[col].map(lambda s: wrap_cell_text(s, limit))

    # Measure exact character width of each column after wrapping
    col_units = []
    for col in disp.columns:
        hdr_max = max(len(line) for line in str(col).split("\n"))
        body_max = 0
        for val in disp[col]:
            for line in str(val).split("\n"):
                body_max = max(body_max, len(line))
        # Add generous horizontal breathing room (+5 chars)
        col_units.append(float(max(hdr_max, body_max, 6) + 5))

    # Measure line count per row
    hdr_lines = max(len(str(c).split("\n")) for c in disp.columns)
    row_lines = []
    for r_idx in range(len(disp)):
        max_l = 1
        for col in disp.columns:
            max_l = max(max_l, len(str(disp.iloc[r_idx][col]).split("\n")))
        row_lines.append(max_l)

    total_w_units = sum(col_units)
    hdr_h_units = hdr_lines * 0.42 + 0.35
    body_h_units = [rl * 0.38 + 0.32 for rl in row_lines]
    total_h_units = hdr_h_units + sum(body_h_units)

    # Physical figure size proportional to text content (0.125 inch per char unit)
    char_inch = 0.128
    table_w_in = total_w_units * char_inch
    table_h_in = total_h_units
    margin_x_in = 0.4
    header_space_in = 1.15
    footer_space_in = 0.35

    fig_w = max(12.0, table_w_in + 2 * margin_x_in)
    fig_h = max(3.5, table_h_in + header_space_in + footer_space_in)

    fig, ax = plt.subplots(figsize=(fig_w, fig_h), dpi=300)
    ax.set_xlim(0, fig_w)
    ax.set_ylim(0, fig_h)
    ax.axis("off")

    # Title & Subtitle
    ax.text(
        fig_w / 2.0, fig_h - 0.32, caption,
        ha="center", va="top", fontsize=13, fontweight="bold", color="#0F172A"
    )
    ax.text(
        fig_w / 2.0, fig_h - 0.68, note,
        ha="center", va="top", fontsize=9.5, style="italic", color="#334155"
    )

    # Center table horizontally
    x_start = (fig_w - table_w_in) / 2.0
    y_cursor = fig_h - header_space_in

    # Draw Header Row
    x_curr = x_start
    for c_idx, col in enumerate(disp.columns):
        cw = col_units[c_idx] * char_inch
        rect = patches.Rectangle(
            (x_curr, y_cursor - hdr_h_units), cw, hdr_h_units,
            facecolor="#0F172A", edgecolor="#64748B", linewidth=0.9
        )
        ax.add_patch(rect)
        ax.text(
            x_curr + cw / 2.0, y_cursor - hdr_h_units / 2.0, str(col),
            ha="center", va="center", fontsize=9.2, fontweight="bold",
            color="white", clip_on=True
        )
        x_curr += cw

    y_cursor -= hdr_h_units

    # Draw Body Rows
    for r_idx in range(len(disp)):
        rh = body_h_units[r_idx]
        x_curr = x_start
        default_bg = "#F8FAFC" if r_idx % 2 == 1 else "#FFFFFF"

        for c_idx, col in enumerate(disp.columns):
            cw = col_units[c_idx] * char_inch
            txt = str(disp.iloc[r_idx][col])

            bg = default_bg
            fg = "#0F172A"
            weight = "normal"

            if "SUSPICIOUS" in txt:
                bg = "#FEE2E2"
                fg = "#991B1B"
                weight = "bold"
            elif "REVIEW_REQUIRED" in txt:
                bg = "#FEF3C7"
                fg = "#92400E"
                weight = "bold"
            elif txt in ("True", "Proposed_Method"):
                bg = "#EFF6FF"
                fg = "#1E3A8A"
                weight = "bold"

            rect = patches.Rectangle(
                (x_curr, y_cursor - rh), cw, rh,
                facecolor=bg, edgecolor="#CBD5E1", linewidth=0.8
            )
            ax.add_patch(rect)
            ax.text(
                x_curr + cw / 2.0, y_cursor - rh / 2.0, txt,
                ha="center", va="center", fontsize=8.8, fontweight=weight,
                color=fg, clip_on=True
            )
            x_curr += cw

        y_cursor -= rh

    # Outer table border
    outer = patches.Rectangle(
        (x_start, y_cursor), table_w_in, table_h_in,
        fill=False, edgecolor="#0F172A", linewidth=1.3
    )
    ax.add_patch(outer)

    fig.savefig(out_png, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


# ==============================================================================
# 3. WRITE ALL 5 IEEE TABLES DIRECTLY INTO EXCEL WORKBOOKS
# ==============================================================================
def update_excel_with_all_ieee_tables(
    xlsx_path: Path,
    tables_dict: dict[str, tuple[pd.DataFrame, str]],
) -> None:
    if not xlsx_path.exists():
        return

    wb = load_workbook(xlsx_path)

    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    white_fill = PatternFill(start_color="FFFFFF", end_color="FFFFFF", fill_type="solid")
    susp_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
    rev_fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")
    prop_fill = PatternFill(start_color="EFF6FF", end_color="EFF6FF", fill_type="solid")
    body_font = Font(name="Calibri", size=10, color="0F172A")
    thin = Side(border_style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for sheet_name, (df, banner_text) in tables_dict.items():
        if sheet_name in wb.sheetnames:
            del wb[sheet_name]
        ws = wb.create_sheet(title=sheet_name)

        n_cols = max(1, len(df.columns))
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=n_cols)
        b_cell = ws.cell(row=1, column=1, value=banner_text)
        b_cell.fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
        b_cell.font = Font(name="Calibri", size=12, bold=True, color="FFFFFF")
        b_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws.row_dimensions[1].height = 26

        # Header row (Row 2)
        for c_idx, col_name in enumerate(df.columns, start=1):
            cell = ws.cell(row=2, column=c_idx, value=str(col_name))
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border
        ws.row_dimensions[2].height = 24

        # Data rows
        for r_idx, row_vals in enumerate(df.itertuples(index=False), start=3):
            ws.row_dimensions[r_idx].height = 22
            row_bg = zebra_fill if r_idx % 2 == 1 else white_fill
            for c_idx, val in enumerate(row_vals, start=1):
                clean_val = None if pd.isna(val) else val
                cell = ws.cell(row=r_idx, column=c_idx, value=clean_val)
                cell.font = body_font
                cell.border = border
                cell.fill = row_bg

                if isinstance(clean_val, float):
                    cell.number_format = "0.0000"
                    cell.alignment = Alignment(horizontal="right", vertical="center")
                elif isinstance(clean_val, (int, np.integer)):
                    cell.number_format = "#,##0"
                    cell.alignment = Alignment(horizontal="right", vertical="center")
                else:
                    cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)

                sval = str(clean_val) if clean_val is not None else ""
                if "SUSPICIOUS" in sval:
                    cell.fill = susp_fill
                    cell.font = Font(name="Calibri", size=10, bold=True, color="991B1B")
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                elif "REVIEW_REQUIRED" in sval:
                    cell.fill = rev_fill
                    cell.font = Font(name="Calibri", size=10, bold=True, color="92400E")
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                elif sval in ("True", "Proposed_Method"):
                    cell.fill = prop_fill
                    cell.font = Font(name="Calibri", size=10, bold=True, color="1E3A8A")

        # Auto column widths
        for c_idx, col_name in enumerate(df.columns, start=1):
            col_letter = get_column_letter(c_idx)
            max_len = len(str(col_name))
            for val in df[col_name]:
                if pd.notna(val):
                    max_len = max(max_len, len(str(val)))
            ws.column_dimensions[col_letter].width = min(max(max_len + 5, 13), 52)

        ws.freeze_panes = "A3"
        ws.auto_filter.ref = f"A2:{get_column_letter(n_cols)}{len(df) + 2}"

    wb.save(xlsx_path)


# ==============================================================================
# 4. MAIN RUNNER
# ==============================================================================
def main():
    apply_ieee_style()

    base_dir = Path(__file__).resolve().parent
    out_dir = base_dir / "Forensic_Timeline_SLRoutputs"
    fig_dir = out_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    complete_xlsx = out_dir / "Complete_3Dataset_Research_Results.xlsx"
    final_xlsx = out_dir / "Final_Validated_Results.xlsx"
    if not complete_xlsx.exists():
        raise FileNotFoundError(f"Workbook not found: {complete_xlsx}")

    # Remove stale legacy figure names if present so there is zero confusion
    for legacy_name in [
        "Table2_Per_File_Forensic_Breakdown.png",
        "Table3_Sample_Detected_Tampered_Events.png",
        "Proposed_Metrics_Bar.png",
    ]:
        legacy_file = fig_dir / legacy_name
        if legacy_file.exists():
            legacy_file.unlink()

    metrics_df = pd.read_excel(complete_xlsx, sheet_name="Table1_All_Dataset_Metrics", header=1)
    exp1_df = pd.read_excel(complete_xlsx, sheet_name="Table2_Exp1_PerFile_Breakdown", header=1)
    bnd_df = pd.read_excel(complete_xlsx, sheet_name="Table3_Exp3_Boundary_Audit", header=1)
    exp2_events_df = pd.read_excel(complete_xlsx, sheet_name="Exp2_Curated_Events", header=1)
    exp3_events_df = pd.read_excel(complete_xlsx, sheet_name="Exp3_Simulated_Timeline", header=1)
    audit_df = pd.read_excel(complete_xlsx, sheet_name="Parser_SHA256_Audits", header=1)

    exp_specs = [
        ("Exp2_Curated_Samples", "(a) Experiment 2: Curated Attack EVTX (Labeled N = 138)"),
        ("Exp3_Boundary_Target", "(b) Experiment 3: Tampered Timeline Boundaries (Labeled N = 1,000)"),
    ]

    # --- FIG 1: EXACT TP / TN / FP / FN COMPARISON ---
    fig, axes = plt.subplots(1, 2, figsize=(15.5, 5.4), dpi=300)
    cm_counts = ["TP", "TN", "FP", "FN"]
    cm_labels = ["True Positives\n(TP)", "True Negatives\n(TN)", "False Positives\n(FP)", "False Negatives\n(FN)"]

    for ax, (ds_key, panel_title) in zip(axes, exp_specs):
        sub = metrics_df[metrics_df["Dataset"] == ds_key]
        base_r = sub[sub["Method"] == "Naive_Baseline"].iloc[0]
        prop_r = sub[sub["Method"] == "Proposed_Method"].iloc[0]

        b_vals = [int(base_r[k]) for k in cm_counts]
        p_vals = [int(prop_r[k]) for k in cm_counts]

        x = np.arange(len(cm_counts))
        w = 0.36
        rects_b = ax.bar(x - w / 2, b_vals, w, label="Naive Baseline", color="#64748B", edgecolor="#1E293B", linewidth=0.7)
        rects_p = ax.bar(x + w / 2, p_vals, w, label="Proposed Stateful Method", color="#1E40AF", edgecolor="#0F172A", linewidth=0.7)

        max_y = max(max(b_vals), max(p_vals), 1)
        for rect in rects_b:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + max_y * 0.02, f"{h:,}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#334155")
        for rect in rects_p:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + max_y * 0.02, f"{h:,}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#1E3A8A")

        ax.set_title(panel_title, fontsize=11, fontweight="bold", pad=10, color="#0F172A")
        ax.set_xticks(x)
        ax.set_xticklabels(cm_labels, fontsize=9, fontweight="bold", color="#1E293B")
        ax.set_ylim(0, max_y * 1.18)
        ax.set_ylabel("Number of Event Records", fontsize=10, fontweight="bold", color="#0F172A")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.legend(loc="upper right", frameon=True, facecolor="#F8FAFC", edgecolor="#94A3B8", fontsize=9)

    fig.suptitle("Fig. 1. Confusion Matrix Counts (TP, TN, FP, FN): Naive Baseline vs. Proposed Method", fontsize=12.5, fontweight="bold", y=1.02, color="#0F172A")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig1_TP_TN_FP_FN_Comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- FIG 2: CLASSIFICATION METRICS COMPARISON ---
    fig, axes = plt.subplots(1, 2, figsize=(15.5, 5.4), dpi=300)
    m_cols = ["Accuracy", "Specificity", "Precision", "Recall", "F1", "Balanced_Accuracy", "MCC"]
    m_lbls = ["Acc", "Spec", "Prec", "Recall", "F1", "Bal-Acc", "MCC"]

    for ax, (ds_key, panel_title) in zip(axes, exp_specs):
        sub = metrics_df[metrics_df["Dataset"] == ds_key]
        b_vals = sub[sub["Method"] == "Naive_Baseline"][m_cols].iloc[0].to_numpy(dtype=float)
        p_vals = sub[sub["Method"] == "Proposed_Method"][m_cols].iloc[0].to_numpy(dtype=float)

        x = np.arange(len(m_cols))
        w = 0.36
        rb = ax.bar(x - w / 2, b_vals, w, label="Naive Baseline", color="#94A3B8", edgecolor="#334155", linewidth=0.7)
        rp = ax.bar(x + w / 2, p_vals, w, label="Proposed Stateful Method", color="#0F766E", edgecolor="#115E59", linewidth=0.7)

        for rect in rb:
            h = rect.get_height()
            if not np.isnan(h):
                ax.text(rect.get_x() + rect.get_width() / 2, h + 0.018, f"{h:.2f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#334155")
        for rect in rp:
            h = rect.get_height()
            if not np.isnan(h):
                ax.text(rect.get_x() + rect.get_width() / 2, h + 0.018, f"{h:.2f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#115E59")

        ax.set_title(panel_title, fontsize=11, fontweight="bold", pad=10, color="#0F172A")
        ax.set_xticks(x)
        ax.set_xticklabels(m_lbls, fontsize=9, fontweight="bold", color="#1E293B")
        ax.set_ylim(0, 1.16)
        ax.set_ylabel("Score", fontsize=10, fontweight="bold", color="#0F172A")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.legend(loc="lower right", frameon=True, facecolor="#F8FAFC", edgecolor="#94A3B8", fontsize=9)

    fig.suptitle("Fig. 2. Quantitative Detection Performance Across Labeled Experiments", fontsize=12.5, fontweight="bold", y=1.02, color="#0F172A")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig2_Performance_Metrics_Comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- FIG 3: EXP 3 TIMELINE ANOMALIES & RECONSTRUCTION ---
    fig, axes = plt.subplots(2, 1, figsize=(15.0, 7.2), dpi=300, sharex=True)
    idx = np.arange(len(exp3_events_df))
    dt_hrs = exp3_events_df["Delta_Seconds"].to_numpy(dtype=float) / 3600.0
    recon_rank = exp3_events_df["Reconstructed_Insertion_Rank"].to_numpy(dtype=float)
    b_idx = bnd_df["Boundary_Index"].to_numpy(dtype=int)

    axes[0].plot(idx, dt_hrs, color="#0F172A", linewidth=1.05, label="Inter-Event Time Delta Δt (Hours)")
    axes[0].axhline(0, color="#64748B", linewidth=0.8)
    axes[0].scatter(b_idx, dt_hrs[b_idx], color="#B91C1C", s=60, zorder=5, edgecolor="white", linewidth=0.8, label="Injected Tamper Boundaries (7/7 Detected)")
    for k, bi in enumerate(b_idx):
        dy = 0.75 if (k % 2 == 0 and dt_hrs[bi] >= 0) else (-1.05 if dt_hrs[bi] < 0 else 0.55)
        axes[0].annotate(
            f"#{bi} ({dt_hrs[bi]:+.1f}h)",
            xy=(bi, dt_hrs[bi]), xytext=(bi, dt_hrs[bi] + dy),
            ha="center", fontsize=8, fontweight="bold", color="#991B1B",
            arrowprops=dict(arrowstyle="->", color="#B91C1C", lw=0.8),
        )
    axes[0].set_ylim(min(dt_hrs) - 1.9, max(dt_hrs) + 1.9)
    axes[0].set_ylabel("Δt (Hours)", fontsize=10, fontweight="bold")
    axes[0].set_title("(a) Inter-Event Timestamp Shifts and Detected Tampering Boundaries", fontsize=11, fontweight="bold")
    axes[0].spines["top"].set_visible(False)
    axes[0].spines["right"].set_visible(False)
    axes[0].legend(loc="upper left", fontsize=9, frameon=True, facecolor="#F8FAFC")

    raw_rank = pd.Series(exp3_events_df["TimeCreated_Ns"]).rank(method="min").to_numpy() - 1
    axes[1].plot(idx, raw_rank, color="#B45309", linewidth=1.35, label="Raw Timestamp Sort Rank (τ_raw = 0.9650)")
    axes[1].plot(idx, recon_rank, color="#1D4ED8", linewidth=1.6, linestyle="--", label="Reconstructed Insertion Order (τ_recon = 1.0000)")
    axes[1].set_xlabel("Event Sequence Index (System.evtx Tail Slice, n = 1,000)", fontsize=10, fontweight="bold")
    axes[1].set_ylabel("Event Order Rank", fontsize=10, fontweight="bold")
    axes[1].set_title("(b) Corrupted Chronological Ordering vs. Reconstructed True Sequence", fontsize=11, fontweight="bold")
    axes[1].spines["top"].set_visible(False)
    axes[1].spines["right"].set_visible(False)
    axes[1].legend(loc="upper left", fontsize=9, frameon=True, facecolor="#F8FAFC")

    fig.suptitle("Fig. 3. Experiment 3 Timeline Tampering Analysis and Sequence Reconstruction", fontsize=12.5, fontweight="bold", y=1.01, color="#0F172A")
    fig.tight_layout()
    fig.savefig(fig_dir / "Fig3_Timeline_Before_vs_After_Reconstruction.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # --- FIG 4: KENDALL'S TAU-B COMPARISON ---
    fig, ax = plt.subplots(figsize=(12.0, 5.2), dpi=300)
    sys_p = exp1_df[(exp1_df["Source_File"] == "System.evtx") & (exp1_df["Method"] == "Proposed_Method")].iloc[0]
    sec_p = exp1_df[(exp1_df["Source_File"] == "Security.evtx") & (exp1_df["Method"] == "Proposed_Method")].iloc[0]
    m3_p = metrics_df[(metrics_df["Dataset"] == "Exp3_Boundary_Target") & (metrics_df["Method"] == "Proposed_Method")].iloc[0]

    tau_cats = [
        "Exp 1: Clean System.evtx\n(n = 4,000)",
        "Exp 1: Clean Security.evtx\n(n = 4,000)",
        "Exp 3: Tampered Slice\n(n = 1,000)",
    ]
    raw_taus = np.array([float(sys_p["Tau_RawTs_vs_Enum"]), float(sec_p["Tau_RawTs_vs_Enum"]), float(m3_p["Tau_RawTs_vs_Enum"])])
    rec_taus = np.array([float(sys_p["Tau_Recon_vs_Enum"]), float(sec_p["Tau_Recon_vs_Enum"]), float(m3_p["Tau_Recon_vs_Enum"])])

    x = np.arange(len(tau_cats))
    w = 0.34
    br = ax.bar(x - w / 2, raw_taus, w, label="Raw Timestamp Ordering (τ_raw)", color="#D97706", edgecolor="#78350F", linewidth=0.7)
    bc = ax.bar(x + w / 2, rec_taus, w, label="Reconstructed Insertion Order (τ_recon)", color="#1E40AF", edgecolor="#0F172A", linewidth=0.7)

    for i in range(len(x)):
        ax.text(br[i].get_x() + br[i].get_width() / 2, raw_taus[i] + 0.0022, f"{raw_taus[i]:.4f}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#78350F")
        ax.text(bc[i].get_x() + bc[i].get_width() / 2, rec_taus[i] + 0.0022, f"{rec_taus[i]:.4f}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#1E3A8A")

    ax.set_ylim(0.94, 1.012)
    ax.set_xticks(x)
    ax.set_xticklabels(tau_cats, fontsize=10, fontweight="bold", color="#0F172A")
    ax.set_ylabel("Kendall's Tau-b Correlation (τ)", fontsize=10.5, fontweight="bold")
    ax.set_title("Fig. 4. Kendall's Tau-b Ordering Fidelity: Raw Timestamps vs. Reconstructed Sequence", fontsize=12, fontweight="bold", pad=12, color="#0F172A")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower left", fontsize=9.5, frameon=True, facecolor="#F8FAFC", edgecolor="#94A3B8")

    fig.tight_layout()
    fig.savefig(fig_dir / "Fig4_Kendalls_Tau_Order_Comparison.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # ==========================================================================
    # PREPARE ALL 5 IEEE TABLES (FOR BOTH PNGs AND EXCEL WORKBOOKS)
    # ==========================================================================
    # Table 1: Complete Metrics
    t1 = metrics_df[[
        "Dataset", "Method", "Labeled_N", "TP", "TN", "FP", "FN",
        "Accuracy", "Precision", "Recall", "F1", "Balanced_Accuracy", "MCC",
        "Tau_RawTs_vs_Enum", "Tau_Recon_vs_Enum"
    ]].copy()
    t1.columns = [
        "Dataset", "Method", "N", "TP", "TN", "FP", "FN",
        "Acc", "Prec", "Recall", "F1", "Bal-Acc", "MCC",
        "Tau_Raw", "Tau_Recon"
    ]
    t1["Dataset"] = t1["Dataset"].replace({
        "Exp2_Curated_Samples": "Exp 2: Curated Attack",
        "Exp3_Boundary_Target": "Exp 3: Tamper Sim",
    })

    # Table 2: Exp 2 Curated Attack Breakdown
    t2 = (
        exp2_events_df.groupby(["Source_File", "Detection_Status", "Detection_Reason"], dropna=False)
        .agg(
            Records=("EventRecordID", "count"),
            GT_Positives=("GT_Label", "sum"),
            Unique_EventIDs=("EventID", lambda s: ", ".join(str(x) for x in sorted(s.unique()))),
        )
        .reset_index()
    )
    t2.columns = ["Source File", "Status", "Detection Reason", "Records", "GT Positives", "Unique Event IDs"]

    # Table 3: Exp 1 Clean-Host Per-File Breakdown
    t3 = exp1_df[[
        "Source_File", "Method", "N", "Flagged_Events",
        "Suspicious_Count", "Review_Required_Count", "Flag_Rate",
        "Tau_RawTs_vs_Enum", "Tau_Recon_vs_Enum"
    ]].copy()
    t3.columns = [
        "Source File", "Method", "Events (N)", "Flagged",
        "Suspicious", "Review Req.", "Flag Rate",
        "Tau_Raw", "Tau_Recon"
    ]

    # Table 4: Exp 3 Detected Tampered Boundaries Audit
    t4 = bnd_df[[
        "Boundary_Index", "EventRecordID", "EventID", "Provider",
        "Delta_Seconds", "Detection_Status", "Detection_Reason", "Boundary_Detected"
    ]].copy()
    t4.columns = [
        "Index", "Record ID", "Event ID", "Provider",
        "Delta (s)", "Status", "Detection Reason", "Detected"
    ]

    # Table 5: SHA-256 & Parser Audit
    t5 = audit_df[[
        "File_Name", "SHA256", "Raw_Examined", "Parsed_Records",
        "Skipped_Records", "Duplicate_RecIDs", "Truncated_By_Limit"
    ]].copy()
    t5.columns = [
        "EVTX File", "SHA-256 Digest", "Raw Examined", "Parsed",
        "Skipped", "Dup IDs", "Truncated"
    ]

    # Render all 5 zero-overlap PNG tables
    render_ieee_grid_table(
        t1,
        caption="Table I. Complete Supervised Classification Metrics and Kendall's Tau-b Fidelity",
        note="Evaluated on Experiment 2 (curated attack EVTX logs, N = 138) and Experiment 3 (controlled timestamp simulation, N = 1,000).",
        out_png=fig_dir / "Table1_Complete_3Dataset_Metrics_Table.png",
    )
    render_ieee_grid_table(
        t2,
        caption="Table II. Experiment 2 Curated Attack Dataset Breakdown by Source File and Detection Status",
        note="Summary of all 138 parsed records across the five curated anti-forensic / timestomp EVTX files.",
        out_png=fig_dir / "Table2_Exp2_Curated_Attack_Breakdown.png",
        col_char_limits={"Source File": 30, "Detection Reason": 32, "Unique Event IDs": 22},
    )
    render_ieee_grid_table(
        t3,
        caption="Table III. Experiment 1 Clean-Host Baseline Per-File Forensic Breakdown",
        note="Baseline alert rates and sequence correlation on unmodified System.evtx (4,000 events) and Security.evtx (4,000 events).",
        out_png=fig_dir / "Table3_Exp1_Per_File_Forensic_Breakdown.png",
    )
    render_ieee_grid_table(
        t4,
        caption="Table IV. Experiment 3 Record-Level Audit of All 7 Injected Tampering Boundaries",
        note="Every injected clock-rollback and forward-gap boundary in the 1,000-record System.evtx slice was detected (100% recall).",
        out_png=fig_dir / "Table4_Exp3_Detected_Tampered_Events.png",
        col_char_limits={"Provider": 26, "Detection Reason": 28},
    )
    render_ieee_grid_table(
        t5,
        caption="Table V. Forensic Dataset Integrity Hashes and EVTX Parser Audit Log",
        note="Cryptographic SHA-256 verification and record-level parsing statistics across all seven source EVTX files.",
        out_png=fig_dir / "Table5_Dataset_SHA256_Parser_Audit.png",
        col_char_limits={"EVTX File": 28, "SHA-256 Digest": 34},
    )

    # Export all 5 IEEE tables directly into both Excel workbooks
    excel_tables = {
        "IEEE_Table1_Metrics": (t1, "Table I. Complete Supervised Classification Metrics and Kendall's Tau-b Fidelity"),
        "IEEE_Table2_Exp2_Breakdown": (t2, "Table II. Experiment 2 Curated Attack Dataset Breakdown by Source File & Status"),
        "IEEE_Table3_Exp1_Breakdown": (t3, "Table III. Experiment 1 Clean-Host Baseline Per-File Forensic Breakdown"),
        "IEEE_Table4_Exp3_Boundaries": (t4, "Table IV. Experiment 3 Record-Level Audit of All 7 Injected Tampering Boundaries"),
        "IEEE_Table5_SHA256_Audit": (t5, "Table V. Forensic Dataset Integrity Hashes and EVTX Parser Audit Log"),
    }
    for x_file in (complete_xlsx, final_xlsx):
        update_excel_with_all_ieee_tables(x_file, excel_tables)

    print("Done! Generated 9 zero-overlap PNGs in:", fig_dir)
    print("Also added all 5 IEEE tables (IEEE_Table1..IEEE_Table5) to:")
    print(" ->", complete_xlsx)
    print(" ->", final_xlsx)


if __name__ == "__main__":
    main()