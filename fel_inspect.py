#!/usr/bin/env python3
"""Inspector for Fluke 3540 FC .fel session files.

Decodes the on-disk record layout and labels every payload float that has been
identified by reverse engineering. The field map below is the result of a
systematic analysis (triplet detection, sum-of-phases sanity checks, and
electrical-relationship verification) against a real session.

Verification methodology (run against session ES.002, 74,873 records over 20.8h):

1. Record layout - every record begins with magic 0x02e80046 and is 744 bytes.
   Bytes 4..11 and 12..19 are FILETIME start/end timestamps stored as
   (uint32 high, uint32 low) little-endian (note: high first, opposite of the
   usual MSDN ordering). Records are nominally 1 second apart.

2. Triplet detection - for every consecutive (k, k+1, k+2) of floats, check
   which permutation satisfies (min <= avg <= max) in >=95% of records. The
   payload is organized as 53 valid (min, max, avg) triplets in disk order.

3. Per-quantity grouping - many triplets come in groups of four (phase A,
   phase B, phase C, total). Confirmed by total_avg ~= sum(phase_avg) at
   <0.01% relative error.

4. Pythagorean identification - for the six 4-triplet groups in the "power"
   region (cols 54..119), test all assignments of (P_grp, S_grp, Q_grp) by
   computing per-record rel_err of sqrt(P^2+Q^2) vs candidate S. The unique
   best fit (rel_err = 0.0000%) is:

       P  (W)   = floats 54..65     true active power
       S  (VA)  = floats 66..77     true apparent power
       Q  (VAR) = floats 78..89     true reactive power
       P1 (W)   = floats 90..101    fundamental active
       S1 (VA)  = floats 102..113   fundamental apparent
       Q1 (VAR) = floats 114..125   fundamental reactive

5. Power factor verification - PF_total_avg matches P_total_avg/S_total_avg at
   0.0013% rel_err. PF/DPF disambiguation: DPF > PF in all records because
   harmonics suppress true PF below displacement PF.

6. Per-second energy verification - float 153 (mean -13.79) matches
   P_total_avg/3600 exactly (W -> Wh per 1-second window). Same for VAh, VARh.

7. THD identification - V_THD candidates (floats 33..41) have mean ~5%
   and correlate with current unbalance. I_THD candidates (floats 42..50)
   have mean ~38% and anticorrelate with load (typical for switching loads).

Float indices use the original convention where index 0 = first 4 bytes of the
record (the record-magic uint32 reinterpreted as float), indices 1..5 are the
timestamps and count, and indices 6..185 are the 180 measurement floats.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
RECORD_MAGIC = bytes.fromhex("4600e802")
STAT_SUFFIXES = ("min", "max", "avg")
PHASES = ("a", "b", "c")


@dataclass(frozen=True)
class RecordWindow:
    index: int
    offset: int
    started_at: dt.datetime
    ended_at: dt.datetime


@dataclass(frozen=True)
class FieldSpec:
    index: int
    name: str
    unit: str
    confidence: str
    note: str = ""


def filetime_to_datetime(value: int) -> dt.datetime:
    return FILETIME_EPOCH + dt.timedelta(microseconds=value / 10)


def read_u32_le(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def read_f32_le(data: bytes, offset: int) -> float:
    return struct.unpack_from("<f", data, offset)[0]


def extract_ascii_strings(data: bytes, min_len: int = 6) -> list[str]:
    out: list[str] = []
    buf = bytearray()
    for b in data:
        if 32 <= b <= 126:
            buf.append(b)
        else:
            if len(buf) >= min_len:
                out.append(buf.decode("ascii", errors="ignore"))
            buf.clear()
    if len(buf) >= min_len:
        out.append(buf.decode("ascii", errors="ignore"))
    return out


def extract_utf16le_strings(data: bytes, min_len: int = 4) -> list[str]:
    out: list[str] = []
    i = 0
    while i + 1 < len(data):
        chars: list[int] = []
        start = i
        while i + 1 < len(data):
            lo = data[i]
            hi = data[i + 1]
            if hi == 0 and 32 <= lo <= 126:
                chars.append(lo)
                i += 2
            else:
                break
        if len(chars) >= min_len:
            out.append(bytes(chars).decode("ascii", errors="ignore"))
        i = max(i + 2, start + 2)
    return out


def find_record_layout(data: bytes) -> tuple[int, int]:
    first = data.find(RECORD_MAGIC)
    if first == -1:
        raise ValueError("Could not find record marker 0x02e80046")

    second = data.find(RECORD_MAGIC, first + 1)
    if second == -1:
        raise ValueError("Could not find a second record marker")

    size = second - first
    if size <= 0:
        raise ValueError("Invalid record size")
    return first, size


def iter_record_windows(path: Path, start_offset: int, record_size: int) -> Iterable[RecordWindow]:
    with path.open("rb") as fh:
        fh.seek(start_offset)
        index = 0
        while True:
            offset = start_offset + index * record_size
            chunk = fh.read(record_size)
            if len(chunk) < 24 or chunk[:4] != RECORD_MAGIC:
                return

            start_ft = (read_u32_le(chunk, 4) << 32) | read_u32_le(chunk, 8)
            end_ft = (read_u32_le(chunk, 12) << 32) | read_u32_le(chunk, 16)

            yield RecordWindow(
                index=index,
                offset=offset,
                started_at=filetime_to_datetime(start_ft),
                ended_at=filetime_to_datetime(end_ft),
            )
            index += 1


def format_float(value: float) -> str:
    if math.isnan(value):
        return "NaN"
    return f"{value:.6f}".rstrip("0").rstrip(".")


# --- Field map -----------------------------------------------------------------

def _triplet(base: int, stem: str, unit: str, confidence: str, note: str = "") -> list[FieldSpec]:
    return [FieldSpec(base + i, f"{stem}_{stat}", unit, confidence, note)
            for i, stat in enumerate(STAT_SUFFIXES)]


def _per_phase_triplets(base: int, stem: str, unit: str, *,
                        include_total: bool, confidence: str, note: str = "") -> list[FieldSpec]:
    out: list[FieldSpec] = []
    suffixes = list(PHASES) + (["total"] if include_total else [])
    for i, phase in enumerate(suffixes):
        out.extend(_triplet(base + 3 * i, f"{stem}_{phase}", unit, confidence, note))
    return out


def build_field_specs() -> list[FieldSpec]:
    specs: list[FieldSpec] = []

    # RMS voltages: per-phase L-N (min/max/avg over 1-sec window)
    specs.extend(_per_phase_triplets(6, "v_ln", "V",
                 include_total=False, confidence="high",
                 note="Per-phase L-N RMS voltage, min/max/avg over the 1-second averaging window."))

    # RMS voltages: per-pair L-L (ab, bc, ca)
    for k, pair in enumerate(("ab", "bc", "ca")):
        specs.extend(_triplet(15 + 3 * k, f"v_ll_{pair}", "V", "high",
                              "Line-to-line RMS voltage, min/max/avg over the 1-second window."))

    # RMS currents: per-phase
    specs.extend(_per_phase_triplets(24, "i", "A",
                 include_total=False, confidence="high",
                 note="Per-phase RMS current, min/max/avg over the 1-second window."))

    # Voltage THD per phase (medium confidence - by range and unbalance correlation)
    specs.extend(_per_phase_triplets(33, "v_thd", "pct",
                 include_total=False, confidence="medium",
                 note="Voltage total harmonic distortion percentage. Inferred from range (3-15%) and "
                      "positive correlation with current unbalance."))

    # Current THD per phase (medium - by range and anticorrelation with load)
    specs.extend(_per_phase_triplets(42, "i_thd", "pct",
                 include_total=False, confidence="medium",
                 note="Current total harmonic distortion percentage. Inferred from range (30-170%) "
                      "and anticorrelation with load (typical for switching power electronics)."))

    # Frequency
    specs.extend(_triplet(51, "freq", "Hz", "high",
                          "Line frequency, min/max/avg over the 1-second window."))

    # Active power P (RMS) per phase + total
    specs.extend(_per_phase_triplets(54, "p", "W",
                 include_total=True, confidence="high",
                 note="True active power. Verified: total = sum(phases) at <0.0001 rel_err; "
                      "P^2 + Q^2 = S^2 holds per-record at rel_err = 0.0000%."))

    # Apparent power S (RMS) per phase + total
    specs.extend(_per_phase_triplets(66, "s", "VA",
                 include_total=True, confidence="high",
                 note="True apparent power. Verified as the largest of the (P, Q, S) trio per phase; "
                      "S^2 = P^2 + Q^2 holds per-record at rel_err = 0.0000%."))

    # Reactive power Q (RMS) per phase + total
    specs.extend(_per_phase_triplets(78, "q", "VAR",
                 include_total=True, confidence="high",
                 note="True reactive power. Verified via Pythagorean fit against P and S "
                      "(rel_err = 0.0000% per-record)."))

    # Fundamental active power P1 per phase + total
    specs.extend(_per_phase_triplets(90, "p1", "W",
                 include_total=True, confidence="high",
                 note="Fundamental-only active power. Pythagorean fit P1^2 + Q1^2 = S1^2 holds "
                      "at rel_err = 0.0026% per-record."))

    # Fundamental apparent power S1 per phase + total
    specs.extend(_per_phase_triplets(102, "s1", "VA",
                 include_total=True, confidence="high",
                 note="Fundamental-only apparent power."))

    # Fundamental reactive power Q1 per phase + total
    specs.extend(_per_phase_triplets(114, "q1", "VAR",
                 include_total=True, confidence="high",
                 note="Fundamental-only reactive power."))

    # True power factor PF per phase + total
    specs.extend(_per_phase_triplets(126, "pf", "",
                 include_total=True, confidence="high",
                 note="True power factor (= P/S). Verified: pf_total_avg matches P_total_avg/S_total_avg "
                      "at 0.0013% rel_err. Negative values indicate reverse power flow."))

    # Displacement power factor DPF per phase + total
    specs.extend(_per_phase_triplets(138, "dpf", "",
                 include_total=True, confidence="medium",
                 note="Displacement power factor (cos phi, = P1/S1). DPF > |PF| in all records "
                      "because harmonics suppress true PF below displacement PF."))

    # Per-second energy: Wh, VAh, VARh per phase + total
    energy_specs = [
        (150, "wh",   "Wh",   "Active energy delivered in this 1-second window (= P/3600). "
                              "Verified: wh_total = P_total_avg/3600 exactly."),
        (154, "vah",  "VAh",  "Apparent energy delivered in this 1-second window (= S/3600)."),
        (158, "varh", "VARh", "Reactive energy delivered in this 1-second window (= Q/3600)."),
    ]
    for base, stem, unit, note in energy_specs:
        for i, lbl in enumerate(("a", "b", "c", "total")):
            specs.append(FieldSpec(base + i, f"{stem}_{lbl}", unit, "high", note))

    # Low-confidence scattered scalars
    specs.append(FieldSpec(162, "loss_or_demand_162",      "",  "low",
                           "Mean 0.76, range [0, 3.0]; anticorrelates with Q. Possibly a loss term."))
    specs.append(FieldSpec(163, "reverse_energy_total_163", "Wh", "low",
                           "Range [-41, 0]; always non-positive. Possibly reverse-only energy "
                           "(P<0 portion of total Wh)."))

    # Floats 164..169 are consistently ~0 (reserved); 170..175 are NaN.
    # Skip those in this map.

    # Rolling/demand averages (lower std than the per-record values; medium confidence)
    rolling_specs = [
        (176, "v_ln_rolling_all", "V",
         "All-phase L-N voltage, smoothed (std 1/14 of the per-record V_LN values)."),
        (177, "i_rolling_all",    "A",
         "All-phase current, smoothed (std 1/14 of the per-record I values)."),
        (178, "v_ln_a_rolling",   "V", "Phase A L-N voltage, smoothed/rolling average."),
        (179, "v_ln_b_rolling",   "V", "Phase B L-N voltage, smoothed/rolling average."),
        (180, "v_ln_c_rolling",   "V", "Phase C L-N voltage, smoothed/rolling average."),
        (181, "i_a_rolling",      "A", "Phase A current, smoothed/rolling average."),
        (182, "i_b_rolling",      "A", "Phase B current, smoothed/rolling average."),
        (183, "i_c_rolling",      "A", "Phase C current, smoothed/rolling average."),
        (184, "v_ln_rolling_184", "V", "Additional rolling L-N voltage; exact semantics unconfirmed."),
        (185, "i_rolling_185",    "A", "Additional rolling current; exact semantics unconfirmed."),
    ]
    for idx, name, unit, note in rolling_specs:
        specs.append(FieldSpec(idx, name, unit, "medium", note))

    return specs


# --- Read/write helpers -------------------------------------------------------

def read_record_floats(path: Path, start_offset: int, record_size: int, record_index: int) -> list[float]:
    with path.open("rb") as fh:
        fh.seek(start_offset + record_index * record_size)
        chunk = fh.read(record_size)

    return [read_f32_le(chunk, i * 4) for i in range(record_size // 4)]


def dump_record_payload(path: Path, start_offset: int, record_size: int, record_index: int) -> str:
    floats = read_record_floats(path, start_offset, record_size, record_index)
    lines = []
    float_count = len(floats)
    for group_start in range(0, float_count, 9):
        group = floats[group_start : group_start + 9]
        pretty = " | ".join(format_float(v) for v in group)
        lines.append(f"{group_start:03d}-{group_start + len(group) - 1:03d}: {pretty}")
    return "\n".join(lines)


def dump_named_record(path: Path, start_offset: int, record_size: int, record_index: int) -> str:
    floats = read_record_floats(path, start_offset, record_size, record_index)
    lines = []
    for spec in build_field_specs():
        value = floats[spec.index]
        rendered = format_float(value)
        unit = f" {spec.unit}" if spec.unit else ""
        lines.append(f"{spec.name}: {rendered}{unit}  [{spec.confidence}]")
    return "\n".join(lines)


def export_csv(path: Path, start_offset: int, record_size: int, output_path: Path, limit: int | None) -> int:
    specs = build_field_specs()
    exported = 0
    with path.open("rb") as src, output_path.open("w", newline="") as dst:
        writer = csv.writer(dst)
        writer.writerow(
            [
                "record_index",
                "offset",
                "started_at_utc",
                "ended_at_utc",
                *[(f"{spec.name}_{spec.unit}" if spec.unit else spec.name) for spec in specs],
            ]
        )
        src.seek(start_offset)
        index = 0
        while True:
            if limit is not None and exported >= limit:
                break
            offset = start_offset + index * record_size
            chunk = src.read(record_size)
            if len(chunk) < 24 or chunk[:4] != RECORD_MAGIC:
                break

            start_ft = (read_u32_le(chunk, 4) << 32) | read_u32_le(chunk, 8)
            end_ft = (read_u32_le(chunk, 12) << 32) | read_u32_le(chunk, 16)
            floats = [read_f32_le(chunk, i * 4) for i in range(record_size // 4)]

            row = [
                index,
                offset,
                filetime_to_datetime(start_ft).isoformat(),
                filetime_to_datetime(end_ft).isoformat(),
            ]
            for spec in specs:
                value = floats[spec.index]
                row.append("" if math.isnan(value) else value)
            writer.writerow(row)
            exported += 1
            index += 1
    return exported


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("fel_path", type=Path, help="Path to the .fel file")
    parser.add_argument("--record", type=int, default=0, help="Record index to dump")
    parser.add_argument("--named", action="store_true",
                        help="Show the selected record with field names and units")
    parser.add_argument("--export-csv", type=Path, help="Export a CSV of named fields")
    parser.add_argument("--limit", type=int, help="Limit exported CSV rows")
    args = parser.parse_args()

    fel_path = args.fel_path
    data = fel_path.read_bytes()
    start_offset, record_size = find_record_layout(data)
    payload_size = len(data) - start_offset
    record_count = payload_size // record_size
    trailing_bytes = payload_size % record_size

    header = data[:start_offset]
    ascii_strings = sorted(set(extract_ascii_strings(header)))
    utf16_strings = sorted(set(extract_utf16le_strings(header)))

    windows = list(iter_record_windows(fel_path, start_offset, record_size))
    first = windows[0]
    last = windows[-1]

    sidecar = fel_path.with_name(f"{fel_path.stem}-config.json")
    sidecar_data = None
    if sidecar.exists():
        sidecar_data = json.loads(sidecar.read_text())

    print(f"file: {fel_path}")
    print(f"size_bytes: {len(data)}")
    print(f"header_bytes: {start_offset}")
    print(f"record_magic: 0x02e80046")
    print(f"record_size_bytes: {record_size}")
    print(f"record_count: {record_count}")
    print(f"trailing_bytes: {trailing_bytes}")
    print()
    print("time_range_utc:")
    print(f"  first_record_start: {first.started_at.isoformat()}")
    print(f"  first_record_end:   {first.ended_at.isoformat()}")
    print(f"  last_record_start:  {last.started_at.isoformat()}")
    print(f"  last_record_end:    {last.ended_at.isoformat()}")
    print(f"  nominal_interval_s: {(first.ended_at - first.started_at).total_seconds():.6f}")
    print()

    if sidecar_data:
        timing = sidecar_data.get("session_timing", {})
        print("sidecar_config:")
        for key in [
            "type",
            "instrument_uuid",
            "firmware_version",
            "session_id",
            "asset_name",
            "team_name",
        ]:
            if key in sidecar_data:
                print(f"  {key}: {sidecar_data[key]}")
        for key in ["session_start_at", "session_end_at"]:
            if key in timing:
                stamp = dt.datetime.fromtimestamp(timing[key] / 1000, tz=dt.timezone.utc)
                print(f"  {key}_utc: {stamp.isoformat()}")
        print()

    print("header_strings_ascii:")
    for item in ascii_strings[:20]:
        print(f"  - {item}")
    print()
    print("header_strings_utf16le:")
    for item in utf16_strings[:20]:
        print(f"  - {item}")
    print()
    if args.named:
        print(f"record_{args.record}_named_fields:")
        print(dump_named_record(fel_path, start_offset, record_size, args.record))
        print()
    print(f"record_{args.record}_float_groups:")
    print(dump_record_payload(fel_path, start_offset, record_size, args.record))

    if args.export_csv:
        exported = export_csv(fel_path, start_offset, record_size, args.export_csv, args.limit)
        print()
        print(f"csv_exported_rows: {exported}")
        print(f"csv_path: {args.export_csv}")


if __name__ == "__main__":
    main()
