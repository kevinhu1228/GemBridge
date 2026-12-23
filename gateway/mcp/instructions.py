"""Turn-0 MCP initialize instructions builder with priority-preserving budget truncation."""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Any

from .schemas import _resolve_state_hub_only, normalize_disabled_toolsets

if TYPE_CHECKING:
    from . import MCPServerRuntime


MAX_INIT_INSTRUCTIONS_CHARS = 1400


def _seg_priority(seg: str, idx: int) -> int:
    if idx == 0:
        return 0
    if seg.startswith(("Power mode:", "NEVER run sleep", "READ-ONLY mode", "Workspace is a broad drive root")):
        return 0
    if seg.startswith("Active handoff available"):
        return 0
    if (
        seg.startswith(("Active mounts:", "MCP Hub:"))
        or "external memory" in seg.lower()
        or "auto-promote to background hub_* jobs" in seg
    ):
        return 1
    if seg.startswith(("Orient in 1 call", "Edit with files_patch")):
        return 2
    if seg.startswith("Recent local activity"):
        return 3
    return 4


def _extract_hub_summary_text(rt: MCPServerRuntime, st: dict[str, Any]) -> str:
    raw_hub = st.get("hub_summary")
    if isinstance(raw_hub, str) and raw_hub.strip():
        return raw_hub.strip()
    hub_servers: list[dict[str, Any]] = []
    if isinstance(raw_hub, list):
        if all(isinstance(x, str) for x in raw_hub):
            items_s = [x.strip() for x in raw_hub if x.strip()]
            if items_s:
                extra = f" +{len(items_s) - 6} more" if len(items_s) > 6 else ""
                return f"MCP Hub: {', '.join(items_s[:6])}{extra}."
        else:
            hub_servers = [x for x in raw_hub if isinstance(x, dict)]
    elif isinstance(raw_hub, dict) and isinstance(raw_hub.get("servers"), list):
        hub_servers = [x for x in raw_hub["servers"] if isinstance(x, dict)]
    elif rt.mcp_hub is not None:
        sum_fn = getattr(rt.mcp_hub, "get_ui_summary", None)
        if callable(sum_fn):
            try:
                summary = sum_fn()
                if isinstance(summary, dict) and isinstance(summary.get("servers"), list):
                    hub_servers = [x for x in summary["servers"] if isinstance(x, dict)]
            except Exception:
                hub_servers = []
    enabled_srv = [s for s in hub_servers if s.get("enabled", True)]
    if not enabled_srv:
        return ""
    descs: list[str] = []
    has_cat = False
    for s in enabled_srv[:6]:
        sname = str(s.get("name") or "").strip()
        smode = str(s.get("mode") or "direct").strip()
        tcnt = s.get("tool_count")
        if tcnt is None and isinstance(s.get("cached_tools"), list):
            tcnt = len(s["cached_tools"])
        if smode == "catalog":
            has_cat = True
        if sname:
            descs.append(f"{sname}({smode}{f', {tcnt}t' if tcnt is not None else ''})")
    extra = f" +{len(enabled_srv) - 6} more" if len(enabled_srv) > 6 else ""
    cat_hint = " (catalog: mcp_hub_search/call_ro/call)" if has_cat else ""
    return f"MCP Hub: {', '.join(descs)}{extra}{cat_hint}." if descs else ""


def build_initialize_instructions(
    rt: MCPServerRuntime,
    st: dict[str, Any],
    *,
    effective_profile: str | None = None,
    endpoint_path: str = "/mcp",
) -> str:
    eff_ws = st["workspace_root"]
    if effective_profile is not None:
        prof = effective_profile.strip().lower() if isinstance(effective_profile, str) else "readonly"
        if prof not in ("readonly", "standard", "power"):
            prof = "readonly"
        eff_ro = prof == "readonly"
        eff_shell = (prof == "power") and bool(st["allow_shell"])
    else:
        eff_ro = bool(st["read_only"])
        eff_shell = bool(st["allow_shell"]) and not eff_ro
        prof = "readonly" if eff_ro else ("power" if eff_shell else "standard")
    eff_hub_only = _resolve_state_hub_only(rt, st)
    hub_text = _extract_hub_summary_text(rt, st)
    if eff_hub_only:
        hub_parts: list[str] = [
            "GemBridge Hub-Only MCP router (no local workspace mounted; local file/shell/memory/collab tools disabled)."
        ]
        if hub_text:
            hub_parts.append(hub_text)
        else:
            hub_parts.append("MCP Hub: no downstream servers configured yet.")
        if "auto-promote to background hub_* jobs" not in hub_text:
            poll_tools = (
                "job_status(wait_sec=15) or job_list"
                if eff_ro
                else "job_status(wait_sec=15), job_list, or job_cancel"
            )
            hub_parts.append(
                f"Bridged MCP Hub calls >25s auto-promote to background hub_* jobs; poll {poll_tools}, or pass wait_sec=0."
            )
        if eff_ro:
            hub_parts.append(
                "READ-ONLY mode via /mcp/ro (writes disabled)."
                if endpoint_path == "/mcp/ro"
                else "READ-ONLY mode (writes disabled)."
            )
        else:
            hub_parts.append("Downstream writes allowed via Hub (use mcp_hub_call_ro for reads; batch via calls=[...]).")
        joined_hub = " ".join(hub_parts)
        return joined_hub[:MAX_INIT_INSTRUCTIONS_CHARS]
    eff_desktop = bool(st.get("allow_desktop_handoff", False)) and not eff_ro
    eff_builtin_memory = bool(st.get("builtin_memory_enabled", True))
    eff_disabled_toolsets = normalize_disabled_toolsets(st.get("disabled_toolsets"))
    eff_collab = "collab" not in eff_disabled_toolsets
    eff_procs = "procs" not in eff_disabled_toolsets

    raw_dialect = str(st.get("shell_dialect") or "").strip()
    if raw_dialect and any(tok in raw_dialect.lower() for tok in ("powershell", "pwsh", "bash", "zsh", "sh", ";")):
        dialect_str = raw_dialect
    elif os.name == "nt":
        dialect_str = "Windows PowerShell 5.1 (chain commands with ';', NOT '&&')"
    elif sys.platform == "darwin":
        dialect_str = "macOS zsh/bash"
    else:
        dialect_str = "Linux bash/sh"

    parts: list[str] = [f"GemBridge local workspace MCP gateway for {eff_ws} ({dialect_str})."]

    raw_mounts = st.get("mount_aliases")
    mount_labels: list[str] = []
    if isinstance(raw_mounts, list):
        for item in raw_mounts[:10]:
            if isinstance(item, dict):
                al = str(item.get("alias") or "").strip().lstrip("@")
                md = str(item.get("mode") or "rw").strip()
                if al:
                    mount_labels.append(f"@{al}({md})")
            elif isinstance(item, str) and item.strip():
                s_al = item.strip()
                mount_labels.append(s_al if s_al.startswith("@") else f"@{s_al}")
    elif isinstance(raw_mounts, dict):
        for k, v in list(raw_mounts.items())[:10]:
            al = str(k).strip().lstrip("@")
            md = str(v).strip() if isinstance(v, str) else "rw"
            if al:
                mount_labels.append(f"@{al}({md})")
    if mount_labels:
        kept_m: list[str] = []
        m_used = 0
        for lbl in mount_labels:
            add_m = len(lbl) + (2 if kept_m else 0)
            if kept_m and m_used + add_m > 140:
                break
            kept_m.append(lbl)
            m_used += add_m
        rem_m = len(mount_labels) - len(kept_m)
        extra_m = f" +{rem_m} more" if rem_m > 0 else ""
        parts.append(f"Active mounts: {', '.join(kept_m)}{extra_m}.")

    if hub_text:
        parts.append(hub_text)
        if "auto-promote to background hub_* jobs" not in hub_text:
            parts.append(
                "Hub >25s auto-promote to background hub_* jobs (job_status(wait_sec=15) or wait_sec=0)."
            )

    spec_includes = (
        "['tree','git','runtime','hub','memory','docs','skills']"
        if eff_builtin_memory
        else "['tree','git','runtime','hub','docs','skills']"
    )
    parts.append(
        f"Orient in 1 call via workspace_spec(path=..., include={spec_includes}) (AGENTS.md/CLAUDE.md); "
        "batch via files_search_batch/files_read_batch(symbol=...)."
    )
    ext_mem_raw = st.get("external_memory_servers")
    ext_mem = [str(x).strip() for x in ext_mem_raw if str(x).strip()] if isinstance(ext_mem_raw, list) else []
    ext_mem_label = ", ".join(ext_mem[:3])
    collab_guide = (
        "Use collab_board for handoffs/leases, or action='dag_plan' to run/stage isolated-worktree tasks in /ui Collab."
    )
    if eff_builtin_memory:
        if ext_mem:
            collab_suffix = f" {collab_guide}" if eff_collab else ""
            parts.append(
                f"External memory server(s) detected in MCP Hub ({ext_mem_label}): avoid split-brain dual writes (disable built-in memory in /ui).{collab_suffix}"
            )
        elif eff_collab:
            parts.append(
                "Persist rules via memory_manage; use collab_board for handoffs/leases, or action='dag_plan' to run/stage isolated-worktree tasks in /ui Collab."
            )
        else:
            parts.append("Persist approved rules/decisions via memory_manage.")
    else:
        if ext_mem:
            collab_suffix = f" {collab_guide}" if eff_collab else ""
            parts.append(
                f"Built-in memory disabled (delegated to external memory MCP: {ext_mem_label}).{collab_suffix}"
            )
        elif eff_collab:
            parts.append(collab_guide)
    beacon = st.get("handoff_beacon")
    if eff_collab and isinstance(beacon, dict):
        if beacon.get("has_handoff") and beacon.get("handoff_seq"):
            h_seq = beacon["handoff_seq"]
            h_auth = str(beacon.get("handoff_author") or "agent")[:48]
            h_scope = str(beacon.get("handoff_scope") or "global")[:64]
            h_age = int(beacon.get("handoff_age_min") or 0)
            act_n = int(beacon.get("recent_activity_count") or 0)
            parts.append(
                f"Active handoff available (#{h_seq} by {h_auth} on {h_scope}, {h_age}m ago; {act_n} recent actions): "
                "if the user asks to continue prior work, call collab_board(action='resume') first."
            )
        elif int(beacon.get("recent_activity_count") or 0) > 0:
            act_n = int(beacon.get("recent_activity_count") or 0)
            l_actor = str(beacon.get("last_actor") or "agent")[:48]
            l_scope = str(beacon.get("last_scope") or "global")[:64]
            l_age = int(beacon.get("last_age_min") or 0)
            parts.append(
                f"Recent local activity detected ({act_n} actions, latest {l_actor} on {l_scope}, {l_age}m ago): "
                "call collab_board(action='resume') to continue."
            )
    if eff_ro:
        if endpoint_path == "/mcp/ro":
            parts.append("READ-ONLY mode via /mcp/ro (writes/shell disabled).")
        else:
            parts.append("READ-ONLY mode (writes/shell disabled).")
    else:
        parts.append(
            "Edit with files_patch(files=[...], create_if_missing, verify=..., rollback_on_fail=true, return_images) in 1 RTT (checkpoints_manage); "
            "Hub batch: mcp_hub_call(calls=[...]); exec_tool/job_submit/job_status(wait_sec=15)."
        )
        if st.get("is_broad_workspace") and (eff_builtin_memory or eff_collab):
            target_lbl = (
                "memory_manage/collab_board"
                if (eff_builtin_memory and eff_collab)
                else ("memory_manage" if eff_builtin_memory else "collab_board")
            )
            parts.append(
                f"Workspace is a broad drive root: pass explicit 'project:<repo>' scope to {target_lbl} (never bare drive)."
            )
        if eff_shell:
            proc_seg = ", proc_manage(wait_sec=15, wait_pattern=...)" if eff_procs else ""
            parts.append(
                f"Power mode: shell_exec (<=30s; batch steps in 1 script), job_submit(tool='shell', wait_sec=15){proc_seg}. "
                "NEVER run sleep; use wait_sec/wait_pattern."
            )
            d_clis = st.get("desktop_clis")
            if isinstance(d_clis, list) and "agent-desktop" in d_clis:
                parts.append("Desktop CLI on PATH: agent-desktop (quote '@ref' in PowerShell).")
        else:
            parts.append("NEVER run sleep; use job_submit/job_status(wait_sec=15).")
        if eff_desktop:
            parts.append("desktop_handoff enabled.")

    joined = " ".join(parts)
    if len(joined) > MAX_INIT_INSTRUCTIONS_CHARS:
        # Drop lower-priority verbose segments first (keeping identity, handoff beacon,
        # external-memory notice, broad-root guardrail, and Power mode / anti-sleep intact).
        indexed = list(enumerate(parts))
        # Greedily keep highest-priority segments within budget, then restore original order.
        selected_idxs: set[int] = set()
        used = 0
        for idx_s, seg in sorted(indexed, key=lambda pair: (_seg_priority(pair[1], pair[0]), pair[0])):
            add = len(seg) + (1 if selected_idxs else 0)
            if used + add <= MAX_INIT_INSTRUCTIONS_CHARS:
                selected_idxs.add(idx_s)
                used += add
        joined = " ".join(seg for idx_s, seg in indexed if idx_s in selected_idxs)[:MAX_INIT_INSTRUCTIONS_CHARS]
    return joined
