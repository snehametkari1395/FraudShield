"""Live stepper for an investigation: one row per check, updated as events arrive.

Simple mode (staff): an icon, the check's name and one everyday sentence per step.
Expert mode (analysts): also the time taken, tool and raw result.
"""

import html
import json

import streamlit as st

from app.services.fraudshield_agents import STEP_LABELS, STEP_ORDER, WORKING_TEXT
from app.ui.style import palette



# Material Symbols name and palette colour for each check's icon.
AGENT_SYMBOLS = {
    "sender": ("verified_user", "blue"), "links": ("link", "blue"), "attachments": ("attach_file", "blue"),
    "language": ("language", "blue"), "scam_type": ("center_focus_strong", "teal"),
    "verdict": ("check_circle", "green"), "campaign": ("psychology", "violet"),
}
STATE_SYMBOLS = {"done": ("check_circle", "green"), "warning": ("error", "amber"), "problem": ("cancel", "red")}


def _styles() -> str:
    colours = palette()
    return f"""<style>
.fs-msr {{ font-family: "Material Symbols Rounded"; font-weight: normal; line-height: 1; display: inline-block;
    -webkit-font-smoothing: antialiased; }}
.fs-step {{ display: flex; align-items: center; gap: .9rem; padding: .55rem 0;
    border-bottom: 1px solid {colours["grid"]}; }}
.fs-step-icon {{ font-size: 2rem; flex: 0 0 2.2rem; text-align: center; }}
.fs-step-text {{ flex: 1 1 auto; min-width: 0; }}
.fs-step-title {{ font-weight: 700; font-size: 1.02rem; }}
.fs-step-sub {{ opacity: .72; font-size: .92rem; }}
.fs-step-sub.working {{ color: {colours["blue"]}; opacity: 1; }}
.fs-step-state {{ flex: 0 0 auto; }}
.fs-ring {{ display: inline-block; width: 1.3rem; height: 1.3rem; border-radius: 50%;
    border: 2.5px solid {colours["blue"]}; border-left-color: transparent; }}
.fs-ring.spin {{ animation: fs-spin .9s linear infinite; }}
@keyframes fs-spin {{ to {{ transform: rotate(360deg); }} }}
.fs-pill {{ font-size: .72rem; font-weight: 600; padding: .08rem .45rem; border-radius: 6px; margin-left: .35rem;
    color: {colours["violet"]}; background: {colours["violet"]}1f; white-space: nowrap; }}
.fs-ms {{ font-weight: 400; opacity: .6; font-size: .85rem; margin-left: .35rem; }}
</style>"""


def anchor_id(agent: str) -> str:
    return f"step-{agent}"


class LiveStepper:
    """Draws placeholders once, then redraws a row each time its step changes."""

    def __init__(self, mode: str = "Simple", steps: dict | None = None, why_agent: str = ""):
        self.expert = mode == "Expert"
        self.why_agent = why_agent
        self.state: dict[str, dict] = {agent: {"status": "waiting"} for agent in STEP_ORDER}
        for agent, step in (steps or {}).items():
            self.state[agent] = step
        st.html(_styles())
        self.progress = st.empty()
        self.rows = {agent: st.empty() for agent in STEP_ORDER}
        self._draw_all()

    def reset(self) -> None:
        """Back to all-waiting before a new run."""
        self.state = {agent: {"status": "waiting"} for agent in STEP_ORDER}
        self.why_agent = ""
        self._draw_all()

    # --- events from stream_investigation -------------------------------------------------
    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "start":
            self.state[event["agent"]] = {"status": "working", "plain": event.get("plain", "")}
            self._draw(event["agent"])
        elif kind == "step":
            self.state[event["agent"]] = event
            self._draw(event["agent"])
        elif kind == "done":
            self.why_agent = (event.get("verdict") or {}).get("why_agent", "")
            for agent in STEP_ORDER:
                self._draw(agent)
        self._draw_progress()

    # --- drawing -----------------------------------------------------------------------------
    def _draw_all(self) -> None:
        self._draw_progress()
        for agent in STEP_ORDER:
            self._draw(agent)

    def _draw_progress(self) -> None:
        finished = sum(1 for step in self.state.values() if step["status"] not in {"waiting", "working"})
        total = len(STEP_ORDER)
        if finished == 0 and all(step["status"] == "waiting" for step in self.state.values()):
            self.progress.empty()
            return
        text = f"All {total} checks done" if finished == total else f"Step {finished + 1} of {total}"
        self.progress.progress(finished / total, text=text)

    def _draw(self, agent: str) -> None:
        step = self.state[agent]
        status = step["status"]
        colours = palette()
        symbol, symbol_colour = AGENT_SYMBOLS[agent]
        if status == "waiting":
            sentence, sub_class = "Waiting", ""
        elif status == "working":
            sentence, sub_class = step.get("plain") or WORKING_TEXT[agent], " working"
        else:
            sentence, sub_class = step.get("plain") or step.get("summary", ""), ""
        title = html.escape(STEP_LABELS[agent])
        if agent == self.why_agent and status not in {"waiting", "working"}:
            title += '<span class="fs-pill">★ Mattered most</span>'
        if self.expert and step.get("ms") is not None:
            title += f'<span class="fs-ms">· {step["ms"]:.0f} ms</span>'
        if status in STATE_SYMBOLS:
            name, colour = STATE_SYMBOLS[status]
            state = f'<span class="fs-msr" style="font-size:1.5rem;color:{colours[colour]}">{name}</span>'
        else:
            state = f'<span class="fs-ring{" spin" if status == "working" else ""}"></span>'
        with self.rows[agent].container():
            st.html(
                f'<div class="fs-step" id="{anchor_id(agent)}">'
                f'<span class="fs-msr fs-step-icon" style="color:{colours[symbol_colour]}">{symbol}</span>'
                f'<div class="fs-step-text"><div class="fs-step-title">{title}</div>'
                f'<div class="fs-step-sub{sub_class}">{html.escape(sentence)}</div></div>'
                f'<div class="fs-step-state">{state}</div></div>'
            )
            if self.expert and status not in {"waiting", "working"}:
                with st.expander("Show details", icon=":material/data_object:"):
                    st.caption(f"Tool: `{step.get('tool', '')}`")
                    if step.get("summary") and step.get("summary") != sentence:
                        st.markdown(step["summary"])
                    st.code(json.dumps(step.get("raw") or {}, indent=2, ensure_ascii=False, default=str),
                            language="json")


def why_link(verdict: dict, label: str = "Why?") -> None:
    """A link that scrolls back to the step that mattered most."""
    agent = verdict.get("why_agent") or ""
    if agent:
        st.html(
            f'<a href="#{anchor_id(agent)}" style="font-weight:600">{label}</a> '
            f'<span style="opacity:.75">{(verdict.get("why") or "").rstrip(".")}</span>'
        )


def steps_by_agent(result: dict) -> dict:
    return {step["agent"]: step for step in (result or {}).get("steps", [])}
