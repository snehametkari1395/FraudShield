"""Live stepper for an investigation: one row per check, updated as events arrive.

Simple mode (staff): an icon and one everyday sentence per step.
Expert mode (analysts): also the check's name, tool, time taken, score and raw result.
"""

import json

import streamlit as st

from app.services.fraudshield_agents import STEP_LABELS, STEP_ORDER, WORKING_TEXT

STATES = {
    "waiting": ("○", "gray"),
    "working": ("⏳", "blue"),
    "done": ("✓", "green"),
    "warning": ("⚠", "orange"),
    "problem": ("✕", "red"),
}
SIMPLE_LABELS = {
    "sender": "Who sent it",
    "links": "Links",
    "attachments": "Attachments",
    "language": "Wording",
    "scam_type": "Known scams",
    "verdict": "Verdict",
    "campaign": "Colleagues",
}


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
        icon, colour = STATES.get(status, STATES["waiting"])
        if status == "waiting":
            sentence = ":gray[Waiting]"
        elif status == "working":
            sentence = f":blue[{step.get('plain') or WORKING_TEXT[agent]}]"
        else:
            sentence = step.get("plain") or step.get("summary", "")
        title = STEP_LABELS[agent] if self.expert else SIMPLE_LABELS[agent]
        with self.rows[agent].container():
            st.html(f'<div id="{anchor_id(agent)}"></div>')
            with st.container(horizontal=True, vertical_alignment="top", gap="small"):
                st.markdown(f"### :{colour}[{icon}]", width=28)
                with st.container(gap=None):
                    headline = f"**{title}**"
                    if agent == self.why_agent and status not in {"waiting", "working"}:
                        headline += " :violet-badge[:material/star: Mattered most]"
                    if self.expert and step.get("ms") is not None:
                        headline += f" :gray[· {step['ms']:.0f} ms]"
                    st.markdown(headline)
                    st.markdown(sentence)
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
