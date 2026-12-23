import streamlit as st

from app.ui.style import card_style, hero_banner, palette
from app.services.exposure_monitor import (
    CHECK_LABELS,
    SEVERITY_ORDER,
    delete_target,
    list_scans,
    list_targets,
    save_target,
    stream_exposure_scan,
)

SEVERITY_BADGE = {
    "high": ("High", "red"),
    "medium": ("Medium", "orange"),
    "low": ("Low", "blue"),
    "info": ("Info", "gray"),
}

hero_banner(
    "exp_hero",
    "Exposure monitor",
    "Find your organisation's weak spots before attackers do, using public information only.",
    icon=":material/policy:",
)

colours = palette()
dark = st.context.theme.type != "light"
blue, teal = colours["blue"], colours["teal"]
# The look of the mockup (asked for explicitly); only this page's keyed containers are styled.
st.html(f"""<style>
.st-key-exp_panel [data-testid="stExpander"] details {{ border-radius: 14px; border-color: {blue}55; }}
.st-key-exp_panel [data-testid="stExpander"] summary p {{ font-size: 1.15rem; font-weight: 700; }}
.st-key-exp_panel [data-testid="stExpander"] summary [data-testid="stIconMaterial"] {{ color: {blue}; font-size: 1.6rem; }}
.st-key-exp_panel [data-testid="stWidgetLabel"] p {{ font-size: 1.05rem; font-weight: 600; }}
.st-key-exp_panel [data-baseweb="select"] > div {{ border-radius: 12px; min-height: 3rem; border-color: {blue}55; }}
.st-key-exp_scan button {{ min-height: 3.1rem; padding: 0 1.8rem; border-radius: 12px; }}
.st-key-exp_scan button p {{ font-size: 1.15rem; font-weight: 700; }}
.exp-empty {{ position: relative; overflow: hidden; display: flex; align-items: center; gap: 1.6rem;
    padding: 1.2rem 1.6rem; border-radius: 14px; border: 1px solid {blue}55;
    background: radial-gradient(50% 160% at 90% 50%, {teal}{"26" if dark else "1a"} 0%, transparent 60%),
                linear-gradient(100deg, {blue}{"1f" if dark else "0f"} 0%, transparent 70%); }}
.exp-ring {{ flex: 0 0 auto; width: 5.4rem; height: 5.4rem; border-radius: 50%; display: flex;
    align-items: center; justify-content: center; background: {teal}1f; box-shadow: 0 0 24px {teal}40; }}
.exp-ring span {{ font-family: "Material Symbols Rounded"; font-size: 3.6rem; line-height: 1; color: {teal}; }}
.exp-divider {{ flex: 0 0 2px; align-self: stretch; background: {teal}99; border-radius: 2px; }}
.exp-empty-title {{ font-size: 1.7rem; font-weight: 800; color: {teal}; line-height: 1.2; }}
.exp-empty-text {{ margin-top: .3rem; font-size: 1.05rem; }}
.exp-empty-text b {{ color: {blue}; font-weight: 600; }}
.exp-mark {{ margin-left: auto; flex: 0 0 auto; position: relative; padding: 0 1.5rem; }}
.exp-mark::before {{ content: ""; position: absolute; inset: 30% -10% 30% -60%;
    background: repeating-linear-gradient(180deg, {teal}66 0 2px, transparent 2px 9px);
    -webkit-mask: linear-gradient(90deg, transparent, #000 40%, #000 60%, transparent);
    mask: linear-gradient(90deg, transparent, #000 40%, #000 60%, transparent); }}
.exp-mark span {{ position: relative; font-family: "Material Symbols Rounded"; font-size: 4.6rem; line-height: 1;
    color: {teal}; text-shadow: 0 0 18px {teal}88; }}
</style>""")


def empty_state(title: str, text: str) -> None:
    """The "nothing yet" card of the mockup: a tick in a ring, the message, a glowing shield."""
    st.html(
        '<div class="exp-empty"><div class="exp-ring"><span>check_circle</span></div>'
        f'<div class="exp-divider"></div><div><div class="exp-empty-title">{title}</div>'
        f'<div class="exp-empty-text">{text}</div></div>'
        '<div class="exp-mark"><span>verified_user</span></div></div>'
    )


panel = st.container(border=True, key="exp_panel")
panel.__enter__()
card_style("exp_panel", blue)

targets = list_targets()

with st.expander("Domains to watch", icon=":material/travel_explore:", expanded=not targets):
    with st.form("exposure_target", clear_on_submit=True):
        domain = st.text_input("Domain", placeholder="hospital-berlin.de")
        software = st.text_area(
            "Software you run (one per line, optional)",
            placeholder="Microsoft Exchange\nCitrix NetScaler\nFortinet FortiOS",
            height=100,
            help="Checked against CISA's list of vulnerabilities that attackers are actively using.",
        )
        if st.form_submit_button("Save domain", type="primary", icon=":material/add:"):
            try:
                save_target(domain, software.splitlines())
                st.rerun()
            except ValueError as error:
                st.error(str(error))
    for target in targets:
        columns = st.columns([3, 4, 1], vertical_alignment="center")
        columns[0].markdown(f"**{target.domain}**")
        columns[1].caption(", ".join(target.software) or "No software listed")
        if columns[2].button("", icon=":material/delete:", key=f"delete_target_{target.id}", help="Stop watching", type="tertiary"):
            delete_target(target.id)
            st.rerun()
    st.caption(
        "Watched domains are also used to spot emails that imitate your organisation. "
        "A daily scan runs automatically when the background worker is running."
    )

if not targets:
    empty_state("No domains yet.", "Open <b>Domains to watch</b> above and add your organisation's domain to start.")
    st.stop()

selected = st.selectbox("Domain", targets, format_func=lambda item: f"🌐  {item.domain}")
with st.container(key="exp_scan", width="content"):
    scan_now = st.button("Scan now", type="primary", icon=":material/radar:")
if scan_now:
    with st.status(f"Scanning {selected.domain}…", expanded=True) as status:
        for event in stream_exposure_scan(selected.domain, selected.software):
            if event["type"] == "step":
                icon = "⚠️" if event["flagged"] else "✅"
                st.markdown(f"{icon} **{event['label']}:** {event['summary']}")
        status.update(label="Scan complete", state="complete", expanded=False)

scans = list_scans(selected.domain)
if not scans:
    empty_state("No scans yet.", "Press <b>Scan now</b> to check the domain for exposure.")
    st.stop()
panel.__exit__(None, None, None)

latest = scans[0]
previous = scans[1] if len(scans) > 1 else None
problems = [item for item in latest.findings if item["severity"] != "info"]


def priority(finding: dict) -> tuple[int, int]:
    """Actively exploited vulnerabilities first, then by severity."""
    exploited = finding.get("check") == "vulnerabilities" and finding["severity"] != "info"
    return (0 if exploited else 1, SEVERITY_ORDER.get(finding["severity"], 9))


columns = st.columns(3)
columns[0].metric(
    "Exposure score",
    f"{latest.score}/100",
    delta=(latest.score - previous.score) if previous else None,
    border=True,
    help="100 means no problems found. High findings cost 20 points, medium 8, low 3.",
)
columns[1].metric("Problems to fix", len(problems), border=True)
columns[2].metric("Last scan", latest.scanned_at.strftime("%d %b %Y, %H:%M"), border=True)

# One tile per check: is this area fine?
for column, (check, label) in zip(st.columns(len(CHECK_LABELS)), CHECK_LABELS.items()):
    found = [item for item in latest.findings if item.get("check") == check]
    worst = min((SEVERITY_ORDER.get(item["severity"], 9) for item in found if item["severity"] != "info"), default=None)
    with column, st.container(border=True, height="stretch"):
        st.markdown(f"**{label}**")
        if not found:
            st.badge("Not checked", color="gray")
        elif worst is None:
            st.badge("OK", color="green", icon=":material/check:")
        else:
            name, colour = SEVERITY_BADGE[next(k for k, v in SEVERITY_ORDER.items() if v == worst)]
            count = sum(item["severity"] != "info" for item in found)
            st.badge(f"{count} {name.lower()}", color=colour, icon=":material/warning:")

st.subheader("Fix these first", anchor=False)
st.caption("Vulnerabilities attackers are actively using come first, then everything else by severity.")
if not problems:
    st.success("No problems found in the last scan.", icon=":material/verified:")
for finding in sorted(latest.findings, key=priority):
    label, color = SEVERITY_BADGE.get(finding["severity"], ("Info", "gray"))
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.badge(label, color=color)
            if priority(finding)[0] == 0:
                st.badge("Actively exploited", color="red", icon=":material/local_fire_department:")
            st.badge(CHECK_LABELS.get(finding.get("check", ""), "Check"), color="gray")
            st.markdown(f"**{finding['title']}**")
        st.markdown(finding["detail"])
        st.markdown(f":material/build: **Fix:** {finding['fix']}")

with st.container(border=True):
    st.subheader("Score history", anchor=False)
    if len(scans) < 2:
        st.caption("Shown after the second scan. The daily automatic scan builds this up.")
    else:
        colours = palette()
        history = [[scan.scanned_at.strftime("%Y-%m-%d %H:%M"), scan.score] for scan in reversed(scans)]
        st.echarts_chart(
            {
                "color": [colours["teal"]],
                "tooltip": {"trigger": "axis"},
                "grid": {"left": 35, "right": 15, "top": 15, "bottom": 30},
                "xAxis": {"type": "time", "axisLabel": {"color": colours["gray"]}},
                "yAxis": {"type": "value", "min": 0, "max": 100, "axisLabel": {"color": colours["gray"]},
                          "splitLine": {"lineStyle": {"color": colours["grid"]}}},
                "series": [{"type": "line", "name": "Score", "data": history, "step": "end", "areaStyle": {"opacity": 0.15}}],
            },
            height=220,
            alt=f"Exposure score over {len(scans)} scans, from {scans[-1].score} to {scans[0].score}.",
        )
