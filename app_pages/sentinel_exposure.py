import streamlit as st

from app.ui.style import page_header, palette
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

page_header(
    "Exposure monitor",
    "Find your organisation's weak spots before attackers do, using public information only.",
    ":material/radar:",
)

targets = list_targets()

with st.expander("Domains to watch", icon=":material/domain:", expanded=not targets):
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
    st.info("Add your organisation's domain above to start.")
    st.stop()

selected = st.selectbox("Domain", targets, format_func=lambda item: item.domain)
if st.button("Scan now", type="primary", icon=":material/radar:"):
    with st.status(f"Scanning {selected.domain}…", expanded=True) as status:
        for event in stream_exposure_scan(selected.domain, selected.software):
            if event["type"] == "step":
                icon = "⚠️" if event["flagged"] else "✅"
                st.markdown(f"{icon} **{event['label']}:** {event['summary']}")
        status.update(label="Scan complete", state="complete", expanded=False)

scans = list_scans(selected.domain)
if not scans:
    st.info("No scans yet. Press **Scan now**.")
    st.stop()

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
