"""Threat log & search: every checked message, with a search language, filters,
paging, CSV export and saved searches."""

from datetime import date, timedelta

import pandas as pd
import streamlit as st

from app.services.threat_log import (
    defang, delete_saved_search, filter_threat_log, save_search, saved_searches,
    search_threat_log, shown_status, threat_log_csv, threat_log_rows, when_label,
)
from app.ui.style import palette

PAGE_SIZE = 10
MONO = "'JetBrains Mono', ui-monospace, monospace"
PERIODS = {"Today": 0, "Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90, "All time": None}
FILTER_KEYS = {"tl_query": "", "tl_verdict": "All verdicts", "tl_type": "All types",
               "tl_dept": "All departments", "tl_period": "Last 30 days", "tl_campaign": "Any"}

user = st.session_state.authenticated_user
links = st.session_state.get("page_links", {})
for key, default in FILTER_KEYS.items():
    st.session_state.setdefault(key, default)
st.session_state.setdefault("tl_page", 0)

with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(gap="xxsmall", width="stretch"):
        st.title("Threat log & search", anchor=False)
        st.caption("Every message ever checked. Search by sender, domain, IBAN, subject or campaign.")
    header_actions = st.container(horizontal=True, width="content", vertical_alignment="center")

rows = threat_log_rows()
if not rows:
    st.info("Nothing has been checked yet. Reports appear here as soon as someone uses Quick check.")
    st.stop()


def options(column: str) -> list[str]:
    return sorted({row[column] for row in rows if row[column]})


choices = {
    "tl_verdict": ["All verdicts", *options("Verdict")],
    "tl_type": ["All types", *options("Type")],
    "tl_dept": ["All departments", *options("Department")],
    "tl_period": list(PERIODS),
    "tl_campaign": ["Any", "In a campaign", "No campaign", *options("Campaign")],
}


for key, values in choices.items():  # e.g. a department that has no reports any more
    if st.session_state[key] not in values:
        st.session_state[key] = FILTER_KEYS[key]


def results(filters: dict) -> list[dict]:
    """Rows matching a set of filters: the ones on screen, or a saved search."""
    def pick(key: str, everything: str) -> list[str]:
        value = filters.get(key, FILTER_KEYS[key])
        return [] if value == everything else [value]

    days = PERIODS.get(filters.get("tl_period"), PERIODS[FILTER_KEYS["tl_period"]])
    campaign = filters.get("tl_campaign", "Any")
    if campaign == "In a campaign":
        matched = [row for row in rows if row["Campaign"]]
        campaigns = []
    else:
        matched, campaigns = rows, pick("tl_campaign", "Any")
    found = filter_threat_log(
        matched,
        verdicts=pick("tl_verdict", "All verdicts"),
        types=pick("tl_type", "All types"),
        departments=pick("tl_dept", "All departments"),
        campaigns=campaigns,
        start=date.today() - timedelta(days=days) if days is not None else None,
    )
    return search_threat_log(found, filters.get("tl_query", ""))


def first_page() -> None:
    st.session_state.tl_page = 0


def apply_filters(values: dict) -> None:
    """Set every filter at once (clear, or run a saved search). A value that no
    longer exists, such as a removed department, falls back to 'all'."""
    for key, default in FILTER_KEYS.items():
        value = values.get(key, default)
        st.session_state[key] = value if key == "tl_query" or value in choices[key] else default
    first_page()


st.html(f"""<style>
.st-key-tl_query input {{ font-family: {MONO}; font-size: 0.9rem; }}
.st-key-tl_query input::placeholder {{ font-family: Inter, sans-serif; }}
.st-key-tl_clear button p {{ text-decoration: underline; text-underline-offset: 3px; opacity: 0.75; }}
.st-key-tl_results table td, .st-key-tl_results table th {{ padding-top: 0.8rem; padding-bottom: 0.8rem; }}
.st-key-tl_results table th {{ font-weight: 500; opacity: 0.7; }}
</style>""")

with st.container(border=True):
    st.text_input(
        "Search", key="tl_query", on_change=first_page, label_visibility="collapsed",
        icon=":material/search:",
        placeholder="Sender, domain, IBAN or words — or domain:*berlin* verdict:malicious clicked:yes",
        help="Fields: domain, sender, subject, verdict, type, dept, campaign (any/none/name), "
             "status, channel, clicked (yes/no), iban. Use * as a wildcard and quotes for spaces.",
    )
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.selectbox("Verdict", choices["tl_verdict"], key="tl_verdict", on_change=first_page)
        st.selectbox("Threat type", choices["tl_type"], key="tl_type", on_change=first_page)
        st.selectbox("Department", choices["tl_dept"], key="tl_dept", on_change=first_page)
        st.selectbox("Date", choices["tl_period"], key="tl_period", on_change=first_page)
        st.selectbox("Campaign", choices["tl_campaign"], key="tl_campaign", on_change=first_page)
        st.button("Clear filters", type="tertiary", on_click=apply_filters, args=({},), width="content",
                  key="tl_clear")

    shown = results({key: st.session_state[key] for key in FILTER_KEYS})

    malicious = sum(row["Verdict"] == "Malicious" for row in shown)
    in_campaigns = sum(bool(row["Campaign"]) for row in shown)
    clicked = sum(row["Clicked"] for row in shown)
    st.caption(
        f"{len(shown)} result{'s' * (len(shown) != 1)} · {malicious} malicious · "
        f"{in_campaigns} in campaigns · {clicked} {'person' if clicked == 1 else 'people'} clicked"
    )

current_filters = {key: st.session_state[key] for key in FILTER_KEYS}

with header_actions:
    with st.popover("Save this search", icon=":material/bookmark_add:"):
        with st.form("tl_save", border=False):
            name = st.text_input("Name", placeholder="e.g. Bank-detail changes, 90 days")
            if st.form_submit_button("Save", type="primary"):
                try:
                    save_search(user.username, name, current_filters)
                    st.toast(f"Saved “{name.strip()}”.", icon=":material/bookmark_added:")
                except ValueError as error:
                    st.error(str(error))
    st.download_button(
        "Export CSV", threat_log_csv(shown), file_name=f"fraudshield-threat-log-{date.today()}.csv",
        mime="text/csv", type="primary", icon=":material/download:", disabled=not shown,
    )

# ---- Results table, one page at a time ---------------------------------------
pages = max(1, -(-len(shown) // PAGE_SIZE))
st.session_state.tl_page = min(st.session_state.tl_page, pages - 1)
first = st.session_state.tl_page * PAGE_SIZE
page_rows = shown[first:first + PAGE_SIZE]

colours = palette()
VERDICT_COLOURS = {"Malicious": colours["red"], "Suspicious": colours["orange"], "Needs review": colours["orange"],
                   "No threats found": colours["green"], "Phishing test": colours["blue"]}
STATUS_COLOURS = {"Resolved": colours["green"], "User clicked": colours["red"], "Escalated": colours["red"],
                  "Needs review": colours["orange"], "Open": colours["orange"]}


with st.container(border=True, key="tl_results"):
    if not page_rows:
        st.info("Nothing matches these filters.", icon=":material/search_off:")
    else:
        frame = pd.DataFrame([{
            "When": when_label(row["Date"]),
            "Message": row["Subject"] or f"({row['Channel']} without a subject)",
            "Sender domain": defang(row["Sender domain"]),
            "Threat type": row["Type"],
            "Verdict": row["Verdict"],
            "Department": row["Department"],
            "Status": shown_status(row),
        } for row in page_rows])
        # A static table: text wraps, rows breathe and only horizontal lines show.
        styled = (
            frame.style
            .map(lambda _: f"color: {colours['gray']}; white-space: nowrap", subset=["When"])
            .map(lambda _: "font-weight: 500", subset=["Message"])
            .map(lambda _: f"font-family: {MONO}; font-size: 0.85rem", subset=["Sender domain"])
            .map(lambda value: f"color: {VERDICT_COLOURS.get(value, 'inherit')}; font-weight: 500", subset=["Verdict"])
            .map(lambda value: f"color: {STATUS_COLOURS.get(value, 'inherit')}", subset=["Status"])
            .hide(axis="index")
        )
        st.table(styled, border="horizontal", alt="Checked messages on this page of the threat log")

        if "investigation" in links:
            labels = {f"#{row['ID']} · {when_label(row['Date'])} · {row['Subject'] or row['Channel']}": row["ID"]
                      for row in page_rows}
            with st.container(horizontal=True, vertical_alignment="bottom"):
                chosen = st.selectbox("Open a message", list(labels), index=None,
                                      placeholder="Pick a message to investigate", width=420,
                                      label_visibility="collapsed")
                if st.button("Open investigation", icon=":material/troubleshoot:", disabled=chosen is None):
                    st.session_state.investigate_report_id = labels[chosen]
                    st.switch_page(links["investigation"])

    with st.container(horizontal=True, vertical_alignment="center"):
        if shown:
            st.caption(f"Showing {first + 1}–{first + len(page_rows)} of {len(shown)}", width="stretch")
        else:
            st.space("small")
        if st.button("Previous", disabled=st.session_state.tl_page == 0):
            st.session_state.tl_page -= 1
            st.rerun()
        if st.button("Next", disabled=st.session_state.tl_page >= pages - 1):
            st.session_state.tl_page += 1
            st.rerun()


# ---- Saved searches ----------------------------------------------------------
mine = saved_searches(user.username)
if mine:
    with st.container(horizontal=True):
        for index, item in enumerate(mine[-6:]):
            filters = item["filters"]
            count = len(results(filters))
            with st.container(border=True, gap="xxsmall", width="stretch"):
                st.caption("Saved search")
                st.markdown(f"**{item['name']}**")
                period = filters.get("tl_period", "Last 30 days").lower()
                st.caption(f"{count} result{'s' * (count != 1)} · {period}")
                with st.container(horizontal=True, gap="small"):
                    st.button("Run", key=f"tl_run_{index}", on_click=apply_filters, args=(filters,),
                              icon=":material/play_arrow:", type="tertiary")
                    if st.button("", key=f"tl_del_{index}", icon=":material/delete:", type="tertiary",
                                 help=f"Delete “{item['name']}”"):
                        delete_saved_search(user.username, item["name"])
                        st.rerun()
else:
    st.caption("Tip: set filters, then **Save this search** to keep it here for one click later.")
