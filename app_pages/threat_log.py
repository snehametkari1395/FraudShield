"""Threat log & search: every checked message, with a search language, filters,
paging, CSV export and saved searches."""

from datetime import date, timedelta

import pandas as pd
import streamlit as st

from app.services.plain_answer import shown_verdict
from app.services.threat_log import (
    defang, delete_saved_search, filter_threat_log, save_search, saved_searches,
    search_threat_log, shown_status, threat_log_csv, threat_log_rows, when_label,
)
from app.ui.style import card_style, hero_banner, icon_tile, no_wrap_row, palette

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

colours = palette()
header_actions = hero_banner(
    "tl_banner", "Threat log & search",
    "Every message ever checked. Search by sender, domain, IBAN, subject or campaign.",
    icon=":material/manage_search:", actions=True,
)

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


def results(filters: dict, previous: bool = False) -> list[dict]:
    """Rows matching a set of filters: the ones on screen, or a saved search.

    ``previous`` gives the same filters over the period just before (for the trend arrows).
    """
    def pick(key: str, everything: str) -> list[str]:
        value = filters.get(key, FILTER_KEYS[key])
        return [] if value == everything else [value]

    days = PERIODS.get(filters.get("tl_period"), PERIODS[FILTER_KEYS["tl_period"]])
    window = (None, None)
    if days is not None:
        start = date.today() - timedelta(days=days)
        # The period just before: same length, ending the day before this one starts.
        window = (start - timedelta(days=days + 1), start - timedelta(days=1)) if previous else (start, None)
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
        start=window[0],
        end=window[1],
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
.st-key-tl_query [data-baseweb="input"] {{ border-radius: 999px; min-height: 3rem; }}
.st-key-tl_query input::placeholder {{ font-family: Inter, sans-serif; }}
.st-key-tl_clear button p {{ text-decoration: underline; text-underline-offset: 3px; opacity: 0.75; }}
.st-key-tl_results table td, .st-key-tl_results table th {{ padding-top: 0.8rem; padding-bottom: 0.8rem; }}
.st-key-tl_results table th {{ font-weight: 500; opacity: 0.7; }}
</style>""")

st.text_input(
    "Search", key="tl_query", on_change=first_page, label_visibility="collapsed",
    icon=":material/search:",
    placeholder="Search: sender, domain, IBAN or words — e.g. domain:*berlin* verdict:malicious clicked:yes",
    help="Fields: domain, sender, subject, verdict, type, dept, campaign (any/none/name), "
         "status, channel, clicked (yes/no), iban. Use * as a wildcard and quotes for spaces.",
)
with st.container(border=True, key="tl_filters"):
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.selectbox("Verdict", choices["tl_verdict"], key="tl_verdict", on_change=first_page,
                     format_func=shown_verdict)
        st.selectbox("Threat type", choices["tl_type"], key="tl_type", on_change=first_page)
        st.selectbox("Department", choices["tl_dept"], key="tl_dept", on_change=first_page)
        st.selectbox(":material/calendar_today: Date", choices["tl_period"], key="tl_period", on_change=first_page)
        st.selectbox("Campaign", choices["tl_campaign"], key="tl_campaign", on_change=first_page)
        st.button("Clear filters", type="tertiary", icon=":material/restart_alt:", on_click=apply_filters,
                  args=({},), width="content", key="tl_clear")

current = {key: st.session_state[key] for key in FILTER_KEYS}
shown = results(current)
before = results(current, previous=True) if PERIODS.get(current["tl_period"]) is not None else None


def count(items: list[dict], verdicts: set[str] | None = None) -> int:
    return sum(1 for row in items if verdicts is None or row["Verdict"] in verdicts)


def trend(now_count: int, verdicts: set[str] | None = None) -> str | None:
    """Real change against the period just before; none for 'all time'."""
    if before is None:
        return None
    then = count(before, verdicts)
    if then:
        return f"{(now_count - then) / then:+.0%}"
    return f"+{now_count}" if now_count else None


def short(number: int) -> str:
    return f"{number / 1000:.2f}".rstrip("0").rstrip(".") + "k" if number >= 1000 else str(number)


clicked = sum(row["Clicked"] for row in shown)
stats = [
    ("total", ":material/inbox:", "blue", "Total results", len(shown), None, "normal"),
    ("malicious", ":material/gpp_bad:", "red", "Malicious", count(shown, {"Malicious"}), {"Malicious"}, "inverse"),
    ("suspicious", ":material/warning:", "orange", "Suspicious", count(shown, {"Suspicious", "Needs review"}),
     {"Suspicious", "Needs review"}, "inverse"),
    ("clean", ":material/search_check:", "gray", "No warning signs", count(shown, {"No threats found"}), {"No threats found"},
     "normal"),
]
with st.container(horizontal=True, key="tl_stats"):
    for key, icon, colour, label, number, verdicts, direction in stats:
        card = st.container(border=True, width="stretch", key=f"tl_stat_{key}")
        card_style(f"tl_stat_{key}", colours[colour])
        with card, no_wrap_row(f"tl_stat_row_{key}"):
            icon_tile(f"tl_stat_icon_{key}", icon, colours[colour], size="1.7rem")
            st.metric(label, short(number), delta=trend(number, verdicts if key != "total" else None),
                      delta_color=direction, help=f"{number:,} {label.lower()}" if number >= 1000 else None)
    card = st.container(border=True, width="stretch", key="tl_stat_clicked")
    card_style("tl_stat_clicked", colours["violet"])
    with card, no_wrap_row("tl_stat_row_clicked"):
        icon_tile("tl_stat_icon_clicked", ":material/ads_click:", colours["violet"], size="1.7rem")
        st.metric("Clicked", clicked)
        st.button("", icon=":material/chevron_right:", type="tertiary", key="tl_show_clicked",
                  help="Show only messages where someone clicked, opened or typed something",
                  on_click=apply_filters, args=({**current, "tl_query": "clicked:yes"},))

current_filters = current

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

VERDICTS = ["Malicious", "Suspicious", "Needs review", shown_verdict("No threats found"), "Phishing test"]
VERDICT_COLOURS = [colours["red"] + "40", colours["orange"] + "40", colours["orange"] + "40",
                   colours["gray"] + "40", colours["blue"] + "40"]
STATUSES = ["Open", "Needs review", "User clicked", "Escalated", "Resolved"]
STATUS_COLOURS = [colours["green"] + "33", colours["orange"] + "40", colours["red"] + "40",
                  colours["red"] + "40", colours["gray"] + "40"]

with st.container(border=True, key="tl_results"):
    if not page_rows:
        st.info("Nothing matches these filters.", icon=":material/search_off:")
    else:
        frame = pd.DataFrame([{
            "When": when_label(row["Date"]),
            "Message": row["Subject"] or f"({row['Channel']} without a subject)",
            "Sender domain": defang(row["Sender domain"]) or "—",
            "Threat type": [row["Type"]] if row["Type"] else [],
            "Verdict": [shown_verdict(row["Verdict"])],
            "Department": row["Department"],
            "Status": [shown_status(row)],
            "": ":material/open_in_new:" if "investigation" in links else "",
        } for row in page_rows])
        types = sorted({row["Type"] for row in page_rows if row["Type"]})
        st.dataframe(
            frame,
            hide_index=True,
            width="stretch",
            row_height=44,
            height=44 * (len(frame) + 1) + 4,
            column_config={
                "When": st.column_config.TextColumn(width=92),
                "Message": st.column_config.TextColumn(width=170),
                "Sender domain": st.column_config.TextColumn(width=140),
                "Threat type": st.column_config.MultiselectColumn(
                    options=types, color=colours["violet"] + "40", width=160),
                "Verdict": st.column_config.MultiselectColumn(options=VERDICTS, color=VERDICT_COLOURS, width=128),
                "Department": st.column_config.TextColumn(width=100),
                "Status": st.column_config.MultiselectColumn(options=STATUSES, color=STATUS_COLOURS, width=100),
                "": st.column_config.ButtonColumn("", type="tertiary", key="tl_open", width=44,
                                                  help="Open the full investigation"),
            },
            alt="Checked messages on this page of the threat log",
        )
        click = st.session_state.get("tl_open")
        if click is not None and "investigation" in links:
            st.session_state.investigate_report_id = page_rows[click["row"]]["ID"]
            st.switch_page(links["investigation"])

    with st.container(horizontal=True, vertical_alignment="center", key="tl_pager"):
        st.space("stretch")
        if st.button("", icon=":material/arrow_back:", key="tl_prev", disabled=st.session_state.tl_page == 0,
                     help="Previous page"):
            st.session_state.tl_page -= 1
            st.rerun()
        current_page = st.session_state.tl_page
        window = range(max(0, min(current_page - 2, pages - 5)), min(pages, max(current_page - 2, 0) + 5))
        for number in window:
            if st.button(str(number + 1), key=f"tl_goto_{number}",
                         type="primary" if number == current_page else "secondary"):
                st.session_state.tl_page = number
                st.rerun()
        if st.button("", icon=":material/arrow_forward:", key="tl_next",
                     disabled=st.session_state.tl_page >= pages - 1, help="Next page"):
            st.session_state.tl_page += 1
            st.rerun()
        if shown:
            st.caption(f"Showing {first + 1}–{first + len(page_rows)} of {len(shown):,}", width="content")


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
