"""Ctrl+K search: jump to a page, report, incident, supplier or indicator."""

import streamlit as st

ANALYST_ROLES = {"Admin", "Security analyst"}
LIMIT = 6


def _hit(label: str, caption: str, page_key: str, state: dict | None = None) -> dict:
    return {"label": label, "caption": caption, "page": page_key, "state": state or {}}


def _search(needle: str, user, pages: list[tuple[str, st.Page]]) -> list[tuple[str, list[dict]]]:
    from app.services.fraudshield import list_incidents, list_security_reports, list_suppliers, list_threat_indicators
    from app.services.fraudshield_workflows import filter_security_reports

    groups = []
    page_hits = [(title, page) for title, page in pages if needle in title.casefold()]
    if page_hits:
        groups.append(("Pages", page_hits[:LIMIT]))

    analyst = user.role in ANALYST_ROLES
    reports = filter_security_reports(
        list_security_reports(), text=needle, reporter="" if analyst else user.display_name
    )
    if reports:
        groups.append(("Reports", [
            _hit(f"#{report.id} · {report.subject or report.report_type}",
                 f"{report.sender or 'unknown sender'} · {report.risk_level} risk",
                 "investigation" if analyst else "my_reports",
                 {"investigate_report_id": report.id} if analyst else None)
            for report in reports[:LIMIT]
        ]))
    if user.role != "Staff":
        incidents = [i for i in list_incidents() if needle in f"#{i.id} {i.title} {i.summary}".casefold()]
        if incidents:
            groups.append(("Incidents", [
                _hit(f"#{i.id} · {i.title}", f"{i.severity} · {i.status}", "incidents") for i in incidents[:LIMIT]
            ]))
    if user.role in {"Admin", "Finance"}:
        compact = needle.replace(" ", "")
        suppliers = [
            s for s in list_suppliers()
            if needle in s.name.casefold()
            or any(needle in domain.casefold() for domain in s.known_domains)
            or (compact and any(compact in iban.replace(" ", "").casefold() for iban in s.known_ibans))
        ]
        if suppliers:
            groups.append(("Suppliers", [
                _hit(s.name, ", ".join(s.known_domains[:2]) or "no known domain", "fraud") for s in suppliers[:LIMIT]
            ]))
    if analyst:
        indicators = [i for i in list_threat_indicators() if needle in i.value.casefold()]
        if indicators:
            groups.append(("Threat intel", [
                _hit(i.value, f"{i.indicator_type} · {i.status} · {i.source}", "threats") for i in indicators[:LIMIT]
            ]))
    return groups


@st.dialog("Search", width="large")
def search_dialog(user, pages: list[tuple[str, st.Page]]) -> None:
    query = st.text_input(
        "Search",
        placeholder="Domain, IBAN, sender, subject, incident or page",
        label_visibility="collapsed",
        icon=":material/search:",
        key="global_search_query",
    )
    needle = query.casefold().strip()
    if len(needle) < 2:
        st.caption("Type at least two characters.")
        return
    groups = _search(needle, user, pages)
    if not groups:
        st.info("Nothing matches.", icon=":material/search_off:")
        return
    links = st.session_state.get("page_links", {})
    for heading, items in groups:
        st.caption(heading.upper())
        for index, item in enumerate(items):
            if heading == "Pages":
                title, page = item
                if st.button(title, icon=page.icon, key=f"search_page_{index}", type="tertiary"):
                    st.switch_page(page)
                continue
            target = links.get(item["page"])
            with st.container(horizontal=True, vertical_alignment="center"):
                st.markdown(f"**{item['label']}**  \n:gray[{item['caption']}]", width="stretch")
                if target is not None and st.button(
                    "", icon=":material/arrow_forward:", key=f"search_{heading}_{index}", type="tertiary"
                ):
                    st.session_state.update(item["state"])
                    st.switch_page(target)
