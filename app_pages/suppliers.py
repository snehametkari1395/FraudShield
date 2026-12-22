import pandas as pd
import streamlit as st

from app.ui.style import page_header, palette
from app.services.supplier_risk import all_supplier_risks
from app.services.fraudshield import defang_url, list_suppliers, save_supplier
from app.services.fraudshield_workflows import (
    check_and_record_payment,
    decide_payment_check,
    delete_supplier,
    list_payment_checks,
    mask_iban,
    supplier_summary,
    update_supplier,
)

user = st.session_state.authenticated_user
suppliers = list_suppliers()
supplier_by_name = {item.name: item for item in suppliers}


def euro(value: float | None) -> str:
    return f"€{value:,.2f}" if value is not None else "—"


@st.dialog("Check an invoice", width="medium")
def check_invoice_dialog():
    st.caption("Compare a payment request with what you already know about the supplier.")
    with st.form("payment_check", border=False):
        supplier_name = st.selectbox(
            "Supplier",
            list(supplier_by_name),
            index=None,
            accept_new_options=True,
            placeholder="Choose or type a supplier name",
        )
        left, right = st.columns(2)
        invoice_ref = left.text_input("Invoice number", placeholder="INV-2291")
        amount = right.number_input("Amount (€)", min_value=0.0, value=None, step=10.0)
        iban = st.text_input("IBAN on the invoice")
        sender = st.text_input("Sender email", placeholder="billing@supplier.example")
        if st.form_submit_button("Check", type="primary", width="stretch"):
            if not supplier_name:
                st.error("Choose or type a supplier name.")
                return
            check = check_and_record_payment(
                supplier_name, iban=iban, sender=sender, amount=amount,
                invoice_ref=invoice_ref, checked_by=user.display_name,
            )
            st.session_state.selected_payment_check = check.id
            st.rerun()


@st.dialog("Add supplier", width="medium")
def add_supplier_dialog():
    with st.form("supplier_record", border=False):
        name = st.text_input("Supplier name")
        domains = st.text_area("Email domains, one per line", placeholder="medsupply.example")
        ibans = st.text_area("Known IBANs, one per line")
        contacts = st.text_area(
            "Known contacts, one per line",
            placeholder="+49 30 0000 0000 (accounts)\nbilling@medsupply.example",
            help="Put the phone number you use to verify bank changes here.",
        )
        if st.form_submit_button("Save supplier", type="primary", width="stretch"):
            try:
                save_supplier(name, domains.splitlines(), ibans.splitlines(), contacts.splitlines())
                st.rerun()
            except ValueError as error:
                st.error(str(error))


with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(width="stretch", gap=None):
        page_header(
            "Fraud & payments",
            "Every invoice is checked against the bank details we already know for that supplier.",
        )
    if st.button("Add supplier", icon=":material/add:"):
        add_supplier_dialog()
    if st.button("Check an invoice", type="primary", icon=":material/fact_check:"):
        check_invoice_dialog()

checks = list_payment_checks()
open_checks = [check for check in checks if check.decision == "Pending"]

# --- The payment that needs attention ------------------------------------------
if open_checks:
    selected_id = st.session_state.get("selected_payment_check")
    if selected_id not in {check.id for check in open_checks}:
        selected_id = open_checks[0].id
    if len(open_checks) > 1:
        selected_id = st.selectbox(
            f"{len(open_checks)} payment requests need a decision",
            [check.id for check in open_checks],
            index=[check.id for check in open_checks].index(selected_id),
            format_func=lambda value: next(
                f"{c.supplier_name} · {c.invoice_ref or 'no invoice number'} · {euro(c.amount)}"
                for c in open_checks if c.id == value
            ),
        )
    check = next(item for item in open_checks if item.id == selected_id)
    supplier = supplier_by_name.get(check.supplier_name)
    titles = [finding["title"] for finding in check.findings if finding["severity"] in {"high", "medium"}]
    blocked = check.verdict == "high_risk"
    changed = "Changed bank details" in titles
    headline = (
        "Payment blocked · bank details changed" if changed
        else "Payment blocked" if blocked else "Confirm before paying"
    )
    message = (
        f"**{headline}**  \n"
        f"Invoice {check.invoice_ref or '(no number)'} from {check.supplier_name}, {euro(check.amount)}"
        + (", asks you to pay a new account." if changed else ".")
        + " Verify by phone before anything is paid."
    )
    (st.error if blocked else st.warning)(message, icon=":material/gpp_bad:" if blocked else ":material/help:")

    changed_column, task_column = st.columns([3, 2])
    with changed_column, st.container(border=True, height="stretch"):
        st.subheader("What changed on this invoice", anchor=False)
        on_file, on_invoice = st.columns(2)
        with on_file, st.container(border=True, height="stretch"):
            st.caption("On file")
            if supplier and supplier.known_ibans:
                for known in supplier.known_ibans[:2]:
                    st.code(mask_iban(known), language=None)
            else:
                st.code("No IBAN on record", language=None)
            st.caption(
                f"{check.supplier_name}  \nDomains: "
                + (", ".join(supplier.known_domains) if supplier and supplier.known_domains else "none recorded")
            )
        with on_invoice, st.container(border=True, height="stretch"):
            st.caption(":red[On this invoice]")
            st.code(mask_iban(check.iban) or "No IBAN given", language=None)
            st.caption(f"Sender: {defang_url(check.sender) if check.sender else 'not given'}")
        for finding in check.findings:
            color = {"high": "red", "medium": "orange", "ok": "green"}.get(finding["severity"], "gray")
            st.markdown(f":{color}[●] **{finding['title']}:** {finding['detail']}")

    with task_column, st.container(border=True, height="stretch"):
        st.subheader("Verification task", anchor=False)
        phones = [c for c in (supplier.known_contacts if supplier else []) if any(ch.isdigit() for ch in c)]
        number = f"**{phones[0]}**" if phones else "**a number from your own records** (none saved yet)"
        st.markdown(
            f"1. Call {check.supplier_name} on {number}.\n"
            "2. Never use the phone number or link in the email.\n"
            "3. Ask whether they really changed their bank account."
        )
        st.caption(f"Checked by {check.checked_by or 'unknown'} · {check.created_at:%d %b %H:%M}")
        with st.container(horizontal=True):
            if st.button("Confirm fraud", type="primary", icon=":material/block:"):
                decide_payment_check(check.id, "Fraud confirmed", user.display_name)
                st.toast("Fraud confirmed: sender blocked and an incident opened.", icon=":material/shield:")
                st.rerun()
            if st.button("Change is genuine", icon=":material/verified:"):
                decide_payment_check(check.id, "Genuine change", user.display_name)
                st.toast("Supplier record updated with the new bank details.", icon=":material/check:")
                st.rerun()
        st.caption(
            "Confirm fraud blocks the sender and opens an incident. "
            "Genuine adds the new IBAN to the supplier's record."
        )
elif checks:
    st.success("No payment requests are waiting for a decision.", icon=":material/verified:")
else:
    st.info("Use **Check an invoice** when a payment request arrives.", icon=":material/fact_check:")

# --- Suppliers table ----------------------------------------------------------
with st.container(border=True):
    with st.container(horizontal=True, vertical_alignment="bottom"):
        st.subheader("Suppliers we know", anchor=False, width="stretch")
        st.caption(f"{len(suppliers)} supplier(s) · bank details masked")
    if not suppliers:
        st.info("No suppliers yet. Use **Add supplier** to record known bank details.")
    else:
        rows = []
        risks = {item["supplier"]: item for item in all_supplier_risks()}
        for supplier in suppliers:
            summary = supplier_summary(supplier)
            risk = risks[supplier.name]
            rows.append({
                "Supplier": supplier.name,
                "Risk": risk["score"],
                "Main reason": next((r["reason"] for r in risk["reasons"] if r["points"]), "No risk signs"),
                "Known IBAN": mask_iban(supplier.known_ibans[0]) if supplier.known_ibans else "—",
                "Usual invoice": euro(summary["usual_amount"]),
                "Last check": summary["last_check"].strftime("%d %b") if summary["last_check"] else "—",
                "Status": f"● {summary['status'][0]}",
                "_color": summary["status"][1],
            })
        frame = pd.DataFrame(rows)
        colours = palette()
        status_colors = [f"color: {colours[color]}" for color in frame["_color"]]
        styled = frame.drop(columns="_color").style.apply(
            lambda column: status_colors if column.name == "Status" else [""] * len(column),
            axis=0,
        )
        st.dataframe(
            styled, hide_index=True, width="stretch",
            column_config={"Risk": st.column_config.ProgressColumn(
                "Risk", min_value=0, max_value=100, format="%d", help="0 = no risk signs, 100 = many")},
        )

# --- History for one supplier ------------------------------------------------------
if suppliers:
    default_name = open_checks[0].supplier_name if open_checks else suppliers[0].name
    names = list(supplier_by_name)
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Supplier risk and history", anchor=False, width="stretch")
            history_name = st.selectbox(
                "Supplier",
                names,
                index=names.index(default_name) if default_name in names else 0,
                label_visibility="collapsed",
                width=260,
            )
        supplier = supplier_by_name[history_name]
        risk = next(item for item in all_supplier_risks() if item["supplier"] == history_name)
        with st.container(horizontal=True, vertical_alignment="top"):
            with st.container(width=200):
                st.metric("Risk score", f"{risk['score']} / 100")
                st.badge(f"{risk['level']} risk", color=risk["colour"])
            with st.container(width="stretch"):
                for item in risk["reasons"]:
                    sign = f":red[+{item['points']}]" if item["points"] else ":green[✓]"
                    st.markdown(f"{sign} {item['reason']}")
                if not risk["reasons"]:
                    st.markdown(":green[✓] No risk signs found")
        history = list(reversed(list_payment_checks(history_name, limit=12)))
        events = [(
            "On record",
            f"{len(supplier.known_ibans)} known account(s)",
            f"Updated {supplier.updated_at:%d %b %Y}",
            "green",
        )]
        for item in history[-5:]:
            color = {"high_risk": "red", "caution": "orange", "verified": "green"}[item.verdict]
            title = {
                "Fraud confirmed": "Fraud confirmed",
                "Genuine change": "Change confirmed genuine",
                "Paid": "Matched records",
            }.get(item.decision, "Blocked, waiting" if item.verdict == "high_risk" else "Waiting for confirmation")
            events.append((
                f"{item.created_at:%d %b %Y}",
                title,
                f"{euro(item.amount)} · {mask_iban(item.iban) or 'no IBAN'}",
                color,
            ))
        for column, (when, title, detail, color) in zip(st.columns(len(events)), events):
            with column:
                st.markdown(f":{color}[━━━━━━━━━━]")
                st.caption(when)
                st.markdown(f"**{title}**")
                st.caption(detail)

# --- Manage suppliers --------------------------------------------------------------
if suppliers:
    with st.expander("Edit or delete suppliers", icon=":material/edit:"):
        supplier = st.selectbox("Supplier", suppliers, format_func=lambda item: item.name, key="edit_supplier_pick")
        with st.form(f"edit_supplier_{supplier.id}"):
            new_name = st.text_input("Supplier name", supplier.name)
            new_domains = st.text_area("Email domains, one per line", "\n".join(supplier.known_domains))
            new_ibans = st.text_area("Known IBANs, one per line", "\n".join(supplier.known_ibans))
            new_contacts = st.text_area("Known contacts, one per line", "\n".join(supplier.known_contacts))
            if st.form_submit_button("Save changes", type="primary"):
                try:
                    update_supplier(
                        supplier.id, new_name, new_domains.splitlines(),
                        new_ibans.splitlines(), new_contacts.splitlines(),
                    )
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
        confirm = st.checkbox(f"I want to delete {supplier.name}", key=f"confirm_delete_supplier_{supplier.id}")
        if st.button("Delete supplier", icon=":material/delete:", disabled=not confirm, key=f"delete_supplier_{supplier.id}"):
            delete_supplier(supplier.id)
            st.rerun()
