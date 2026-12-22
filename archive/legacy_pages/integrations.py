from datetime import date

import streamlit as st

from app.ui.style import page_header
from app.services.documents import (
    find_duplicate_subscription,
    import_bank_csv,
    list_external_accounts,
    list_subscriptions,
    save_subscription,
    set_external_account_demo,
)
from app.services.provider_adapters import live_adapter_statuses


page_header(
    "Integrations",
    "Connect document, account, payment, contract, and subscription sources.",
    ":material/hub:",
)

st.warning(
    "Live provider connections need OAuth credentials, API keys, contracts, and user consent. "
    "Until configured, all connections shown here are explicitly sandbox/demo connections.",
    icon=":material/key:",
)

st.subheader("Live readiness")
st.dataframe(
    [
        {
            "Adapter": adapter.name,
            "Mode": adapter.mode,
            "Credentials": "Configured" if adapter.configured else "Missing",
            "Requirement": adapter.detail,
        }
        for adapter in live_adapter_statuses()
    ],
    hide_index=True,
    width="stretch",
)

providers = [
    ("Bank / account feeds", "Open Banking", ":material/account_balance:", "Read-only transactions"),
    ("Email ingestion", "Microsoft 365 / Gmail", ":material/mail:", "Document and invoice inbox"),
    ("Payment providers", "Stripe / PayPal", ":material/payments:", "Transaction and refund data"),
    ("Electronic signatures", "DocuSign / Adobe Sign", ":material/draw:", "Signature and contract status"),
    ("Cloud storage", "OneDrive / Google Drive / Dropbox", ":material/cloud:", "Synced document folders"),
    ("Vendor fraud tools", "Enterprise vendor risk", ":material/shield:", "External vendor intelligence"),
    ("Subscription services", "Recurring bills", ":material/autorenew:", "Renewal and recurring charge tracking"),
]

accounts = list_external_accounts()
connected = {account.provider for account in accounts}

for title, provider_name, icon, description in providers:
    with st.container(border=True):
        columns = st.columns([1.7, 1, 1])
        with columns[0]:
            st.subheader(title, icon=icon)
            st.caption(description)
        with columns[1]:
            status = "Demo connected" if title in connected else "Not connected"
            st.html(
                f"""
                <style>
                .integration-status {{
                    min-height: 92px;
                    padding: 10px 12px;
                    border: 1px solid #ddd6fe;
                    border-radius: 10px;
                    background: #f8f7ff;
                    box-sizing: border-box;
                }}
                .integration-status-label {{
                    font-size: .78rem;
                    font-weight: 600;
                    color: #77728e;
                    margin-bottom: 8px;
                }}
                .integration-status-value {{
                    font-size: 1.25rem;
                    line-height: 1.25;
                    font-weight: 600;
                    color: #1e1b3a;
                    overflow-wrap: anywhere;
                }}
                </style>
                """
            )
            st.markdown(
                '<div class="integration-status">'
                '<div class="integration-status-label">Status</div>'
                f'<div class="integration-status-value">{status}</div>'
                "</div>",
                unsafe_allow_html=True,
            )
        with columns[2]:
            if st.button(
                "Configure demo",
                key=f"demo_{title}",
                disabled=title in connected,
                width="stretch",
            ):
                set_external_account_demo(title, provider_name, title)
                st.success(f"{title} configured in demo mode.")
                st.rerun()
            st.caption("Live mode requires provider credentials")

st.subheader("Subscription tracker", icon=":material/autorenew:")
subscriptions = list_subscriptions()
left, right = st.columns([1, 1])
with left:
    with st.container(border=True):
        with st.form("add_subscription"):
            provider = st.text_input("Provider")
            has_amount = st.checkbox("Recurring charge has an amount")
            amount = st.number_input(
                "Amount",
                min_value=0.0,
                value=0.0,
                disabled=not has_amount,
            )
            currency = st.text_input("Currency", value="EUR", max_chars=8)
            cycle = st.selectbox(
                "Billing cycle",
                ["Monthly", "Quarterly", "Annual", "Custom"],
            )
            next_charge = st.date_input(
                "Next charge",
                value=date.today(),
            )
            submitted = st.form_submit_button(
                "Add subscription",
                type="primary",
            )
        if submitted:
            try:
                duplicate = find_duplicate_subscription(provider)
                if duplicate:
                    st.warning(
                        f"Possible duplicate: {duplicate.provider} is already tracked.",
                        icon=":material/content_copy:",
                    )
                save_subscription(
                    provider,
                    amount if has_amount else None,
                    currency,
                    cycle,
                    next_charge,
                )
                st.success("Subscription saved.")
                st.rerun()
            except ValueError as error:
                st.error(str(error))

with right:
    with st.container(border=True):
        if subscriptions:
            st.dataframe(
                [
                    {
                        "Provider": item.provider,
                        "Amount": (
                            f"{item.currency} {item.amount:.2f}"
                            if item.amount is not None
                            else "Not recorded"
                        ),
                        "Cycle": item.billing_cycle,
                        "Next charge": item.next_charge_date,
                        "Status": item.status,
                    }
                    for item in subscriptions
                ],
                hide_index=True,
                width="stretch",
            )
        else:
            st.info("No subscriptions added yet.")

st.subheader("Bank feed import", icon=":material/account_balance:")
st.caption(
    "Upload a CSV with date, description, and amount columns. "
    "Negative amounts are treated as payments; positive amounts as income."
)
bank_csv = st.file_uploader(
    "Sandbox bank statement",
    type=["csv"],
    key="bank_csv_import",
)
if bank_csv:
    if st.button("Import statement", type="primary"):
        try:
            result = import_bank_csv(bank_csv.getvalue())
            st.success(
                f"Imported {result['imported']} transactions; "
                f"skipped {result['skipped']}."
            )
        except (ValueError, UnicodeDecodeError) as error:
            st.error(str(error))
