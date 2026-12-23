import pandas as pd
import streamlit as st

from app.config import FRAUDSHIELD_PUBLIC_URL
from app.ui.art import PHISH_HOOK
from app.ui.style import card_style, gradient_button, hero_banner, icon_tile, no_wrap_row, palette, pill_tabs
from app.services.fraudshield_simulations import (
    SIMULATION_TEMPLATES,
    create_simulation,
    delete_simulation,
    list_simulation_targets,
    list_simulations,
    render_simulation_email,
    set_simulation_status,
    simulation_results,
)

current_user = st.session_state.authenticated_user.display_name

colours = palette()
blue = colours["accent"]
hero_banner(
    "sim_banner",
    "Phishing tests",
    "Send harmless fake phishing emails to see who clicks and who reports, then train where it's needed.",
    art=PHISH_HOOK,
)

new_tab, results_tab = st.tabs([":material/add: New test", ":material/bar_chart: Tests and results"], key="sim_tabs")
pill_tabs("sim_tabs")


def summary_row(key: str, icon: str, colour: str, label: str, value: str) -> None:
    with no_wrap_row(key):
        icon_tile(f"{key}_icon", icon, colour, size="1.4rem")
        with st.container(gap=None):
            st.caption(f"**{label}**")
            st.markdown(value)


with new_tab:
    form_side, summary_side = st.columns([7, 3], gap="medium")
    with form_side, st.container(border=True, key="sim_form", height="stretch"):
        card_style("sim_form", colours["blue"])
        with no_wrap_row("sim_template_row"):
            icon_tile("sim_template_icon", ":material/description:", colours["blue"], size="1.3rem")
            st.markdown("**Template**", width="content")
            template_key = st.selectbox(
                "Template",
                list(SIMULATION_TEMPLATES),
                format_func=lambda key: SIMULATION_TEMPLATES[key]["label"],
                label_visibility="collapsed",
                width="stretch",
            )
            template = SIMULATION_TEMPLATES[template_key]
            with st.popover("Preview the email", icon=":material/visibility:"):
                st.markdown(f"**From:** {template['sender']}  \n**Subject:** {template['subject'].format(name='Alex')}")
                st.code(template["body"].format(name="Alex", link=f"{FRAUDSHIELD_PUBLIC_URL}/simulation/…"), language=None, wrap_lines=True)
                st.markdown("**Warning signs staff should spot**")
                for flag in template["red_flags"]:
                    st.markdown(f"- {flag}")
        name = st.text_input("Test name", placeholder="e.g. December password test, Ward 3")
        with no_wrap_row("sim_people_row"):
            icon_tile("sim_people_icon", ":material/group:", colours["blue"], size="1.3rem")
            with st.container(gap=None):
                st.markdown("**People to include**")
                st.caption("Type or paste rows from a spreadsheet: name, email and department.")
        people = st.data_editor(
            pd.DataFrame({"name": [""] * 3, "email": [""] * 3, "department": [""] * 3}),
            num_rows="dynamic",
            width="stretch",
            hide_index=True,
            column_config={
                "name": st.column_config.TextColumn("Name", required=True),
                "email": st.column_config.TextColumn("Email"),
                "department": st.column_config.TextColumn("Department"),
            },
            key="simulation_people",
        )

    named = int(people["name"].fillna("").astype(str).str.strip().ne("").sum())
    with summary_side, st.container(border=True, key="sim_summary", height="stretch"):
        card_style("sim_summary", colours["violet"])
        st.subheader("Test configuration", anchor=False)
        summary_row("sim_sum_template", ":material/verified_user:", colours["teal"], "Template", template["label"])
        summary_row("sim_sum_people", ":material/group:", colours["blue"], "Recipients",
                    f"{named} {'person' if named == 1 else 'people'}")
        summary_row("sim_sum_next", ":material/send:", colours["violet"], "After you create it",
                    "Saved as a draft. Launch it from **Tests and results**.")
        st.space("stretch")
        gradient_button("sim_create")
        if st.button("Create test", key="sim_create", icon=":material/arrow_forward:", icon_position="right",
                     width="stretch"):
            try:
                simulation = create_simulation(
                    name,
                    template_key,
                    people.fillna("").to_dict("records"),
                    current_user,
                )
                st.success(f"Test \"{simulation.name}\" created as a draft. Open **Tests and results** to launch it.")
            except ValueError as error:
                st.error(str(error))

with results_tab:
    simulations = list_simulations()
    if not simulations:
        st.info("No phishing tests yet. Create one in the **New test** tab.")
        st.stop()
    selected_id = st.selectbox(
        "Test",
        [item.id for item in simulations],
        format_func=lambda value: next(
            f"{item.name} · {item.status} · {SIMULATION_TEMPLATES.get(item.template_key, {}).get('label', item.template_key)}"
            for item in simulations
            if item.id == value
        ),
    )
    simulation = next(item for item in simulations if item.id == selected_id)
    results = simulation_results(simulation.id)

    action_columns = st.columns(3)
    if simulation.status == "Draft":
        if action_columns[0].button("Launch test", type="primary", icon=":material/send:", width="stretch"):
            set_simulation_status(simulation.id, "Running", current_user)
            st.rerun()
        if action_columns[1].button("Delete draft", icon=":material/delete:", width="stretch"):
            delete_simulation(simulation.id)
            st.rerun()
    elif simulation.status == "Running":
        if action_columns[0].button("End test", icon=":material/stop_circle:", width="stretch"):
            set_simulation_status(simulation.id, "Completed", current_user)
            st.rerun()
        st.caption("While the test runs, clicks on the training link and reports through FraudShield are counted.")
    else:
        st.caption("This test has ended. Results are final.")

    metric_columns = st.columns(3)
    metric_columns[0].metric("People", results["people"], border=True)
    metric_columns[1].metric(
        "Clicked the link",
        f"{results['click_rate']:.0%}",
        delta=f"{results['clicked']} people",
        delta_color="off",
        border=True,
        help="Lower is better.",
    )
    metric_columns[2].metric(
        "Reported it",
        f"{results['report_rate']:.0%}",
        delta=f"{results['reported']} people",
        delta_color="off",
        border=True,
        help="Higher is better.",
    )

    st.markdown("**By department**")
    st.dataframe(
        pd.DataFrame(results["departments"]),
        hide_index=True,
        width="stretch",
        column_order=["department", "people", "click_rate", "report_rate"],
        column_config={
            "department": "Department",
            "people": "People",
            "click_rate": st.column_config.ProgressColumn("Clicked", format="percent", min_value=0, max_value=1),
            "report_rate": st.column_config.ProgressColumn("Reported", format="percent", min_value=0, max_value=1),
        },
    )

    targets = list_simulation_targets(simulation.id)
    st.markdown("**People**")
    st.caption("Use these results for training, not blame. Only analysts and admins can see names.")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Name": target.name,
                    "Department": target.department,
                    "Clicked": target.clicked_at is not None,
                    "Reported": target.reported_at is not None,
                }
                for target in targets
            ]
        ),
        hide_index=True,
        width="stretch",
    )

    with st.expander("Messages to send", icon=":material/outgoing_mail:"):
        st.caption(
            "FraudShield doesn't send email itself. Send each message from your mail system, "
            f"and make sure staff can reach {FRAUDSHIELD_PUBLIC_URL} so the training link works."
        )
        for target in targets:
            message = render_simulation_email(simulation.template_key, target)
            st.markdown(f"**To:** {message['to']}  \n**From:** {message['sender']}  \n**Subject:** {message['subject']}")
            st.code(message["body"], language=None, wrap_lines=True)
