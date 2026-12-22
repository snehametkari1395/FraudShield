"""Every action that waits for a human decision, in one place."""

import streamlit as st

from app.ui.admin_panels import approval_queue
from app.ui.style import page_header

page_header(
    "Approvals",
    "Actions the agents proposed for open incidents. Nothing runs until an analyst approves it.",
)
approval_queue()
