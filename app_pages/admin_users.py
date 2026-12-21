import streamlit as st

from app.ui.admin_panels import users_and_roles
from app.ui.style import page_header

page_header("Users & roles", "Who can sign in, and what each person is allowed to see and do.")
users_and_roles(st.session_state.authenticated_user)
